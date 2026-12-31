"""Broker signer tests. Synthetic envelopes establish policy checks only."""

import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap
from test_gate_signature import fixture

from shit.gate_signature import parse_signature
from shit.lease_signer import signer_from_config
from shit_lease_broker import signer


class SignerTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        # Directory ownership is virtualized in some test environments.
        # Model root-owned ancestors, preserving actual modes and file owners.
        lstat, fstat = Path.lstat, os.fstat

        def directory_owner(info):
            if stat.S_ISDIR(info.st_mode):
                fields = list(info)
                fields[4] = 0
                return os.stat_result(fields)
            return info

        self.enterContext(
            mock.patch.object(Path, "lstat", lambda path: directory_owner(lstat(path)))
        )
        self.enterContext(
            mock.patch.object(os, "fstat", lambda fd: directory_owner(fstat(fd)))
        )
        self.enterContext(
            mock.patch.object(signer, "_keygen", return_value="/example/ssh-keygen")
        )
        self.key = self.folder / "handle"
        self.key.touch(mode=0o600)
        self.signature = fixture(namespace=b"shit-lease-v1")
        parsed = parse_signature(self.signature, expected_namespace=b"shit-lease-v1")
        self.public = parsed.key_type + b" " + base64.b64encode(parsed.public_key)
        self.pub = self.folder / "handle.pub"
        self.pub.write_bytes(self.public)
        self.pub.chmod(0o600)
        self.allowed = self.folder / "allowed"
        self.allowed.write_bytes(b"operator " + self.public)
        self.allowed.chmod(0o600)
        self.config = {
            "signer": "fido2",
            "key": str(self.key),
            "allowed_signers": str(self.allowed),
            "principal": "operator",
        }

    def test_same_hardware_path_across_generations(self):
        for version in ("5.7.4", "5.8.0"):
            device = signer.signer_from_config(dict(self.config, firmware=version))
            self.assertEqual(device.metadata["backend"], "fido2_ssh_keygen")
            self.assertEqual(device.metadata["firmware"], version)
            self.assertEqual(len(device.metadata["fingerprint"]), 64)
            with mock.patch.object(
                signer, "_run", side_effect=[self.signature, b""]
            ) as run:
                signature = device.sign(b"canonical")
                self.assertTrue(device.verify(b"canonical", signature))
                self.assertEqual(run.call_count, 2)
                for call in run.call_args_list:
                    self.assertEqual(call.args[1], b"canonical")
                    self.assertIn("shit-lease-v1", call.args[0])

    def test_software_wrong_namespace_missing_touch_or_other_key(self):
        device = signer.signer_from_config(self.config)
        for value in (
            fixture(),
            fixture(flags=0, namespace=b"shit-lease-v1"),
            fixture(key_type=b"ssh-ed25519", namespace=b"shit-lease-v1"),
            fixture(
                key_type=b"sk-ecdsa-sha2-nistp256@openssh.com",
                namespace=b"shit-lease-v1",
            ),
        ):
            with mock.patch.object(signer, "_run", return_value=value) as run:
                with self.assertRaises(ValueError):
                    device.sign(b"lease")
                self.assertFalse(
                    device.verify(b"lease", base64.b64encode(value).decode())
                )
                run.assert_called_once()

    def test_revocation_and_openssh_refusal(self):
        device = signer.signer_from_config(self.config)
        signature = base64.b64encode(self.signature).decode()
        with mock.patch.object(
            subprocess,
            "Popen",
            side_effect=subprocess.CalledProcessError(1, "redacted"),
        ) as run:
            self.assertFalse(device.verify(b"lease", signature))
            self.assertEqual(run.call_count, 1)
            self.allowed.write_bytes(b"operator ssh-ed25519 AAAA")
            self.assertFalse(device.verify(b"lease", signature))
            self.assertEqual(run.call_count, 1)

    def test_untrusted_file_owner_or_parent_mode(self):
        fields = list(self.key.lstat())
        fields[4] = os.geteuid() + 1
        original = Path.lstat
        with (
            mock.patch.object(
                Path,
                "lstat",
                lambda path: (
                    os.stat_result(fields) if path == self.key else original(path)
                ),
            ),
            self.assertRaises(ValueError),
        ):
            signer_from_config(self.config)
        self.folder.chmod(0o777)
        with self.assertRaises(ValueError):
            signer_from_config(self.config)

    def test_custom_command_and_deadline(self):
        adapter = signer_from_config(
            dict(self.config, ssh_keygen="/custom/ssh-keygen", signer_timeout_seconds=9)
        )
        with mock.patch.object(signer, "_run", return_value=self.signature) as run:
            adapter.sign(b"digest")
            signer._keygen.assert_called_once_with(Path("/custom/ssh-keygen"))
            self.assertEqual(run.call_args.kwargs, {"timeout": 9})

    def test_no_downgrade(self):
        for change in (
            {"signer": "none"},
            {"signer_timeout_seconds": True},
            {"signer_timeout_seconds": 601},
            {"ssh_keygen": "relative"},
            {"firmware": "bad"},
            {"key": "relative"},
            {"principal": "*"},
        ):
            with self.assertRaises(ValueError):
                signer.signer_from_config(dict(self.config, **change))
        self.pub.write_bytes(b"ssh-ed25519 AAAA")
        with self.assertRaises(ValueError):
            signer.signer_from_config(self.config)

    def test_external_requires_positive_verification(self):
        self.key.chmod(0o700)
        adapter = signer.signer_from_config(
            {"signer": "external", "helper": str(self.key)}
        )
        with mock.patch.object(
            signer, "_run", side_effect=[b"YWJj\n", b"OK\n", b""]
        ) as run:
            signature = adapter.sign(b"lease")
            self.assertTrue(adapter.verify(b"lease", signature))
            self.assertFalse(adapter.verify(b"changed", signature))
            self.assertFalse(adapter.verify(b"lease", "!"))
            self.assertEqual(run.call_count, 3)
            command, raw = run.call_args_list[1].args
            self.assertEqual(command, [str(self.key), "verify"])
            self.assertEqual(
                json.loads(raw),
                {
                    "namespace": "shit-lease-v1",
                    "payload": "bGVhc2U=",
                    "signature": "YWJj",
                },
            )
        self.key.chmod(0o777)
        self.assertFalse(adapter.verify(b"lease", signature))


class BrokerBoundaryTests(unittest.TestCase):
    def test_run_bounded_io_and_exit_status(self):
        def invoke(code):
            return signer._run([sys.executable, "-I", "-c", code], b"sample", timeout=5)

        self.assertEqual(invoke("import sys;print(sys.stdin.read())"), b"sample\n")
        with self.assertRaisesRegex(ValueError, "oversize"):
            invoke("print('x' * 1000000)")
        with self.assertRaisesRegex(ValueError, "refused"):
            invoke("raise SystemExit(1)")

    def test_only_signer_launches_processes(self):
        # Extend H-29f to the separate broker. Only its signer invokes OpenSSH
        # or the administrator's configured team/keychain helper.
        from test_hostile import process_launch_uses

        root = _bootstrap.ROOT / "shit_lease_broker"
        launchers = {
            path.relative_to(root).as_posix()
            for path in root.rglob("*.py")
            if process_launch_uses(path.read_text())
        }
        self.assertEqual(launchers, {"signer.py"})
