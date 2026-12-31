"""Broker signer tests. Synthetic envelopes establish policy checks only."""

import base64
import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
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

    def keygen_run(self, command, stdin, *, timeout):
        if command[2] == "sign":
            message = Path(command[-1])
            self.assertEqual(
                command[1:-1],
                ["-Y", "sign", "-f", str(self.key), "-n", "shit-lease-v1"],
            )
            self.assertEqual(stdin, b"")
            self.assertEqual(stat.S_IMODE(message.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(message.stat().st_mode), 0o600)
            message.with_suffix(".sig").write_bytes(self.signature)
            return b"ignored"
        self.assertEqual(command[1:4], ["-Y", "verify", "-f"])
        self.assertEqual(Path(command[4]).read_bytes(), self.allowed.read_bytes())
        self.assertEqual(command[5:-1], ["-I", "operator", "-n", "shit-lease-v1", "-s"])
        self.assertEqual(Path(command[-1]).read_bytes(), self.signature)
        self.assertEqual(stdin, b"canonical")
        return b""

    def test_same_hardware_path_across_generations(self):
        for version in ("5.7.4", "5.8.0"):
            device = signer.signer_from_config(dict(self.config, firmware=version))
            self.assertEqual(device.metadata["backend"], "fido2_ssh_keygen")
            self.assertEqual(device.metadata["firmware"], version)
            self.assertEqual(len(device.metadata["fingerprint"]), 64)

            def run_keygen(command, stdin, *, timeout):
                if command[2] == "sign":
                    self.assertEqual(Path(command[-1]).read_bytes(), b"canonical")
                return self.keygen_run(command, stdin, timeout=timeout)

            with mock.patch.object(signer, "_run", side_effect=run_keygen) as run:
                signature = device.sign(b"canonical")
                self.assertTrue(device.verify(b"canonical", signature))
                self.assertEqual(run.call_count, 2)
                for call in run.call_args_list:
                    self.assertFalse(Path(call.args[0][-1]).parent.exists())

    def test_signature_file_refusal_and_cleanup(self):
        device = signer.signer_from_config(self.config)
        target = self.folder / "signature"
        target.write_bytes(self.signature)
        for mode in ("missing", "symlink", "oversize", "refused"):

            def fake(command, stdin, *, timeout, mode=mode):
                output = Path(command[-1] + ".sig")
                if mode == "symlink":
                    output.symlink_to(target)
                elif mode == "oversize":
                    output.write_bytes(b"x" * (signer._LIMIT + 1))
                elif mode == "refused":
                    raise ValueError("refused")
                return self.signature

            with (
                self.subTest(mode=mode),
                mock.patch.object(signer, "_run", side_effect=fake) as run,
            ):
                with self.assertRaises(ValueError):
                    device.sign(b"lease")
                self.assertFalse(Path(run.call_args.args[0][-1]).parent.exists())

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
            self.signature = value
            with mock.patch.object(signer, "_run", side_effect=self.keygen_run) as run:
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
        with mock.patch.object(signer, "_run", side_effect=self.keygen_run) as run:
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
    def test_failure_stops_forked_descendant(self):
        # A surviving descendant would retain this inherited lock. Checking
        # the lock also works when the system has not reaped its zombie yet.
        code = """
import fcntl, os, sys, time
with open(sys.argv[1], "wb") as marker:
    fcntl.flock(marker, fcntl.LOCK_EX)
    if os.fork() == 0:
        os.close(1)
        time.sleep(8)
        os._exit(0)
    os.write(marker.fileno(), b"forked")
    if sys.argv[2] == "timed out":
        time.sleep(8)
    os._exit(1)
"""
        for reason in ("refused", "timed out"):
            with self.subTest(reason=reason), tempfile.NamedTemporaryFile() as marker:
                command = [sys.executable, "-I", "-c", code, marker.name, reason]
                with self.assertRaisesRegex(ValueError, reason):
                    signer._run(command, b"", timeout=1)
                self.assertEqual(marker.read(), b"forked")
                deadline = time.monotonic() + 2
                while True:
                    try:
                        fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            self.fail("signer descendant still holds lock")
                        time.sleep(0.01)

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
