"""Approval prompts, receipts and a software-key check of the OpenSSH transport."""

import base64
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import _bootstrap

from scripts import key_ux_run as runner
from shit import approval_ux as ux

NOW = 1_800_000_000
DIGEST = "ab" * 32
NONCE = "cd" * 16


def request(**changes):
    return replace(
        ux.ApprovalRequest("deploy", "release-12", DIGEST, "staging", 60, NONCE),
        **changes,
    )


class PromptTests(unittest.TestCase):
    def test_tiers(self):
        for firmware, hints, preview in (
            (None, {}, False),
            ("5.7.9", {}, False),
            ("5.8.0", {}, True),
            ("5.10.0", {}, True),
            ("5.7.0", {"ctap_versions": ("FIDO_2_3",)}, True),
            ("5.7.0", {"extensions": ("previewSign",)}, True),
            ("5.8.0", {"prefer_ctap23": False}, False),
        ):
            with self.subTest(firmware=firmware, hints=hints):
                capability = ux.select_backend(firmware, **hints)
                self.assertEqual(
                    capability.backend,
                    "ctap23_preview" if preview else "fido2_ssh_keygen",
                )
                self.assertIs(capability.hardware_preview, preview)
                self.assertTrue(capability.label)

    def test_prompt(self):
        for firmware in ("5.7.0", "5.8.0"):
            with self.subTest(firmware=firmware):
                lines = ux.format_prompt(request(), ux.select_backend(firmware))
                self.assertEqual(len(lines), 2)
                prompt = " ".join(lines)
                for detail in (
                    "deploy",
                    "release-12",
                    "staging",
                    "20s",
                    DIGEST,
                    "60s",
                    "Touch",
                ):
                    self.assertIn(detail, prompt)
                self.assertNotIn(NONCE, prompt)

    def test_invalid_fields(self):
        capability = ux.select_backend("5.7.0")
        for changes in (
            {"action": "bad slug"},
            {"scope": "bad/slug"},
            {"target": "release\n12"},
            {"target": "release\x1b[31m"},
            {"target": "a" * 161},
            {"target_digest": "g" * 64},
            {"target_digest": DIGEST[:-1]},
            {"nonce": "z" * 32},
            {"nonce": NONCE[:-1]},
            {"ttl_seconds": 14},
            {"ttl_seconds": 901},
        ):
            with self.subTest(changes=changes), self.assertRaises(ux.KeyUxError):
                ux.format_prompt(request(**changes), capability)
        for ttl in (15, 900):
            ux.format_prompt(request(ttl_seconds=ttl, target="a" * 160), capability)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.raw = ux.build_receipt_bytes(request(), issued_at=NOW)

    def validate(self, raw, **changes):
        args = {
            "expected_action": "deploy",
            "expected_target_digest": DIGEST,
            "expected_scope": "staging",
            "now": NOW,
        }
        return ux.validate_receipt_bytes(raw, **(args | changes))

    def test_bindings_and_time_window(self):
        receipt = self.validate(self.raw)
        self.assertEqual(receipt["nonce"], NONCE)
        self.assertEqual(receipt["expires_at"], NOW + 60)
        for now in (NOW - 30, NOW + 60):
            self.assertEqual(self.validate(self.raw, now=now), receipt)
        for change in (
            {"now": NOW - 31},
            {"now": NOW + 61},
            {"expected_action": "publish"},
            {"expected_target_digest": "f" * 64},
            {"expected_scope": "production"},
        ):
            with self.subTest(change=change), self.assertRaises(ux.KeyUxError):
                self.validate(self.raw, **change)

    def test_schema(self):
        for changes in (
            {"backend": "unsigned"},
            {"backend": "ctap23_preview"},
            {"extra": 1},
            {"expires_at": NOW + 61},
            {"ttl_seconds": True},
            {"issued_at": float(NOW)},
            {"target": "bad\r"},
        ):
            raw = json.dumps(
                json.loads(self.raw) | changes, sort_keys=True, separators=(",", ":")
            ).encode()
            with self.subTest(changes=changes), self.assertRaises(ux.KeyUxError):
                self.validate(raw)

    def test_canonical_json(self):
        canonical = json.dumps(
            json.loads(self.raw), sort_keys=True, separators=(",", ":")
        ).encode()
        self.assertEqual(self.raw, canonical)
        duplicate = b'{"nonce":"' + NONCE.encode() + b'",' + self.raw[1:]
        for raw in (duplicate, b" " + self.raw, self.raw + b" ", b"{"):
            with self.subTest(raw=raw), self.assertRaises(ux.KeyUxError):
                self.validate(raw)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / "state"
        self.directory.mkdir(mode=0o700)
        self.state = self.directory / "replay.json"

    def claim(self, nonce=NONCE):
        ux.claim_nonce(self.directory, nonce, NOW + 60, now=NOW)

    def test_single_use(self):
        self.claim()
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o600)
        self.claim("ef" * 16)
        with self.assertRaises(ux.KeyUxError) as error:
            self.claim()
        self.assertEqual(error.exception.reason, "receipt already used")

    def test_prune_after_inclusive_expiry(self):
        self.claim()
        with self.assertRaisesRegex(ux.KeyUxError, "receipt already used"):
            ux.claim_nonce(self.directory, NONCE, NOW + 60, now=NOW + 60)
        with self.assertRaises(ux.KeyUxError):
            ux.claim_nonce(self.directory, NONCE, NOW + 60, now=NOW + 61)
        ux.claim_nonce(self.directory, "ef" * 16, NOW + 90, now=NOW + 61)
        self.assertEqual(json.loads(self.state.read_bytes()), {"ef" * 16: NOW + 90})

    def test_corrupt_ledger_stays_closed(self):
        self.claim()
        self.state.write_bytes(b"{")
        with self.assertRaises(ux.KeyUxError):
            self.claim()
        self.assertEqual(self.state.read_bytes(), b"{")

    def test_ancestor_symlink(self):
        link = self.root / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ux.KeyUxError):
            ux.claim_nonce(link / "state", NONCE, NOW + 60, now=NOW)
        self.assertFalse(self.state.exists())

    def test_concurrent_claims(self):
        barrier = Barrier(4, timeout=5)

        def claim_once():
            barrier.wait()
            try:
                self.claim()
            except ux.KeyUxError as exc:
                return exc.reason
            return "accepted"

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = [pool.submit(claim_once) for _ in range(4)]
            self.assertCountEqual(
                [future.result(timeout=10) for future in results],
                ["accepted"] + ["receipt already used"] * 3,
            )

    @patch("shit.trust.private_group", return_value=False)
    def test_writable_ancestor(self, _shared):
        for mode in (0o770, 0o707):
            with self.subTest(mode=mode):
                self.root.chmod(mode)
                with self.assertRaises(ux.KeyUxError):
                    self.claim()
                self.assertFalse(self.state.exists())

    def test_directory_mode(self):
        self.directory.chmod(0o755)
        with self.assertRaises(ux.KeyUxError):
            self.claim()

    def test_state_mode(self):
        self.claim()
        self.state.chmod(0o644)
        with self.assertRaises(ux.KeyUxError):
            self.claim("ef" * 16)

    def test_directory_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(ux.KeyUxError):
            ux.claim_nonce(link, NONCE, NOW + 60, now=NOW)
        self.assertFalse(self.state.exists())

    def test_state_symlink(self):
        self.claim()
        other = self.root / "original"
        self.state.rename(other)
        before = other.read_bytes()
        self.state.symlink_to(other)
        with self.assertRaises(ux.KeyUxError):
            self.claim("ef" * 16)
        self.assertEqual(other.read_bytes(), before)


class TrustTests(unittest.TestCase):
    def test_untrusted_keygen_has_no_fallback(self):
        for unsafe in ("owner", "ancestor", "suid", "sgid", "writable"):
            with self.subTest(unsafe=unsafe):
                self.check_keygen(unsafe)

    def check_keygen(self, unsafe):
        def metadata(path):
            binary = path.name == "ssh-keygen"
            mode = (stat.S_IFREG if binary else stat.S_IFDIR) | 0o755
            uid = 0
            if binary:
                uid = 1234 if unsafe == "owner" else 0
                mode |= {
                    "suid": stat.S_ISUID,
                    "sgid": stat.S_ISGID,
                    "writable": 0o020,
                }.get(unsafe, 0)
            elif unsafe == "ancestor":
                mode |= 0o002
            return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

        with (
            patch("os.lstat", side_effect=metadata),
            patch("shutil.which", return_value="/usr/bin/ssh-keygen") as fallback,
            self.assertRaisesRegex(ux.KeyUxError, "ssh-keygen-untrusted"),
        ):
            runner._trusted_ssh_keygen()
        fallback.assert_not_called()

    def test_software_key_refused(self):
        blob = base64.b64encode(
            b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(32)
        )
        key = b"user ssh-ed25519 " + blob
        for entry in (key, key + b" sk-ssh-ed25519@openssh.com"):
            with self.assertRaises(ux.KeyUxError):
                ux.validate_signers(entry)

    def test_signer_policy(self):
        for kind in (
            b"sk-ssh-ed25519@openssh.com",
            b"sk-ecdsa-sha2-nistp256@openssh.com",
        ):
            blob = base64.b64encode(len(kind).to_bytes(4, "big") + kind + b"payload")
            key = kind + b" " + blob
            ux.validate_signers(
                b'# note\n\nuser,other namespaces="one,two" ' + key + b" comment"
            )
            for line in (
                b"user cert-authority " + key,
                b'user namespaces="one",cert-authority ' + key,
                b"user unknown " + key,
                b"user " + kind + b" AAAA",
                b"user " + key + b"\nother ssh-ed25519 AAAA " + kind,
            ):
                with self.assertRaises(ux.KeyUxError):
                    ux.validate_signers(line)

    def test_signer_file_trust(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tmp_path = Path(tmp.name)
        parent = tmp_path / "policy"
        parent.mkdir(mode=0o700)
        allowed = parent / "allowed"
        allowed.write_bytes(b"policy")
        allowed.chmod(0o600)
        assert ux.read_signers(allowed) == b"policy"
        alias = tmp_path / "alias"
        alias.symlink_to(allowed)
        directory_link = tmp_path / "link"
        directory_link.symlink_to(parent)
        for path in (alias, directory_link / "allowed"):
            with self.assertRaises(ux.KeyUxError):
                ux.read_signers(path)
        for path in (allowed, parent):
            for mode in (0o770, 0o707):
                path.chmod(mode)
                with (
                    patch("shit.trust.private_group", return_value=False),
                    self.assertRaises(ux.KeyUxError),
                ):
                    ux.read_signers(allowed)
            path.chmod(0o700)
        (tmp_path / "hardlink").hardlink_to(allowed)
        with self.assertRaises(ux.KeyUxError):
            ux.read_signers(allowed)


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-B", _bootstrap.ROOT / "scripts/key_ux_run.py", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        text=True,
        timeout=25,
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.receipt = self.root / "receipt"
        binding = ["--action", "deploy", "--digest", DIGEST, "--scope", "staging"]
        self.sign = [
            "sign",
            *binding,
            "--target",
            "release-12",
            "--key",
            str(self.root / "key"),
            "--out",
            str(self.receipt),
            "--firmware",
            "5.8",
        ]
        self.verify = [
            "verify",
            *binding,
            "--receipt",
            str(self.receipt),
            "--sig",
            str(self.receipt.with_suffix(".sig")),
            "--allowed-signers",
            str(self.root / "allowed"),
            "--replay-dir",
            str(self.root / "state"),
            "--json",
            "--principal",
        ]

    def test_detect_json(self):
        result = run_cli("detect", "--firmware", "5.8", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["backend"], "ctap23_preview")

    def test_no_software_flag(self):
        result = run_cli(*self.verify, "reviewer", "--allow-software-key")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, "Invalid arguments. See --help.\n")

    def test_software_key_refused_before_signing(self):
        public = b"ssh-ed25519 " + base64.b64encode(
            b"\0\0\0\x0bssh-ed25519" + bytes(36)
        )
        with (
            patch.object(runner, "keygen", return_value=public) as keygen,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(runner.main(self.sign), 2)
        keygen.assert_called_once_with("public", b"", "-f", self.root / "key")
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.receipt.with_suffix(".sig").exists())

    def test_verify_refuses_software_policy_before_keygen(self):
        blob = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32))
        self.receipt.write_bytes(ux.build_receipt_bytes(request(), issued_at=NOW))
        self.receipt.with_suffix(".sig").write_bytes(b"signature")
        with (
            patch.object(runner.time, "time", return_value=NOW),
            patch.object(
                ux, "read_signers", return_value=b"reviewer ssh-ed25519 " + blob
            ),
            patch.object(runner, "keygen") as keygen,
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(runner.main([*self.verify, "reviewer"]), 2)
        self.assertEqual(json.loads(err.getvalue())["error"], "invalid allowed signers")
        keygen.assert_not_called()
        self.assertFalse((self.root / "state").exists())

    def test_sign_uses_openssh_despite_preview_hint(self):
        kind = b"sk-ssh-ed25519@openssh.com"
        blob = len(kind).to_bytes(4, "big") + kind + b"payload"
        public = kind + b" " + base64.b64encode(blob)
        header = b"SSHSIG\0\0\0\1" + len(blob).to_bytes(4, "big")
        for returned in (blob, bytes(len(blob))):
            signature = (
                b"-----BEGIN SSH SIGNATURE-----\n"
                + base64.b64encode(header + returned)
                + b"\n-----END SSH SIGNATURE-----\n"
            )
            with (
                patch.object(
                    runner, "keygen", side_effect=[public, signature]
                ) as keygen,
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()),
            ):
                code = runner.main(self.sign)
            if returned == blob:
                self.assertEqual(code, 0)
                raw = self.receipt.read_bytes()
                self.assertEqual(json.loads(raw)["backend"], "fido2_ssh_keygen")
                self.assertEqual(keygen.call_args.args[:2], ("sign", raw))
                self.assertIn("FIDO2 ssh-keygen", output.getvalue())
                self.receipt.unlink()
                self.receipt.with_suffix(".sig").unlink()
            else:
                self.assertEqual(code, 2)
                self.assertFalse(self.receipt.exists())
                self.assertFalse(self.receipt.with_suffix(".sig").exists())

    @unittest.skipUnless(shutil.which("ssh-keygen"), "requires ssh-keygen")
    def test_openssh_round_trip(self):
        root = self.root
        key = root / "key"
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "test",
                "-f",
                key,
            ],
            check=True,
            timeout=10,
        )
        allowed = root / "allowed"
        allowed.touch(mode=0o600)
        receipt = self.receipt
        refusal = run_cli(*self.sign)
        self.assertEqual(refusal.returncode, 2)
        self.assertIn("invalid signing key", refusal.stderr)
        self.assertFalse(receipt.exists())
        self.assertFalse(receipt.with_suffix(".sig").exists())

        # Exercise real OpenSSH without a security key only inside this test.
        def transport(*args):
            with (
                patch.object(ux, "_HARDWARE_KEYS", {b"ssh-ed25519"}),
                redirect_stdout(io.StringIO()) as out,
                redirect_stderr(io.StringIO()) as err,
            ):
                code = runner.main(args)
            return subprocess.CompletedProcess(
                args, code, out.getvalue(), err.getvalue()
            )

        signed = transport(*self.sign)
        assert signed.returncode == 0, signed.stderr
        assert len(signed.stdout.splitlines()) == 2
        signature = receipt.with_suffix(".sig")
        for path in (receipt, signature):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        verify = self.verify
        public = key.with_suffix(".pub").read_text().strip()
        for entry in (
            public,
            public + " sk-ssh-ed25519@openssh.com",
            "cert-authority " + public,
        ):
            allowed.write_text("reviewer " + entry + "\n")
            refusal = run_cli(*verify, "reviewer")
            assert refusal.returncode == 2
            assert json.loads(refusal.stderr)["error"] == "invalid allowed signers"
        assert transport(*verify, "reviewer").returncode == 2
        allowed.write_text("reviewer " + public + "\n")
        refused = transport(*verify, "other")
        assert refused.returncode == 2
        original = receipt.read_bytes()
        receipt.write_bytes(original.replace(b"release-12", b"release-13"))
        assert transport(*verify, "reviewer").returncode == 2
        receipt.write_bytes(original)
        accepted = transport(*verify, "reviewer")
        assert accepted.returncode == 0, accepted.stderr
        assert json.loads(accepted.stdout)["verified"] is True
        assert stat.S_IMODE((root / "state").stat().st_mode) == 0o700
        replay = transport(*verify, "reviewer")
        assert replay.returncode == 2
        assert json.loads(replay.stderr)["error"] == "receipt already used"
