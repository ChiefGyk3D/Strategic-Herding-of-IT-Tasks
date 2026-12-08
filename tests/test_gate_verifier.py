"""External SSHSIG verifier capability and rejection tests."""

import base64
import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "approval_verifier", ROOT / "tools/verify_ssh_approval.py"
)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def key_from_signature(signature):
    raw = base64.b64decode(b"".join(signature.splitlines()[1:-1]))
    size = int.from_bytes(raw[10:14], "big")
    return raw[14 : 14 + size]


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen unavailable")
class VerifierTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            verifier,
            "TRUSTED_UIDS",
            (pathlib.Path("/usr/bin/ssh-keygen").stat().st_uid,),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_real_seam_fixture_and_flipped_signature(self):
        sig = verifier._FIXTURE.read_bytes()
        args = (key_from_signature(sig), "shit-approval", verifier._MESSAGE)
        self.assertTrue(verifier.verify_signature(*args, sig))
        self.assertFalse(verifier.verify_signature(*args, verifier._flip(sig)))

    def test_fixture_and_mutations(self):
        sig = verifier._FIXTURE.read_bytes()
        key = key_from_signature(sig)
        self.assertTrue(
            verifier.verify_signature(key, "shit-approval", verifier._MESSAGE, sig)
        )
        self.assertFalse(
            verifier.verify_signature(key, "shit-approval", b"different", sig)
        )
        self.assertFalse(
            verifier.verify_signature(
                key, "shit-approval", verifier._MESSAGE, verifier._flip(sig)
            )
        )
        self.assertFalse(
            verifier.verify_signature(b"wrong", "shit-approval", verifier._MESSAGE, sig)
        )

    def test_generated_ed25519(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            key = pathlib.Path(directory) / "key"
            message = pathlib.Path(directory) / "message"
            message.write_bytes(b"test message")
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "sign",
                    "-n",
                    "shit-approval",
                    "-f",
                    str(key),
                    str(message),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            sig = message.with_suffix(".sig").read_bytes()
            self.assertTrue(
                verifier.verify_signature(
                    key_from_signature(sig), "shit-approval", b"test message", sig
                )
            )

    def test_capability_and_real_check_use_same_handoff(self):
        sig = verifier._FIXTURE.read_bytes()
        calls = []

        def strict_run(argv, **kwargs):
            if (
                len(argv) != 7
                or argv[1:4] != ["-Y", "check-novalidate", "-n"]
                or argv[5] != "-s"
                or kwargs.get("shell") is not False
            ):
                return subprocess.CompletedProcess(argv, 99)
            calls.append((argv[0], pathlib.Path(argv[6]).parent, kwargs["input"]))
            return subprocess.CompletedProcess(argv, (0, 1, 0)[len(calls) - 1])

        with mock.patch.object(verifier.subprocess, "run", side_effect=strict_run):
            self.assertTrue(
                verifier.verify_signature(
                    key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig
                )
            )
        self.assertEqual(len(calls), 3)
        self.assertEqual(len({(path, directory) for path, directory, _ in calls}), 1)
        self.assertTrue(all(message == verifier._MESSAGE for _, _, message in calls))

    def test_capability_runs_both_probes_when_positive_fails(self):
        sig = verifier._FIXTURE.read_bytes()
        with (
            mock.patch.object(verifier, "_check", side_effect=[1, 1]) as check,
            self.assertRaisesRegex(
                verifier.VerificationError, "^ssh-keygen-capability$"
            ),
        ):
            verifier.verify_signature(
                key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig
            )
        self.assertEqual(check.call_count, 2)

    def test_capability_failure_refuses(self):
        sig = verifier._FIXTURE.read_bytes()
        with (
            mock.patch.object(verifier, "_check", return_value=0),
            self.assertRaisesRegex(
                verifier.VerificationError, "^ssh-keygen-capability$"
            ),
        ):
            verifier.verify_signature(
                key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig
            )

    def test_missing_and_timeout(self):
        sig = verifier._FIXTURE.read_bytes()
        args = (key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig)
        with (
            mock.patch.object(verifier, "CANDIDATE_PATHS", ()),
            self.assertRaisesRegex(
                verifier.VerificationError, "^ssh-keygen-capability$"
            ),
        ):
            verifier.verify_signature(*args)
        with (
            mock.patch.object(
                verifier,
                "_check",
                side_effect=[0, 1, subprocess.TimeoutExpired("x", 1)],
            ),
            self.assertRaisesRegex(verifier.VerificationError, "^ssh-keygen-timeout$"),
        ):
            verifier.verify_signature(*args)

    def test_garbage_output_is_irrelevant(self):
        sig = verifier._FIXTURE.read_bytes()
        with mock.patch.object(
            verifier.subprocess,
            "run",
            side_effect=[
                subprocess.CompletedProcess([], 0, b"garbage"),
                subprocess.CompletedProcess([], 1, b"garbage"),
                subprocess.CompletedProcess([], 1, b"garbage"),
            ],
        ):
            self.assertFalse(
                verifier.verify_signature(
                    key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig
                )
            )


class HandoffTests(unittest.TestCase):
    def test_exclusive_entry_refuses_existing_file(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            fd = verifier.os.open(
                directory, verifier.os.O_RDONLY | verifier.os.O_DIRECTORY
            )
            try:
                (pathlib.Path(directory) / "message").write_bytes(b"original")
                with self.assertRaises(FileExistsError):
                    verifier._write_entry(fd, "message", b"replacement")
                self.assertEqual(
                    (pathlib.Path(directory) / "message").read_bytes(), b"original"
                )
            finally:
                verifier.os.close(fd)

    def test_writable_parent_is_refused(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            parent = pathlib.Path(directory) / "unsafe"
            parent.mkdir(mode=0o777)
            parent.chmod(0o777)
            executable = parent / "ssh-keygen"
            executable.write_bytes(b"fake")
            executable.chmod(0o700)
            with (
                mock.patch.object(verifier, "CANDIDATE_PATHS", (str(executable),)),
                mock.patch.object(verifier, "_TRUSTED_ROOTS", (directory,)),
                mock.patch.object(verifier, "TRUSTED_UIDS", (0, os.getuid())),
                self.assertRaises(verifier.VerificationError),
            ):
                verifier._identity()


class ExecutableTrustTests(unittest.TestCase):
    def test_library_rejects_executable_argument(self):
        with self.assertRaises(TypeError):
            verifier.verify_signature(b"", "test", b"", b"", executable="/bin/false")

    def test_same_user_owner_refused(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = pathlib.Path(directory) / "ssh-keygen"
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o700)
            original = os.lstat

            def root_ancestors(item, *args, **kwargs):
                info = original(item, *args, **kwargs)
                if str(item) == str(path):
                    return info
                values = list(info)
                values[4] = 0
                values[0] &= ~0o022
                return os.stat_result(values)

            with (
                mock.patch.object(verifier, "CANDIDATE_PATHS", (str(path),)),
                mock.patch.object(verifier, "_TRUSTED_ROOTS", (directory,)),
                mock.patch.object(verifier.os, "lstat", side_effect=root_ancestors),
                self.assertRaises(verifier.VerificationError),
            ):
                verifier._identity()

    def test_execution_uses_open_descriptor_after_swap(self):
        import os

        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = pathlib.Path(directory) / "ssh-keygen"
            fixture = verifier._FIXTURE
            path.write_text('#!/bin/sh\ncmp -s "$6" "' + str(fixture) + '"\n')
            path.chmod(0o700)
            replacement = pathlib.Path(directory) / "replacement"
            replacement.write_text("#!/bin/sh\nexit 1\n")
            replacement.chmod(0o700)
            sig = fixture.read_bytes()
            original_lstat = os.lstat

            def trusted_ancestors(item, *args, **kwargs):
                info = original_lstat(item, *args, **kwargs)
                if str(item) in (str(path), directory):
                    return info
                values = list(info)
                values[4] = os.getuid()
                values[0] &= ~0o022
                return os.stat_result(values)

            with (
                mock.patch.object(verifier, "CANDIDATE_PATHS", (str(path),)),
                mock.patch.object(verifier, "TRUSTED_UIDS", (os.getuid(),)),
                mock.patch.object(verifier, "_TRUSTED_ROOTS", (directory,)),
                mock.patch.object(verifier.os, "lstat", side_effect=trusted_ancestors),
                mock.patch.object(
                    verifier, "_after_inspect", lambda: os.replace(replacement, path)
                ),
            ):
                self.assertTrue(
                    verifier.verify_signature(
                        key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig
                    )
                )


class IdentityRecordTests(unittest.TestCase):
    def test_verification_records_executable_identity(self):
        sig = verifier._FIXTURE.read_bytes()
        with mock.patch.object(verifier, "TRUSTED_UIDS", (os.stat("/").st_uid,)):
            result = verifier.verify_signature_detailed(
                key_from_signature(sig), "shit-approval", verifier._MESSAGE, sig
            )
        self.assertTrue(result)
        identity = result.identity
        self.assertEqual(
            set(identity), {"realpath", "st_dev", "st_ino", "uid", "mode", "sha256"}
        )
        import hashlib

        self.assertEqual(
            identity["sha256"],
            hashlib.sha256(pathlib.Path(identity["realpath"]).read_bytes()).hexdigest(),
        )

    def test_candidate_symlink_is_refused(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            parent = pathlib.Path(directory)
            target = parent / "target"
            target.write_text("#!/bin/sh\nexit 0\n")
            target.chmod(0o700)
            link = parent / "link"
            link.symlink_to(target)
            with (
                mock.patch.object(verifier, "CANDIDATE_PATHS", (str(link),)),
                mock.patch.object(verifier, "_TRUSTED_ROOTS", (directory,)),
                mock.patch.object(
                    verifier, "TRUSTED_UIDS", (os.getuid(), os.stat("/").st_uid)
                ),
                self.assertRaises(verifier.VerificationError),
            ):
                verifier._identity()

    def test_cli_rejects_executable_argument(self):
        result = subprocess.run(
            [
                os.sys.executable,
                str(ROOT / "tools/verify_ssh_approval.py"),
                "inspect",
                "--executable",
                "x",
            ],
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"usage", result.stderr.lower())
