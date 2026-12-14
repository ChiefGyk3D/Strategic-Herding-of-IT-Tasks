"""Enrolled approval key roster: list, add, revoke, remove, lockout guard, rollback, health check."""

import base64
import datetime as dt
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap

from shit import key_roster

TODAY = dt.date(2026, 12, 14)
LATER = dt.date(2026, 12, 20)


def sk_line(seed, comment="owner@example"):
    """A syntactically valid sk-ssh-ed25519 public key line; the key is synthetic."""

    def string(value):
        return len(value).to_bytes(4, "big") + value

    blob = (
        string(b"sk-ssh-ed25519@openssh.com")
        + string(bytes([seed]) * 32)
        + string(b"ssh:")
    )
    return "sk-ssh-ed25519@openssh.com " + base64.b64encode(blob).decode() + " " + comment


P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
# The P-256 base point (SEC 2 section 2.4.2, FIPS 186-4 D.1.2.3): a real point on the curve.
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def on_curve_point_with_small_x():
    """A real P-256 point whose x is small enough that x + p still fits in 32 bytes (p = 3 mod 4)."""
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    for x in range(1, 1000):
        rhs = (x**3 - 3 * x + b) % P256_P
        y = pow(rhs, (P256_P + 1) // 4, P256_P)
        if y * y % P256_P == rhs:
            assert x + P256_P < 2**256
            return x, y
    raise AssertionError("no point found")


def ecdsa_line(point_bytes, key_type="sk-ecdsa-sha2-nistp256@openssh.com", curve=b"nistp256"):
    def string(value):
        return len(value).to_bytes(4, "big") + value

    blob = string(key_type.encode()) + string(curve) + string(point_bytes) + string(b"ssh:")
    return key_type + " " + base64.b64encode(blob).decode()


def uncompressed(x, y):
    return bytes([4]) + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def fingerprint_of(line):
    blob = base64.b64decode(line.split()[1])
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return "SHA256:" + digest


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "keys"
        self.dir.mkdir(mode=0o700)
        self.file = self.dir / key_roster.ROSTER_NAME

    def enroll(self, label, seed, **extra):
        return key_roster.add(self.dir, label, sk_line(seed), today=TODAY, **extra)


class AddListTests(Base):
    def test_add_and_list(self):
        key = self.enroll("desk", 1, handle="/h/desk")
        self.assertEqual(key.fingerprint, fingerprint_of(sk_line(1)))
        self.enroll("spare", 2)
        roster = key_roster.load(self.dir)
        self.assertEqual([k.label for k in roster.keys], ["desk", "spare"])
        self.assertEqual({k.state for k in roster.keys}, {"active"})
        self.assertEqual(roster.keys[0].enrolled, "2026-12-14")
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)

    def test_duplicate_label_and_fingerprint_refused_without_change(self):
        self.enroll("desk", 1)
        before = self.file.read_bytes()
        for label, seed in (("desk", 2), ("DESK", 2), ("other", 1)):
            with self.subTest(label=label, seed=seed), self.assertRaisesRegex(key_roster.RosterError, "already enrolled"):
                self.enroll(label, seed)
        self.assertEqual(self.file.read_bytes(), before)

    def test_only_security_key_types(self):
        def string(value):
            return len(value).to_bytes(4, "big") + value

        blob = string(b"ssh-ed25519") + string(b"k" * 32)
        line = "ssh-ed25519 " + base64.b64encode(blob).decode()
        with self.assertRaises(key_roster.RosterError):
            key_roster.add(self.dir, "plain", line, today=TODAY)
        self.assertFalse(self.file.exists())

    def test_hostile_public_key_lines_refused(self):
        good = sk_line(1).split()
        cases = [
            "",
            "sk-ssh-ed25519@openssh.com",
            "sk-ssh-ed25519@openssh.com !!!notbase64",
            "sk-ecdsa-sha2-nistp256@openssh.com " + good[1],  # type mismatch
            "sk-ssh-ed25519@openssh.com " + good[1][:-8],  # truncated blob
            good[0] + " " + good[1] + "A" * 100000,
            chr(0) + " ".join(good),
        ]
        for line in cases:
            with self.subTest(line=line[:30]), self.assertRaises(key_roster.RosterError):
                key_roster.add(self.dir, "x", line, today=TODAY)
        self.assertFalse(self.file.exists())

    def test_hostile_labels_and_handles_refused(self):
        labels = ("", "a b", "-x", "a\nb", chr(0xE9), "x" * 65, "../x", "a;b", "a" + chr(0x202E) + "b")
        for label in labels:
            with self.subTest(label=label), self.assertRaises(key_roster.RosterError):
                self.enroll(label, 1)
        handles = ("x\ny", "-flag", "a" + chr(0) + "b", "h" * 513, chr(0x202E))
        for handle in handles:
            with self.subTest(handle=handle), self.assertRaises(key_roster.RosterError):
                self.enroll("ok", 1, handle=handle)
        self.assertFalse(self.file.exists())

    def test_foreign_objects_do_not_escape(self):
        class Evil(str):
            def __eq__(self, other):
                raise RuntimeError("eq")

            __hash__ = str.__hash__

            def __str__(self):
                raise SystemExit("str")

        with self.assertRaises(key_roster.RosterError):
            key_roster.add(self.dir, Evil("a"), sk_line(1), today=TODAY)
        with self.assertRaises(key_roster.RosterError):
            key_roster.add(self.dir, "a", Evil(sk_line(1)), today=TODAY)
        with self.assertRaises(key_roster.RosterError):
            key_roster.add(self.dir, "a", sk_line(1), today="2026-12-14")


class EcdsaPointTests(Base):
    def test_a_real_point_is_accepted(self):
        key = key_roster.add(self.dir, "ec", ecdsa_line(uncompressed(*P256_G)), today=TODAY)
        self.assertTrue(key.fingerprint.startswith("SHA256:"))
        small = key_roster.add(self.dir, "ec2", ecdsa_line(uncompressed(*on_curve_point_with_small_x())), today=TODAY)
        self.assertNotEqual(small.fingerprint, key.fingerprint)

    def test_malformed_points_are_refused(self):
        x, y = P256_G
        small_x, small_y = on_curve_point_with_small_x()
        cases = {
            "all zero": bytes(65),
            "off the curve": uncompressed(x, y + 1),
            "x not on the curve": uncompressed(x + 1, y),
            "compressed prefix": bytes([2]) + x.to_bytes(32, "big") + y.to_bytes(32, "big"),
            "wrong prefix": bytes([5]) + x.to_bytes(32, "big") + y.to_bytes(32, "big"),
            "x at the modulus": uncompressed(P256_P, y),
            "y at the modulus": uncompressed(x, P256_P),
            "x above the modulus": uncompressed(small_x + P256_P, small_y),
            "short": bytes([4]) + bytes(63),
        }
        for name, point in cases.items():
            with self.subTest(name), self.assertRaises(key_roster.RosterError):
                key_roster.add(self.dir, "ec", ecdsa_line(point), today=TODAY)
        self.assertFalse(self.file.exists())

    def test_a_stored_roster_with_a_bad_point_is_refused_by_the_loader(self):
        key_roster.add(self.dir, "ec", ecdsa_line(uncompressed(*P256_G)), today=TODAY)
        text = self.file.read_text()
        good_line, bad_line = ecdsa_line(uncompressed(*P256_G)), ecdsa_line(bytes(65))
        text = text.replace(good_line.split()[1], bad_line.split()[1])
        text = text.replace(fingerprint_of(good_line), fingerprint_of(bad_line))  # a consistent, hostile roster
        self.file.write_text(text)
        os.chmod(self.file, 0o600)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)

    def test_ed25519_keys_are_unaffected(self):
        self.enroll("ed", 1)
        self.assertEqual(len(key_roster.load(self.dir).keys), 1)


class RevokeRemoveTests(Base):
    def setUp(self):
        super().setUp()
        self.enroll("desk", 1)
        self.enroll("spare", 2)

    def test_revoke_then_remove(self):
        key_roster.revoke(self.dir, "desk", today=LATER)
        roster = key_roster.load(self.dir)
        self.assertEqual(roster.keys[0].state, "revoked")
        self.assertEqual(roster.keys[0].revoked, "2026-12-20")
        with self.assertRaises(key_roster.RosterError):
            key_roster.revoke(self.dir, "desk", today=LATER)  # already revoked
        key_roster.remove(self.dir, "desk")
        self.assertEqual([k.label for k in key_roster.load(self.dir).keys], ["spare"])

    def test_remove_requires_revoke_first(self):
        with self.assertRaises(key_roster.RosterError):
            key_roster.remove(self.dir, "desk")
        self.assertEqual(len(key_roster.load(self.dir).keys), 2)

    def test_unknown_label_refused(self):
        with self.assertRaises(key_roster.RosterError):
            key_roster.revoke(self.dir, "nope", today=LATER)
        with self.assertRaises(key_roster.RosterError):
            key_roster.remove(self.dir, "nope")

    def test_lockout_guard_on_last_active_key(self):
        key_roster.revoke(self.dir, "desk", today=LATER)
        before = self.file.read_bytes()
        with self.assertRaises(key_roster.LockoutError) as caught:
            key_roster.revoke(self.dir, "spare", today=LATER)
        self.assertIn("last active", str(caught.exception))
        self.assertEqual(self.file.read_bytes(), before)
        key_roster.revoke(self.dir, "spare", today=LATER, confirm_lockout=True)
        self.assertEqual(key_roster.active_keys(key_roster.load(self.dir)), ())

    def test_confirm_flag_must_be_literal_true(self):
        key_roster.revoke(self.dir, "desk", today=LATER)
        for value in (1, "yes", object()):
            with self.subTest(value=value), self.assertRaises(key_roster.LockoutError):
                key_roster.revoke(self.dir, "spare", today=LATER, confirm_lockout=value)


class RollbackTests(Base):
    def setUp(self):
        super().setUp()
        self.enroll("desk", 1)
        self.enroll("spare", 2)
        self.original = self.file.read_bytes()

    def test_broken_roster_written_is_rolled_back(self):
        real = key_roster._write_atomic
        calls = []

        def corrupting(dirfd, name, data):
            # Simulates a write that lands damaged (the read-back must catch it); only the
            # first roster write is damaged, so the rollback write is honest.
            if name == key_roster.ROSTER_NAME:
                calls.append(1)
                if len(calls) == 1:
                    data = b'{"version": 1, "keys": ['
            real(dirfd, name, data)

        with (
            mock.patch.object(key_roster, "_write_atomic", corrupting),
            self.assertRaises(key_roster.RollbackError),
        ):
            key_roster.revoke(self.dir, "desk", today=LATER)
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(key_roster.load(self.dir).keys[0].state, "active")

    def test_readback_mismatch_is_rolled_back(self):
        real = key_roster._write_atomic

        def wrong_content(dirfd, name, data):
            if name == key_roster.ROSTER_NAME:
                data = data.replace(b"2026-12-20", b"2026-12-21")
            real(dirfd, name, data)

        with (
            mock.patch.object(key_roster, "_write_atomic", wrong_content),
            self.assertRaises(key_roster.RollbackError),
        ):
            key_roster.revoke(self.dir, "desk", today=LATER)
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_rollback_of_first_enrollment_removes_the_file(self):
        self.file.unlink()
        real = key_roster._write_atomic

        def corrupting(dirfd, name, data):
            real(dirfd, name, b"not json" if name == key_roster.ROSTER_NAME else data)

        with (
            mock.patch.object(key_roster, "_write_atomic", corrupting),
            self.assertRaises(key_roster.RollbackError),
        ):
            self.enroll("desk", 1)
        self.assertFalse(self.file.exists())

    def test_backup_holds_the_state_before_the_change(self):
        key_roster.revoke(self.dir, "desk", today=LATER)
        backup = self.dir / (key_roster.ROSTER_NAME + ".bak")
        self.assertEqual(backup.read_bytes(), self.original)
        self.assertEqual(stat.S_IMODE(os.stat(backup).st_mode), 0o600)

    def test_failed_rollback_is_reported_distinctly(self):
        def always_corrupt(dirfd, name, data):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600, dir_fd=dirfd)
            os.write(fd, b"{")
            os.close(fd)

        with (
            mock.patch.object(key_roster, "_write_atomic", always_corrupt),
            self.assertRaises(key_roster.RollbackError) as caught,
        ):
            key_roster.revoke(self.dir, "desk", today=LATER)
        self.assertIn("not restored", str(caught.exception))

    def test_broken_existing_roster_refuses_every_change(self):
        self.file.write_bytes(b'{"version": 1, "keys": [')
        os.chmod(self.file, 0o600)
        snapshot = self.file.read_bytes()
        with self.assertRaises(key_roster.RosterError):
            self.enroll("new", 3)
        with self.assertRaises(key_roster.RosterError):
            key_roster.revoke(self.dir, "desk", today=LATER)
        with self.assertRaises(key_roster.RosterError):
            key_roster.remove(self.dir, "desk")
        self.assertEqual(self.file.read_bytes(), snapshot)


class LoadHostileTests(Base):
    def put(self, data, mode=0o600):
        self.file.write_bytes(data)
        os.chmod(self.file, mode)

    def good(self):
        self.enroll("desk", 1)
        return self.file.read_bytes()

    def test_loader_rejections(self):
        good = self.good().decode()
        fp = fingerprint_of(sk_line(1))
        cases = {
            "duplicate key": good.replace('"version": 1,', '"version": 1, "version": 1,'),
            "nan": good.replace('"handle": ""', '"handle": NaN'),
            "wrong fingerprint": good.replace(fp, fingerprint_of(sk_line(9))),
            "bad state": good.replace('"active"', '"maybe"'),
            "extra field": good.replace('"version": 1,', '"version": 1, "x": 1,'),
            "bad date": good.replace("2026-12-14", "2026-13-40"),
            "version 2": good.replace('"version": 1', '"version": 2'),
            "bool version": good.replace('"version": 1', '"version": true'),
            "deep": "[" * 60000,
            "not utf8": "\ud800",
            "revoked without date": good.replace('"active"', '"revoked"'),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.put(text.encode("utf-8", "surrogatepass"))
                with self.assertRaises(key_roster.RosterError):
                    key_roster.load(self.dir)

    def test_duplicate_labels_in_file_refused(self):
        self.enroll("desk", 1)
        self.enroll("spare", 2)
        text = self.file.read_text()
        self.put(text.replace('"spare"', '"DESK"').encode())
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)

    def test_duplicate_fingerprints_in_file_refused(self):
        self.enroll("desk", 1)
        self.enroll("spare", 2)
        text = self.file.read_text()
        other = sk_line(2).split()[1]
        self.put(text.replace(other, sk_line(1).split()[1]).replace(
            fingerprint_of(sk_line(2)), fingerprint_of(sk_line(1))).encode())
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)

    def test_oversize_refused(self):
        self.put(b" " * (key_roster.MAX_ROSTER_BYTES + 1))
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)

    def test_unsafe_files_refused(self):
        self.good()
        self.file.chmod(0o640)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)
        self.file.chmod(0o600)
        target = self.dir / "target"
        target.write_bytes(self.file.read_bytes())
        target.chmod(0o600)
        self.file.unlink()
        self.file.symlink_to(target)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)
        self.file.unlink()
        os.mkfifo(self.file, 0o600)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)

    def test_unsafe_directory_refused(self):
        self.good()
        self.dir.chmod(0o755)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)
        self.dir.chmod(0o700)
        link = Path(self._tmp.name) / "link"
        link.symlink_to(self.dir)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(link)

    def test_missing_roster_is_a_typed_error(self):
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir)
        with self.assertRaises(key_roster.RosterError):
            key_roster.load(self.dir / "nowhere")


class CandidateTests(Base):
    def test_candidates_are_active_keys_with_a_present_handle(self):
        self.enroll("a", 1, handle="/h/a")
        self.enroll("b", 2, handle="/h/b")
        self.enroll("c", 3, handle="/h/c")
        self.enroll("d", 4)  # no handle recorded
        key_roster.revoke(self.dir, "b", today=LATER)
        roster = key_roster.load(self.dir)
        present = {"/h/a", "/h/b"}
        found = key_roster.candidates(roster, lambda path: path in present)
        self.assertEqual([k.label for k in found], ["a"])

    def test_probe_failure_or_non_true_means_unavailable(self):
        self.enroll("a", 1, handle="/h/a")
        roster = key_roster.load(self.dir)

        def broken(path):
            raise OSError

        self.assertEqual(key_roster.candidates(roster, broken), ())
        self.assertEqual(key_roster.candidates(roster, lambda path: 1), ())


class CheckTests(Base):
    def test_healthy_two_keys(self):
        self.enroll("a", 1, handle="/h/a")
        self.enroll("b", 2, handle="/h/b")
        report = key_roster.check(self.dir, lambda path: True)
        self.assertTrue(report.ok)
        self.assertEqual(report.warnings, ())

    def test_single_key_warns_but_is_ok(self):
        self.enroll("a", 1, handle="/h/a")
        report = key_roster.check(self.dir, lambda path: True)
        self.assertTrue(report.ok)
        self.assertTrue(any("one active key" in w for w in report.warnings))

    def test_broken_states_are_not_ok(self):
        report = key_roster.check(self.dir, lambda path: True)  # no roster
        self.assertFalse(report.ok)
        self.enroll("a", 1, handle="/h/a")
        self.file.chmod(0o666)
        self.assertFalse(key_roster.check(self.dir, lambda path: True).ok)
        self.file.chmod(0o600)
        self.enroll("b", 2, handle="/h/b")
        key_roster.revoke(self.dir, "a", today=LATER)
        key_roster.revoke(self.dir, "b", today=LATER, confirm_lockout=True)
        report = key_roster.check(self.dir, lambda path: True)
        self.assertFalse(report.ok)
        self.assertTrue(any("no active key" in p for p in report.problems))

    def test_missing_handle_is_a_problem_and_never_prints_the_path(self):
        self.enroll("a", 1, handle="/secret/place/a")
        self.enroll("b", 2, handle="/h/b")
        report = key_roster.check(self.dir, lambda path: path == "/h/b")
        self.assertFalse(report.ok)
        text = "\n".join(report.problems + report.warnings + report.notes)
        self.assertIn("a", text)
        self.assertNotIn("/secret/place", text)

    def test_check_is_read_only(self):
        self.enroll("a", 1, handle="/h/a")
        names = sorted(os.listdir(self.dir))
        before = self.file.read_bytes()
        mtime = os.stat(self.file).st_mtime_ns
        key_roster.check(self.dir, lambda path: True)
        key_roster.check(self.dir / "absent", lambda path: True)
        self.assertEqual(sorted(os.listdir(self.dir)), names)
        self.assertEqual(self.file.read_bytes(), before)
        self.assertEqual(os.stat(self.file).st_mtime_ns, mtime)

    def test_handle_probe_failure_is_a_problem(self):
        self.enroll("a", 1, handle="/h/a")
        self.enroll("b", 2, handle="/h/b")

        def broken(path):
            raise OSError

        self.assertFalse(key_roster.check(self.dir, broken).ok)


class PackageNeverLaunchesTests(unittest.TestCase):
    NEEDLES = ("subprocess", "os.system", "os.popen", "os.exec", "os.spawn", "import pty")

    def scan(self, source):
        return [n for n in self.NEEDLES if n in source]

    def test_roster_module_has_no_process_launching_code(self):
        source = (_bootstrap.ROOT / "shit" / "key_roster.py").read_text()
        self.assertGreater(len(source), 1000)
        self.assertEqual(self.scan(source), [])

    def test_scan_bites_on_a_module_that_does_launch(self):
        helper = (_bootstrap.ROOT / "tools" / "approval_askpass.py").read_text()
        self.assertIn("subprocess", self.scan(helper))


if __name__ == "__main__":
    unittest.main()
