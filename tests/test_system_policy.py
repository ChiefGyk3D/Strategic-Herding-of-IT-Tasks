"""System policy precedence, file checks and CLI behavior (issue #361)."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest import mock

if __package__:
    from . import _bootstrap
else:
    import _bootstrap  # noqa: F401

from shit import cli
from shit import system_policy as policy


class SystemPolicyTests(unittest.TestCase):
    name = "rules.json"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.system = root / "system"
        self.user = root / "user"
        self.system.mkdir(mode=0o755)
        self.user.mkdir(mode=0o700)
        self.dirs = {"system_dir": self.system, "user_dir": self.user}
        self.managed = self.system / self.name
        self.local = self.user / self.name
        self.managed.write_bytes(b"managed contents")
        self.managed.chmod(0o644)
        self.local.write_bytes(b"local contents")
        self.local.chmod(0o600)

        # Simulate a root-owned installation without requiring privileges.
        # A temporary directory can itself be under a writable ancestor.
        ancestors = {self.identity(p.stat()) for p in self.system.parents}
        self.owners = {self.identity(p.stat()): 0 for p in (self.system, self.managed)}
        real_fstat = os.fstat

        def installed_stat(fd):
            info = real_fstat(fd)
            key = self.identity(info)
            if key not in ancestors and key not in self.owners:
                return info
            fields = list(info)
            fields[4] = self.owners.get(key, 0)
            if key in ancestors:
                fields[0] &= ~0o022
            timestamps = {
                name: getattr(info, name)
                for name in ("st_atime_ns", "st_mtime_ns", "st_ctime_ns")
            }
            return os.stat_result(fields, timestamps)

        self.enterContext(mock.patch.object(os, "fstat", installed_stat))

    @staticmethod
    def identity(info):
        return info.st_dev, info.st_ino

    def test_system_precedence_and_metadata(self):
        source = policy.resolve_policy_file(self.name, **self.dirs)
        self.assertEqual(source.path, self.managed)
        self.assertEqual(
            (source.scope, source.read_only, source.uid, source.mode),
            ("system", True, 0, 0o644),
        )
        with self.assertRaises(FrozenInstanceError):
            source.path = self.local
        self.assertEqual(
            policy.read_policy_bytes(self.name, **self.dirs),
            (source, b"managed contents"),
        )
        self.assertEqual(self.managed.read_bytes(), b"managed contents")
        self.assertEqual(self.local.read_bytes(), b"local contents")

    def test_absent_file_or_directory_allows_user_policy(self):
        self.managed.unlink()
        for present in (True, False):
            with self.subTest(present=present):
                if not present:
                    self.system.rmdir()
                source, data = policy.read_policy_bytes(self.name, **self.dirs)
                self.assertEqual(
                    (source.path, source.scope, source.read_only, data),
                    (self.local, "user", False, b"local contents"),
                )
        self.local.unlink()
        self.assertIsNone(policy.resolve_policy_file(self.name, **self.dirs))
        with self.assertRaises(policy.SystemPolicyError):
            policy.read_policy_bytes(self.name, **self.dirs)
        self.assertFalse(self.system.exists())

    def test_only_portable_basenames(self):
        for name in (
            "",
            ".",
            "..",
            "a..b",
            ".a",
            "-a",
            "_a",
            "a/b",
            "/a",
            "a\\b",
            "a b",
            "a\n",
            "a\x00",
            "aé",
            "a" * 65,
        ):
            with self.subTest(name=name), self.assertRaises(policy.SystemPolicyError):
                policy.resolve_policy_file(name, **self.dirs)
        for name in ("a", "0a_B-c.txt", "b" * 64):
            self.assertIsNone(policy.resolve_policy_file(name, **self.dirs))

    def assert_unsafe(self):
        for operation in (policy.resolve_policy_file, policy.read_policy_bytes):
            with self.assertRaises(policy.SystemPolicyError):
                operation(self.name, **self.dirs)
        self.assertEqual(policy.audit_system_dir(self.system)["status"], "unsafe")

    def test_foreign_owner(self):
        for path in (self.managed, self.system, self.system.parent):
            key = self.identity(path.stat())
            with self.subTest(path=path), mock.patch.dict(self.owners, {key: 12345}):
                self.assert_unsafe()

    def test_group_or_world_writable(self):
        for path in (self.managed, self.system):
            mode = path.stat().st_mode & 0o777
            for bit in (0o020, 0o002):
                with self.subTest(path=path, bit=bit):
                    path.chmod(mode | bit)
                    try:
                        self.assert_unsafe()
                    finally:
                        path.chmod(mode)

    def test_symlink_to_trusted_file(self):
        target = self.managed.rename(self.system / "another")
        self.managed.symlink_to(target)
        self.assert_unsafe()

    def test_symlink_to_trusted_directory(self):
        target = self.system.rename(self.system.with_name("another"))
        self.system.symlink_to(target, target_is_directory=True)
        self.assert_unsafe()

    def test_hard_link(self):
        (self.user / "alias").hardlink_to(self.managed)
        self.assert_unsafe()

    def test_read_size_boundary(self):
        limit = self.managed.stat().st_size
        self.assertEqual(
            policy.read_policy_bytes(self.name, limit=limit, **self.dirs)[1],
            b"managed contents",
        )
        with self.assertRaises(policy.SystemPolicyError):
            policy.read_policy_bytes(self.name, limit=limit - 1, **self.dirs)
        with self.managed.open("wb") as stream:
            stream.truncate(65537)
        self.assert_unsafe()

    def test_policy_json_object_and_byte_limit(self):
        data = {"rules": [{"enabled": True, "weight": 1.5}]}
        raw = json.dumps(data).encode().ljust(65536)
        self.managed.write_bytes(raw)
        source, parsed = policy.read_policy_json(self.name, **self.dirs)
        self.assertEqual((source.path, parsed), (self.managed, data))
        self.managed.write_bytes(raw + b" ")
        with self.assertRaises(policy.SystemPolicyError):
            policy.read_policy_json(self.name, **self.dirs)

    def assert_invalid_json(self, raw):
        self.local.write_bytes(b"{}")
        self.managed.write_bytes(raw)
        with self.assertRaisesRegex(policy.SystemPolicyError, "^invalid policy JSON$"):
            policy.read_policy_json(self.name, **self.dirs)

    def test_policy_json_duplicate_keys(self):
        self.assert_invalid_json(b'{"a":1,"a":2}')
        self.assert_invalid_json(rb'{"nested":{"a":1,"\u0061":2}}')

    def test_policy_json_nonfinite_numbers(self):
        for number in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999"):
            with self.subTest(number=number):
                self.assert_invalid_json(b'{"values":[' + number + b"]}")

    def test_policy_json_requires_object(self):
        for raw in (b"[]", b"null", b"true", b"1", b'"text"'):
            with self.subTest(raw=raw):
                self.assert_invalid_json(raw)

    def test_policy_json_malformed(self):
        for raw in (b"", b'{"private":', b"{} {}", b'{"key":"\xff"}'):
            with self.subTest(raw=raw):
                self.assert_invalid_json(raw)

    def test_policy_json_depth_limit(self):
        def nested(count):
            return b'{"data":' + b"[" * count + b"0" + b"]" * count + b"}"

        self.managed.write_bytes(nested(63))
        policy.read_policy_json(self.name, **self.dirs)
        self.assert_invalid_json(nested(64))

    def test_change_during_read_is_rejected(self):
        original = os.read
        changed = False

        def read(fd, size):
            nonlocal changed
            data = original(fd, size)
            if (
                data
                and not changed
                and self.identity(os.fstat(fd)) == self.identity(self.managed.stat())
            ):
                stamp = self.managed.stat().st_mtime_ns + 2_000_000_000
                os.utime(self.managed, ns=(stamp, stamp))
                changed = True
            return data

        with (
            mock.patch.object(os, "read", read),
            self.assertRaises(policy.SystemPolicyError),
        ):
            policy.read_policy_bytes(self.name, **self.dirs)
        self.assertTrue(changed)

    def command(self, expected, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(
                ["system-policy", *args, "--system-dir", str(self.system), "--json"]
            )
        self.assertEqual(code, expected, err.getvalue())
        for data in ("managed contents", "local contents"):
            self.assertNotIn(data, out.getvalue() + err.getvalue())
        return json.loads(out.getvalue())

    def test_status_and_resolve(self):
        status = self.command(0, "status")
        self.assertEqual(status["status"], "trusted")
        self.assertEqual(status["files"], [self.name])
        args = ("resolve", self.name, "--user-dir", str(self.user))
        result = self.command(0, *args)
        self.assertEqual((result["status"], result["scope"]), ("resolved", "system"))
        self.managed.chmod(0o666)
        self.assertEqual(self.command(2, "status")["status"], "unsafe")
        self.assertEqual(self.command(2, *args)["status"], "unsafe")
        self.managed.unlink()
        self.system.rmdir()
        self.assertEqual(self.command(0, "status")["status"], "absent")
        self.assertEqual(self.command(0, *args)["scope"], "user")

    def test_tampered_sibling_prevents_fallback(self):
        self.managed.rename(self.system / "other").chmod(0o666)
        self.assert_unsafe()

    def test_sticky_exception_only_for_ancestor_directories(self):
        # Target system directory must never be group- or world-writable, even with sticky bit.
        self.system.chmod(0o1777)
        self.assert_unsafe()
        self.system.chmod(0o755)
        self.managed.chmod(0o1666)
        self.assert_unsafe()

    def test_user_permissions_and_private_group(self):
        self.managed.unlink()
        for path in (self.local, self.user):
            with self.subTest(path=path):
                mode = path.stat().st_mode & 0o777
                path.chmod(mode | 0o004)
                with self.assertRaises(policy.SystemPolicyError):
                    policy.resolve_policy_file(self.name, **self.dirs)
                path.chmod(mode | 0o040)
                for private in (True, False):
                    with mock.patch.object(
                        policy, "_private_group", return_value=private
                    ):
                        if private:
                            self.assertEqual(
                                policy.resolve_policy_file(
                                    self.name, **self.dirs
                                ).scope,
                                "user",
                            )
                        else:
                            with self.assertRaises(policy.SystemPolicyError):
                                policy.resolve_policy_file(self.name, **self.dirs)
                path.chmod(mode)

    def test_user_symlinks_refused(self):
        self.managed.unlink()
        self.local.symlink_to(self.local.rename(self.user / "actual"))
        with self.assertRaises(policy.SystemPolicyError):
            policy.resolve_policy_file(self.name, **self.dirs)
        self.local.unlink()
        (self.user / "actual").rename(self.local)
        self.user.symlink_to(self.user.rename(self.user.with_name("actual")))
        with self.assertRaises(policy.SystemPolicyError):
            policy.resolve_policy_file(self.name, **self.dirs)

    def test_cli_rejects_invalid_input_without_echo(self):
        rejected = "bad\nname"
        result = self.command(2, "resolve", rejected)
        self.assertNotIn(rejected, result["reason"])
        self.assertEqual(len(result["reason"].splitlines()), 1)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["system-policy", "resolve"]), 2)
