"""Portable permissions for repositories and user-owned directories."""

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from _bootstrap import make_git_dir

from scripts import clone_guard_run
from shit import (
    failclosed,
    hooks_e2e,
    mem,
    observability,
    project,
    tools_registry,
    trust,
)
from shit.errors import CONFINEMENT, ShitError


class PrivateGroupTests(unittest.TestCase):
    def setUp(self):
        self.info = SimpleNamespace(st_uid=1042, st_gid=1017, st_mode=0o775)
        user = SimpleNamespace(pw_name="worker", pw_uid=1042, pw_gid=1017)
        self.group = SimpleNamespace(gr_name="worker", gr_gid=1017, gr_mem=[])
        self.files = {
            "/etc/nsswitch.conf": b"passwd: files\ngroup: files\n",
            "/etc/passwd": b"worker:x:1042:1017::/home/worker:/bin/sh\n",
            "/etc/group": b"worker:x:1017:\n",
        }

        def read_local(path):
            try:
                return self.files[os.fspath(path)]
            except KeyError:
                raise FileNotFoundError(path) from None

        self.enterContext(patch.object(trust.sys, "platform", "linux"))
        self.enterContext(patch.object(trust.os, "geteuid", return_value=1042))
        self.enterContext(patch("pwd.getpwuid", return_value=user))
        self.enterContext(patch("grp.getgrgid", return_value=self.group))
        self.users = self.enterContext(patch("pwd.getpwall", return_value=[user]))
        self.read = self.enterContext(
            patch.object(trust, "_read_local", side_effect=read_local)
        )

    def test_local_private_group(self):
        for source in ("files", "files systemd"):
            with self.subTest(source=source):
                self.files["/etc/nsswitch.conf"] = (
                    f"passwd: {source}\ngroup: {source}\n".encode()
                )
                self.assertFalse(trust.unsafe_write(self.info))

    def test_owner_only_enumeration_requires_known_local_sources(self):
        for database, other in (("passwd", "group"), ("group", "passwd")):
            for source in (
                "files sss",
                "files ldap",
                "winbind",
                "compat",
                "unknown",
                "",
            ):
                with self.subTest(database=database, source=source):
                    config = f"{other}: files\n"
                    if source:
                        config += f"{database}: {source}\n"
                    self.files["/etc/nsswitch.conf"] = config.encode()
                    self.assertTrue(trust.unsafe_write(self.info))

    def test_unavailable_nsswitch(self):
        del self.files["/etc/nsswitch.conf"]
        self.assertTrue(trust.unsafe_write(self.info))
        self.read.side_effect = PermissionError
        self.assertTrue(trust.unsafe_write(self.info))

    def test_nonlocal_supplementary_membership(self):
        self.files["/etc/nsswitch.conf"] += b"initgroups: files sss\n"
        self.assertTrue(trust.unsafe_write(self.info))

    def test_shared_primary(self):
        self.files["/etc/passwd"] += b"other:x:1043:1017::/home/other:/bin/sh\n"
        self.assertTrue(trust.unsafe_write(self.info))
        self.users.return_value.append(
            SimpleNamespace(pw_name="other", pw_uid=1043, pw_gid=1017)
        )
        self.assertTrue(trust.unsafe_write(self.info))

    def test_missing_unrelated_account(self):
        self.files["/etc/passwd"] += b"other:x:1043:1018::/home/other:/bin/sh\n"
        self.assertTrue(trust.unsafe_write(self.info))
        self.users.return_value.insert(
            0, SimpleNamespace(pw_name="other", pw_uid=1043, pw_gid=1018)
        )
        self.assertFalse(trust.unsafe_write(self.info))

    def test_extra_local_group_member(self):
        self.files["/etc/group"] = b"worker:x:1017:other\n"
        self.assertTrue(trust.unsafe_write(self.info))

    def test_private_group_requires_exclusive_membership(self):
        self.group.gr_mem.append("worker")
        self.files["/etc/group"] = b"worker:x:1017:worker\n"
        self.assertTrue(trust.private_group(1017))
        self.assertFalse(trust.private_group(1018))
        self.group.gr_gid = 1018
        self.assertTrue(trust.unsafe_write(self.info))
        self.group.gr_gid = 1017
        self.group.gr_name = "shared"
        self.assertTrue(trust.unsafe_write(self.info))
        self.group.gr_name = "worker"
        self.group.gr_mem.append("other")
        self.assertTrue(trust.unsafe_write(self.info))
        self.files["/etc/group"] = b"worker:x:1017:worker,other\n"
        self.assertTrue(trust.unsafe_write(self.info))

    def test_incomplete_or_shared_enumeration(self):
        self.users.return_value.append(
            SimpleNamespace(pw_name="other", pw_uid=1043, pw_gid=1017)
        )
        self.assertTrue(trust.unsafe_write(self.info))
        self.users.return_value = []
        self.assertTrue(trust.unsafe_write(self.info))
        for exc in (OSError, KeyError):
            self.users.side_effect = exc
            self.assertTrue(trust.unsafe_write(self.info))

    def test_non_linux(self):
        with patch.object(trust.sys, "platform", "darwin"):
            self.assertFalse(trust.private_group(1017))


class TrustTests(unittest.TestCase):
    def test_local_file_constraints(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        regular = root / "passwd"
        regular.write_bytes(b"record\n")
        self.assertEqual(trust._read_local(str(regular)), b"record\n")
        link = root / "link"
        link.symlink_to(regular)
        with self.assertRaises(OSError):
            trust._read_local(str(link))
        with self.assertRaises(ValueError):
            trust._read_local(str(root))
        with patch.object(trust, "_LOCAL_LIMIT", 6), self.assertRaises(ValueError):
            trust._read_local(str(regular))

    def test_missing_account_modules_fail_closed(self):
        with patch.object(trust.sys, "platform", "linux"):
            for module in ("pwd", "grp"):
                with patch.dict("sys.modules", {module: None}):
                    self.assertFalse(trust.private_group(17))

    def test_portable_ancestors_keep_strict_leaf_checks(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(tmp).resolve()
        root.chmod(0o775)
        private = root / "private"
        private.mkdir(mode=0o700)
        policy = root / "guard.toml"
        policy.write_text('[clone_guard]\ntrusted_owners=["team"]\n')
        policy.chmod(0o600)
        fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, fd)
        uid = os.geteuid()
        with patch.object(trust, "private_group", return_value=True):
            self.assertTrue(hooks_e2e._is_trusted_dir_stat(root.stat(), uid))
            observability.check_ancestor_dir(fd)
            tools_registry._check_ancestor_dir(
                fd, is_immediate_parent=False, label="test"
            )
            failclosed._check_config_directory(fd, uid, (0, 0), intermediate=True)
            with mem._directory(private):
                pass
            with self.assertRaises(ValueError), mem._directory(root):
                pass
            with self.assertRaises(tools_registry.ToolsRegistryError):
                tools_registry._check_ancestor_dir(
                    fd, is_immediate_parent=True, label="test"
                )
            self.assertEqual(
                clone_guard_run._load_config(
                    policy, allow_user_owned_config=True
                ).trusted_owners,
                ("team",),
            )
            policy.chmod(0o664)
            with self.assertRaises(clone_guard_run.CloneGuardError):
                clone_guard_run._load_config(policy, allow_user_owned_config=True)
            policy.chmod(0o600)
        with patch.object(trust, "private_group", return_value=False):
            self.assertFalse(hooks_e2e._is_trusted_dir_stat(root.stat(), uid))
            with self.assertRaises(observability.UnsafeLedgerError):
                observability.check_ancestor_dir(fd)
            with self.assertRaises(tools_registry.ToolsRegistryError):
                tools_registry._check_ancestor_dir(
                    fd, is_immediate_parent=False, label="test"
                )
            with self.assertRaises(failclosed.Denied):
                failclosed._check_config_directory(fd, uid, (0, 0), intermediate=True)
            with self.assertRaises(ValueError), mem._directory(private):
                pass
            with self.assertRaises(clone_guard_run.CloneGuardError):
                clone_guard_run._load_config(policy, allow_user_owned_config=True)

    def test_write_exception_requires_owner(self):
        info = SimpleNamespace(st_uid=os.geteuid(), st_gid=17, st_mode=0o775)
        with patch.object(trust, "private_group", return_value=True):
            self.assertFalse(trust.unsafe_write(info))
            info.st_mode = 0o777
            self.assertTrue(trust.unsafe_write(info))
            info.st_mode = 0o775
            info.st_uid += 1
            self.assertTrue(trust.unsafe_write(info))

    def test_repository_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "repo"
            repo.mkdir()
            git = repo / ".git"
            make_git_dir(git)
            head = git / "HEAD"
            for path, mode in (
                (repo.parent, 0o755),
                (repo, 0o755),
                (git, 0o755),
                (head, 0o644),
            ):
                with self.subTest(path=path):
                    path.chmod(mode)
                    self.assertEqual(project.discover_root(repo), repo)
                    path.chmod(mode | 0o020)
                    with patch.object(trust, "private_group", return_value=True):
                        self.assertEqual(project.discover_root(repo), repo)
                    with patch.object(trust, "private_group", return_value=False):
                        self.refused(repo)
                    path.chmod(mode | 0o002)
                    self.refused(repo)
                    path.chmod(mode)
            real_stat = os.stat

            def foreign_head(path, *args, **kwargs):
                info = real_stat(path, *args, **kwargs)
                if path == "HEAD":
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=os.getuid() + 1)
                return info

            with patch.object(project.os, "stat", foreign_head):
                self.refused(repo)
            head.rename(git / "real")
            head.symlink_to("real")
            self.refused(repo)

    def refused(self, repo):
        with self.assertRaises(ShitError) as error:
            project.discover_root(repo)
        self.assertEqual(error.exception.code, CONFINEMENT)
