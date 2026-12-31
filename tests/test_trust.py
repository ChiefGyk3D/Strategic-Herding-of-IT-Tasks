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


class TrustTests(unittest.TestCase):
    def test_private_group_requires_exclusive_membership(self):
        user = SimpleNamespace(pw_uid=42, pw_gid=17, pw_name="worker")
        group = SimpleNamespace(gr_name="worker", gr_mem=["worker"])
        with (
            patch.object(trust.sys, "platform", "linux"),
            patch("pwd.getpwuid", return_value=user),
            patch("grp.getgrgid", return_value=group),
            patch("pwd.getpwall", return_value=[user]) as users,
        ):
            self.assertTrue(trust.private_group(17))
            self.assertFalse(trust.private_group(18))
            group.gr_name = "shared"
            self.assertFalse(trust.private_group(17))
            group.gr_name = "worker"
            group.gr_mem.append("other")
            self.assertFalse(trust.private_group(17))
            group.gr_mem.clear()
            users.return_value.append(SimpleNamespace(pw_uid=43, pw_gid=17))
            self.assertFalse(trust.private_group(17))
            users.return_value = []
            self.assertFalse(trust.private_group(17))
            for exc in (OSError, KeyError):
                users.side_effect = exc
                self.assertFalse(trust.private_group(17))
        with patch.object(trust.sys, "platform", "darwin"):
            self.assertFalse(trust.private_group(17))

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
