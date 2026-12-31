"""Check private worktree creation with the installed Git and disposable repositories."""

import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import chdir, redirect_stdout
from importlib.metadata import EntryPoint
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import _bootstrap
from test_config import GOOD

from shit import worktree
from shit.project import Project, discover_root_identity


class WorktreeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir(mode=0o700)
        self.root = self.base / "work trees" / "agents"
        self.git("init", "-b", "main")
        (self.repo / "fixture.txt").write_text("checked out\n")
        blob = self.git("hash-object", "-w", "fixture.txt").strip()
        self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},fixture.txt")
        tree = self.git("write-tree").strip()
        head = self.git("commit-tree", tree, "-m", "fixture").strip()
        self.git("update-ref", "HEAD", head)
        Project.init(self.repo).close()
        self.config = self.repo / "config.toml"
        self.config.write_text(GOOD + f'\n[worktree]\nroot = "{self.root}"\n')
        for path in (
            self.config,
            self.repo / ".git" / "HEAD",
            self.repo / ".git" / "config",
        ):
            path.chmod(0o600)

    def git(self, *args):
        return subprocess.run(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                *args,
            ],
            cwd=self.repo,
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
            },
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
            umask=0o077,
        ).stdout

    def invoke(
        self, agent="worker", branch="feature/task", *, mask=0o002, success=False
    ):
        result = subprocess.run(
            [sys.executable, "-m", "shit_worktree", "add", agent, branch],
            cwd=self.repo,
            env={
                "PYTHONPATH": str(_bootstrap.ROOT),
                "GIT_DIR": "/nonexistent",
                "PATH": "/nonexistent",
            },
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            umask=mask,
        )
        self.assertEqual(result.returncode, 0 if success else 2, result)
        if success:
            self.assertEqual(result.stdout.strip(), str(self.root / agent))

    def test_console_entry(self):
        metadata = tomllib.loads((_bootstrap.ROOT / "pyproject.toml").read_text())
        value = metadata["project"]["scripts"]["shit-worktree"]
        entry = EntryPoint(name="shit-worktree", value=value, group="console_scripts")
        with chdir(self.repo), redirect_stdout(StringIO()) as output:
            self.assertEqual(entry.load()(["add", "worker", "feature/task"]), 0)
        self.assertEqual(output.getvalue().strip(), str(self.root / "worker"))

    def test_private_checkout(self):
        hook = self.repo / ".git/hooks/post-checkout"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o700)
        for mask in (0, 0o002):
            with self.subTest(mask=mask):
                agent = f"worker-{mask}"
                self.invoke(agent, f"feature/{agent}", mask=mask, success=True)
                target = self.root / agent
                for directory in (self.root.parent, self.root, target):
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((target / ".git").stat().st_mode), 0o600)
                file = target / "fixture.txt"
                self.assertEqual(file.read_text(), "checked out\n")
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
                head = self.repo / ".git/worktrees" / agent / "HEAD"
                self.assertEqual(stat.S_IMODE(head.stat().st_mode), 0o600)
                self.assertEqual(discover_root_identity(target)[0], target)
                self.assertIn(
                    f"branch refs/heads/feature/{agent}\n",
                    self.git("worktree", "list", "--porcelain"),
                )

    def test_no_implicit_root_or_reuse(self):
        self.invoke(branch="main")
        self.assertFalse((self.root / "worker").exists())
        (self.root / "worker").mkdir(mode=0o700)
        self.invoke()
        self.assertTrue((self.root / "worker").is_dir())
        self.config.write_text(GOOD)
        self.invoke("other")
        self.assertFalse((self.root / "other").exists())

    def test_untrusted_paths(self):
        self.root.parent.symlink_to(self.repo, target_is_directory=True)
        self.invoke()
        self.assertFalse((self.repo / "agents").exists())
        self.root.parent.unlink()
        self.root.mkdir(parents=True)
        self.root.chmod(0o777)
        self.invoke()
        self.assertFalse((self.root / "worker").exists())

    def test_private_group_only(self):
        self.root.mkdir(parents=True)
        self.root.chmod(0o775)
        with (
            patch("shit.trust.private_group", return_value=False),
            self.assertRaises(ValueError),
        ):
            worktree.create_destination(self.root / "worker")
        with patch("shit.trust.private_group", return_value=True):
            worktree.create_destination(self.root / "worker")
        self.assertEqual(stat.S_IMODE((self.root / "worker").stat().st_mode), 0o700)
        with (
            patch("shit.worktree.os.geteuid", return_value=os.geteuid() + 1),
            self.assertRaises(ValueError),
        ):
            worktree.check_owned(self.root.stat(), directory=True)

    def test_names(self):
        for name in (
            "--force",
            "/tmp",
            "../other",
            "a..b",
            "a.lock",
            ".git",
            "a b",
            "a;echo",
            "",
        ):
            for agent, branch in ((name, "safe"), ("safe", name)):
                with (
                    self.subTest(agent=agent, branch=branch),
                    self.assertRaises(ValueError),
                ):
                    worktree.destination(
                        self.repo, {"root": str(self.root)}, agent, branch
                    )

    def test_untrusted_source(self):
        for path in (self.repo / ".git", self.repo / ".git" / "HEAD", self.config):
            mode = path.stat().st_mode
            path.chmod(mode | stat.S_IWOTH)
            self.invoke()
            path.chmod(mode)
        self.git("config", "filter.example.smudge", "false")
        self.invoke()
        self.assertFalse(self.root.exists())
