"""A repository root that changes after discovery is refused by every command that opens it (issue #131)."""

import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import make_git_dir
from _helpers import run_main

from shit import audit, check, cli_tasks, privacy, yardstick
from shit import project as project_mod
from shit.errors import ShitError
from shit.project import Project


class RootSwap(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        Project.init(self.repo).close()

    def replace_root(self):
        """Swap the repository for another directory that also looks like a repository with a store."""
        os.rename(self.repo, self.base / "moved-away")
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        Project.init(self.repo).close()

    def after_discovery(self, owner, name):
        """Patch owner.name (a discovery function) so the root is replaced right after it returns."""
        real = getattr(owner, name)

        def swapped(*a, **kw):
            result = real(*a, **kw)
            self.replace_root()
            return result
        return mock.patch.object(owner, name, swapped)

    def test_project_open_and_init_refuse_a_replaced_root(self):
        root, ident = project_mod.discover_root_identity(self.repo)
        self.replace_root()
        for fn in (Project.open, Project.init):
            with self.assertRaises(ShitError) as cm:
                fn(root, ident)
            self.assertEqual(cm.exception.code, 5)

    def test_discovery_refuses_a_root_swapped_between_marker_check_and_identity_read(self):
        real = project_mod._repo_marker

        def marker_then_swap(candidate):
            found = real(candidate)
            if found:
                self.replace_root()
            return found
        with mock.patch.object(project_mod, "_repo_marker", marker_then_swap):
            with self.assertRaises(ShitError) as cm:
                project_mod.discover_root_identity(self.repo)
        self.assertEqual(cm.exception.code, 5)

    def test_discovery_refuses_a_root_swapped_before_the_marker_check(self):
        real = project_mod._dir_identity
        calls = []

        def identity_then_swap(path):
            result = real(path)
            calls.append(path)
            if len(calls) == 1:
                self.replace_root()
            return result
        with mock.patch.object(project_mod, "_dir_identity", identity_then_swap):
            with self.assertRaises(ShitError) as cm:
                project_mod.discover_root_identity(self.repo)
        self.assertEqual(cm.exception.code, 5)

    def test_project_open_without_identity_still_works(self):
        Project.open(self.repo).close()

    def run_tasks(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        return cli_tasks.main(list(argv), cwd=str(self.repo), stdout=out, stderr=err)

    def test_task_commands_refuse_a_replaced_root(self):
        with self.after_discovery(project_mod, "discover_root_identity"):
            self.assertEqual(self.run_tasks("ready"), 5)

    def test_task_backend_lookup_refuses_a_replaced_root(self):
        with self.after_discovery(project_mod, "discover_root_identity"):
            self.assertEqual(self.run_tasks("task", "create", "a-task", "--title", "t", "--summary", "s", "--owner", "human", "--actor", "human"), 5)

    def test_init_refuses_a_replaced_root(self):
        with self.after_discovery(project_mod, "discover_root_identity"):
            self.assertEqual(self.run_tasks("init"), 5)

    def test_yardstick_refuses_a_replaced_root(self):
        with self.after_discovery(yardstick, "discover_root_identity"):
            code = yardstick.main([], cwd=str(self.repo), stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, 5)

    def test_check_refuses_a_replaced_root(self):
        with self.after_discovery(privacy, "discover_root_identity"):
            self.assertEqual(run_main(check.main, ["--repo", str(self.repo)])[0], 5)

    def test_audit_export_refuses_a_replaced_root(self):
        with self.after_discovery(privacy, "discover_root_identity"):
            self.assertEqual(run_main(audit.main, ["export", "--repo", str(self.repo)])[0], 5)


class NoBarePathRoot(unittest.TestCase):
    """Guard: callers take the root from discovery with its identity, never discover_root alone."""

    def test_no_command_module_discovers_without_identity(self):
        src = Path(project_mod.__file__).parent
        seen = []
        for path in sorted(src.glob("*.py")):
            if path.name == "project.py":
                continue
            text = path.read_text(encoding="utf-8")
            if re.search(r"\bdiscover_root\b(?!_)|\brepo_root\(", text):
                seen.append(path.name)
        self.assertGreater(len(list(src.glob("*.py"))), 5)  # something was collected
        self.assertEqual(seen, [])

    def test_guard_bites(self):
        self.assertTrue(re.search(r"\bdiscover_root\b(?!_)", "x = project_mod.discover_root(ns.cwd)"))
        self.assertFalse(re.search(r"\bdiscover_root\b(?!_)", "x = discover_root_identity(ns.cwd)"))


if __name__ == "__main__":
    unittest.main()
