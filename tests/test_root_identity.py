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

    def test_discovery_identity_belongs_to_the_inode_whose_marker_was_checked(self):
        real = project_mod._repo_marker
        done = []

        def marker_then_swap(candidate, dirfd=None):
            found = real(candidate, dirfd)
            if found and not done:
                done.append(1)
                self.replace_root()
            return found
        with mock.patch.object(project_mod, "_repo_marker", marker_then_swap):
            root, ident = project_mod.discover_root_identity(self.repo)
        moved = os.stat(self.base / "moved-away")
        self.assertEqual(ident, (moved.st_dev, moved.st_ino))  # the validated directory, not the replacement
        with self.assertRaises(ShitError) as cm:
            Project.open(root, ident)
        self.assertEqual(cm.exception.code, 5)

    def hook_after_first_open_root(self, then=None):
        """Patch open_root so the root is replaced right after its FIRST successful identity check."""
        real = project_mod.open_root
        calls = []

        def hooked(root, identity):
            fd = real(root, identity)
            calls.append(1)
            if len(calls) == 1:
                (then or self.replace_root)()
            return fd
        return mock.patch.object(project_mod, "open_root", hooked)

    def replace_root_with_bad_config(self):
        self.replace_root()
        (self.repo / "config.toml").write_text("this is [not valid toml\n")

    # After a swap the replacement's malformed config is never read (that would be exit 3). SQLite opens the
    # database by path, so the store layer's own path-versus-handle identity check ends these commands with 5.
    def test_task_commands_use_the_validated_root_after_a_swap(self):
        with self.hook_after_first_open_root(self.replace_root_with_bad_config):
            self.assertEqual(self.run_tasks("task", "create", "a-task", "--title", "t", "--summary", "s",
                                            "--owner", "human", "--actor", "human"), 5)

    def test_init_uses_the_validated_root_after_a_swap(self):
        with self.hook_after_first_open_root(self.replace_root_with_bad_config):
            self.assertEqual(self.run_tasks("init"), 5)

    def test_idle_ready_uses_the_validated_root_after_a_swap(self):
        with self.hook_after_first_open_root(self.replace_root_with_bad_config):
            self.assertEqual(self.run_tasks("ready"), 0)

    def test_yardstick_uses_the_validated_root_after_a_swap(self):
        with self.hook_after_first_open_root(self.replace_root_with_bad_config):
            code = yardstick.main([], cwd=str(self.repo), stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, 5)

    def test_check_after_a_swap_never_reads_the_replacement(self):
        with self.hook_after_first_open_root(self.replace_root_with_bad_config):
            code, _out, _ = run_main(check.main, ["--repo", str(self.repo)])
        self.assertEqual(code, 5)  # the path no longer names the handle: root changed during check

    def test_audit_export_after_a_swap_never_writes_the_replacement(self):
        with self.hook_after_first_open_root(self.replace_root_with_bad_config):
            run_main(audit.main, ["export", "--repo", str(self.repo)])
        self.assertFalse((self.repo / ".shit" / "audit-export.jsonl").exists())
        self.assertEqual(sorted(p.name for p in (self.repo / ".shit").iterdir() if "audit" in p.name), [])

    def test_config_replaced_by_a_symlink_after_the_root_check_is_refused(self):
        outside = self.base / "elsewhere.toml"
        outside.write_text("[store]\nbackend = \"sqlite\"\n")

        def link_config():
            os.symlink(outside, self.repo / "config.toml")
        with self.hook_after_first_open_root(link_config):
            self.assertEqual(self.run_tasks("ready"), 5)

    def test_root_read_refuses_links_fifos_and_large_files_and_reports_absence(self):
        proj = Project.open(self.repo)
        self.addCleanup(proj.close)
        self.assertIsNone(proj.root_read("config.toml", 100))
        os.symlink(self.base / "x", self.repo / "link.toml")
        os.mkfifo(self.repo / "fifo.toml")
        (self.repo / "big.toml").write_bytes(b"x" * 50)
        for name in ("link.toml", "fifo.toml"):
            with self.assertRaises(ShitError) as cm:
                proj.root_read(name, 100)
            self.assertEqual(cm.exception.code, 5, name)
        self.assertEqual(len(proj.root_read("big.toml", 10)), 11)  # one byte past the cap, so the caller can refuse
        for bad in ("../x", "a//b", "", "/etc/passwd"):
            with self.assertRaises(ShitError):
                proj.root_read(bad, 10)

    def test_init_never_creates_the_store_when_the_marker_is_replaced_after_discovery(self):
        fresh = self.base / "fresh"
        fresh.mkdir()
        make_git_dir(fresh / ".git")
        real = project_mod.discover_root_identity

        def discover_then_replace_marker(start, ceiling=None):
            result = real(start, ceiling)
            os.rename(fresh / ".git", self.base / "old-git")  # same root inode, no longer a repository
            return result
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(project_mod, "discover_root_identity", discover_then_replace_marker):
            code = cli_tasks.main(["init"], cwd=str(fresh), stdout=out, stderr=err)
        self.assertNotEqual(code, 0)
        self.assertFalse((fresh / ".shit").exists())

    def test_init_never_creates_the_store_when_the_marker_becomes_a_symlink(self):
        fresh = self.base / "fresh2"
        fresh.mkdir()
        make_git_dir(fresh / ".git")
        real = project_mod.discover_root_identity

        def discover_then_replace_marker(start, ceiling=None):
            result = real(start, ceiling)
            os.rename(fresh / ".git", self.base / "old-git2")
            os.symlink(self.base / "old-git2", fresh / ".git")
            return result
        with mock.patch.object(project_mod, "discover_root_identity", discover_then_replace_marker):
            code = cli_tasks.main(["init"], cwd=str(fresh), stdout=io.StringIO(), stderr=io.StringIO())
        self.assertEqual(code, 5)
        self.assertFalse((fresh / ".shit").exists())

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


BARE_ROOT_USE = re.compile(
    r"\bdiscover_root\b(?!_)|\brepo_root\("          # discovery without identity
    r"|Path\((?:root|repo)\)\s*/"                      # Path(root) / "x"
    r"|os\.path\.join\((?:root|repo)\b"                 # a path built from the root
    r"|(?<![.\w])open\((?:root|repo)\b"                 # open(root...)
    r"|backend\.resolve\(Path|\b(?:project|proj|p)\.repo\b"  # path based backend, project.repo / x, f(project.repo, ...)
    r"|os\.(?:open|scandir|listdir)\((?:root|repo|project\.repo|proj\.repo)\b"
)


class NoBarePathRoot(unittest.TestCase):
    """Guard: outside project.py nothing opens the root, or a path built from it, by bare path."""

    def test_no_module_reopens_the_root_by_path(self):
        src = Path(project_mod.__file__).parent
        files = sorted(src.glob("*.py"))
        self.assertGreater(len(files), 5)  # something was collected
        seen = []
        for path in files:
            if path.name == "project.py":
                continue
            text = path.read_text(encoding="utf-8")
            if BARE_ROOT_USE.search(text):
                seen.append(path.name)
        self.assertEqual(seen, [])

    def test_guard_bites(self):
        for line in ("x = project_mod.discover_root(ns.cwd)", "p = Path(root) / 'config.toml'",
                     "p = os.path.join(root, ns.config)", "open(root, 'rb')", "backend.resolve(Path(root))",
                     "hash_file(proj.repo, x)", "os.open(repo, 0)", "q = project.repo / 'x'"):
            self.assertTrue(BARE_ROOT_USE.search(line), line)
        for line in ("x = discover_root_identity(ns.cwd)", "fd = project.dup_root()", "data = proj.root_read('a', 9)"):
            self.assertFalse(BARE_ROOT_USE.search(line), line)


if __name__ == "__main__":
    unittest.main()
