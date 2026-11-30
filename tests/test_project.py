"""Confined storage tests (issue #9): traversal, symlinks, special files, limits, atomicity, locks."""

import os
import signal
import socket
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import make_git_dir

from shit import project as project_mod
from shit.errors import ShitError
from shit.project import Project, discover_root


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name).resolve()
        self.repo = base / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        self.outside = base / "outside"
        self.outside.mkdir()
        self.secret = self.outside / "secret.txt"
        self.secret.write_bytes(b"outside-data")
        self.proj = Project.init(self.repo)
        self.addCleanup(self.proj.close)
        self.shit = self.repo / ".shit"

    def code(self, fn, *a, **kw):
        with self.assertRaises(ShitError) as cm:
            fn(*a, **kw)
        return cm.exception.code


class InitAndDiscovery(Base):
    def test_init_creates_private_layout(self):
        self.assertEqual(stat.S_IMODE(self.shit.stat().st_mode), 0o700)
        for sub in ("tasks",):
            self.assertTrue((self.shit / sub).is_dir())
            self.assertEqual(stat.S_IMODE((self.shit / sub).stat().st_mode), 0o700)

    def test_discover_walks_up_to_git_root(self):
        deep = self.repo / "a" / "b"
        deep.mkdir(parents=True)
        self.assertEqual(discover_root(deep), self.repo)

    def test_discover_without_repository_is_precondition_missing(self):
        self.assertEqual(self.code(discover_root, self.outside, ceiling=self.outside), 9)

    def test_init_forces_0700_on_precreated_tasks_directory(self):
        other = self.outside / "r3"
        other.mkdir()
        make_git_dir(other / ".git")
        os.mkdir(other / ".shit", 0o700)
        os.mkdir(other / ".shit" / "tasks", 0o777)
        os.chmod(other / ".shit" / "tasks", 0o777)
        proj = Project.init(other)
        self.addCleanup(proj.close)
        self.assertEqual(stat.S_IMODE((other / ".shit" / "tasks").stat().st_mode), 0o700)

    def test_planted_git_file_is_not_a_repository(self):
        other = self.outside / "planted"
        other.mkdir()
        (other / ".git").write_text("gitdir: /nowhere\n")
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_planted_empty_git_directory_is_not_a_repository(self):
        other = self.outside / "empty"
        other.mkdir()
        (other / ".git").mkdir()
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_symlinked_git_entry_is_not_a_repository(self):
        other = self.outside / "linked"
        other.mkdir()
        os.symlink(self.repo / ".git", other / ".git")
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_gitdir_pointer_to_real_repository_is_accepted(self):
        other = self.outside / "worktree"
        other.mkdir()
        (other / ".git").write_text(f"gitdir: {self.repo / '.git'}\n")
        self.assertEqual(discover_root(other, ceiling=self.outside), other)

    def _linked_worktree(self, name, commondir):
        """A linked worktree like `git worktree add` makes: .git file -> <repo>/.git/worktrees/NAME (HEAD, commondir)."""
        admin = self.repo / ".git" / "worktrees" / name
        admin.mkdir(parents=True)
        (admin / "HEAD").write_text("ref: refs/heads/topic\n")
        (admin / "commondir").write_text(commondir)
        other = self.outside / name
        other.mkdir()
        (other / ".git").write_text(f"gitdir: {admin}\n")
        (admin / "gitdir").write_text(f"{other / '.git'}\n")
        return other

    def test_linked_worktree_without_backlink_is_refused(self):
        other = self._linked_worktree("wb1", "../..\n")
        (self.repo / ".git" / "worktrees" / "wb1" / "gitdir").unlink()
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_linked_worktree_with_mismatched_backlink_is_refused(self):
        other = self._linked_worktree("wb2", "../..\n")
        elsewhere = self.outside / "elsewhere"
        elsewhere.mkdir()
        (self.repo / ".git" / "worktrees" / "wb2" / "gitdir").write_text(f"{elsewhere / '.git'}\n")
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_linked_worktree_with_malformed_backlink_is_refused(self):
        for i, body in enumerate(("", "\n", "x", "x\ny\n")):
            other = self._linked_worktree(f"wb3{i}", "../..\n")
            (self.repo / ".git" / "worktrees" / f"wb3{i}" / "gitdir").write_text(body)
            self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5, repr(body))

    def test_linked_worktree_with_symlinked_backlink_is_refused(self):
        other = self._linked_worktree("wb4", "../..\n")
        link = self.repo / ".git" / "worktrees" / "wb4" / "gitdir"
        real = self.outside / "real-gitdir"
        real.write_text(f"{other / '.git'}\n")
        link.unlink()
        link.symlink_to(real)
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_admin_directory_swapped_between_reads_is_refused(self):
        # The admin directory holds a valid backlink but a commondir naming no repository. A decoy with a good
        # commondir is moved into its place right after the backlink is opened. Reading both files through one
        # descriptor sees only the original (exit 5); reading each by pathname would mix the two and accept it.
        other = self._linked_worktree("sw", "/nonexistent-common\n")
        worktrees = self.repo / ".git" / "worktrees"
        decoy = worktrees / "sw-decoy"
        decoy.mkdir()
        (decoy / "HEAD").write_text("ref: refs/heads/topic\n")
        (decoy / "commondir").write_text("../..\n")
        (decoy / "gitdir").write_text(f"{other / '.git'}\n")
        real_open = os.open
        swapped = []

        def spy(path, *a, **kw):
            fd = real_open(path, *a, **kw)
            if str(path).endswith("gitdir") and not swapped:
                swapped.append(True)
                os.rename(worktrees / "sw", worktrees / "sw-orig")
                os.rename(decoy, worktrees / "sw")
            return fd
        with mock.patch.object(project_mod.os, "open", spy):
            self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)
        self.assertTrue(swapped)

    def test_linked_worktree_git_file_is_accepted(self):
        other = self._linked_worktree("wt1", "../..\n")
        self.assertEqual(discover_root(other, ceiling=self.outside), other)

    def test_linked_worktree_pointing_at_a_non_repository_is_refused(self):
        (self.outside / "notrepo").mkdir()
        other = self._linked_worktree("wt2", f"{self.outside / 'notrepo'}\n")
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_linked_worktree_without_commondir_is_refused(self):
        other = self._linked_worktree("wt3", "../..\n")
        (self.repo / ".git" / "worktrees" / "wt3" / "commondir").unlink()
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def _worktree_with_pointer(self, name, write):
        """Linked worktree whose `commondir` is made by write(path)."""
        other = self._linked_worktree(name, "../..\n")
        pointer = self.repo / ".git" / "worktrees" / name / "commondir"
        pointer.unlink()
        write(pointer)
        return other

    def test_commondir_absolute_path_is_accepted(self):
        other = self._worktree_with_pointer("wa", lambda p: p.write_text(f"{self.repo / '.git'}\n"))
        self.assertEqual(discover_root(other, ceiling=self.outside), other)

    def test_commondir_symlink_is_refused(self):
        real = self.outside / "real-commondir"
        real.write_text("../..\n")
        other = self._worktree_with_pointer("ws", lambda p: p.symlink_to(real))
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_commondir_oversized_is_refused(self):
        other = self._worktree_with_pointer("wo", lambda p: p.write_text("../.." + "/." * 3000 + "\n"))
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_commondir_fifo_is_refused_without_blocking(self):
        other = self._worktree_with_pointer("wf", lambda p: os.mkfifo(p))
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_commondir_foreign_owned_is_refused(self):
        other = self._linked_worktree("wx", "../..\n")
        real_getuid = os.getuid
        # Only the commondir read sees another uid; the git directory checks keep the real one.
        orig = project_mod._read_admin_file

        def foreign(name, dirfd):
            if name != "commondir":
                return orig(name, dirfd)
            with mock.patch.object(project_mod.os, "getuid", return_value=real_getuid() + 1):
                return orig(name, dirfd)
        with mock.patch.object(project_mod, "_read_admin_file", foreign):
            self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_commondir_malformed_is_refused(self):
        for i, body in enumerate(("../..", "../..\n\n", "", "\n", "../..\nx\n")):
            other = self._worktree_with_pointer(f"wm{i}", lambda p, b=body: p.write_text(b))
            self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5, repr(body))

    def test_commondir_second_lookup_is_not_made(self):
        other = self._linked_worktree("wr", "../..\n")
        opened = []
        real_open = os.open

        def spy(path, *a, **kw):
            opened.append(str(path))
            return real_open(path, *a, **kw)
        with mock.patch.object(project_mod.os, "open", spy):
            discover_root(other, ceiling=self.outside)
        self.assertEqual(sum(p.endswith("commondir") for p in opened), 1)
        flags_seen = []
        with mock.patch.object(project_mod.os, "open", lambda p, f, *a, **k: (flags_seen.append((str(p), f)), real_open(p, f, *a, **k))[1]):
            discover_root(other, ceiling=self.outside)
        flags = next(f for p, f in flags_seen if p.endswith("commondir"))
        self.assertTrue(flags & os.O_NOFOLLOW and flags & os.O_NONBLOCK)

    def test_commondir_memory_error_is_confinement(self):
        other = self._linked_worktree("wk", "../..\n")
        real_read = os.read
        reads = []

        def read(fd, n):
            reads.append(n)
            if len(reads) == 2:  # the first read is the `.git` pointer, the second is `commondir`
                raise MemoryError
            return real_read(fd, n)
        with mock.patch.object(project_mod.os, "read", read):
            self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_root_identity_is_returned_and_checked(self):
        root, ident = project_mod.discover_root_identity(self.repo, ceiling=self.outside)
        self.assertEqual(root, self.repo)
        st = os.stat(self.repo)
        self.assertEqual(ident, (st.st_dev, st.st_ino))
        fd = project_mod.open_root(root, ident)
        os.close(fd)

    def test_open_root_refuses_a_swapped_directory(self):
        root, ident = project_mod.discover_root_identity(self.repo, ceiling=self.outside)
        moved = self.repo.with_name("moved")
        os.rename(self.repo, moved)
        os.symlink(self.outside, self.repo)
        self.assertEqual(self.code(project_mod.open_root, root, ident), 5)

    def test_open_root_refuses_a_replacement_directory(self):
        root, ident = project_mod.discover_root_identity(self.repo, ceiling=self.outside)
        os.rename(self.repo, self.repo.with_name("moved"))
        self.repo.mkdir()
        self.assertEqual(self.code(project_mod.open_root, root, ident), 5)

    def test_gitdir_pointer_to_non_repository_is_refused(self):
        other = self.outside / "pointer"
        other.mkdir()
        (self.outside / "notrepo").mkdir()
        (other / ".git").write_text(f"gitdir: {self.outside / 'notrepo'}\n")
        self.assertEqual(self.code(discover_root, other, ceiling=self.outside), 5)

    def test_foreign_owned_git_entry_is_refused(self):
        with mock.patch.object(project_mod.os, "getuid", return_value=os.getuid() + 1):
            self.assertEqual(self.code(discover_root, self.repo, ceiling=self.outside), 5)

    def test_open_missing_store_is_precondition_missing(self):
        other = self.outside / "r"
        other.mkdir()
        self.assertEqual(self.code(Project.open, other), 9)

    def test_symlinked_store_is_rejected(self):
        other = self.outside / "r2"
        other.mkdir()
        make_git_dir(other / ".git")
        (self.outside / "real-store").mkdir()
        os.symlink(self.outside / "real-store", other / ".shit")
        self.assertEqual(self.code(Project.open, other), 5)
        self.assertEqual(self.code(Project.init, other), 5)


class Confinement(Base):
    def test_traversal_and_absolute_paths_rejected(self):
        for bad in ("../outside/secret.txt", "tasks/../../x", "/etc/passwd", "", "a\x00b", "tasks//../.."):
            with self.subTest(path=bad):
                self.assertEqual(self.code(self.proj.read, bad), 5)
                self.assertEqual(self.code(self.proj.write_atomic, bad, b"x"), 5)
                self.assertEqual(self.code(self.proj.append, bad, b"x"), 5)
        self.assertEqual(self.secret.read_bytes(), b"outside-data")

    def test_valid_relative_path_works(self):
        self.proj.write_atomic("tasks/ok.json", b"{}")
        self.assertEqual(self.proj.read("tasks/ok.json"), b"{}")

    def test_symlink_leaf_rejected_for_read_write_append(self):
        os.symlink(self.secret, self.shit / "tasks" / "link.json")
        self.assertEqual(self.code(self.proj.read, "tasks/link.json"), 5)
        self.assertEqual(self.code(self.proj.write_atomic, "tasks/link.json", b"pwn"), 5)
        self.assertEqual(self.code(self.proj.append, "tasks/link.json", b"pwn"), 5)
        self.assertEqual(self.secret.read_bytes(), b"outside-data")

    def test_symlinked_directory_component_rejected(self):
        os.symlink(self.outside, self.shit / "tasks" / "dirlink")
        self.assertEqual(self.code(self.proj.read, "tasks/dirlink/secret.txt"), 5)
        self.assertEqual(self.code(self.proj.write_atomic, "tasks/dirlink/new.json", b"pwn"), 5)
        self.assertFalse((self.outside / "new.json").exists())

    def test_symlink_swapped_in_after_precheck_is_rejected_by_open(self):
        target = self.shit / "tasks" / "race.json"
        target.write_bytes(b"{}")
        real = Project._stat_leaf

        def swap(self_, dirfd, name):
            result = real(self_, dirfd, name)
            target.unlink()
            os.symlink(self.secret, target)
            return result

        with mock.patch.object(Project, "_stat_leaf", swap):
            self.assertEqual(self.code(self.proj.read, "tasks/race.json"), 5)

    def test_fifo_rejected_without_blocking(self):
        os.mkfifo(self.shit / "tasks" / "pipe")
        signal.alarm(5)
        try:
            self.assertEqual(self.code(self.proj.read, "tasks/pipe"), 5)
            self.assertEqual(self.code(self.proj.append, "tasks/pipe", b"x"), 5)
            self.assertEqual(self.code(self.proj.write_atomic, "tasks/pipe", b"x"), 5)
        finally:
            signal.alarm(0)

    def test_socket_rejected(self):
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(self.shit / "tasks" / "s"))
        self.assertEqual(self.code(self.proj.read, "tasks/s"), 5)

    def test_directory_where_file_expected_rejected(self):
        (self.shit / "tasks" / "d.json").mkdir()
        self.assertEqual(self.code(self.proj.read, "tasks/d.json"), 5)
        self.assertEqual(self.code(self.proj.write_atomic, "tasks/d.json", b"x"), 5)

    def test_hard_linked_file_rejected(self):
        os.link(self.secret, self.shit / "tasks" / "hard.json")
        self.assertEqual(self.code(self.proj.read, "tasks/hard.json"), 5)
        self.assertEqual(self.code(self.proj.append, "tasks/hard.json", b"pwn"), 5)
        self.assertEqual(self.code(self.proj.write_atomic, "tasks/hard.json", b"pwn"), 5)
        self.assertEqual(self.secret.read_bytes(), b"outside-data")

    def test_missing_file_is_precondition_missing(self):
        self.assertEqual(self.code(self.proj.read, "tasks/none.json"), 9)


class Limits(Base):
    def test_oversized_read_is_input_limit(self):
        (self.shit / "tasks" / "big.json").write_bytes(b"x" * 101)
        self.assertEqual(self.code(self.proj.read, "tasks/big.json", limit=100), 7)

    def test_read_at_limit_ok(self):
        (self.shit / "tasks" / "edge.json").write_bytes(b"x" * 100)
        self.assertEqual(len(self.proj.read("tasks/edge.json", limit=100)), 100)

    def test_oversized_write_is_input_limit(self):
        self.assertEqual(self.code(self.proj.write_atomic, "tasks/w.json", b"x" * 101, limit=100), 7)
        self.assertFalse((self.shit / "tasks" / "w.json").exists())


class Atomicity(Base):
    def test_files_created_private(self):
        self.proj.write_atomic("tasks/p.json", b"{}")
        self.proj.append("tasks/log", b"x\n")
        for rel in ("tasks/p.json", "tasks/log"):
            self.assertEqual(stat.S_IMODE((self.shit / rel).stat().st_mode), 0o600)

    def test_failed_replace_keeps_old_content_and_leaves_no_temp(self):
        self.proj.write_atomic("tasks/a.json", b"old")
        with mock.patch.object(project_mod.os, "rename", side_effect=OSError("boom")):
            self.assertEqual(self.code(self.proj.write_atomic, "tasks/a.json", b"new"), 1)
        self.assertEqual(self.proj.read("tasks/a.json"), b"old")
        self.assertEqual(sorted(p.name for p in (self.shit / "tasks").iterdir()), ["a.json"])

    def test_failed_write_keeps_old_content_and_leaves_no_temp(self):
        self.proj.write_atomic("tasks/a.json", b"old")
        with mock.patch.object(project_mod.os, "fsync", side_effect=OSError("boom")):
            self.assertEqual(self.code(self.proj.write_atomic, "tasks/a.json", b"new"), 1)
        self.assertEqual((self.shit / "tasks" / "a.json").read_bytes(), b"old")
        self.assertEqual(sorted(p.name for p in (self.shit / "tasks").iterdir()), ["a.json"])


class Locking(Base):
    def test_second_holder_times_out(self):
        other = Project.open(self.repo)
        self.addCleanup(other.close)
        with self.proj.locked(timeout=1):
            self.assertEqual(self.code(other.locked(timeout=0.2).__enter__), 1)

    def test_lock_released_after_exit_and_after_error(self):
        other = Project.open(self.repo)
        self.addCleanup(other.close)
        with self.assertRaises(RuntimeError), self.proj.locked(timeout=1):
            raise RuntimeError("x")
        with other.locked(timeout=0.5):
            pass


class BoundedWork(Base):
    def test_listing_wider_than_the_limit_is_input_limit(self):
        with mock.patch.object(project_mod, "MAX_DIR_ENTRIES", 3):
            for i in range(4):
                (self.shit / "tasks" / f"t{i}.json").write_text("{}")
            self.assertEqual(self.code(self.proj.list_dir, "tasks"), 7)

    def test_listing_at_the_limit_is_returned(self):
        with mock.patch.object(project_mod, "MAX_DIR_ENTRIES", 3):
            for i in range(3):
                (self.shit / "tasks" / f"t{i}.json").write_text("{}")
            self.assertEqual(self.proj.list_dir("tasks"), ["t0.json", "t1.json", "t2.json"])

    def test_publication_pairs_listing_is_bounded(self):
        with mock.patch.object(project_mod, "MAX_DIR_ENTRIES", 3):
            for i in range(4):
                (self.shit / "tasks" / f"t{i}.json").write_text("{}")
            self.assertEqual(self.code(self.proj.publication_pairs, "tasks"), 7)

    def test_operation_past_its_hold_deadline_is_input_limit(self):
        with self.proj.locked(hold=0):
            self.assertEqual(self.code(self.proj.list_dir, "tasks"), 7)
            self.assertEqual(self.code(self.proj.read, "tasks/none.json"), 7)

    def test_operation_within_its_hold_deadline_works(self):
        with self.proj.locked(hold=60):
            self.assertEqual(self.proj.list_dir("tasks"), [])

    def test_deadline_ends_with_the_lock(self):
        with self.proj.locked(hold=0):
            pass
        self.assertEqual(self.proj.list_dir("tasks"), [])
        with self.proj.locked():
            self.assertEqual(self.proj.list_dir("tasks"), [])

    def test_default_hold_is_bounded(self):
        self.assertGreater(project_mod.MAX_HOLD_SECONDS, 0)
        self.assertLessEqual(project_mod.MAX_HOLD_SECONDS, 600)


if __name__ == "__main__":
    unittest.main()


class ListAndExclusive(Base):
    """list_dir and create_exclusive, added for the queue lease files (issue #17)."""

    def test_list_dir_returns_sorted_names(self):
        self.proj.ensure_dir("leases")
        self.proj.write_atomic("leases/b.json", b"{}")
        self.proj.write_atomic("leases/a.json", b"{}")
        self.assertEqual(self.proj.list_dir("leases"), ["a.json", "b.json"])

    def test_list_dir_refuses_symlinked_directory(self):
        os.symlink(self.outside, self.shit / "leases")
        self.assertEqual(self.code(self.proj.list_dir, "leases"), 5)

    def test_list_dir_refuses_traversal_and_nested(self):
        self.assertEqual(self.code(self.proj.list_dir, "../outside"), 5)
        self.assertEqual(self.code(self.proj.list_dir, "tasks/x"), 5)

    def test_list_dir_missing_is_precondition(self):
        self.assertEqual(self.code(self.proj.list_dir, "leases"), 9)

    def test_create_exclusive_creates_once(self):
        self.proj.ensure_dir("leases")
        self.assertTrue(self.proj.create_exclusive("leases/a.json", b"one"))
        self.assertFalse(self.proj.create_exclusive("leases/a.json", b"two"))
        self.assertEqual(self.proj.read("leases/a.json"), b"one")
        self.assertEqual(stat.S_IMODE((self.shit / "leases" / "a.json").stat().st_mode), 0o600)
        self.assertEqual((self.shit / "leases" / "a.json").stat().st_nlink, 1)
        self.assertEqual(self.proj.list_dir("leases"), ["a.json"])

    def test_create_exclusive_never_follows_a_planted_symlink(self):
        self.proj.ensure_dir("leases")
        os.symlink(self.secret, self.shit / "leases" / "a.json")
        self.assertEqual(self.code(self.proj.create_exclusive, "leases/a.json", b"new"), 5)
        self.assertEqual(self.secret.read_bytes(), b"outside-data")
        os.unlink(self.shit / "leases" / "a.json")
        os.symlink(self.shit / "tasks", self.shit / "leases" / "a.json")  # inside the store: still not followed
        self.assertFalse(self.proj.create_exclusive("leases/a.json", b"new"))
        self.assertEqual(os.listdir(self.shit / "tasks"), [])

    def test_create_exclusive_limit(self):
        self.proj.ensure_dir("leases")
        self.assertEqual(self.code(self.proj.create_exclusive, "leases/a.json", b"x" * 70000), 7)
