"""Cleanup evidence is required before closing tasks with a cleanup duty."""
import hashlib
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401
import test_cli_tasks
from _bootstrap import make_git_dir
from _helpers import BRIEF, REPORT

from shit import store, store_tasks
from shit.errors import PRECONDITION, REJECTED, ShitError
from shit.project import Project


class Files:
    def __init__(self, report, duty='remove scratch'):
        self.files = {'briefs/t1.md': BRIEF.replace('remove scratch', duty).encode()}
        if report is not None:
            self.files['reports/t1.md'] = report.encode()

    def exists(self, path):
        return path in self.files

    def read(self, path, limit):
        return self.files[path][:limit]


class CloseCleanup(unittest.TestCase):
    def rejected(self, report):
        files = Files(report)
        before = files.files.copy()
        with self.assertRaises(ShitError) as caught:
            store_tasks._check_cleanup(files, 't1')
        self.assertEqual(caught.exception.code, PRECONDITION)
        self.assertIn('cleanup section', caught.exception.message)
        self.assertEqual(files.files, before)

    def test_missing_section(self):
        self.rejected('Report\n')

    def test_empty_section(self):
        self.rejected('# Cleanup\n\n# Next\ntext\n')

    def test_nothing_cleaned(self):
        self.rejected('# Cleanup\nNothing was cleaned.\n')

    def test_valid_cleanup(self):
        store_tasks._check_cleanup(Files('# Cleanup\nRemoved scratch.\n'), 't1')

    def test_hostile_report_is_bounded(self):
        reports = ["# Cleanup\n" + ("   \n# noise\n" * 100000),
                   "# Cleanup\n" + " " * (1024 * 1024)]
        for report in reports:
            operations = 0

            def count_lines(frame, event, arg):
                nonlocal operations
                if event == "line" and frame.f_code.co_filename == store_tasks.__file__:
                    operations += 1
                    if operations > 12 * 65536 + 100:
                        raise AssertionError("cleanup scan exceeded operation bound")
                return count_lines

            with self.subTest(size=len(report)), patch.object(store_tasks.re, "search", side_effect=AssertionError("unbounded regex search")):
                try:
                    sys.settrace(count_lines)
                    self.rejected(report)
                finally:
                    sys.settrace(None)
                self.assertLessEqual(operations, 12 * 65536 + 100)

    def test_heading_boundaries(self):
        store_tasks._check_cleanup(Files("### CLEANUP  ##  \n#hash is evidence\n"), "t1")
        self.rejected("# Cleanup\n   \n## Next\nremoved\n")
        self.rejected("####### Cleanup\nremoved\n")

    def test_no_duty(self):
        store_tasks._check_cleanup(Files(None, 'none'), 't1')

    def test_absent_briefs_directory_and_missing_task_brief(self):
        with tempfile.TemporaryDirectory() as tmp:
            fd = os.open(tmp, os.O_RDONLY)
            try:
                project = Project(tmp, fd)
                store_tasks._check_cleanup(project, "t1")
                (Path(tmp) / "briefs").mkdir()
                (Path(tmp) / "briefs" / "other.md").write_text(BRIEF)
                store_tasks._check_cleanup(project, "t1")
            finally:
                os.close(fd)

    def test_missing_reports_directory_with_duty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'briefs').mkdir()
            (root / 'briefs' / 't1.md').write_text(BRIEF)
            fd = os.open(tmp, os.O_RDONLY)
            try:
                with self.assertRaises(ShitError) as caught:
                    store_tasks._check_cleanup(Project(tmp, fd), 't1')
                self.assertEqual(caught.exception.code, PRECONDITION)
                self.assertIn('cleanup section', caught.exception.message)
            finally:
                os.close(fd)

    def check_invalid_brief(self, directory):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "briefs").mkdir()
            path = root / "briefs" / "t1.md"
            if directory:
                path.mkdir()
            else:
                path.write_text("malformed")
            fd = os.open(tmp, os.O_RDONLY)
            try:
                with self.assertRaises(ShitError) as caught:
                    store_tasks._check_cleanup(Project(tmp, fd), "t1")
                self.assertEqual(caught.exception.code, REJECTED)
                self.assertIn("brief", caught.exception.message)
            finally:
                os.close(fd)

    def test_unreadable_brief_directory(self):
        self.check_invalid_brief(True)

    def test_malformed_brief(self):
        self.check_invalid_brief(False)

    def test_close_refusal_does_not_transition(self):
        # Use the same CLI helpers as the whole-flow test and a real SQLite store.
        with tempfile.TemporaryDirectory() as tmp:
            self.repo = Path(tmp).resolve() / "repo"
            self.repo.mkdir()
            make_git_dir(self.repo / ".git")
            self.new_task()
            root = self.repo / ".shit"
            (root / "briefs").mkdir(exist_ok=True)
            (root / "reports").mkdir(exist_ok=True)
            (root / "briefs" / "t1.md").write_text(BRIEF)
            self.ok("task", "move", "t1", "running", "--actor", "wrapper", "--reason", "start")
            (self.repo / "n.txt").write_text("x")
            self.ok("evidence", "add", "t1", "ev1", "--path", "n.txt",
                    "--description", "d", "--actor", "wrapper")
            self.ok("report", "add", "t1", "r1", "--outcome", "success",
                    "--summary", "s", "--evidence", "ev1", "--actor", "wrapper")
            (root / "reports" / "t1.md").write_text(REPORT)
            self.ok("task", "move", "t1", "review", "--actor", "wrapper", "--reason", "done")
            self.ok("review", "add", "t1", "v1", "--report", "r1", "--verdict", "pass",
                    "--summary", "s", "--actor", "human")
            self.ok("decision", "add", "t1", "d1", "--status", "accepted", "--question", "q",
                    "--choice", "c", "--rationale", "r", "--actor", "human")
            self.ok("task", "move", "t1", "approved", "--actor", "human", "--reason", "ok")

            def snapshot():
                result = {}
                for path in sorted(root.rglob("*")):
                    if path.is_file() and path.name not in {'store.sqlite3-shm', 'store.sqlite3-wal'}:
                        data = path.read_bytes()
                        result[str(path.relative_to(root))] = (len(data), hashlib.sha256(data).hexdigest())
                return result

            def audit_tail():
                with closing(sqlite3.connect(f"file:{root / 'store.sqlite3'}?mode=ro", uri=True)) as conn:
                    return store.audit_tips(conn)

            for report in (REPORT.encode(), b'# Cleanup\n\xff', b'# Cleanup\nremoved\x00', b'x' * 60000):
                with self.subTest(report=report[:20]):
                    (root / "reports" / "t1.md").write_bytes(report)
                    tail, before = audit_tail(), snapshot()
                    self.assertIn("store.sqlite3", before)
                    self.assertTrue(any("audit" in name for name in before))
                    code, out, err = self.run_cli("close", "t1", "--actor", "human", "--reason", "done")
                    self.assertEqual((code, out), (PRECONDITION, ""))
                    self.assertIn("cleanup section", err)
                    self.assertEqual(snapshot(), before)
                    self.assertEqual(audit_tail(), tail)

            (root / "reports" / "t1.md").write_text(REPORT + "\n# Cleanup\nRemoved scratch.\n")
            self.assertEqual(self.ok("close", "t1", "--actor", "human", "--reason", "done")["state"], "closed")

    run_cli = test_cli_tasks.Cli.run_cli
    ok = test_cli_tasks.Cli.ok
    new_task = test_cli_tasks.Cli.new_task
