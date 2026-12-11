import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap
import test_hostile
from test_hostile import os_surface_findings

from shit import prune


class PlanTests(unittest.TestCase):
    def test_changelog_starts_with_title(self):
        changelog = Path(_bootstrap.ROOT, "CHANGELOG.md").read_text()
        self.assertEqual(changelog.splitlines()[0], "# Changelog")

    def test_prune_os_surface_is_allowlisted(self):
        source = Path(prune.__file__).read_text()
        allowed = test_hostile.OS_ALLOWED_ATTRS | {"getpid", "ftruncate"}
        with mock.patch.object(test_hostile, "OS_ALLOWED_ATTRS", allowed):
            self.assertEqual(os_surface_findings(source), set())

    def test_plan_lists_files_and_directories_without_modifying_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dir").mkdir()
            (root / "dir" / "file").write_bytes(b"abc")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                entries = prune.plan(fd)
            finally:
                os.close(fd)
            self.assertEqual(
                [(e.path, e.size) for e in entries], [("dir", 0), ("dir/file", 3)]
            )
            self.assertEqual((root / "dir" / "file").read_bytes(), b"abc")

    def test_global_inventory_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a").mkdir()
            (root / "a" / "b").mkdir()
            (root / "a" / "b" / "file").write_bytes(b"1234")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                for limit, value, message in (
                    ("MAX_DEPTH", 2, "depth limit"),
                    ("MAX_ENTRIES", 2, "entry limit"),
                    ("MAX_SOURCE_BYTES", 3, "source byte limit"),
                ):
                    with (
                        self.subTest(limit=limit),
                        mock.patch.object(prune, limit, value),
                        self.assertRaisesRegex(ValueError, message),
                    ):
                        prune.plan(fd)
                self.assertEqual((root / "a" / "b" / "file").read_bytes(), b"1234")
            finally:
                os.close(fd)

    def test_deep_tree_refuses_at_default_depth(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for _ in range(prune.MAX_DEPTH + 1):
                path = path / "d"
                path.mkdir()
            fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaisesRegex(ValueError, "depth limit"):
                    prune.plan(fd)
                self.assertTrue(path.is_dir())
            finally:
                os.close(fd)

    def test_plan_refuses_other_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "file").write_bytes(b"untouched")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            real_stat = os.stat

            def different_device(*args, **kwargs):
                result = real_stat(*args, **kwargs)
                values = list(result)
                values[2] = result.st_dev + 1
                return os.stat_result(values)

            try:
                with (
                    mock.patch("shit.prune.os.stat", side_effect=different_device),
                    self.assertRaises(prune.UnsafeEntry),
                ):
                    prune.plan(fd)
                self.assertEqual((root / "file").read_bytes(), b"untouched")
            finally:
                os.close(fd)

    def test_plan_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "link").symlink_to("/tmp")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(prune.UnsafeEntry):
                    prune.plan(fd)
                self.assertTrue((root / "link").is_symlink())
            finally:
                os.close(fd)
