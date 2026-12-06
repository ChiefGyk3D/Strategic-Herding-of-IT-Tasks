import os
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401

from shit import prune


class PlanTests(unittest.TestCase):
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
