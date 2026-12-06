"""Non-interactive init must require an explicit attachment choice."""

import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from _bootstrap import make_git_dir

from shit import cli_tasks


class InitAttach(unittest.TestCase):
    def test_non_terminal_refuses_before_creating_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.stdin", io.StringIO("")):
                code = cli_tasks.main(["init"], cwd=str(root), stdout=out, stderr=err)
            self.assertEqual(code, 8)
            self.assertIn("--attach", err.getvalue())
            self.assertFalse((root / ".shit").exists())

    def test_flag_new_initializes_without_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.stdin", io.StringIO("")):
                code = cli_tasks.main(
                    ["init", "--attach", "new"], cwd=str(root), stdout=out, stderr=err
                )
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn('"attach": "new"', out.getvalue())

    def test_invalid_flag_refuses_before_creating_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            out, err = io.StringIO(), io.StringIO()
            code = cli_tasks.main(
                ["init", "--attach", "bad"], cwd=str(root), stdout=out, stderr=err
            )
            self.assertEqual(code, 8)
            self.assertIn("existing:ID", err.getvalue())
            self.assertFalse((root / ".shit").exists())
