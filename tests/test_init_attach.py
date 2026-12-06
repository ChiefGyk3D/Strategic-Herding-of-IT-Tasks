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

    def test_prompt_new_and_cancel(self):
        for answer, expected in (("n\n", 0), ("q\n", 8), ("", 8), ("x\nx\nx\n", 8)):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                make_git_dir(root / ".git")
                out, err = io.StringIO(), io.StringIO()
                with (
                    patch("sys.stdin", io.StringIO(answer)),
                    patch.object(cli_tasks, "_terminal", return_value=True),
                ):
                    code = cli_tasks.main(
                        ["init"], cwd=str(root), stdout=out, stderr=err
                    )
                self.assertEqual(code, expected, err.getvalue())
                self.assertEqual((root / ".shit").exists(), expected == 0)
                self.assertIn("only new", out.getvalue())

    def test_existing_flag_prompt_cancel_and_idempotence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")

            def run(args, answer=None):
                out, err = io.StringIO(), io.StringIO()
                with (
                    patch("sys.stdin", io.StringIO(answer or "")),
                    patch.object(
                        cli_tasks, "_terminal", return_value=answer is not None
                    ),
                ):
                    code = cli_tasks.main(args, cwd=str(root), stdout=out, stderr=err)
                return code, out.getvalue(), err.getvalue()

            self.assertEqual(run(["init", "--attach", "new"])[0], 0)
            self.assertEqual(
                run(
                    [
                        "task",
                        "create",
                        "one",
                        "--title",
                        "First",
                        "--summary",
                        "Summary",
                        "--owner",
                        "human",
                        "--actor",
                        "human",
                    ]
                )[0],
                0,
            )
            db = root / ".shit" / "store.sqlite3"
            before = db.read_bytes()
            self.assertEqual(run(["init"], "q\n")[0], 8)
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(run(["init", "--attach", "existing:missing"])[0], 8)
            self.assertEqual(db.read_bytes(), before)
            code, out, err = run(["init"], "1\n")
            self.assertEqual(code, 0, err)
            self.assertIn('"existing:one"', out)
            self.assertEqual(run(["init", "--attach", "existing:one"])[0], 0)
            record = root / ".shit" / "attachments" / "one.json"
            import json

            self.assertEqual(json.loads(record.read_text())["task_id"], "one")

    def test_prompt_escapes_titles_and_bounded_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            out, err = io.StringIO(), io.StringIO()
            with (
                patch("sys.stdin", io.StringIO("x" * 65)),
                patch.object(cli_tasks, "_terminal", return_value=True),
                patch.object(
                    cli_tasks, "_choices", return_value=[("one", "bad\x1b[2J\ntext")]
                ),
            ):
                code = cli_tasks.main(["init"], cwd=str(root), stdout=out, stderr=err)
            self.assertEqual(code, 8)
            self.assertNotIn("\x1b", out.getvalue())
            self.assertIn("\\u001b", out.getvalue())
            self.assertFalse((root / ".shit").exists())

    def test_interrupt_cancels_without_creating_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            stream = io.StringIO()
            with (
                patch("sys.stdin", stream),
                patch.object(stream, "readline", side_effect=KeyboardInterrupt),
                patch.object(cli_tasks, "_terminal", return_value=True),
            ):
                code = cli_tasks.main(
                    ["init"], cwd=str(root), stdout=io.StringIO(), stderr=io.StringIO()
                )
            self.assertEqual(code, 8)
            self.assertFalse((root / ".shit").exists())
