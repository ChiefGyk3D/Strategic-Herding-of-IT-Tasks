"""Attachment choices depend on whether a store already exists."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from _bootstrap import make_git_dir

from shit import cli_tasks


class InitAttach(unittest.TestCase):
    def test_fresh_non_terminal_initializes_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            out, err = io.StringIO(), io.StringIO()
            with patch("sys.stdin", io.StringIO("")):
                code = cli_tasks.main(["init"], cwd=str(root), stdout=out, stderr=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertEqual(json.loads(out.getvalue()), {"initialized": True})
            self.assertEqual(err.getvalue(), "")
            self.assertTrue((root / ".shit" / "store.sqlite3").exists())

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
            self.assertEqual(json.loads(out.getvalue()), {"initialized": True})
            self.assertEqual(err.getvalue(), "")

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
                self.assertEqual(
                    cli_tasks.main(
                        ["init", "--attach", "new"],
                        cwd=str(root),
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                    0,
                )
                with (
                    patch("sys.stdin", io.StringIO(answer)),
                    patch.object(cli_tasks, "_terminal", return_value=True),
                ):
                    code = cli_tasks.main(
                        ["init"], cwd=str(root), stdout=out, stderr=err
                    )
                self.assertEqual(code, expected, err.getvalue())
                self.assertIn("Attach to work:", out.getvalue())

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

            def snapshot():
                return {
                    str(path.relative_to(root / ".shit")): path.read_bytes()
                    for path in (root / ".shit").rglob("*")
                    if path.is_file()
                }

            before_store = snapshot()
            code, out, err = run(["init"])
            self.assertEqual(code, 8)
            self.assertIn("attachment choice required", err)
            self.assertEqual(out, "")
            self.assertEqual(snapshot(), before_store)
            self.assertEqual(run(["init"], "q\n")[0], 8)
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(snapshot(), before_store)
            self.assertEqual(run(["init", "--attach", "existing:missing"])[0], 8)
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(snapshot(), before_store)
            code, out, err = run(["init"], "1\n")
            self.assertEqual(code, 0, err)
            self.assertIn('"existing:one"', out)
            self.assertEqual(run(["init", "--attach", "existing:one"])[0], 0)
            record = root / ".shit" / "attachments" / "one.json"
            saved = record.read_bytes()
            self.assertEqual(json.loads(saved)["task_id"], "one")
            self.assertEqual(json.loads(saved)["kind"], "attach")
            self.assertEqual(run(["init", "--attach", "existing:one"])[0], 0)
            self.assertEqual(record.read_bytes(), saved)
            self.assertEqual(len(list(record.parent.iterdir())), 1)

    def test_prompt_escapes_titles_and_bounded_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(
                cli_tasks.main(
                    ["init", "--attach", "new"],
                    cwd=str(root),
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                0,
            )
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
            self.assertTrue((root / ".shit" / "store.sqlite3").exists())

    def test_flag_never_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            with patch.object(
                cli_tasks, "_choose", side_effect=AssertionError("prompted")
            ):
                self.assertEqual(
                    cli_tasks.main(
                        ["init", "--attach", "new"],
                        cwd=str(root),
                        stdout=io.StringIO(),
                        stderr=io.StringIO(),
                    ),
                    0,
                )

    def test_three_invalid_answers_do_not_read_fourth(self):
        stream = io.StringIO("x\nx\nx\nn\n")
        with patch("sys.stdin", stream), self.assertRaises(cli_tasks.ShitError):
            cli_tasks._choose(None, io.StringIO())
        self.assertEqual(stream.readline(), "n\n")

    def test_recent_choices_are_limited_and_ordered(self):
        import sqlite3

        from shit import store

        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE tasks (id TEXT, created_at TEXT)")
        conn.executemany(
            "INSERT INTO tasks VALUES (?, ?)",
            [(f"task-{i:02}", f"{i:02}") for i in range(21)],
        )
        self.assertEqual(
            store.recent_task_ids(conn), [f"task-{i:02}" for i in range(20, 0, -1)]
        )

    def test_interrupt_cancels_without_creating_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            self.assertEqual(
                cli_tasks.main(
                    ["init", "--attach", "new"],
                    cwd=str(root),
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                0,
            )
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
            self.assertTrue((root / ".shit" / "store.sqlite3").exists())

    def test_existing_flag_skips_prompt_and_missing_store_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")

            def run(args):
                return cli_tasks.main(
                    args, cwd=str(root), stdout=io.StringIO(), stderr=io.StringIO()
                )

            with patch.object(
                cli_tasks, "_choose", side_effect=AssertionError("prompted")
            ):
                self.assertEqual(run(["init", "--attach", "existing:one"]), 8)
                self.assertFalse((root / ".shit").exists())
                self.assertEqual(run(["init", "--attach", "new"]), 0)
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
                    ),
                    0,
                )
                self.assertEqual(run(["init", "--attach", "existing:one"]), 0)

    def test_existing_store_eof_and_interrupt_preserve_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_git_dir(root / ".git")
            self.assertEqual(
                cli_tasks.main(
                    ["init", "--attach", "new"],
                    cwd=str(root),
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                ),
                0,
            )

            def snapshot():
                return {
                    str(p.relative_to(root / ".shit")): p.read_bytes()
                    for p in (root / ".shit").rglob("*")
                    if p.is_file()
                }

            before = snapshot()
            for interrupt in (False, True):
                stream = io.StringIO("")
                with (
                    self.subTest(interrupt=interrupt),
                    patch("sys.stdin", stream),
                    patch.object(cli_tasks, "_terminal", return_value=True),
                ):
                    if interrupt:
                        with patch.object(
                            stream, "readline", side_effect=KeyboardInterrupt
                        ):
                            code = cli_tasks.main(
                                ["init"],
                                cwd=str(root),
                                stdout=io.StringIO(),
                                stderr=io.StringIO(),
                            )
                    else:
                        code = cli_tasks.main(
                            ["init"],
                            cwd=str(root),
                            stdout=io.StringIO(),
                            stderr=io.StringIO(),
                        )
                self.assertEqual(code, 8)
                self.assertEqual(snapshot(), before)
