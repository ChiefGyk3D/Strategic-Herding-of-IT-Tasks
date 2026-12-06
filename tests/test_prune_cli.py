import contextlib
import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit import cli, cli_tasks, prune


class PruneCliTests(unittest.TestCase):
    def test_help_explains_confirmation_and_force(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
            prune.main(["--help"])
        for text in (
            "dry run",
            "--yes-prune",
            "--confirm-name",
            "--non-interactive",
            "--force --force",
        ):
            self.assertIn(text, output.getvalue())

    def test_registered_command_is_a_read_only_dry_run(self):
        with tempfile.TemporaryDirectory(prefix=".proof-", dir=".") as tmp:
            root = Path(tmp).resolve()
            (root / ".git").mkdir()
            (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
            (root / ".git" / "objects").mkdir()
            (root / ".git" / "refs").mkdir()
            self.assertEqual(
                cli_tasks.main(["init"], cwd=root, stdout=io.StringIO()), 0
            )
            item = root / ".shit" / "odd\nname"
            item.write_bytes(b"abc")
            output = io.StringIO()
            with (
                patch("os.getcwd", return_value=str(root)),
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(cli.main(["prune"]), 0)
            self.assertIn("Dry run", output.getvalue())
            self.assertIn('"odd\\nname" 3', output.getvalue())
            self.assertEqual(item.read_bytes(), b"abc")

    def test_dry_run_lists_escaped_names_without_deleting(self):
        with tempfile.TemporaryDirectory(prefix=".proof-", dir=".") as tmp:
            root = Path(tmp).resolve()
            (root / ".git").mkdir()
            (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
            (root / ".git" / "objects").mkdir()
            (root / ".git" / "refs").mkdir()
            self.assertEqual(
                cli_tasks.main(["init"], cwd=root, stdout=io.StringIO()), 0
            )
            (root / ".shit" / "odd\nname").write_bytes(b"abc")
            before = (root / ".shit" / "odd\nname").read_bytes()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = prune.main([], cwd=root)
            self.assertEqual(result, 0)
            self.assertIn("odd\\nname", output.getvalue())
            self.assertEqual((root / ".shit" / "odd\nname").read_bytes(), before)

    def test_dry_run_escapes_byte_filename(self):
        with tempfile.TemporaryDirectory(prefix=".proof-235r1", dir=".") as tmp:
            root = Path(tmp).resolve()
            (root / ".git").mkdir()
            (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
            (root / ".git" / "objects").mkdir()
            (root / ".git" / "refs").mkdir()
            self.assertEqual(
                cli_tasks.main(["init"], cwd=root, stdout=io.StringIO()), 0
            )
            fd = os.open(
                os.fsencode(root / ".shit") + b"/odd-\xff",
                os.O_CREAT | os.O_WRONLY,
                0o600,
            )
            os.close(fd)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(prune.main([], cwd=root), 0)
            self.assertIn("odd-\\udcff", output.getvalue())

    def test_destructive_option_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix=".proof-", dir=".") as tmp:
            root = Path(tmp).resolve()
            (root / ".git").mkdir()
            (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
            (root / ".git" / "objects").mkdir()
            (root / ".git" / "refs").mkdir()
            self.assertEqual(
                cli_tasks.main(["init"], cwd=root, stdout=io.StringIO()), 0
            )
            before = (root / ".shit" / "store.sqlite3").read_bytes()
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertNotEqual(prune.main(["--yes-prune"], cwd=root), 0)
            self.assertEqual((root / ".shit" / "store.sqlite3").read_bytes(), before)


class PruneConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix=".proof-", dir=".")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        (self.root / ".git").mkdir()
        (self.root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.root / ".git" / "objects").mkdir()
        (self.root / ".git" / "refs").mkdir()
        self.assertEqual(
            cli_tasks.main(["init"], cwd=self.root, stdout=io.StringIO()), 0
        )

    def snapshot(self):
        base = self.root / ".shit"
        return {
            str(p.relative_to(base)): (p.read_bytes() if p.is_file() else None)
            for p in base.rglob("*")
        }

    def check_refusal(self, args, message, *, tty=False, answer="", open_tasks=False):
        before = self.snapshot()
        err = io.StringIO()
        with (
            patch("sys.stdin.isatty", return_value=tty),
            patch("builtins.input", return_value=answer),
            patch("shit.prune._has_open_tasks", return_value=open_tasks),
            contextlib.redirect_stderr(err),
        ):
            self.assertNotEqual(prune.main(args, cwd=self.root), 0)
        self.assertIn(message, err.getvalue())
        self.assertEqual(self.snapshot(), before)

    def test_missing_first_confirmation(self):
        self.check_refusal(
            ["--non-interactive", "--confirm-name", self.root.name], "--yes-prune"
        )

    def test_non_terminal_refuses(self):
        self.check_refusal(["--yes-prune"], "terminal")

    def test_name_flag_requires_non_interactive(self):
        self.check_refusal(
            ["--yes-prune", "--confirm-name", self.root.name],
            "--non-interactive",
            tty=True,
        )

    def test_non_interactive_requires_matching_name(self):
        for name in (None, "wrong"):
            with self.subTest(name=name):
                args = ["--yes-prune", "--non-interactive"]
                if name is not None:
                    args += ["--confirm-name", name]
                self.check_refusal(args, "name")

    def test_store_name_is_refused(self):
        self.check_refusal(
            ["--yes-prune", "--non-interactive", "--confirm-name", ".shit"],
            "name",
        )

    def test_prompt_shows_project_name(self):
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("builtins.input", return_value="wrong") as prompt,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertNotEqual(prune.main(["--yes-prune"], cwd=self.root), 0)
        self.assertIn(self.root.name, prompt.call_args.args[0])

    def test_typed_name_must_match(self):
        self.check_refusal(["--yes-prune"], "name", tty=True, answer="wrong")

    def test_open_tasks_need_two_force_flags(self):
        for count in (0, 1):
            with self.subTest(count=count):
                self.check_refusal(
                    [
                        "--yes-prune",
                        "--non-interactive",
                        "--confirm-name",
                        self.root.name,
                    ]
                    + ["--force"] * count,
                    "--force --force",
                    open_tasks=True,
                )

    def test_database_open_tasks_are_detected_without_writes(self):
        db = self.root / ".shit" / "store.sqlite3"
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute(
                "INSERT INTO tasks (id, state, owner, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (
                    "task1",
                    "open",
                    "human",
                    "2026-01-01T00:00:00Z",
                    "2026-01-01T00:00:00Z",
                ),
            )
            conn.commit()
        before = self.snapshot()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = prune.main(
                ["--yes-prune", "--non-interactive", "--confirm-name", self.root.name],
                cwd=self.root,
            )
        self.assertNotEqual(result, 0)
        self.assertIn("--force --force", err.getvalue())
        self.assertEqual(self.snapshot(), before)

    def test_cancelled_prompt_preserves_tree(self):
        before = self.snapshot()
        for exc in (EOFError, KeyboardInterrupt):
            with (
                self.subTest(exc=exc),
                patch("sys.stdin.isatty", return_value=True),
                patch("builtins.input", side_effect=exc),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertNotEqual(prune.main(["--yes-prune"], cwd=self.root), 0)
            self.assertEqual(self.snapshot(), before)

    def test_pending_wal_refuses_without_writes(self):
        (self.root / ".shit" / "store.sqlite3-wal").write_bytes(b"pending")
        before = self.snapshot()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(
                prune.main(
                    [
                        "--yes-prune",
                        "--non-interactive",
                        "--confirm-name",
                        self.root.name,
                    ],
                    cwd=self.root,
                ),
                0,
            )
        self.assertEqual(self.snapshot(), before)
