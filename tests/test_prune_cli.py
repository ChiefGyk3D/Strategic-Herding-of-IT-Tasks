import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit import cli, cli_tasks, prune


class PruneCliTests(unittest.TestCase):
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
