"""The attach command records explicit, repeatable choices."""

import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from _bootstrap import make_git_dir

from shit import cli_tasks


class Attach(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")

    def run_task(self, *args):
        return cli_tasks.main(
            list(args), cwd=str(self.repo), stdout=io.StringIO(), stderr=io.StringIO()
        )

    def run_attach(self, *args, answer="", tty=False):
        from shit import cli_attach

        inp, out, err = io.StringIO(answer), io.StringIO(), io.StringIO()
        with (
            patch.object(inp, "isatty", return_value=tty),
            patch.object(out, "isatty", return_value=tty),
        ):
            code = cli_attach.main(
                list(args), cwd=str(self.repo), stdin=inp, stdout=out, stderr=err
            )
        return code, out.getvalue(), err.getvalue()

    def test_choices_and_repeat(self):
        self.assertEqual(self.run_task("init"), 0)
        self.assertEqual(
            self.run_task(
                "task",
                "create",
                "t1",
                "--title",
                "Test",
                "--summary",
                "S",
                "--owner",
                "human",
                "--actor",
                "human",
            ),
            0,
        )
        self.assertEqual(self.run_attach("--to", "new")[0], 0)
        self.assertEqual(self.run_attach("--to", "existing:t1")[0], 0)
        record = (self.repo / ".shit" / "attachments.jsonl").read_bytes()
        self.assertEqual(self.run_attach("--to", "existing:t1")[0], 0)
        self.assertEqual(
            (self.repo / ".shit" / "attachments.jsonl").read_bytes(), record
        )

    def test_bad_option_is_fixed_usage_error(self):
        code, out, err = self.run_attach("--bad-option")
        self.assertEqual((code, out, err), (2, "", "shit: usage error\n"))

    def test_corrupt_records_are_refused(self):
        self.assertEqual(self.run_task("init"), 0)
        path = self.repo / ".shit" / "attachments.jsonl"
        cases = {
            "deep": b"[" * 100000 + b"]" * 100000,
            "duplicate_kind": b'{"kind":"wrong","kind":"attach","task_id":null,"time":"2026-01-01T00:00:00Z"}',
            "duplicate_task": b'{"kind":"attach","task_id":"other","task_id":null,"time":"2026-01-01T00:00:00Z"}',
            "extra": b'{"kind":"attach","task_id":null,"time":"2026-01-01T00:00:00Z","extra":1}',
            "type": b'{"kind":"attach","task_id":false,"time":"2026-01-01T00:00:00Z"}',
            "kind": b'{"kind":"forged","task_id":null,"time":"2026-01-01T00:00:00Z"}',
            "task_id": b'{"kind":"attach","task_id":"BAD!","time":"2026-01-01T00:00:00Z"}',
            "time": b'{"kind":"attach","task_id":null,"time":"2026-99-01T00:00:00Z"}',
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                path.write_bytes(body + b"\n")
                path.chmod(0o600)
                self.assertEqual(
                    self.run_attach("--to", "new"), (3, "", "shit: record rejected\n")
                )
                self.assertEqual(path.read_bytes(), body + b"\n")

    def test_valid_duplicate_does_not_hide_later_corruption(self):
        self.assertEqual(self.run_task("init"), 0)
        path = self.repo / ".shit" / "attachments.jsonl"
        body = (
            b'{"kind":"attach","task_id":null,"time":"2026-01-01T00:00:00Z"}\n'
            b'{"kind":"forged","task_id":null,"time":"2026-01-01T00:00:00Z"}\n'
        )
        path.write_bytes(body)
        self.assertEqual(
            self.run_attach("--to", "new"), (3, "", "shit: record rejected\n")
        )
        self.assertEqual(path.read_bytes(), body)

    def test_refuse_without_terminal(self):
        self.assertEqual(self.run_task("init"), 0)
        self.assertNotEqual(self.run_attach()[0], 0)
        self.assertFalse((self.repo / ".shit" / "attachments.jsonl").exists())

    def test_prompt_and_cancel(self):
        self.assertEqual(self.run_task("init"), 0)
        self.assertEqual(
            self.run_task(
                "task",
                "create",
                "t1",
                "--title",
                "Test",
                "--summary",
                "S",
                "--owner",
                "human",
                "--actor",
                "human",
            ),
            0,
        )
        code, out, _ = self.run_attach(answer="1\n", tty=True)
        self.assertEqual(code, 0)
        self.assertIn("attached: existing:t1", out)
        path = self.repo / ".shit" / "attachments.jsonl"
        before = path.read_bytes()
        self.assertEqual(self.run_attach(answer="q\nn\n", tty=True)[0], 0)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.run_attach(answer="n\n", tty=True)[0], 0)

    def test_missing_and_invalid(self):
        self.assertNotEqual(self.run_attach("--to", "new")[0], 0)
        self.assertEqual(self.run_task("init"), 0)
        self.assertNotEqual(self.run_attach("--to", "existing:missing")[0], 0)
        self.assertNotEqual(self.run_attach("--to", "wrong")[0], 0)
        self.assertFalse((self.repo / ".shit" / "attachments.jsonl").exists())
