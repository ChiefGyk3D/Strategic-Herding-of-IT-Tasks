"""The overflow CLI sends only request fields and renders JSON on success."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import _bootstrap  # noqa: F401

import shit_lease_broker as broker
from shit import cli
from shit.approvalbroker import MAX_TEXT_BYTES


class OverflowCli(unittest.TestCase):
    def setUp(self):
        self.args = [
            "overflow",
            "--config",
            "/client.toml",
            "--lease-id",
            "a" * 32,
            "--issue",
            "org/demo#1",
            "--provider",
            "demo",
            "--data-class",
            "public",
        ]
        self.read = self.enterContext(patch.object(broker, "read_config"))
        self.call = self.enterContext(patch.object(broker, "call"))

    def invoke(self, raw):
        out, err = io.StringIO(), io.StringIO()
        with (
            patch("sys.stdin", io.TextIOWrapper(io.BytesIO(raw))),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = cli.main(self.args)
        return code, out.getvalue(), err.getvalue()

    def test_stdin_and_escaped_stdout(self):
        self.call.return_value = {"content": "sample\nline"}
        code, out, err = self.invoke("question é\n".encode())
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.count("\n"), 1)
        self.assertEqual(json.loads(out), self.call.return_value)
        self.read.assert_called_once_with(Path("/client.toml"), server=False)
        self.call.assert_called_once_with(
            self.read.return_value,
            "overflow",
            {
                "lease_id": "a" * 32,
                "issue": "org/demo#1",
                "provider": "demo",
                "data_class": "public",
                "prompt": "question é\n",
            },
        )

    def test_single_caller_label_forwarded(self):
        self.call.return_value = {"content": "answer"}
        for label in ("public", "internal", "private", "sensitive"):
            with (
                self.subTest(label=label),
                patch.object(self, "args", self.args[:-1] + [label]),
            ):
                self.call.reset_mock()
                self.assertEqual(self.invoke(b"sample")[0], 0)
                self.call.assert_called_once()
                self.assertEqual(self.call.call_args.args[2]["data_class"], label)

    def test_rejected_stdin(self):
        for raw in (b"", b" \n", b"\xff", b"x" * (MAX_TEXT_BYTES + 1)):
            self.assertEqual(
                self.invoke(raw), (12, "", "shit: lease refused (exit 12)\n")
            )
        self.call.assert_not_called()

    def test_no_override_or_prompt_argv(self):
        for args in (
            ["--prompt", "hidden"],
            ["--base-url", "hidden"],
            ["--repo", "org/other"],
            ["--data-class", "public"],
            ["--data-class", "private"],
        ):
            with patch.object(self, "args", self.args + args):
                self.assertEqual(
                    self.invoke(b"sample"), (2, "", "shit: usage error (exit 2)\n")
                )
        self.read.assert_not_called()
        self.call.assert_not_called()

    def test_error_is_fixed(self):
        self.call.side_effect = PermissionError("hidden")
        self.assertEqual(
            self.invoke(b"sample"), (12, "", "shit: lease refused (exit 12)\n")
        )
