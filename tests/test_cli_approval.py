"""Approval CLI integration tests using an isolated project."""

import datetime as dt
import io
import json
import os
import subprocess
import sys
import time
from unittest.mock import patch

from _bootstrap import ROOT
from _helpers import RepoCase, run_main
from test_config import GOOD

from shit import approval, check, cli, cli_approval, config
from shit.errors import ContractError

NOW = dt.datetime(2026, 1, 2, tzinfo=dt.UTC)


class ApprovalCLI(RepoCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, SHIT_NON_INTERACTIVE="0"))

    def invoke(self, command, phrase="", terminal=True):
        read_fd, write_fd = os.pipe()
        with os.fdopen(write_fd, "w") as writer:
            writer.write(phrase)
        with (
            os.fdopen(read_fd) as source,
            patch.object(
                cli_approval, "repo_root_identity", return_value=(self.repo, None)
            ),
            patch.object(cli_approval, "clock", return_value=NOW),
            patch.object(cli_approval, "terminals", return_value=terminal),
            patch("sys.stdin", source),
        ):
            return run_main(cli_approval.main, [command])

    def test_status_empty(self):
        code, out, _ = self.invoke("status")
        self.assertEqual(code, 0)
        self.assertIn("approval-tier: unset", out)
        self.assertIn(cli_approval.WARNING, out)

    def test_acknowledge(self):
        code, out, _ = self.invoke("acknowledge-no-key", cli_approval.PHRASE + "\n")
        self.assertEqual(code, 0)
        self.assertIn(approval.ACK_TEXT, out)
        self.assertIn("approval-tier: no-key (acknowledged 2026-01-02)", out)

    def assert_denied(self, result, reason, *, prompted=False):
        code, out, err = result
        self.assertEqual(code, 2)
        self.assertEqual(
            json.loads(err),
            {
                "decision": "deny",
                "reason": reason,
                "next_action": "retry-interactively",
            },
        )
        if prompted:
            self.assertEqual(out, f"{approval.ACK_TEXT}\nType {cli_approval.PHRASE}: ")
        else:
            self.assertEqual(out, "")
        for name in ("approval.log", "approval.chain"):
            self.assertFalse((self.store / name).exists())

    def test_wrong_phrase(self):
        for phrase in (
            "secret-value\n",
            "",
            cli_approval.PHRASE,
            cli_approval.PHRASE + "x\n",
        ):
            with self.subTest(phrase=phrase):
                self.assert_denied(
                    self.invoke("acknowledge-no-key", phrase), "refused", prompted=True
                )

    def test_nonterminal(self):
        with (
            patch.object(cli_approval, "_read_phrase") as reader,
            patch.object(
                cli_approval, "repo_root_identity", side_effect=AssertionError
            ),
        ):
            self.assert_denied(self.invoke_without_project(), "no-terminal")
            reader.assert_not_called()

    def invoke_without_project(self):
        with patch("sys.stdin", io.StringIO(cli_approval.PHRASE + "\n")):
            return run_main(cli_approval.main, ["acknowledge-no-key"])

    def test_environment_disables_prompt_before_repo_access(self):
        with (
            patch.dict(os.environ, SHIT_NON_INTERACTIVE="1"),
            patch.object(cli_approval, "terminals", return_value=True),
            patch.object(cli_approval, "_read_phrase") as reader,
            patch.object(
                cli_approval, "repo_root_identity", side_effect=AssertionError
            ),
        ):
            self.assert_denied(self.invoke_without_project(), "non-interactive")
            reader.assert_not_called()

    def test_non_interactive(self):
        (self.repo / "config.toml").write_text(
            GOOD + "\n[approval]\nnon_interactive = true\n"
        )
        with patch.object(cli_approval, "_read_phrase") as reader:
            self.assert_denied(
                self.invoke("acknowledge-no-key", cli_approval.PHRASE + "\n"),
                "non-interactive",
            )
            reader.assert_not_called()
        self.assertEqual(self.invoke("status", terminal=False)[0], 0)

    def test_missing_handler(self):
        with patch.object(cli_approval, "_read_phrase", None):
            self.assert_denied(self.invoke("acknowledge-no-key"), "no-handler")

    def test_missing_termios_denies_interactive_approval(self):
        # Start fresh so neither CLI module is already in the import cache.
        code = """
import sys
sys.modules["termios"] = None
import shit.cli
import shit.cli_approval
shit.cli_approval.terminals = lambda: True
sys.exit(shit.cli.main(["approval", "acknowledge-no-key"]))
"""
        result = subprocess.run(
            [sys.executable, "-c", code],
            check=False,
            cwd=self.repo,
            env={**os.environ, "PYTHONPATH": str(ROOT)},
            input=cli_approval.PHRASE + "\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assert_denied(
            (result.returncode, result.stdout, result.stderr), "no-handler"
        )

    def test_terminal_timeout_then_success(self):
        (self.repo / "config.toml").write_text(
            GOOD + "\n[approval]\nprompt_timeout_seconds = 1\n"
        )
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        with (
            os.fdopen(slave) as source,
            patch("sys.stdin", source),
            patch.object(
                cli_approval, "repo_root_identity", return_value=(self.repo, None)
            ),
            patch.object(cli_approval, "terminals", return_value=True),
        ):
            self.assertTrue(source.isatty())
            os.write(master, b"I HAVE")
            start = time.monotonic()
            self.assert_denied(
                run_main(cli_approval.main, ["acknowledge-no-key"]),
                "timeout",
                prompted=True,
            )
            self.assertLess(time.monotonic() - start, 5)
            self.assertTrue(os.get_blocking(slave))
            os.write(master, cli_approval.PHRASE.encode() + b"\n")
            code, out, _ = run_main(cli_approval.main, ["acknowledge-no-key"])
            self.assertEqual(code, 0)
            self.assertIn("approval-tier: no-key", out)
            self.assertTrue(os.get_blocking(slave))

    def test_revoke(self):
        self.invoke("acknowledge-no-key", cli_approval.PHRASE + "\n")
        code, out, _ = self.invoke("revoke-no-key")
        self.assertEqual(code, 0)
        self.assertIn("approval-tier: unset", out)
        self.assertIn("revoked", self.invoke("status")[1])

    def test_revoke_empty(self):
        code, _, err = self.invoke("revoke-no-key")
        self.assertNotEqual(code, 0)
        self.assertIn("no active acknowledgement", err)

    def test_enable_key(self):
        code, out, _ = self.invoke("enable-key")
        self.assertNotEqual(code, 0)
        self.assertIn("hardware-key support is not available yet", out)
        self.assertFalse((self.store / "approval.log").exists())

    def test_check_clean(self):
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, 0)
        self.assertIn("approval-tier: unset", lines)

    def test_check_tampered(self):
        self.invoke("acknowledge-no-key", cli_approval.PHRASE + "\n")
        (self.store / "approval.chain").write_text("bad\n")
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, 8)
        self.assertTrue(any("approval: unverified" in line for line in lines))

    def test_config_bounds(self):
        for value in ("0", "366", '"x"'):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(GOOD + f"\n[approval]\nno_key_ack_days = {value}\n")
        for value in (1, 365):
            self.assertEqual(
                config.parse(GOOD + f"\n[approval]\nno_key_ack_days = {value}\n")[
                    "approval"
                ]["no_key_ack_days"],
                value,
            )

    def test_help(self):
        self.assertIn("approval", cli.help_text())
