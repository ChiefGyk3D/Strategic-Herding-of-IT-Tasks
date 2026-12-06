"""Approval CLI integration tests using an isolated project."""
import datetime as dt
import io
from unittest.mock import patch

import _bootstrap  # noqa: F401
from _helpers import RepoCase, run_main
from test_config import GOOD

from shit import approval, check, cli, cli_approval, config
from shit.errors import ContractError

NOW = dt.datetime(2026, 1, 2, tzinfo=dt.UTC)


class ApprovalCLI(RepoCase):
    def invoke(self, command, phrase="", terminal=True):
        with patch.object(cli_approval, "repo_root_identity", return_value=(self.repo, None)), \
             patch.object(cli_approval, "clock", return_value=NOW), \
             patch.object(cli_approval, "terminals", return_value=terminal), \
             patch("sys.stdin", io.StringIO(phrase)):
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

    def test_wrong_phrase(self):
        self.assertNotEqual(self.invoke("acknowledge-no-key", "wrong\n")[0], 0)
        self.assertFalse((self.store / "approval.log").exists())

    def test_nonterminal(self):
        code, _, err = self.invoke("acknowledge-no-key", cli_approval.PHRASE, False)
        self.assertEqual(code, 2)
        self.assertIn("terminals", err)
        self.assertFalse((self.store / "approval.log").exists())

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
        for value in ('0', '366', '"x"'):
            with self.subTest(value=value), self.assertRaises(ContractError):
                config.parse(GOOD + f"\n[approval]\nno_key_ack_days = {value}\n")
        for value in (1, 365):
            self.assertEqual(config.parse(GOOD + f"\n[approval]\nno_key_ack_days = {value}\n")
                             ["approval"]["no_key_ack_days"], value)

    def test_help(self):
        self.assertIn("approval", cli.help_text())
