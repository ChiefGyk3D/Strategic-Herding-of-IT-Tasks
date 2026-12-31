# SPDX-License-Identifier: Apache-2.0
"""Tests for the portable denial circuit breaker (SHIT #320, #432)."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from shit import denialbreaker as db


class DenialBreakerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.folder = self.root / "denial-breaker"
        self.folder.mkdir(mode=0o700)

    def test_parse_config_defaults_and_bounds(self) -> None:
        cfg = db.parse_config({})
        self.assertEqual(cfg.mode, "report")
        self.assertEqual(cfg.streak, 3)
        self.assertEqual(cfg.window, 50)
        self.assertEqual(cfg.window_denials, 10)
        self.assertIsNone(db.explicit_mode({}))

        enforce = db.parse_config(
            {
                "SHIT_DENIAL_BREAKER": " ENFORCE ",
                "SHIT_DENIAL_BREAKER_STREAK": "1",
                "SHIT_DENIAL_BREAKER_WINDOW": "999",
                "SHIT_DENIAL_BREAKER_WINDOW_DENIALS": "500",
            }
        )
        self.assertEqual(enforce.mode, "enforce")
        self.assertEqual(enforce.streak, 2)
        self.assertEqual(enforce.window, 200)
        self.assertEqual(enforce.window_denials, 200)
        self.assertEqual(
            db.explicit_mode({"SHIT_DENIAL_BREAKER": "enforce"}), "enforce"
        )
        self.assertEqual(db.explicit_mode({"SHIT_DENIAL_BREAKER": "report"}), "report")
        self.assertIsNone(db.explicit_mode({"SHIT_DENIAL_BREAKER": "strict"}))

    def test_state_folder_resolution_is_portable(self) -> None:
        self.assertEqual(
            db.state_folder({"SHIT_STATE_DIR": str(self.root / "st")}),
            self.root / "st" / "denial-breaker",
        )
        self.assertEqual(
            db.state_folder({"XDG_STATE_HOME": str(self.root / "xdg")}),
            self.root / "xdg" / "shit" / "denial-breaker",
        )
        self.assertEqual(
            db.state_folder({"HOME": str(self.root / "home")}),
            self.root / "home" / ".local" / "state" / "shit" / "denial-breaker",
        )
        self.assertIsNone(db.state_folder({}))
        self.assertIsNone(db.state_folder({"SHIT_STATE_DIR": "relative/path"}))
        self.assertIsNone(db.state_folder({"SHIT_STATE_DIR": "/tmp/../escape"}))

    def test_streak_and_window_trip_in_report_and_enforce(self) -> None:
        report_cfg = db.Config(mode="report", streak=3, window=10, window_denials=4)
        enforce_cfg = db.Config(mode="enforce", streak=3, window=10, window_denials=4)
        sid = "session-streak-1"
        for i in range(2):
            self.assertEqual(
                db.record(self.folder, sid, "deny", report_cfg, 100.0 + i), ""
            )
            self.assertFalse(db.check(self.folder, sid, enforce_cfg, 100.0 + i).tripped)
        self.assertEqual(db.record(self.folder, sid, "deny", report_cfg, 103.0), "")
        rep_verdict = db.check(self.folder, sid, report_cfg, 104.0)
        self.assertTrue(rep_verdict.tripped)
        self.assertFalse(rep_verdict.refuse)
        enf_verdict = db.check(self.folder, sid, enforce_cfg, 104.0)
        self.assertTrue(enf_verdict.tripped)
        self.assertTrue(enf_verdict.refuse)
        self.assertEqual(enf_verdict.message, db.TRIP_MESSAGE)

        # Window trip without hitting consecutive streak.
        sid_w = "session-window-1"
        for idx, decision in enumerate(
            ("deny", "deny", "allow", "deny", "allow", "deny")
        ):
            self.assertEqual(
                db.record(self.folder, sid_w, decision, enforce_cfg, 200.0 + idx), ""
            )
        self.assertTrue(db.check(self.folder, sid_w, enforce_cfg, 210.0).refuse)

        # Own refusal and error decisions are ignored; unknown decision rejected.
        self.assertEqual(
            db.record(self.folder, sid_w, "deny", enforce_cfg, 211.0, own=True), ""
        )
        self.assertEqual(db.record(self.folder, sid_w, "error", enforce_cfg, 212.0), "")
        self.assertEqual(
            db.record(self.folder, sid_w, "bogus", enforce_cfg, 213.0),
            "decision-unknown",
        )

    def test_corrupt_symlink_fifo_and_oversize_state_fail_closed(self) -> None:
        cfg = db.Config(mode="enforce")
        for label, setup in (
            ("bad-json", lambda p: p.write_bytes(b"{not-json")),
            (
                "duplicate-key",
                lambda p: p.write_bytes(
                    b'{"v":1,"v":1,"outcomes":[],"streak":0,"tripped":false}'
                ),
            ),
            (
                "bool-version",
                lambda p: p.write_bytes(
                    b'{"v":true,"outcomes":[],"streak":0,"tripped":false}'
                ),
            ),
            ("oversize", lambda p: p.write_bytes(b" " * (db.MAX_STATE_BYTES + 10))),
            ("symlink", lambda p: os.symlink(self.root / "elsewhere", p)),
            ("fifo", lambda p: os.mkfifo(p, 0o600)),
        ):
            with self.subTest(label=label):
                sid = f"corrupt-{label}"
                state_path = db._path(self.folder, sid)
                setup(state_path)
                verdict = db.check(self.folder, sid, cfg, 300.0)
                self.assertTrue(verdict.tripped)
                self.assertTrue(verdict.refuse)
                self.assertEqual(verdict.diagnostic, "state-corrupt")

    def test_trip_fail_closed_latch_and_reset(self) -> None:
        cfg = db.Config(mode="enforce")
        sid = "session-latch-1"
        self.assertTrue(db.trip_fail_closed(self.folder, sid))
        trip_file = db._trip_path(self.folder, sid)
        self.assertTrue(trip_file.exists())
        self.assertEqual(stat.S_IMODE(trip_file.lstat().st_mode), 0o600)
        # Re-calling trip_fail_closed is idempotent.
        self.assertTrue(db.trip_fail_closed(self.folder, sid))
        verdict = db.check(self.folder, sid, cfg, 400.0)
        self.assertTrue(verdict.refuse)

        # Racing FIFO at .trip path fails closed without blocking.
        sid_fifo = "session-fifo-latch"
        os.mkfifo(db._trip_path(self.folder, sid_fifo), 0o600)
        self.assertTrue(db.trip_fail_closed(self.folder, sid_fifo))
        fifo_verdict = db.check(self.folder, sid_fifo, cfg, 401.0)
        self.assertTrue(fifo_verdict.refuse)
        self.assertEqual(fifo_verdict.diagnostic, "state-corrupt")

        # Reset clears both .trip latch and JSON state (and quarantines non-regular files).
        self.assertEqual(db.reset(self.folder, sid), "")
        self.assertFalse(db.check(self.folder, sid, cfg, 402.0).tripped)
        self.assertFalse(trip_file.exists())
        self.assertEqual(db.reset(self.folder, sid_fifo), "")
        self.assertFalse(db.check(self.folder, sid_fifo, cfg, 403.0).tripped)

    def test_soak_log_is_bounded_and_enum_only(self) -> None:
        cfg = db.Config(mode="report", streak=2)
        sid = "secret-session-token-999"
        self.assertEqual(db.record(self.folder, sid, "deny", cfg, 500.0), "")
        self.assertEqual(db.record(self.folder, sid, "deny", cfg, 501.0), "")
        verdict = db.pre_tool_check(self.folder, sid, cfg, now=502.0)
        self.assertTrue(verdict.tripped)
        self.assertFalse(verdict.refuse)
        soak = (self.folder / db.SOAK_LOG).read_text(encoding="utf-8")
        self.assertNotIn(sid, soak)
        row = json.loads(soak.splitlines()[-1])
        self.assertEqual(row["event"], "would-trip")
        self.assertEqual(row["mode"], "report")

    def test_pre_tool_and_post_tool_enforce_fail_closed(self) -> None:
        cfg = db.Config(mode="enforce")
        # Missing session or folder fails closed in enforce mode.
        self.assertTrue(db.pre_tool_check(self.folder, None, cfg).refuse)
        self.assertTrue(db.pre_tool_check(self.folder, "   ", cfg).refuse)
        self.assertTrue(db.pre_tool_check(None, "s1", cfg).refuse)

        # Persistence failure on allow in enforce mode forces deny and reports diagnostic.
        readonly_dir = self.root / "ro-state"
        readonly_dir.mkdir(mode=0o700)
        readonly_dir.chmod(0o500)
        self.addCleanup(lambda: readonly_dir.chmod(0o700))
        force_deny, diag = db.post_tool_record(readonly_dir, "s2", "allow", cfg)
        self.assertTrue(force_deny)
        self.assertIn("breaker-persist-failed", diag)
        self.assertIn("trip-latch-failed", diag)

    def test_refuse_breaker_reset_blocks_direct_obfuscated_and_pty(self) -> None:
        for bad in (
            "scripts/review_gate_run.py --breaker-reset --session s1",
            "rm -rf ~/.local/state/shit/denial-breaker",
            "python3 -c \"cmd='--break'+'er-reset'; import pty; pty.spawn(cmd)\"",
            "python3 -c \"''.join(['breaker','-','reset'])\"",
            "script -qc 'echo breaker reset' /dev/null",
        ):
            with self.subTest(bad=bad):
                self.assertIsNotNone(db.refuse_breaker_reset(bad))
        for ok in ("git status", "pytest tests/test_frameworks.py", "gh pr view"):
            with self.subTest(ok=ok):
                self.assertIsNone(db.refuse_breaker_reset(ok))

    def test_replay_counts_streak_and_window_episodes(self) -> None:
        cfg = db.Config(mode="report", streak=2, window=5, window_denials=3)
        rows = [
            {"decision": "deny"},
            {"decision": "deny"},
            {"decision": "allow"},
            {"decision": "deny"},
            {"decision": "error"},
            {"decision": "weird"},
        ]
        result = db.replay(rows, cfg)
        self.assertEqual(result.decisions, 5)
        self.assertEqual(result.streak_trips, 1)
        self.assertEqual(result.window_trips, 1)
        self.assertEqual(result.unknown, 1)

    def test_ensure_dir_refuses_symlinked_ancestor(self) -> None:
        real_target = self.root / "real-target"
        real_target.mkdir(mode=0o700)
        link = self.root / "link-ancestor"
        os.symlink(real_target, link)
        nested = link / "new-child" / "breaker"
        with self.assertRaises((OSError, PermissionError)):
            db.ensure_dir(nested)
        self.assertFalse((real_target / "new-child").exists())


if __name__ == "__main__":
    unittest.main()
