# SPDX-License-Identifier: Apache-2.0
"""Tests for `shit doctor --hooks-e2e`, `shit/hooks_e2e.py`, and `scripts/hooks_e2e_run.py` (#442)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import signal
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from _bootstrap import ROOT

from shit import cli, failclosed, hooks_e2e
from shit.errors import CONFINEMENT, FAILED_CLOSED, OK, USAGE

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from scripts import hooks_e2e_run


def _tree_snapshot(root: Path) -> dict[str, tuple[int, int, str | None]]:
    snap: dict[str, tuple[int, int, str | None]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames) + sorted(filenames):
            path = Path(dirpath) / name
            info = path.lstat()
            digest = (
                hashlib.sha256(path.read_bytes()).hexdigest()
                if stat.S_ISREG(info.st_mode)
                else None
            )
            snap[str(path.relative_to(root))] = (
                info.st_size,
                stat.S_IMODE(info.st_mode),
                digest,
            )
    return snap


class IsolationAndSanitizationTests(unittest.TestCase):
    def test_private_group_allowed_on_directory_only(self):
        self.safe_tmp.chmod(0o775)
        script = self.safe_tmp / "runner.py"
        script.touch()
        script.chmod(0o644)
        owners = {0, os.geteuid()}
        with mock.patch("shit.trust.private_group", return_value=False):
            self.assertFalse(hooks_e2e_run._trusted_script_file(script, owners))
        with mock.patch("shit.trust.private_group", return_value=True):
            self.assertTrue(hooks_e2e_run._trusted_script_file(script, owners))
            script.chmod(0o664)
            self.assertFalse(hooks_e2e_run._trusted_script_file(script, owners))

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.base.chmod(0o700)
        self.fake_home = self.base / "home"
        self.fake_home.mkdir(mode=0o700)
        self.live_cfg = self.fake_home / ".config" / "shit"
        self.live_cfg.mkdir(parents=True, mode=0o700)
        (self.live_cfg / "sentinel.toml").write_text(
            "schema_version = 1\n", encoding="utf-8"
        )
        self.live_state = self.fake_home / ".local" / "state" / "shit"
        self.live_state.mkdir(parents=True, mode=0o700)
        (self.live_state / "sentinel.jsonl").write_text(
            '{"keep":true}\n', encoding="utf-8"
        )
        self.safe_tmp = self.base / "safe-tmp"
        self.safe_tmp.mkdir(mode=0o700)

    def _env(self, tmpdir: str) -> dict[str, str]:
        return {
            "HOME": str(self.fake_home),
            "XDG_CONFIG_HOME": str(self.fake_home / ".config"),
            "XDG_STATE_HOME": str(self.fake_home / ".local" / "state"),
            "SHIT_STATE_DIR": str(self.live_state),
            "TMPDIR": tmpdir,
        }

    def test_sanitize_excerpt_strips_control_bidi_and_non_ascii(self):
        raw = "line1\n\t\x1b[31m\u202ecaf\u00e9\x00end"
        cleaned = hooks_e2e.sanitize_excerpt(raw, limit=80)
        self.assertTrue(cleaned.isascii())
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertIn(r"\xe9", cleaned)

    def test_safe_temp_base_rejects_live_config_and_state_dirs(self):
        for bad in (
            str(self.fake_home / ".config"),
            str(self.live_cfg),
            str(self.fake_home / ".local" / "state"),
            str(self.live_state),
        ):
            with self.subTest(tmpdir=bad):
                with self.assertRaises(hooks_e2e.HooksE2EError) as cm:
                    hooks_e2e.safe_temp_base(self._env(bad), home_dir=self.fake_home)
                self.assertEqual(cm.exception.code, CONFINEMENT)

    def test_safe_temp_base_rejects_symlink_relative_control_and_world_writable(self):
        link = self.base / "tmp-link"
        link.symlink_to(self.safe_tmp)
        real_parent = self.base / "real-parent"
        real_parent.mkdir(mode=0o700)
        nested = real_parent / "sub"
        nested.mkdir(mode=0o700)
        sym_parent = self.base / "sym-parent"
        sym_parent.symlink_to(real_parent)
        world_dir = self.base / "world-tmp"
        world_dir.mkdir(mode=0o777)
        world_dir.chmod(0o777)
        for bad in (
            "relative/tmp",
            f"{self.safe_tmp}\x00evil",
            f"{self.safe_tmp}\nline",
            str(link),
            str(sym_parent / "sub"),
            str(world_dir),
            str(self.base / "nonexistent"),
        ):
            with self.subTest(tmpdir=repr(bad)):
                with self.assertRaises(hooks_e2e.HooksE2EError) as cm:
                    hooks_e2e.safe_temp_base(self._env(bad), home_dir=self.fake_home)
                self.assertEqual(cm.exception.code, CONFINEMENT)

    def test_write_private_file_rejects_hardlink_without_mutating_target(self):
        victim = self.base / "victim.txt"
        victim.write_text("original-live-data\n", encoding="utf-8")
        victim.chmod(0o644)
        hardlink = self.base / "alias.txt"
        os.link(victim, hardlink)
        with self.assertRaises(hooks_e2e.HooksE2EError) as cm:
            hooks_e2e.write_private_file(hardlink, "overwritten\n")
        self.assertEqual(cm.exception.code, CONFINEMENT)
        self.assertEqual(victim.read_text(encoding="utf-8"), "original-live-data\n")
        self.assertEqual(stat.S_IMODE(victim.lstat().st_mode), 0o644)

    def test_write_private_file_rejects_fifo_without_blocking(self):
        fifo = self.base / "pipe.txt"
        os.mkfifo(fifo, 0o600)

        def _on_alarm(_sig, _frame):
            raise TimeoutError("write_private_file blocked on FIFO")

        old_handler = signal.signal(signal.SIGALRM, _on_alarm)
        signal.alarm(3)
        self.addCleanup(signal.alarm, 0)
        self.addCleanup(signal.signal, signal.SIGALRM, old_handler)
        with self.assertRaises(hooks_e2e.HooksE2EError) as cm:
            hooks_e2e.write_private_file(fifo, "should-not-block\n")
        self.assertEqual(cm.exception.code, CONFINEMENT)

    def test_create_private_tempdir_enforces_0700_and_cleanup_removes_readonly_dirs(
        self,
    ):
        env = self._env(str(self.safe_tmp))
        created = hooks_e2e.create_private_tempdir(env, home_dir=self.fake_home)
        self.assertEqual(stat.S_IMODE(created.lstat().st_mode), 0o700)
        locked_sub = created / "locked"
        locked_sub.mkdir(mode=0o700)
        (locked_sub / "note.txt").write_text("x\n", encoding="utf-8")
        locked_sub.chmod(0o500)
        self.assertTrue(hooks_e2e.cleanup_tempdir(created))
        self.assertFalse(created.exists())


class VerdictEngineNegativeTests(unittest.TestCase):
    def test_fixed_denial_must_match_exactly_on_both_channels(self):
        profile = failclosed.ANTIGRAVITY_PROFILE
        line = failclosed.DENY_PREFIX + "hook-denied"
        for reason, stderr in (
            (line + " extra", line + " extra\n"),
            (line, line + "\nextra\n"),
            (line + " extra", line + "\n"),
        ):
            with self.subTest(reason=reason, stderr=stderr):
                result = hooks_e2e.judge_failclosed_result(
                    name="fixed_reason",
                    stage="PreToolUse",
                    binary="synthetic",
                    profile=profile,
                    expected="deny",
                    returncode=profile.deny_exit,
                    stdout=json.dumps({"decision": "deny", "reason": reason}),
                    stderr=stderr,
                    expected_reason="hook-denied",
                )
                self.assertEqual(result.status, "FAIL")

    def test_judge_failclosed_result_bites_on_mismatches(self):
        codex = failclosed.CODEX_PROFILE
        agy = failclosed.ANTIGRAVITY_PROFILE
        claude = failclosed.CLAUDE_JSON_FALLBACK_PROFILE

        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="allow",
                returncode=2,
                stdout="",
                stderr="",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=agy,
                expected="allow",
                returncode=0,
                stdout='{"decision":"deny"}',
                stderr="",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=agy,
                expected="deny",
                returncode=0,
                stdout='{"decision":"allow"}',
                stderr=f"{failclosed.DENY_PREFIX}blocked\n",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="deny",
                returncode=2,
                stdout="",
                stderr="missing prefix\n",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=claude,
                expected="deny",
                returncode=0,
                stdout='{"hookSpecificOutput":{"permissionDecision":"allow"}}',
                stderr=f"{failclosed.DENY_PREFIX}blocked\n",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="allow",
                returncode=0,
                stdout='{"decision":"deny","reason":"blocked"}',
                stderr="",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="allow",
                returncode=0,
                stdout='{"hookSpecificOutput":{"permissionDecision":"deny"}}',
                stderr="",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="allow",
                returncode=0,
                stdout="",
                stderr="",
                expect_silent_allow=False,
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="allow",
                returncode=0,
                stdout="unexpected output",
                stderr="",
                expect_silent_allow=True,
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="allow",
                returncode=0,
                stdout="{not-json",
                stderr="",
            ).status,
            "FAIL",
        )
        self.assertEqual(
            hooks_e2e.judge_failclosed_result(
                name="t",
                stage="s",
                binary="b",
                profile=codex,
                expected="deny",
                returncode=2,
                stdout="",
                stderr=f"{failclosed.DENY_PREFIX}wrong reason\n",
                expected_reason="hook-denied",
            ).status,
            "FAIL",
        )

    def test_judge_dispatch_check_bites_on_secret_leak_and_schema_drift(self):
        secret = hooks_e2e.synthetic_secret_token()
        leaked = hooks_e2e.judge_dispatch_check(
            name="secret_leak",
            binary="shit dispatch-check",
            returncode=2,
            stdout=json.dumps({"allowed": False, "reasons": [secret]}),
            stderr="",
            expected_allowed=False,
            forbidden_substring=secret,
        )
        self.assertEqual(leaked.status, "FAIL")
        self.assertIn("leaked", leaked.detail)
        self.assertNotIn(secret, leaked.stdout_excerpt + leaked.stderr_excerpt)

        leaked_wrong_rc = hooks_e2e.judge_dispatch_check(
            name="secret_leak_wrong_rc",
            binary="shit dispatch-check",
            returncode=0,
            stdout=f"unexpected allow containing {secret}",
            stderr="",
            expected_allowed=False,
            forbidden_substring=secret,
        )
        self.assertEqual(leaked_wrong_rc.status, "FAIL")
        self.assertIn("leaked", leaked_wrong_rc.detail)
        self.assertEqual(leaked_wrong_rc.stdout_excerpt, "")
        self.assertEqual(leaked_wrong_rc.stderr_excerpt, "")
        self.assertNotIn(
            secret, leaked_wrong_rc.stdout_excerpt + leaked_wrong_rc.stderr_excerpt
        )

        no_hash = hooks_e2e.judge_dispatch_check(
            name="no_hash",
            binary="shit dispatch-check",
            returncode=0,
            stdout=json.dumps({"allowed": True, "reasons": []}),
            stderr="",
            expected_allowed=True,
        )
        self.assertEqual(no_hash.status, "FAIL")
        self.assertIn("brief_sha256", no_hash.detail)

        wrong_class = hooks_e2e.judge_dispatch_check(
            name="wrong_cls",
            binary="shit dispatch-check",
            returncode=0,
            stdout=json.dumps(
                {
                    "allowed": True,
                    "reasons": [],
                    "brief_sha256": "a" * 64,
                    "effective_data_class": "private",
                }
            ),
            stderr="",
            expected_allowed=True,
            expected_data_class="public",
        )
        self.assertEqual(wrong_class.status, "FAIL")

    def test_summarize_report_fails_closed_when_teardown_failed_or_skipped(self):
        report = hooks_e2e.summarize_report(
            [
                hooks_e2e.CaseResult(
                    name="ok_case", stage="SessionStart", binary="b", status="PASS"
                )
            ],
            cleaned_up=False,
        )
        self.assertFalse(report.ok)
        self.assertEqual(report.failed, 1)
        self.assertTrue(any(c.name == "teardown_tempdir" for c in report.cases))

        skipped = hooks_e2e.summarize_report(
            [
                hooks_e2e.CaseResult(
                    name="ok_case", stage="SessionStart", binary="b", status="PASS"
                ),
                hooks_e2e.CaseResult(
                    name="skipped_stage", stage="PreToolUse", binary="b", status="SKIP"
                ),
            ],
            cleaned_up=True,
        )
        self.assertFalse(skipped.ok)
        self.assertEqual(skipped.skipped, 1)

    def test_judge_hooks_status_rejects_unexpected_keys_and_booleans(self):
        bad_keys = hooks_e2e.judge_hooks_status(
            name="bad_keys",
            binary="shit hooks status",
            returncode=0,
            stdout=json.dumps(
                {"ok": True, "decisions": {"unexpected": 2}, "degraded_rows": 0}
            ),
            stderr="",
        )
        self.assertEqual(bad_keys.status, "FAIL")

        bool_counts = hooks_e2e.judge_hooks_status(
            name="bool_counts",
            binary="shit hooks status",
            returncode=0,
            stdout=json.dumps(
                {
                    "ok": True,
                    "decisions": {"allow": True, "deny": True},
                    "degraded_rows": 0,
                }
            ),
            stderr="",
        )
        self.assertEqual(bool_counts.status, "FAIL")


class InProcessHooksE2ETests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.base.chmod(0o700)
        self.fake_home = self.base / "home"
        self.fake_home.mkdir(mode=0o700)
        (self.fake_home / ".config" / "shit").mkdir(parents=True, mode=0o700)
        (self.fake_home / ".config" / "shit" / "keep.txt").write_text(
            "live\n", encoding="utf-8"
        )
        (self.fake_home / ".local" / "state" / "shit").mkdir(parents=True, mode=0o700)
        (self.fake_home / ".local" / "state" / "shit" / "keep.jsonl").write_text(
            '{"live":true}\n', encoding="utf-8"
        )
        self.safe_tmp = self.base / "tmp"
        self.safe_tmp.mkdir(mode=0o700)
        self.env = {
            "HOME": str(self.fake_home),
            "XDG_CONFIG_HOME": str(self.fake_home / ".config"),
            "XDG_STATE_HOME": str(self.fake_home / ".local" / "state"),
            "TMPDIR": str(self.safe_tmp),
        }

    def test_run_in_process_passes_all_stages_and_never_mutates_live_state(self):
        before = _tree_snapshot(self.fake_home)
        report = hooks_e2e.run_in_process(env=self.env)
        self.assertTrue(report.ok, hooks_e2e.format_text(report))
        self.assertEqual(report.failed, 0)
        self.assertGreaterEqual(report.passed, 25)
        self.assertTrue(report.cleaned_up)
        self.assertEqual(before, _tree_snapshot(self.fake_home))
        self.assertEqual(list(self.safe_tmp.iterdir()), [])

        stages = {c.stage for c in report.cases}
        for required_stage in (
            "SessionStart",
            "SessionStart:hooks-status",
            "PreToolUse:failclosed",
            "PreToolUse:dispatch-check",
            "PreToolUse:pool-guard",
            "PreToolUse:review-gate",
        ):
            self.assertIn(required_stage, stages)

        names = {c.name for c in report.cases}
        for required_case in (
            "session_start_public_repo",
            "session_start_private_repo",
            "session_start_unmapped_repo",
            "session_start_hooks_status",
            "failclosed_public_allow_codex",
            "failclosed_private_deny_codex",
            "failclosed_hostile_crash_exit1_codex",
            "failclosed_public_allow_antigravity",
            "failclosed_private_deny_antigravity",
            "dispatch_public_allow",
            "dispatch_private_cloud_deny",
            "dispatch_private_local_allow",
            "dispatch_unmapped_cloud_deny",
            "dispatch_hostile_prompt_upgrade_deny",
            "dispatch_hostile_prompt_downgrade_deny",
            "dispatch_hostile_secret_shape_deny",
            "dispatch_hostile_symlink_brief_deny",
            "dispatch_hostile_path_traversal_deny",
            "dispatch_hostile_invalid_data_class_deny",
            "dispatch_hostile_help_bypass_deny",
            "pool_guard_safe_command_allow",
            "pool_guard_hot_pool_deny",
            "pool_guard_hostile_malformed_json_deny",
            "review_gate_safe_command_allow",
            "review_gate_docs_only_allow",
            "review_gate_unreviewed_code_pr_deny",
            "review_gate_hostile_wrapper_bypass_deny",
        ):
            self.assertIn(required_case, names)

        json_line = hooks_e2e.format_json(report)
        self.assertTrue(json_line.isascii())
        self.assertNotIn("\u2014", json_line)
        parsed = json.loads(json_line)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["schema"], hooks_e2e.SCHEMA)
        self.assertEqual(parsed["summary"]["failed"], 0)
        self.assertNotIn(hooks_e2e.synthetic_secret_token(), json_line)

    def test_custom_user_failclosed_client_profile_is_exercised(self):
        # failclosed --user-config refuses any ancestor containing a .git entry.
        def _has_git_ancestor(directory: Path) -> bool:
            return any(
                (anc / ".git").exists() for anc in (directory, *directory.parents)
            )

        parent_dir: Path | None = None
        for candidate in (self.base, Path.home()):
            if candidate.is_dir() and not _has_git_ancestor(candidate):
                parent_dir = candidate
                break
        if parent_dir is None:
            self.skipTest(
                "no ancestor directory without .git available for user-config test"
            )
        with tempfile.TemporaryDirectory(dir=str(parent_dir)) as outside_tmp:
            outside_base = Path(outside_tmp).resolve()
            outside_base.chmod(0o700)
            cfg_dir = outside_base / "custom-cfg"
            cfg_dir.mkdir(mode=0o700)
            cfg_file = cfg_dir / "failclosed.toml"
            cfg_file.write_text(
                (
                    "schema_version = 1\n"
                    'diagnostic_categories = ["hook-denied"]\n'
                    "[clients.enterprise_cli]\n"
                    "deny_exit = 0\n"
                    'deny_format = "claude_json"\n'
                    'allow_format = "passthrough"\n'
                    "timeout_ceiling = 60\n"
                ),
                encoding="utf-8",
            )
            cfg_file.chmod(0o600)
            report = hooks_e2e.run_in_process(
                clients=("enterprise_cli",),
                user_failclosed_config=str(cfg_file),
                env=self.env,
            )
        self.assertTrue(report.ok, hooks_e2e.format_text(report))
        self.assertEqual(report.clients, ("enterprise_cli",))
        names = {c.name for c in report.cases}
        self.assertIn("failclosed_public_allow_enterprise_cli", names)
        self.assertIn("failclosed_private_deny_enterprise_cli", names)
        crash = next(
            c
            for c in report.cases
            if c.name == "failclosed_hostile_crash_exit1_enterprise_cli"
        )
        self.assertIn("hook-denied", crash.detail)

    def test_cli_doctor_hooks_e2e_json_and_mismatch_exit_8(self):
        out = io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env, clear=False),
            contextlib.redirect_stdout(out),
        ):
            code = cli.main(["doctor", "--hooks-e2e", "--json"])
        self.assertEqual(code, OK, out.getvalue())
        doc = json.loads(out.getvalue().strip())
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["mode"], "in-process")

        # Prove a stage mismatch exits FAILED_CLOSED (8) with exact failing stage diagnostics
        broken = hooks_e2e.summarize_report(
            [
                hooks_e2e.CaseResult(
                    name="dispatch_private_cloud_deny",
                    stage="PreToolUse:dispatch-check",
                    binary="shit dispatch-check",
                    status="FAIL",
                    detail="expected exit 2, got 0",
                    returncode=0,
                )
            ]
        )
        out_fail = io.StringIO()
        with (
            mock.patch.object(hooks_e2e, "run_in_process", return_value=broken),
            contextlib.redirect_stdout(out_fail),
        ):
            fail_code = cli.main(["doctor", "--hooks-e2e"])
        self.assertEqual(fail_code, FAILED_CLOSED)
        self.assertIn(
            "FAIL [PreToolUse:dispatch-check] dispatch_private_cloud_deny",
            out_fail.getvalue(),
        )
        self.assertIn("expected exit 2, got 0", out_fail.getvalue())

    def test_cli_doctor_hooks_e2e_rejects_unsafe_tmpdir_fail_closed(self):
        bad_env = dict(self.env, TMPDIR=str(self.fake_home / ".config" / "shit"))
        out = io.StringIO()
        with (
            mock.patch.dict(os.environ, bad_env, clear=False),
            contextlib.redirect_stdout(out),
        ):
            code = cli.main(["doctor", "--hooks-e2e", "--json"])
        self.assertEqual(code, FAILED_CLOSED)
        doc = json.loads(out.getvalue().strip())
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["cases"][0]["stage"], "Preflight")

    def test_cli_doctor_hooks_e2e_converts_unexpected_exception_to_fail_closed_report(
        self,
    ):
        out = io.StringIO()
        with (
            mock.patch.object(
                hooks_e2e, "run_in_process", side_effect=OSError("simulated disk error")
            ),
            contextlib.redirect_stdout(out),
        ):
            code = cli.main(["doctor", "--hooks-e2e", "--json"])
        self.assertEqual(code, FAILED_CLOSED)
        doc = json.loads(out.getvalue().strip())
        self.assertFalse(doc["ok"])
        self.assertIn("OSError", doc["cases"][0]["detail"])


class LiveSubprocessRunnerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.base.chmod(0o700)
        self.fake_home = self.base / "home"
        self.fake_home.mkdir(mode=0o700)
        (self.fake_home / ".config" / "shit").mkdir(parents=True, mode=0o700)
        (self.fake_home / ".config" / "shit" / "keep.txt").write_text(
            "live\n", encoding="utf-8"
        )
        (self.fake_home / ".local" / "state" / "shit").mkdir(parents=True, mode=0o700)
        self.safe_tmp = self.base / "tmp"
        self.safe_tmp.mkdir(mode=0o700)
        self.env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(self.fake_home),
            "XDG_CONFIG_HOME": str(self.fake_home / ".config"),
            "XDG_STATE_HOME": str(self.fake_home / ".local" / "state"),
            "TMPDIR": str(self.safe_tmp),
            "GH_TOKEN": "should-never-leak-into-e2e",
        }

    def _trusted_scripts_dir_args(self) -> list[str]:
        """Use ROOT/scripts directly when its modes are trusted (umask 0022), else stage a 0700 copy."""
        owners = {0, os.geteuid()}
        fc = ROOT / "scripts" / "failclosed_run.py"
        rg = ROOT / "scripts" / "review_gate_run.py"
        if hooks_e2e_run._trusted_script_file(
            fc, owners
        ) and hooks_e2e_run._trusted_script_file(rg, owners):
            return []
        staged_root = self.base / "staged-repo"
        staged_root.mkdir(mode=0o700, exist_ok=True)
        staged_root.chmod(0o700)
        staged_scripts = staged_root / "scripts"
        staged_scripts.mkdir(mode=0o700, exist_ok=True)
        staged_scripts.chmod(0o700)
        for name in ("_process_group.py", "failclosed_run.py", "review_gate_run.py"):
            dst = staged_scripts / name
            dst.write_bytes((ROOT / "scripts" / name).read_bytes())
            dst.chmod(0o700)
        staged_shit = staged_root / "shit"
        if not staged_shit.exists():
            staged_shit.mkdir(mode=0o700)
            for py_file in (ROOT / "shit").rglob("*.py"):
                rel = py_file.relative_to(ROOT / "shit")
                target = staged_shit / rel
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                target.parent.chmod(0o700)
                target.write_bytes(py_file.read_bytes())
                target.chmod(0o600)
        return ["--scripts-dir", str(staged_scripts)]

    def test_live_runner_passes_end_to_end_and_cleans_up(self):
        before = _tree_snapshot(self.fake_home)
        out = io.StringIO()
        err = io.StringIO()
        rc = hooks_e2e_run.main(
            ["--json", *self._trusted_scripts_dir_args()],
            env=self.env,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, OK, out.getvalue() + err.getvalue())
        doc = json.loads(out.getvalue().strip())
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["mode"], "live-subprocess")
        self.assertEqual(doc["summary"]["failed"], 0)
        self.assertGreaterEqual(doc["summary"]["passed"], 20)
        self.assertTrue(doc["cleaned_up"])
        self.assertEqual(before, _tree_snapshot(self.fake_home))
        self.assertEqual(list(self.safe_tmp.iterdir()), [])
        self.assertNotIn("should-never-leak-into-e2e", out.getvalue() + err.getvalue())
        self.assertNotIn(
            hooks_e2e.synthetic_secret_token(), out.getvalue() + err.getvalue()
        )

        names = {c["name"] for c in doc["cases"]}
        for expected in (
            "live_hooks_status",
            "live_doctor_strict_data_class",
            "live_dispatch_public_allow",
            "live_dispatch_private_cloud_deny",
            "live_dispatch_unmapped_cloud_deny",
            "live_dispatch_hostile_prompt_upgrade_deny",
            "live_dispatch_hostile_secret_deny",
            "live_dispatch_hostile_symlink_deny",
            "live_dispatch_hostile_invalid_data_class_deny",
            "live_pool_guard_allow_codex",
            "live_pool_guard_hot_deny_codex",
            "live_pool_guard_malformed_json_deny_codex",
            "live_pool_guard_allow_antigravity",
            "live_pool_guard_hot_deny_antigravity",
            "live_failclosed_allow_codex",
            "live_failclosed_hostile_crash_exit1_codex",
            "live_failclosed_hostile_crash_exit1_antigravity",
        ):
            self.assertIn(expected, names)

    def test_live_runner_require_installed_fails_closed_when_missing(self):
        empty_cmd = self.base / "empty-bin"
        empty_cmd.mkdir(mode=0o700)
        out, err = io.StringIO(), io.StringIO()
        rc = hooks_e2e_run.main(
            [
                "--json",
                "--command-dir",
                str(empty_cmd),
                "--require-installed",
                *self._trusted_scripts_dir_args(),
            ],
            env=self.env,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, FAILED_CLOSED)
        doc = json.loads(out.getvalue().strip())
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["cases"][0]["name"], "discover_shit_binary")

    def test_live_runner_rejects_untrusted_command_dir_and_bad_timeout(self):
        world_dir = self.base / "world-bin"
        world_dir.mkdir(mode=0o777)
        world_dir.chmod(0o777)
        out, err = io.StringIO(), io.StringIO()
        rc = hooks_e2e_run.main(
            ["--command-dir", str(world_dir)],
            env=self.env,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, CONFINEMENT)

        real_parent = self.base / "real-parent"
        real_parent.mkdir(mode=0o700)
        nested = real_parent / "bin"
        nested.mkdir(mode=0o700)
        sym_parent = self.base / "sym-parent"
        sym_parent.symlink_to(real_parent)
        out_sym, err_sym = io.StringIO(), io.StringIO()
        rc_sym = hooks_e2e_run.main(
            ["--command-dir", str(sym_parent / "bin")],
            env=self.env,
            stdout=out_sym,
            stderr=err_sym,
        )
        self.assertEqual(rc_sym, CONFINEMENT)

        out2, err2 = io.StringIO(), io.StringIO()
        rc2 = hooks_e2e_run.main(
            ["--json", "--timeout", "0"],
            env=self.env,
            stdout=out2,
            stderr=err2,
        )
        self.assertEqual(rc2, USAGE)
        doc2 = json.loads(out2.getvalue().strip())
        self.assertFalse(doc2["ok"])
        self.assertEqual(doc2["cases"][0]["stage"], "Preflight")

    def test_live_runner_missing_git_fails_closed_not_skip(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(hooks_e2e_run, "_verify_git_bin", return_value=None):
            rc = hooks_e2e_run.main(
                ["--json", "--client", "codex", *self._trusted_scripts_dir_args()],
                env=self.env,
                stdout=out,
                stderr=err,
            )
        self.assertEqual(rc, FAILED_CLOSED)
        doc = json.loads(out.getvalue().strip())
        self.assertFalse(doc["ok"])
        rg_cases = [c for c in doc["cases"] if c["name"] == "live_review_gate_chain"]
        self.assertEqual(len(rg_cases), 1)
        self.assertEqual(rg_cases[0]["status"], "FAIL")

    def test_live_runner_rejects_untrusted_or_missing_scripts_in_scripts_dir(self):
        real_fc = ROOT / "scripts" / "failclosed_run.py"

        # 1. Symlinked failclosed_run.py -> FAIL closed
        sdir_sym = self.base / "scripts-sym"
        sdir_sym.mkdir(mode=0o700)
        (sdir_sym / "failclosed_run.py").symlink_to(real_fc)
        out, err = io.StringIO(), io.StringIO()
        rc = hooks_e2e_run.main(
            ["--json", "--scripts-dir", str(sdir_sym)],
            env=self.env,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, FAILED_CLOSED)
        doc = json.loads(out.getvalue().strip())
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["cases"][0]["name"], "discover_failclosed_runner")

        # 2. World-writable failclosed_run.py -> FAIL closed
        sdir_ww = self.base / "scripts-ww"
        sdir_ww.mkdir(mode=0o700)
        fc_copy = sdir_ww / "failclosed_run.py"
        fc_copy.write_text("# stub\n", encoding="utf-8")
        fc_copy.chmod(0o666)
        out2, err2 = io.StringIO(), io.StringIO()
        rc2 = hooks_e2e_run.main(
            ["--json", "--scripts-dir", str(sdir_ww)],
            env=self.env,
            stdout=out2,
            stderr=err2,
        )
        self.assertEqual(rc2, FAILED_CLOSED)
        self.assertEqual(
            json.loads(out2.getvalue().strip())["cases"][0]["name"],
            "discover_failclosed_runner",
        )

        # 3. Hard-linked failclosed_run.py -> FAIL closed
        sdir_hl = self.base / "scripts-hl"
        sdir_hl.mkdir(mode=0o700)
        hl_src = self.base / "hl_src.py"
        hl_src.write_text("# stub\n", encoding="utf-8")
        hl_src.chmod(0o600)
        os.link(hl_src, sdir_hl / "failclosed_run.py")
        out3, err3 = io.StringIO(), io.StringIO()
        rc3 = hooks_e2e_run.main(
            ["--json", "--scripts-dir", str(sdir_hl)],
            env=self.env,
            stdout=out3,
            stderr=err3,
        )
        self.assertEqual(rc3, FAILED_CLOSED)
        self.assertEqual(
            json.loads(out3.getvalue().strip())["cases"][0]["name"],
            "discover_failclosed_runner",
        )

        # 4. Trusted failclosed_run.py but missing review_gate_run.py under --scripts-dir -> FAIL (not SKIP)
        sdir_missing_rg = self.base / "scripts-missing-rg"
        sdir_missing_rg.mkdir(mode=0o700)
        fc_trusted = sdir_missing_rg / "failclosed_run.py"
        fc_trusted.write_text(real_fc.read_text(encoding="utf-8"), encoding="utf-8")
        fc_trusted.chmod(0o700)
        out4, err4 = io.StringIO(), io.StringIO()
        rc4 = hooks_e2e_run.main(
            ["--json", "--client", "codex", "--scripts-dir", str(sdir_missing_rg)],
            env=self.env,
            stdout=out4,
            stderr=err4,
        )
        self.assertEqual(rc4, FAILED_CLOSED)
        doc4 = json.loads(out4.getvalue().strip())
        self.assertFalse(doc4["ok"])
        rg_cases = [
            c for c in doc4["cases"] if c["name"] == "discover_review_gate_runner"
        ]
        self.assertEqual(len(rg_cases), 1)
        self.assertEqual(rg_cases[0]["status"], "FAIL")

        # 5. Untrusted (world-writable) review_gate_run.py -> FAIL (not SKIP)
        rg_bad = sdir_missing_rg / "review_gate_run.py"
        rg_bad.write_text("#!/usr/bin/python3 -I\n", encoding="utf-8")
        rg_bad.chmod(0o777)
        out5, err5 = io.StringIO(), io.StringIO()
        rc5 = hooks_e2e_run.main(
            ["--json", "--client", "codex", "--scripts-dir", str(sdir_missing_rg)],
            env=self.env,
            stdout=out5,
            stderr=err5,
        )
        self.assertEqual(rc5, FAILED_CLOSED)
        doc5 = json.loads(out5.getvalue().strip())
        rg_cases5 = [
            c for c in doc5["cases"] if c["name"] == "discover_review_gate_runner"
        ]
        self.assertEqual(len(rg_cases5), 1)
        self.assertEqual(rg_cases5[0]["status"], "FAIL")


class PortabilityAndHygieneTests(unittest.TestCase):
    def test_sources_and_docs_are_pure_ascii_and_portable(self):
        for rel in ("shit/hooks_e2e.py", "scripts/hooks_e2e_run.py", "docs/doctor.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(file=rel):
                self.assertTrue(text.isascii(), f"{rel} must be pure ASCII")
                self.assertNotIn("\u2014", text)
                self.assertNotIn("/home/", text)
                self.assertNotIn("ChiefGyk3D", text)
                self.assertNotIn("safo-agy-hook", text)


if __name__ == "__main__":
    unittest.main()
