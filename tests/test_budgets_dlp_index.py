"""Comprehensive unit, adversarial, and confinement tests for issue #434:
- Configurable `[budgets]` circuit breakers (`shit/budgets.py`)
- Streaming worker stdout and artifact DLP redaction (`shit/stdout_dlp.py`)
- Per-swarm read-only shared context index (`shit/shared_index.py`)
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import _bootstrap

from shit import budgets, dlp_policy, shared_index, stdout_dlp
from shit.errors import ContractError

ROOT = _bootstrap.ROOT


def _fixture(*parts: str) -> str:
    """Assemble synthetic credentials at runtime to keep complete tokens out of source."""
    return "".join(parts)


FAKE_GH = _fixture("gh", "p_", "A" * 36)
FAKE_AWS = _fixture("AK", "IA", "1234567890", "ABCDEF")
FAKE_JWT = ".".join(
    (
        _fixture("eyJhbGciOi", "JIUzI1NiJ9"),
        _fixture("eyJzdWIiOiJ1", "c2VyMTIzNCJ9"),
        _fixture("abcDEF", "1234567890", "xyz"),
    )
)
_PEM_LABEL = _fixture("RSA ", "PRIVATE ", "KEY")
_PEM_PREFIX = _fixture("MIIEowIB", "AAKCAQEA", "notarealkeybodyline")
FAKE_PEM = "\n".join(
    (
        _fixture("-----", "BEGIN ", _PEM_LABEL, "-----"),
        _PEM_PREFIX + "one" + "0" * 21,
        _PEM_PREFIX + "two" + "1" * 21,
        _fixture("-----", "END ", _PEM_LABEL, "-----"),
    )
)
FAKE_BEARER = _fixture("abcdef", "1234567890", "ABCDEF")
FAKE_DB_PASSWORD = _fixture("S3cr", "3tPass", "99")
FAKE_API = _fixture("AbCdEf", "1234567890", "XyZ")
FAKE_PASSWORD = _fixture("Abcdef", "1234567890")
_LEFT, _RIGHT = FAKE_PASSWORD[:8], FAKE_PASSWORD[8:]
_ASSIGNMENTS = tuple(
    (field, _fixture(_LEFT, separator, _RIGHT))
    for field in ("password", "token")
    for separator in ("", "\x00", "\x1b")
)


class BudgetCircuitBreakerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.state_dir = self.base / "budgets-state"

    def test_json_depth_limits_ignore_escaped_string_contents(self) -> None:
        for module in (budgets, shared_index):
            depth = module.MAX_JSON_DEPTH
            value = '\\"' + "[{" * depth + "\\"
            raw = b"[" * depth + json.dumps(value).encode() + b"]" * depth
            with self.subTest(module=module.__name__):
                self.assertEqual(module._loads_strict(raw, len(raw)), json.loads(raw))
                with mock.patch.object(json, "loads", wraps=json.loads) as decoder:
                    with self.assertRaises(ValueError):
                        module._loads_strict(b"[" + raw + b"]", len(raw) + 2)
                    decoder.assert_not_called()

    def test_json_depth_state(self) -> None:
        store = budgets._Store(
            os.open(self.base, os.O_RDONLY | os.O_DIRECTORY), self.base
        )
        self.addCleanup(os.close, store.fd)
        state = self.base / budgets._state_filename("task", "depth")
        state.write_bytes(b"[" * 2000 + b"]" * 2000)
        state.chmod(0o600)
        with self.assertRaisesRegex(budgets.BudgetTamperError, "bounded JSON"):
            budgets._read_state_fd(store, state.name, "task", "depth")
        state.write_bytes(b"{}")
        with (
            mock.patch.object(json, "loads", side_effect=RecursionError),
            self.assertRaisesRegex(budgets.BudgetTamperError, "bounded JSON"),
        ):
            budgets._read_state_fd(store, state.name, "task", "depth")

    def test_init_warn_trip_sticky_and_audited_reset(self) -> None:
        limits = budgets.BudgetLimits(
            max_turns=10,
            max_tool_calls=20,
            max_wall_seconds=120,
            max_cost_microunits=budgets.cost_to_microunits(2.0),
            soft_warn_pct=75,
        )
        v0 = budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="task-434",
            limits=limits,
            now=1000.0,
        )
        self.assertEqual(v0.verdict, "ok")
        self.assertEqual(v0.action, "continue")
        self.assertEqual(v0.exit_code, 0)
        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o700)

        # Below 75% stays ok
        v1 = budgets.record_usage(
            self.state_dir,
            scope="task",
            budget_id="task-434",
            delta=budgets.BudgetDelta(
                turns=7, tool_calls=10, cost_microunits=1_000_000
            ),
            now=1010.0,
        )
        self.assertEqual(v1.verdict, "ok")
        self.assertEqual(v1.action, "continue")

        # Reaching 75% cost (1.5 / 2.0) triggers soft warn
        v2 = budgets.record_usage(
            self.state_dir,
            scope="task",
            budget_id="task-434",
            delta=budgets.BudgetDelta(cost_microunits=500_000),
            now=1020.0,
        )
        self.assertEqual(v2.verdict, "warn")
        self.assertEqual(v2.action, "warn")
        self.assertEqual(v2.exit_code, 0)
        self.assertTrue(any("cost_microunits" in r for r in v2.warn_reasons))

        # Reaching 100% turns trips hard pause_and_escalate
        v3 = budgets.record_usage(
            self.state_dir,
            scope="task",
            budget_id="task-434",
            delta=budgets.BudgetDelta(turns=3),
            now=1030.0,
        )
        self.assertEqual(v3.verdict, "trip")
        self.assertEqual(v3.action, "pause_and_escalate")
        self.assertEqual(v3.exit_code, 1)
        self.assertTrue(v3.tripped)
        self.assertIn("action=pause_and_escalate", v3.lines()[0])

        # Tripped state is sticky across subsequent checks and refuses overwrite
        v4 = budgets.check_budget(
            self.state_dir, scope="task", budget_id="task-434", now=1035.0
        )
        self.assertEqual(v4.verdict, "trip")
        with self.assertRaises(budgets.BudgetError):
            budgets.init_budget(
                self.state_dir,
                scope="task",
                budget_id="task-434",
                limits=limits,
                overwrite=True,
                reason="attempt overwrite while tripped",
                now=1036.0,
            )

        # Audited reset clears counters and increments reset_count
        v5 = budgets.reset_budget(
            self.state_dir,
            scope="task",
            budget_id="task-434",
            reason="owner approved extra turn budget",
            now=1040.0,
        )
        self.assertEqual(v5.verdict, "ok")
        self.assertEqual(v5.action, "continue")
        self.assertFalse(v5.tripped)
        self.assertEqual(v5.reset_count, 1)
        self.assertEqual(v5.used["turns"], 0)

    def test_wall_clock_trip_persists_sticky(self) -> None:
        limits = budgets.validate_config({"max_wall_minutes": 2})
        self.assertEqual(limits.max_wall_seconds, 120)
        budgets.init_budget(
            self.state_dir, scope="task", budget_id="wall-1", limits=limits, now=500.0
        )
        v_warn = budgets.check_budget(
            self.state_dir, scope="task", budget_id="wall-1", now=590.0
        )
        self.assertEqual(v_warn.verdict, "warn")
        v_trip = budgets.check_budget(
            self.state_dir, scope="task", budget_id="wall-1", now=620.0
        )
        self.assertEqual(v_trip.verdict, "trip")
        self.assertEqual(v_trip.action, "pause_and_escalate")
        # Even if clock skews back, sticky persisted trip remains tripped
        v_after = budgets.check_budget(
            self.state_dir, scope="task", budget_id="wall-1", now=550.0
        )
        self.assertEqual(v_after.verdict, "trip")

    def test_strict_non_bool_and_bounds_validation(self) -> None:
        bad_limits: tuple[Any, ...] = (True, False, 0, -5, 1.5, "10", 10**6)
        for bad in bad_limits:
            with self.subTest(bad=bad), self.assertRaises(ContractError):
                budgets.BudgetLimits(max_turns=bad)
        bad_deltas: tuple[Any, ...] = (True, False, -1, 1.2, "1")
        for bad in bad_deltas:
            with self.subTest(delta=bad), self.assertRaises(ContractError):
                budgets.BudgetDelta(tool_calls=bad)
        for bad_cost in (True, False, 0, -1.0, float("nan"), float("inf"), 1e-9, 1e9):
            with self.subTest(cost=bad_cost), self.assertRaises(ContractError):
                budgets.cost_to_microunits(bad_cost)
        with self.assertRaises(ContractError):
            budgets.BudgetLimits()
        with self.assertRaises(ContractError):
            budgets.validate_budget_id("../escape")
        with self.assertRaises(ContractError):
            budgets.validate_reason("bad\x1b[31mreason")

    def test_swarm_cascade_and_atomic_rollback_on_failure(self) -> None:
        budgets.init_budget(
            self.state_dir,
            scope="swarm",
            budget_id="swarm-1",
            limits=budgets.BudgetLimits(max_tool_calls=10),
            now=100.0,
        )
        budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="task-a",
            limits=budgets.BudgetLimits(max_tool_calls=100),
            now=100.0,
        )
        v = budgets.record_usage(
            self.state_dir,
            scope="task",
            budget_id="task-a",
            delta=budgets.BudgetDelta(tool_calls=10),
            swarm_id="swarm-1",
            now=105.0,
        )
        self.assertEqual(v.verdict, "trip")
        self.assertEqual(v.action, "pause_and_escalate")
        self.assertIsNotNone(v.swarm_verdict)
        assert v.swarm_verdict is not None
        self.assertTrue(v.swarm_verdict.tripped)

        # Simulate failure on second rename (task file) -> swarm rolls back cleanly
        budgets.reset_budget(
            self.state_dir,
            scope="swarm",
            budget_id="swarm-1",
            reason="reset",
            now=110.0,
        )
        budgets.reset_budget(
            self.state_dir,
            scope="task",
            budget_id="task-a",
            reason="reset",
            now=110.0,
        )
        real_rename = os.rename
        calls = 0

        def fail_second_rename(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("injected rename failure")
            return real_rename(*args, **kwargs)

        with (
            mock.patch.object(budgets.os, "rename", side_effect=fail_second_rename),
            self.assertRaises(OSError),
        ):
            budgets.record_usage(
                self.state_dir,
                scope="task",
                budget_id="task-a",
                delta=budgets.BudgetDelta(tool_calls=3),
                swarm_id="swarm-1",
                now=115.0,
            )
        swarm_after = budgets.check_budget(
            self.state_dir, scope="swarm", budget_id="swarm-1", now=116.0
        )
        task_after = budgets.check_budget(
            self.state_dir, scope="task", budget_id="task-a", now=116.0
        )
        self.assertEqual(swarm_after.used["tool_calls"], 0)
        self.assertEqual(task_after.used["tool_calls"], 0)

    def test_tamper_symlink_hardlink_mode_and_file_swap_fail_closed(self) -> None:
        budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="t1",
            limits=budgets.BudgetLimits(max_turns=10),
            now=200.0,
        )
        budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="t2",
            limits=budgets.BudgetLimits(max_turns=10),
            now=200.0,
        )
        state_file = self.state_dir / budgets._state_filename("task", "t1")
        other_file = self.state_dir / budgets._state_filename("task", "t2")
        original = state_file.read_bytes()

        # 1. Tampered payload fails SHA-256 verification
        tampered = original.replace(b'"turns":0', b'"turns":1')
        state_file.write_bytes(tampered)
        os.chmod(state_file, 0o600)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )

        # 2. Duplicate JSON key rejected (prove replacement actually mutated payload)
        dup_json = original.replace(b'"v":1}', b'"v":1,"v":1}')
        self.assertNotEqual(dup_json, original)
        state_file.write_bytes(dup_json)
        os.chmod(state_file, 0o600)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )

        # 2b. Non-finite JSON constant (NaN) rejected
        nan_json = original.replace(b'"created_at":200.0', b'"created_at":NaN')
        self.assertNotEqual(nan_json, original)
        state_file.write_bytes(nan_json)
        os.chmod(state_file, 0o600)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )

        # 3. File swap between t2 and t1 fails scope/id check
        state_file.write_bytes(other_file.read_bytes())
        os.chmod(state_file, 0o600)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )

        # Restore valid bytes and test mode 0644 -> fails closed
        state_file.write_bytes(original)
        os.chmod(state_file, 0o644)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )
        os.chmod(state_file, 0o600)

        # 4. Hardlink -> fails closed
        alias = self.base / "hard-alias"
        os.link(state_file, alias)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )
        alias.unlink()

        # 5. Symlinked state file -> fails closed
        target = self.base / "external.json"
        target.write_bytes(original)
        os.chmod(target, 0o600)
        state_file.unlink()
        state_file.symlink_to(target)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t1", now=201.0
            )

        # 6. Directory permissions 0755 -> fails closed
        os.chmod(self.state_dir, 0o755)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir, scope="task", budget_id="t2", now=201.0
            )
        os.chmod(self.state_dir, 0o700)

    def test_overwrite_requires_verified_state_and_reason(self) -> None:
        budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="ov1",
            limits=budgets.BudgetLimits(max_turns=5),
            now=300.0,
        )
        with self.assertRaises(budgets.BudgetError):
            budgets.init_budget(
                self.state_dir,
                scope="task",
                budget_id="ov1",
                limits=budgets.BudgetLimits(max_turns=8),
                overwrite=False,
                now=301.0,
            )
        with self.assertRaises(ContractError):
            budgets.init_budget(
                self.state_dir,
                scope="task",
                budget_id="ov1",
                limits=budgets.BudgetLimits(max_turns=8),
                overwrite=True,
                reason="",
                now=301.0,
            )
        v = budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="ov1",
            limits=budgets.BudgetLimits(max_turns=8),
            overwrite=True,
            reason="raise ceiling for large refactor",
            now=302.0,
        )
        self.assertEqual(v.reset_count, 1)
        self.assertEqual(v.limits["max_turns"], 8)

    def test_persistent_task_rename_failure_restores_swarm(self) -> None:
        real_rename = os.rename
        for key, task in ((None, "plain"), (b"K" * 32, "keyed")):
            with self.subTest(task=task):
                for scope in ("task", "swarm"):
                    budgets.init_budget(
                        self.state_dir,
                        scope=scope,
                        budget_id=task,
                        limits=budgets.BudgetLimits(max_turns=1),
                        hmac_key=key,
                    )

                def fail_task(src: str, dst: str, **kwargs: Any) -> None:
                    if dst.startswith("task-"):
                        raise OSError("persistent task rename failure")
                    real_rename(src, dst, **kwargs)

                with (
                    mock.patch.object(budgets.os, "rename", side_effect=fail_task),
                    self.assertRaises(OSError if key is None else budgets.BudgetError),
                ):
                    budgets.record_usage(
                        self.state_dir,
                        scope="task",
                        budget_id=task,
                        delta=budgets.BudgetDelta(turns=1),
                        swarm_id=task,
                        hmac_key=key,
                    )
                swarm = budgets.check_budget(
                    self.state_dir, scope="swarm", budget_id=task, hmac_key=key
                )
                self.assertEqual(swarm.used["turns"], 0)
                if key is not None:
                    with self.assertRaises(budgets.BudgetTamperError):
                        budgets.check_budget(
                            self.state_dir, scope="task", budget_id=task, hmac_key=key
                        )

    def test_keyed_budget_rejects_replayed_state_and_journal(self) -> None:
        args: dict[str, Any] = {
            "scope": "task",
            "budget_id": "replay",
            "hmac_key": b"K" * 32,
        }
        initial = budgets.init_budget(
            self.state_dir, limits=budgets.BudgetLimits(max_turns=1), **args
        )
        self.assertEqual(initial.verdict, "ok")
        state = self.state_dir / budgets._state_filename("task", "replay")
        journal = state.with_suffix(".json.journal")
        old_state, old_journal = state.read_bytes(), journal.read_bytes()
        result = budgets.record_usage(
            self.state_dir, delta=budgets.BudgetDelta(turns=1), **args
        )
        self.assertEqual(result.verdict, "trip")
        self.assertEqual(json.loads(state.read_bytes())["seq"], 2)
        state.write_bytes(old_state)
        # A fresh reader relies on the persistent journal alone.
        with (
            mock.patch.dict(budgets._HIGH_WATER, clear=True),
            self.assertRaises(budgets.BudgetTamperError),
        ):
            budgets.check_budget(self.state_dir, **args)
        journal.write_bytes(old_journal)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(self.state_dir, **args)

    def test_keyed_budget_requires_intact_journal(self) -> None:
        args: dict[str, Any] = {
            "scope": "task",
            "budget_id": "history",
            "hmac_key": b"K" * 32,
        }
        limits = budgets.BudgetLimits(max_turns=1)
        budgets.init_budget(self.state_dir, limits=limits, **args)
        budgets.reset_budget(self.state_dir, reason="approved", **args)
        budgets.init_budget(
            self.state_dir, limits=limits, overwrite=True, reason="approved", **args
        )
        state = self.state_dir / budgets._state_filename("task", "history")
        self.assertEqual(json.loads(state.read_bytes())["seq"], 3)
        journal = state.with_suffix(".json.journal")
        self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
        raw = journal.read_bytes()
        for invalid in (raw[:-1], bytes([raw[0] ^ 1]) + raw[1:], raw + raw):
            journal.write_bytes(invalid)
            with self.assertRaises(budgets.BudgetTamperError):
                budgets.check_budget(self.state_dir, **args)
        journal.unlink()
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(self.state_dir, **args)

        state.unlink()
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.init_budget(self.state_dir, limits=limits, **args)
        journal.write_bytes(raw)
        with (
            mock.patch.dict(budgets._HIGH_WATER, clear=True),
            self.assertRaises(budgets.BudgetTamperError),
        ):
            budgets.init_budget(self.state_dir, limits=limits, **args)

    def test_keyed_hmac_sha256_prevents_same_user_rewrite_and_downgrade(self) -> None:
        key = b"K" * 32
        wrong_key = b"X" * 32
        budgets.init_budget(
            self.state_dir,
            scope="task",
            budget_id="hmac-1",
            limits=budgets.BudgetLimits(max_turns=2),
            hmac_key=key,
            now=400.0,
        )
        v_trip = budgets.record_usage(
            self.state_dir,
            scope="task",
            budget_id="hmac-1",
            delta=budgets.BudgetDelta(turns=2),
            hmac_key=key,
            now=405.0,
        )
        self.assertEqual(v_trip.verdict, "trip")

        # Reading with wrong key or omitted key fails closed
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir,
                scope="task",
                budget_id="hmac-1",
                hmac_key=wrong_key,
                now=406.0,
            )
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir,
                scope="task",
                budget_id="hmac-1",
                hmac_key=None,
                now=406.0,
            )

        # Same-user attacker rewrites tripped=false and recomputes unkeyed sha256 -> fails closed
        state_file = self.state_dir / budgets._state_filename("task", "hmac-1")
        doc = json.loads(state_file.read_text(encoding="utf-8"))
        doc["tripped"] = False
        doc["trip_reasons"] = []
        doc["integrity"] = "sha256"
        doc["state_sha256"] = budgets._compute_state_sha256(doc, hmac_key=None)
        state_file.write_text(budgets._canonical_json(doc) + "\n", encoding="utf-8")
        os.chmod(state_file, 0o600)
        with self.assertRaises(budgets.BudgetTamperError):
            budgets.check_budget(
                self.state_dir,
                scope="task",
                budget_id="hmac-1",
                hmac_key=key,
                now=407.0,
            )

        # Short or non-bytes hmac_key rejected
        for bad_key in (b"short", "not-bytes-12345678"):
            with self.subTest(bad_key=bad_key), self.assertRaises(ContractError):
                budgets.init_budget(
                    self.state_dir,
                    scope="task",
                    budget_id="hmac-bad",
                    limits=budgets.BudgetLimits(max_turns=2),
                    hmac_key=bad_key,  # checked at runtime
                    now=408.0,
                )


class StdoutDlpRedactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()

    def test_masks_all_secret_and_private_shapes_with_zero_echo(self) -> None:
        sample = (
            f"gh={FAKE_GH}\n"
            f"aws={FAKE_AWS}\n"
            f"jwt={FAKE_JWT}\n"
            f"Authorization: Bearer {FAKE_BEARER}\n"
            f"db=postgres://admin:{FAKE_DB_PASSWORD}@db.example.com/app\n"
            f"api_key={FAKE_API}!\n"
            "host=node01.internal ip=10.20.30.40 home=/home/alice/repo\n"
            "placeholder=N0CALL grid=FN31pr\n"
            f"{FAKE_PEM}\n"
        )
        out, summary = stdout_dlp.redact_text(sample)
        self.assertTrue(summary.redacted)
        for leak in (
            FAKE_GH,
            FAKE_AWS,
            FAKE_JWT,
            FAKE_BEARER,
            FAKE_DB_PASSWORD,
            FAKE_API,
            "node01.internal",
            "10.20.30.40",
            "/home/alice/",
            "notarealkeybodylineone",
        ):
            self.assertNotIn(leak, out)
        # Approved synthetic placeholders survive untouched
        self.assertIn("N0CALL", out)
        self.assertIn("FN31pr", out)
        self.assertIn("[REDACTED:private-key]", out)
        self.assertIn("[REDACTED:secret]", out)
        self.assertIn("[REDACTED:jwt]", out)
        self.assertIn("[REDACTED:url-credential]", out)

    def test_chunk_boundary_splitting_1_byte_and_zero_width_evasion(self) -> None:
        zw_gh = FAKE_GH[:8] + "\u200b\u200c\u200d" + FAKE_GH[8:]
        payload = f"prefix {FAKE_GH} mid {zw_gh} tail {FAKE_PEM} end"
        for step in (1, 3, 17, 64):
            with self.subTest(step=step):
                redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
                chunks = [
                    redactor.feed(payload[i : i + step])
                    for i in range(0, len(payload), step)
                ]
                chunks.append(redactor.flush())
                out = "".join(chunks)
                self.assertNotIn(FAKE_GH, out)
                self.assertNotIn(FAKE_GH[8:], out)
                self.assertNotIn("notarealkeybodylineone", out)
                self.assertIn("[REDACTED:secret]", out)
                self.assertIn("[REDACTED:private-key]", out)

    def test_oversized_open_jwt_fails_closed_with_bounded_memory(self) -> None:
        long_jwt_part = "eyJ" + ("A" * 5000) + ".eyJ" + ("B" * 200) + ".sig12345"
        redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
        out = ""
        for i in range(0, len(long_jwt_part), 256):
            out += redactor.feed(long_jwt_part[i : i + 256])
        out += redactor.flush()
        self.assertIn("[REDACTED:jwt]", out)
        self.assertNotIn("A" * 50, out)
        self.assertNotIn("sig12345", out)

    def test_dlp_policy_custom_terms_and_block_mode(self) -> None:
        policy = dlp_policy.validate_policy({"custom_terms": ["Project-Codename-X"]})
        out, summary = stdout_dlp.redact_text(
            "notes about project-codename-x here", policy=policy
        )
        self.assertTrue(summary.redacted)
        self.assertIn("[REDACTED:private-term]", out)
        self.assertNotIn("codename-x", out.lower())

        with self.assertRaises(stdout_dlp.DlpBlockedError) as caught:
            stdout_dlp.redact_text(f"leaked {FAKE_GH}", mode="block", policy=policy)
        self.assertIn("secret", caught.exception.classes)
        self.assertNotIn(FAKE_GH, str(caught.exception))

    def test_env_deny_terms_loading_and_fail_closed_checks(self) -> None:
        deny_file = self.base / "deny.txt"
        deny_file.write_text("# comment\nAcmeInternalWord\n", encoding="utf-8")
        os.chmod(deny_file, 0o600)
        terms = stdout_dlp.load_private_terms_from_env(
            {
                "SHIT_DENY_FILE": str(deny_file),
                "SHIT_DENY_TERMS": "SecretCodename",
            }
        )
        self.assertEqual(terms, ("secretcodename", "acmeinternalword"))

        # Short term (<3 chars) fails closed without echoing term
        with self.assertRaises(ContractError) as err:
            stdout_dlp.load_private_terms_from_env({"SHIT_DENY_TERMS": "ab"})
        self.assertNotIn("ab", str(err.exception))

        # World-writable and group/world-readable deny files (0666, 0644, 0640) all fail closed
        for bad_mode in (0o666, 0o644, 0o640):
            with self.subTest(mode=oct(bad_mode)):
                os.chmod(deny_file, bad_mode)
                with self.assertRaises(ContractError):
                    stdout_dlp.load_private_terms_from_env(
                        {"SHIT_DENY_FILE": str(deny_file)}
                    )
        os.chmod(deny_file, 0o600)

        # Symlinked deny file fails closed
        link = self.base / "deny-link.txt"
        link.symlink_to(deny_file)
        with self.assertRaises(ContractError):
            stdout_dlp.load_private_terms_from_env({"SHIT_DENY_FILE": str(link)})

    def test_assignment_controls_mask_both_halves_and_preserve_line_breaks(
        self,
    ) -> None:
        for field, value in _ASSIGNMENTS:
            with self.subTest(field=field, value=value):
                sample = f"before\r\n{field}={value}\rafter\n"
                out, summary = stdout_dlp.redact_text(sample)
                self.assertTrue(summary.redacted)
                self.assertNotIn(_LEFT, out)
                self.assertNotIn(_RIGHT, out)
                self.assertEqual(
                    out, f"before\r\n{field}=[REDACTED:assignment]\rafter\n"
                )

    def test_ansi_projection_preserves_raw_offsets_and_line_breaks(self) -> None:
        for control in (
            "\x1b[38;5;123m",
            "\x9b?25l",
            "\x1b]0;title\x07",
            "\x1b]0;ti\r\ntle\x1b\\",
            "\x1bPline\nbreak\x1b\\",
            "\x9d8;;link\x9c",
            "\x1bPdata\x1b\\",
            "\x1bXdata\x9c",
            "\x1b^data\x1b\\",
            "\x1b_data\x9c",
            "\x1bM",
            "\x1b~",
            "\x1b !0",
            "\x1b[?25 $p",
            "\x90data\x07more\x9c",
        ):
            with self.subTest(control=control):
                sample = f"a{control}\ufb01\r\n"
                end = 1 + len(control)
                self.assertEqual(
                    stdout_dlp._normalize_with_map(sample),
                    ("afi\r\n", [0, end, end, end + 1, end + 2]),
                )

    def test_ansi_inside_assignments_whole_and_split(self) -> None:
        for control in (
            "\x1b[31m",
            "\x9b0m",
            "\x1b]0;title\x07",
            "\x1b]8;;" + "x" * 512 + "\x1b\\",
        ):
            with self.subTest(control_length=len(control)):
                value = _fixture(_LEFT, control, _RIGHT)
                sample = f"before\r\npassword={value}\nafter"
                expected = "before\r\npassword=[REDACTED:assignment]\nafter"
                self.assertEqual(stdout_dlp.redact_text(sample)[0], expected)
                redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
                streamed = "".join(redactor.feed(ch) for ch in sample)
                self.assertEqual(streamed + redactor.flush(), expected)

    def test_ansi_inside_github_token_whole_and_split(self) -> None:
        for kind, token in (
            (
                "SGR",
                _fixture(
                    FAKE_GH[:10], "\x1b[31m", FAKE_GH[10:24], "\x1b[0m", FAKE_GH[24:]
                ),
            ),
            ("OSC", _fixture(FAKE_GH[:10], "\x1b]0;label\x07", FAKE_GH[10:])),
            ("DECSC", _fixture(FAKE_GH[:2], "\x1b7", FAKE_GH[2:])),
            ("SCS", _fixture(FAKE_GH[:2], "\x1b(B", FAKE_GH[2:])),
        ):
            with self.subTest(kind=kind):
                sample = f"before {token} after" + "." * 96
                expected = "before [REDACTED:secret] after" + "." * 96
                self.assertEqual(stdout_dlp.redact_text(sample)[0], expected)
                redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
                streamed = "".join(redactor.feed(ch) for ch in sample)
                self.assertEqual(streamed + redactor.flush(), expected)

    def test_ansi_formatting_and_unterminated_control_at_eof(self) -> None:
        redactor = stdout_dlp.StreamRedactor()
        styled = "\x1b[32mok\x1b[0m\r\n"
        self.assertEqual(redactor.feed(styled + "\x1b]"), "")
        self.assertEqual(redactor.feed("x" * stdout_dlp.MAX_WINDOW_STEP), "")
        self.assertEqual(redactor.flush(), styled)
        self.assertEqual(redactor.feed("next") + redactor.flush(), "next")

    def test_ansi_intermediates_buffered_only_up_to_cap(self) -> None:
        for length in (stdout_dlp._MAX_ANSI_RUN, stdout_dlp._MAX_ANSI_RUN + 1):
            with self.subTest(length=length):
                control = "\x1b" + "(" * (length - 2) + "B"
                expected = control if length == stdout_dlp._MAX_ANSI_RUN else ""
                redactor = stdout_dlp.StreamRedactor()
                streamed = "".join(redactor.feed(ch) for ch in control)
                self.assertEqual(streamed + redactor.flush(), expected)
        self.assertEqual(stdout_dlp.redact_text("text\x1b(")[0], "text")

    def test_json_quoted_secret_assignments_redacted_including_1_byte_chunks(
        self,
    ) -> None:
        payload = json.dumps({"password": FAKE_PASSWORD, "api_key": FAKE_API + "!"})
        out, summary = stdout_dlp.redact_text(payload)
        self.assertTrue(summary.redacted)
        self.assertNotIn(FAKE_PASSWORD, out)
        self.assertNotIn(FAKE_API, out)
        self.assertEqual(out.count("[REDACTED:assignment]"), 2)

        # Streaming 1-byte split-chunk check
        redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
        streamed = "".join(redactor.feed(ch) for ch in payload) + redactor.flush()
        self.assertNotIn(FAKE_PASSWORD, streamed)
        self.assertNotIn(FAKE_API, streamed)
        self.assertEqual(streamed.count("[REDACTED:assignment]"), 2)

    def test_multiline_custom_term_whole_and_streamed(self) -> None:
        policy = dlp_policy.validate_policy({"custom_terms": ["Project Codename"]})
        before, after = "log " * 20, " end" * 20
        for separator in ("\n", "\r", "\r\n", " ", "\t", " \r\n\t" + " " * 80):
            with self.subTest(separator=separator):
                sample = before + "PROJECT" + separator + "Codename" + after
                expected = before + "[REDACTED:private-term]" + after
                self.assertEqual(
                    stdout_dlp.redact_text(sample, policy=policy)[0], expected
                )
                redactor = stdout_dlp.StreamRedactor(policy=policy, overlap_chars=64)
                streamed = "".join(redactor.feed(ch) for ch in sample)
                self.assertEqual(streamed + redactor.flush(), expected)

    def test_json_scalar_secrets_in_logs_whole_and_streamed(self) -> None:
        public = {"title": "abc", "count": 7, "has_password": False, "password": None}
        secrets = {
            "password": _fixture("12", "34"),
            "pin": int(_fixture("7")),
            "api_key": _fixture("a", "bc"),
            "token": _fixture("a", '"', "b"),
        }
        before, after = "log " * 4200, " end" * 20
        separators = (",", ":")
        sample = before + json.dumps([secrets, public], separators=separators) + after
        masked = dict.fromkeys(secrets, "[REDACTED:assignment]")
        expected = before + json.dumps([masked, public], separators=separators) + after
        self.assertEqual(stdout_dlp.redact_text(sample)[0], expected)
        redactor = stdout_dlp.StreamRedactor(overlap_chars=64)
        streamed = redactor.feed(before)
        streamed += "".join(redactor.feed(ch) for ch in sample[len(before) :])
        self.assertEqual(streamed + redactor.flush(), expected)

    def test_nfkd_diacritic_and_casefold_parity_matches_dlp_policy_custom_terms(
        self,
    ) -> None:
        policy = dlp_policy.validate_policy(
            {"custom_terms": ["Caf\u00e9Secret", "Stra\u00dfe"]}
        )
        for variant in (
            "visit Caf\u00e9Secret now",
            "visit Cafe\u0301Secret now",
            "visit CAFESECRET now",
            "address on Stra\u00dfe 42",
            "address on STRASSE 42",
            "address on St\u200bra\u00dfe 42",
        ):
            with self.subTest(variant=variant):
                out, summary = stdout_dlp.redact_text(variant, policy=policy)
                self.assertTrue(summary.redacted)
                self.assertIn("[REDACTED:private-term]", out)
                self.assertNotIn("secret", out.lower())
                self.assertNotIn("stra", out.lower())
        stream_text = "meet at Stra\u00dfe tonight"
        redactor = stdout_dlp.StreamRedactor(overlap_chars=64, policy=policy)
        streamed = "".join(redactor.feed(ch) for ch in stream_text) + redactor.flush()
        self.assertEqual(streamed, "meet at [REDACTED:private-term] tonight")

    def test_block_mode_is_sticky_across_subsequent_feed_and_flush(self) -> None:
        redactor = stdout_dlp.StreamRedactor(mode="block", overlap_chars=64)
        with self.assertRaises(stdout_dlp.DlpBlockedError):
            redactor.feed(f"leak={FAKE_GH} " + ("x" * 200))
        with self.assertRaises(stdout_dlp.DlpBlockedError):
            redactor.feed("harmless follow-up chunk")
        with self.assertRaises(stdout_dlp.DlpBlockedError):
            redactor.flush()

    def test_redact_stream_and_file_atomic_0600_and_confinement(self) -> None:
        buf_in = io.StringIO(f"token={FAKE_GH}\n")
        buf_out = io.StringIO()
        summary = stdout_dlp.redact_stream(buf_in, buf_out, chunk_size=5)
        self.assertTrue(summary.redacted)
        self.assertNotIn(FAKE_GH, buf_out.getvalue())

        src = self.base / "worker.log"
        dst = self.base / "worker.redacted.log"
        src.write_text(f"output {FAKE_AWS}\n", encoding="utf-8")
        file_summary = stdout_dlp.redact_file(src, dst)
        self.assertTrue(file_summary.redacted)
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
        self.assertNotIn(FAKE_AWS, dst.read_text(encoding="utf-8"))

        # Symlink source refused
        link = self.base / "sym.log"
        link.symlink_to(src)
        with self.assertRaises(stdout_dlp.DlpRedactionError):
            stdout_dlp.redact_file(link, self.base / "out2.log")

        # Hardlink source refused
        hard = self.base / "hard.log"
        os.link(src, hard)
        with self.assertRaises(stdout_dlp.DlpRedactionError):
            stdout_dlp.redact_file(hard, self.base / "out3.log")


class SharedContextIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.repo = self.base / "sample-repo"
        self.repo.mkdir()
        (self.repo / "app.py").write_text(
            "class Worker:\n    def run(self):\n        return 1\n\ndef helper():\n    return 2\n",
            encoding="utf-8",
        )
        (self.repo / "README.md").write_text(
            "# Overview\n\n## Architecture\nClean docs.\n", encoding="utf-8"
        )
        (self.repo / "ops.sh").write_text(
            "#!/usr/bin/env bash\nrun_check() {\n  true\n}\n", encoding="utf-8"
        )
        (self.repo / "leaked.txt").write_text(f"oops {FAKE_GH}\n", encoding="utf-8")
        (self.repo / ".env").write_text(
            _fixture("SECRET", "=", "should-never-index\n"), encoding="utf-8"
        )

    def test_json_depth_manifest_and_cache(self) -> None:
        bundle_fd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, bundle_fd)
        manifest = self.base / "manifest.json"
        for raw, failure in (
            (b"[" * 2000 + b"]" * 2000, None),
            (b"[]", RecursionError),
        ):
            manifest.touch()
            manifest.chmod(0o600)
            manifest.write_bytes(raw)
            manifest.chmod(0o400)
            with mock.patch.object(
                json, "loads", wraps=json.loads, side_effect=failure
            ) as decoder:
                with self.assertRaisesRegex(
                    shared_index.BundleIntegrityError, "bounded JSON"
                ):
                    shared_index._read_verified_manifest(bundle_fd)
                with self.assertRaisesRegex(
                    shared_index.ContextIndexError, "bounded JSON"
                ):
                    shared_index._parse_json_array(raw, max_bytes=8192, label="issues")
                self.assertEqual(decoder.call_count, 2 if failure else 0)

    def test_build_verify_read_symbols_and_dlp_skip(self) -> None:
        bundle = self.base / "bundle-1"
        issues = self.base / "issues.json"
        issues.write_text(
            json.dumps(
                [
                    {"number": 434, "title": "Clean issue"},
                    {
                        "number": 999,
                        "meta": {"api_key": FAKE_API + "!"},
                    },
                ]
            ),
            encoding="utf-8",
        )
        snapshot = self.base / "snapshot.json"
        snapshot.write_text(
            json.dumps(
                [
                    {"id": "m1", "data_class": "public", "note": "public fact"},
                    {"id": "m2", "data_class": "private", "note": "private fact"},
                    {"id": "m3", "data_class": "sensitive", "note": "top secret"},
                    {"id": "m4", "data_class": "public", "note": f"bad {FAKE_AWS}"},
                ]
            ),
            encoding="utf-8",
        )

        report = shared_index.build_bundle(
            self.repo,
            bundle,
            swarm_id="swarm-434",
            data_class="private",
            issues_json=issues,
            memory_snapshot_json=snapshot,
            now=dt.datetime(2026, 12, 30, 12, 0, tzinfo=dt.UTC),
        )
        self.assertEqual(report.file_mode, "0400")
        self.assertEqual(report.file_count, 3)  # app.py, README.md, ops.sh
        self.assertEqual(report.issues_count, 1)  # issue 999 skipped via DLP
        self.assertEqual(report.snapshot_count, 2)
        self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((bundle / "manifest.json").stat().st_mode), 0o400)

        manifest_raw = (bundle / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_GH, manifest_raw)
        self.assertNotIn(FAKE_AWS, manifest_raw)
        self.assertNotIn(FAKE_API, manifest_raw)
        self.assertNotIn("top secret", manifest_raw)

        ver = shared_index.verify_bundle(bundle)
        self.assertTrue(ver.verified)
        self.assertEqual(ver.exit_code, 0)

        # Cross-class read isolation: public/internal worker refused on private bundle
        ver_iso = shared_index.verify_bundle(bundle, max_data_class="internal")
        self.assertFalse(ver_iso.verified)
        with self.assertRaises(shared_index.BundleIsolationError):
            shared_index.read_bundle_file(bundle, "app.py", max_data_class="public")
        with self.assertRaises(shared_index.BundleIsolationError):
            shared_index.search_bundle_symbols(
                bundle, "Worker", max_data_class="internal"
            )

        # Same or stricter worker reads cleanly
        content = shared_index.read_bundle_file(
            bundle, "app.py", max_data_class="private"
        )
        self.assertIn("class Worker:", content)
        syms = shared_index.search_bundle_symbols(
            bundle, "Worker", max_data_class="sensitive"
        )
        self.assertEqual({s["name"] for s in syms}, {"Worker", "Worker.run"})
        sh_syms = shared_index.search_bundle_symbols(bundle, "run_check")
        self.assertEqual(sh_syms[0]["path"], "ops.sh")

    _ESC_FIELDS = (
        ("note", _fixture(FAKE_GH[:2], "\x1b7", FAKE_GH[2:])),
        ("note", _fixture(FAKE_GH[:2], "\x1b(B", FAKE_GH[2:])),
    )
    _SENSITIVE_FIELDS = (
        *_ESC_FIELDS,
        ("password", _fixture("short", "123")),
        ("password", 1234),
        ("auth", {"pin": 9876}),
        ("passwords", [1234]),
        ("tokens", ["abc"]),
        ("token", 987654),
        ("password", 12.34),
        ("password", 0),
        ("api_key", _fixture("abc", "123")),
        ("Api.Key", "!"),
        ("auth-Header", [{"inner": ["x"]}]),
        ("session id", "1"),
        ("pw\x1b[31md", "a"),
        ("note", _fixture(FAKE_GH[:10], "\x1b[31m", FAKE_GH[10:])),
        ("note", _fixture(FAKE_GH[:10], "\x1b]0;label\x07", FAKE_GH[10:])),
    )

    @staticmethod
    def _cache_record(field: str, value: Any) -> dict[str, Any]:
        if field in ("password", "auth", "passwords", "tokens", "token"):
            return {"data_class": "public", field: value}
        return {"data_class": "public", "meta": [{field: value}]}

    def test_json_item_dlp(self) -> None:
        def scan(record: dict[str, Any]) -> list[str]:
            return shared_index._scan_json_item_dlp(
                record, deny_terms=(), allow_terms=(), redact_private=True
            )

        for field, value in self._SENSITIVE_FIELDS:
            with self.subTest(field=field, value=value):
                self.assertTrue(scan(self._cache_record(field, value)))
        with mock.patch.object(stdout_dlp, "MAX_WINDOW_STEP", 1):
            for pair in self._ESC_FIELDS:
                self.assertTrue(scan(self._cache_record(*pair)))
        self.assertFalse(scan({"title": 1234, "password": None, "has_password": False}))

    def test_public_bundle_excludes_nested_assignments_from_both_caches(self) -> None:
        clean = {
            "data_class": "public",
            "title": _fixture("short", "123"),
            "password": "[REDACTED]",
            "cookie": "\x1b[0m \t",
        }
        allowed = [
            clean,
            {
                "data_class": "public",
                "title": 1234,
                "password": None,
                "has_password": False,
                "shipping": 42,
            },
        ]
        entries = allowed.copy()
        for field, value in self._SENSITIVE_FIELDS:
            entries.append(self._cache_record(field, value))
        for field, value in _ASSIGNMENTS:
            for nested in ({field: value}, {"note": f"{field}={value}"}):
                entries.append({"data_class": "public", "meta": [nested]})
        entries.append({"data_class": "public", "meta": [{"note": FAKE_GH}]})
        source = self.base / "records.json"
        source.write_text(json.dumps(entries), encoding="utf-8")
        bundle = self.base / "public-records"
        shared_index.build_bundle(
            self.repo,
            bundle,
            swarm_id="public-records",
            data_class="public",
            include_paths=["app.py"],
            issues_json=source,
            memory_snapshot_json=source,
        )
        manifest = shared_index.load_verified_manifest(bundle)
        for cache in ("issues_cache", "memory_snapshot"):
            with self.subTest(cache=cache):
                self.assertEqual(manifest[cache], allowed)
                skipped = {item["path"] for item in manifest["skipped_dlp"]}
                for index in range(len(allowed), len(entries)):
                    self.assertIn(f"{cache}[{index}]", skipped)

    def test_rehashed_public_blob_rejected_by_dlp_on_load_and_read(self) -> None:
        bundle = self.base / "public-blob"
        shared_index.build_bundle(
            self.repo,
            bundle,
            swarm_id="public-blob",
            data_class="public",
            include_paths=["app.py"],
        )
        doc = shared_index.load_verified_manifest(bundle)
        entry = doc["files"][0]
        blob = bundle / "blobs" / entry["sha256"]
        raw = blob.read_bytes() + f"# {FAKE_GH}\n".encode()
        digest = hashlib.sha256(raw).hexdigest()
        blob.chmod(0o600)
        blob.write_bytes(raw)
        blob.chmod(0o400)
        blob.rename(blob.with_name(digest))
        entry.update(sha256=digest, bytes=len(raw), lines=len(raw.splitlines()))
        doc["total_bytes"] = len(raw)
        doc["manifest_sha256"] = shared_index._manifest_digest(doc)
        path = bundle / "manifest.json"
        path.chmod(0o600)
        path.write_text(shared_index._canonical_json(doc) + "\n", encoding="utf-8")
        path.chmod(0o400)

        with self.assertRaisesRegex(
            shared_index.BundleIntegrityError, "blob failed DLP"
        ):
            shared_index.load_verified_manifest(bundle)
        with self.assertRaisesRegex(
            shared_index.BundleIntegrityError, "blob failed DLP"
        ):
            shared_index.read_bundle_file(bundle, "app.py")

    def _assert_rehashed_manifest_rejected(
        self, bundle: Path, doc: dict[str, Any]
    ) -> None:
        doc["manifest_sha256"] = shared_index._manifest_digest(doc)
        path = bundle / "manifest.json"
        path.chmod(0o600)
        path.write_text(shared_index._canonical_json(doc) + "\n", encoding="utf-8")
        path.chmod(0o400)
        with self.assertRaisesRegex(
            shared_index.BundleIntegrityError, "manifest failed DLP"
        ):
            shared_index.load_verified_manifest(bundle)
        with self.assertRaises(shared_index.BundleIntegrityError):
            shared_index.search_bundle_symbols(bundle, "Worker")

    @mock.patch.object(stdout_dlp, "MAX_WINDOW_STEP", 1)
    def test_split_escape_sequences_in_cache_records(self) -> None:
        entries = [self._cache_record(*pair) for pair in self._ESC_FIELDS]
        source = self.base / "split.json"
        source.write_text(json.dumps(entries), encoding="utf-8")
        bundle = self.base / "split"
        shared_index.build_bundle(
            self.repo,
            bundle,
            swarm_id="split",
            data_class="public",
            include_paths=["app.py"],
            issues_json=source,
            memory_snapshot_json=source,
        )
        manifest = shared_index.load_verified_manifest(bundle)
        for cache in ("issues_cache", "memory_snapshot"):
            self.assertEqual(manifest[cache], [])
            for entry in entries:
                with self.subTest(cache=cache, entry=entry):
                    self._assert_rehashed_manifest_rejected(
                        bundle, {**manifest, cache: [entry]}
                    )

    def test_verified_readers_rescan_cached_records_and_symbol_names(self) -> None:
        bundle = self.base / "verified-records"
        shared_index.build_bundle(
            self.repo,
            bundle,
            swarm_id="verified-records",
            data_class="public",
            include_paths=["app.py"],
        )
        self.assertTrue(shared_index.search_bundle_symbols(bundle, "Worker"))
        path = bundle / "manifest.json"
        original = path.read_text(encoding="utf-8")
        for target in ("issues_cache", "memory_snapshot", "symbols"):
            fields = (*_ASSIGNMENTS, ("note", FAKE_GH))
            if target != "symbols":
                fields += self._SENSITIVE_FIELDS
            for field, value in fields:
                with self.subTest(target=target, field=field, value=value):
                    doc = json.loads(original)
                    if target == "symbols":
                        doc["files"][0]["symbols"][0]["name"] = f"{field}={value}"
                    else:
                        doc[target].append(self._cache_record(field, value))
                    self._assert_rehashed_manifest_rejected(bundle, doc)

    def test_data_class_path_policy_and_world_readable_guards(self) -> None:
        (self.repo / "internal-only.py").write_text("x = 1\n", encoding="utf-8")
        policy = dlp_policy.validate_policy(
            {
                "data_class": "public",
                "private_paths": ["internal-only.py"],
                "custom_terms": ["SecretOrgTerm"],
            }
        )
        (self.repo / "has-term.txt").write_text(
            "contains SecretOrgTerm\n", encoding="utf-8"
        )

        # dlp.data_class / default_data_class floor cannot be relaxed by bundle data_class
        for stricter_raw in (
            {"data_class": "sensitive"},
            {"data_class": "private"},
            {
                "private_paths": ["internal-only.py"]
            },  # unset data_class -> default private
        ):
            stricter_dlp = dlp_policy.validate_policy(stricter_raw)
            with self.subTest(stricter=stricter_raw), self.assertRaises(ContractError):
                shared_index.build_bundle(
                    self.repo,
                    self.base / "b-floor-violation",
                    swarm_id="s-floor",
                    data_class="public",
                    dlp=stricter_dlp,
                    world_readable=True,
                    include_paths=["app.py"],
                )

        # world_readable on non-public refused
        with self.assertRaises(ContractError):
            shared_index.build_bundle(
                self.repo,
                self.base / "b-bad-wr",
                swarm_id="s1",
                data_class="private",
                world_readable=True,
                include_paths=["app.py"],
            )

        # world_readable without include_paths or path_policy refused
        with self.assertRaises(ContractError):
            shared_index.build_bundle(
                self.repo,
                self.base / "b-unscoped",
                swarm_id="s1",
                data_class="public",
                world_readable=True,
            )

        # Scoped public world_readable works with 0444/0755 and excludes private_paths + custom_terms
        pub_bundle = self.base / "b-pub"
        report = shared_index.build_bundle(
            self.repo,
            pub_bundle,
            swarm_id="s-pub",
            data_class="public",
            dlp=policy,
            world_readable=True,
        )
        self.assertEqual(report.file_mode, "0444")
        manifest = shared_index.load_verified_manifest(
            pub_bundle, max_data_class="public"
        )
        paths = {f["path"] for f in manifest["files"]}
        self.assertIn("app.py", paths)
        self.assertNotIn("internal-only.py", paths)
        self.assertNotIn("has-term.txt", paths)

    def test_credential_filenames_and_issues_json_data_class_isolation(self) -> None:
        # Credential-named files (mixed/upper case too) without secret regex body are excluded
        cred_names = (
            ".netrc",
            ".pgpass",
            ".htpasswd",
            "id_rsa",
            "ID_RSA",
            "key.pem",
            "BACKUP.PEM",
            ".ENV",
        )
        for cred_name in cred_names:
            (self.repo / cred_name).write_text("plain text body\n", encoding="utf-8")

        issues = self.base / "classed-issues.json"
        issues.write_text(
            json.dumps(
                [
                    {"number": 1, "title": "Public issue", "data_class": "public"},
                    {"number": 2, "title": "Unlabeled defaults private"},
                    {"number": 3, "title": "Private issue", "data_class": "private"},
                    {
                        "number": 4,
                        "title": "Sensitive issue",
                        "data_class": "sensitive",
                    },
                    {"number": 5, "title": "Invalid class", "data_class": "unknown"},
                ]
            ),
            encoding="utf-8",
        )
        b_pub = self.base / "bundle-pub-iso"
        report = shared_index.build_bundle(
            self.repo,
            b_pub,
            swarm_id="s-iso",
            data_class="public",
            issues_json=issues,
        )
        # Only explicitly public issue #1 enters a public bundle; unlabeled #2 defaults fail-closed to private
        self.assertEqual(report.issues_count, 1)
        manifest = shared_index.load_verified_manifest(b_pub, max_data_class="public")
        indexed_paths = {f["path"] for f in manifest["files"]}
        for cred_name in cred_names:
            self.assertNotIn(cred_name, indexed_paths)
        raw_manifest = (b_pub / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn("Unlabeled defaults private", raw_manifest)
        self.assertNotIn("Private issue", raw_manifest)
        self.assertNotIn("Sensitive issue", raw_manifest)
        self.assertNotIn("Invalid class", raw_manifest)

        # Explicit include_paths on uppercase credential filenames fail closed
        for cred_inc in (".netrc", "ID_RSA", "BACKUP.PEM"):
            with (
                self.subTest(cred=cred_inc),
                self.assertRaises(shared_index.ContextIndexError),
            ):
                shared_index.build_bundle(
                    self.repo,
                    self.base / f"bundle-cred-{cred_inc.replace('.', '_')}",
                    swarm_id="s-cred",
                    include_paths=[cred_inc],
                )

        # Manifest tamper injecting unlabeled (defaults private) or sensitive entry into public issues_cache fails
        for smuggled in (
            {"number": 98, "title": "unlabeled smuggled"},
            {"number": 99, "title": "smuggled", "data_class": "sensitive"},
        ):
            with self.subTest(smuggled=smuggled):
                doc = json.loads(raw_manifest)
                doc["issues_cache"].append(smuggled)
                doc["manifest_sha256"] = shared_index._manifest_digest(doc)
                m_path = b_pub / "manifest.json"
                os.chmod(m_path, 0o600)
                m_path.write_text(
                    shared_index._canonical_json(doc) + "\n", encoding="utf-8"
                )
                os.chmod(m_path, 0o400)
                with self.assertRaises(shared_index.BundleIsolationError):
                    shared_index.load_verified_manifest(b_pub)

    def test_tamper_writable_extra_blob_and_symlink_verification_fails_closed(
        self,
    ) -> None:
        bundle = self.base / "bundle-tamper"
        shared_index.build_bundle(
            self.repo,
            bundle,
            swarm_id="s-tamper",
            data_class="private",
            include_paths=["app.py"],
        )
        manifest = shared_index.load_verified_manifest(bundle)
        blob_digest = manifest["files"][0]["sha256"]
        blob_path = bundle / "blobs" / blob_digest

        # 1. Writable mode on blob -> fails verification
        os.chmod(blob_path, 0o600)
        self.assertFalse(shared_index.verify_bundle(bundle).verified)
        with self.assertRaises(shared_index.BundleIntegrityError):
            shared_index.read_bundle_file(bundle, "app.py")

        # 2. Flipped byte in blob (even restored to 0400) -> SHA-256 mismatch
        orig_blob = blob_path.read_bytes()
        blob_path.write_bytes(orig_blob + b" ")
        os.chmod(blob_path, 0o400)
        self.assertFalse(shared_index.verify_bundle(bundle).verified)

        # Restore blob
        os.chmod(blob_path, 0o600)
        blob_path.write_bytes(orig_blob)
        os.chmod(blob_path, 0o400)
        self.assertTrue(shared_index.verify_bundle(bundle).verified)

        # 3. Extra untracked file in bundle root -> fails verification
        extra = bundle / "sneaky.txt"
        extra.write_text("hi", encoding="utf-8")
        self.assertFalse(shared_index.verify_bundle(bundle).verified)
        extra.unlink()

        # 4. Bundle inside repo root -> refused
        with self.assertRaises(ContractError):
            shared_index.build_bundle(
                self.repo,
                self.repo / "nested-bundle",
                swarm_id="s-bad",
            )

        # 5. Secret-bearing filename is redacted in manifest
        secret_file = self.repo / f"{FAKE_GH}.txt"
        secret_file.write_text("clean body\n", encoding="utf-8")
        b2 = self.base / "bundle-secret-name"
        shared_index.build_bundle(self.repo, b2, swarm_id="s-name")
        raw_manifest = (b2 / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn(FAKE_GH, raw_manifest)
        self.assertIn("<redacted-path:", raw_manifest)

        # 6. Duplicate keys in issues_json rejected fail-closed and partial bundle cleaned up
        bad_issues = self.base / "dup-issues.json"
        bad_issues.write_text('[{"id": 1, "id": 2}]', encoding="utf-8")
        partial_bundle = self.base / "bundle-partial-cleanup"
        with self.assertRaises(shared_index.ContextIndexError):
            shared_index.build_bundle(
                self.repo,
                partial_bundle,
                swarm_id="s-cleanup",
                include_paths=["app.py"],
                issues_json=bad_issues,
            )
        self.assertFalse(partial_bundle.exists())

    def test_portability_pure_ascii_and_no_em_dash(self) -> None:
        targets = (
            ROOT / "shit" / "budgets.py",
            ROOT / "shit" / "stdout_dlp.py",
            ROOT / "shit" / "shared_index.py",
            ROOT / "docs" / "config.md",
        )
        for path in targets:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", text)
                if path.suffix == ".py":
                    self.assertTrue(text.isascii(), f"{path.name} contains non-ASCII")

    def test_refuse_symlink_repo_root_and_ancestor(self) -> None:
        alias = self.base / "alias"
        alias.symlink_to(self.repo, target_is_directory=True)
        (self.repo / "nested").mkdir()
        bundle = self.base / "bundle"
        for path in (alias, alias / "nested"):
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(shared_index.ContextIndexError, "symbolic link"),
            ):
                shared_index.build_bundle(path, bundle, swarm_id="linked")
            self.assertFalse(bundle.exists())

    def test_root_swap_before_open_fails_identity_check(self) -> None:
        bundle = self.base / "bundle"

        def replace_then_open(path: Path) -> int | None:
            self.repo.rename(self.base / "original")
            self.repo.mkdir()
            return dlp_policy.open_dir_nofollow(path)

        with (
            mock.patch.object(shared_index, "open_dir_nofollow", replace_then_open),
            self.assertRaisesRegex(
                shared_index.ContextIndexError, "changed before open"
            ),
        ):
            shared_index.build_bundle(self.repo, bundle, swarm_id="swapped")
        self.assertFalse(bundle.exists())

    def test_walk_classification_and_reads_share_one_root(self) -> None:
        bundle = self.base / "bundle"
        nested = self.repo / "nested"
        nested.mkdir()
        (nested / "data.txt").write_text("original", encoding="utf-8")
        walk = shared_index._walk_repo_files

        def replace_after_walk(root_fd: int, max_files: int) -> list[str]:
            paths = walk(root_fd, max_files)
            self.repo.rename(self.base / "original")
            self.repo.mkdir()
            (self.repo / "nested").symlink_to(self.base, target_is_directory=True)
            (self.repo / "app.py").write_text("replacement", encoding="utf-8")
            return paths

        with mock.patch.object(shared_index, "_walk_repo_files", replace_after_walk):
            shared_index.build_bundle(
                self.repo,
                bundle,
                swarm_id="pinned",
                path_policy=dlp_policy.PathPolicy(private_paths=("app.py",)),
            )
        self.assertEqual(
            shared_index.read_bundle_file(bundle, "nested/data.txt"), "original"
        )
        self.assertIn("class Worker:", shared_index.read_bundle_file(bundle, "app.py"))

    def test_pinned_helpers_survive_root_rename(self) -> None:
        nested = self.repo / "nested"
        nested.mkdir()
        (nested / "file.txt").write_bytes(b"original")
        root_fd = os.open(self.repo, shared_index._DIR_FLAGS)
        self.addCleanup(os.close, root_fd)
        self.repo.rename(self.base / "original")
        nested.mkdir(parents=True)
        (nested / "file.txt").write_bytes(b"replacement")
        (nested / "extra.txt").touch()
        paths = shared_index._walk_repo_files(root_fd, max_files=10)
        self.assertIn("nested/file.txt", paths)
        self.assertNotIn("nested/extra.txt", paths)
        self.assertEqual(
            shared_index._read_confined_repo_file(root_fd, "nested/file.txt", 32),
            (b"original", ""),
        )

    def test_flat_directory_candidate_limit(self) -> None:
        for i in range(12):
            (self.repo / f"{i:02}.txt").touch()
        root_fd = os.open(self.repo, shared_index._DIR_FLAGS)
        self.addCleanup(os.close, root_fd)
        self.assertEqual(
            shared_index._walk_repo_files(root_fd, max_files=1),
            ["00.txt", "01.txt", "02.txt", "03.txt"],
        )


if __name__ == "__main__":
    unittest.main()
