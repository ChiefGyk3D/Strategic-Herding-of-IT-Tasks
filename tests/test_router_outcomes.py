import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401

from shit.lead_advice import advise
from shit.router_activity import locked_file
from shit.router_telemetry import record, report

ROW = {
    "deterministic_tier": "T2_STANDARD",
    "model": "standard",
    "effort": "medium",
    "escalated": False,
    "rounds_to_clear": 1,
    "quota_pct_delta": 0.5,
}


def _advice(tmp_path, event, **kwargs):
    options = {"pace": 0.5, "session": "private-session", "task_class": "lead"}
    cfg = {"lead_model": "complex", "pace_cap": 1, "activity_path": tmp_path / "log"}
    return advise(cfg, event, **(options | kwargs))


class RouterOutcomeTests(unittest.TestCase):
    def test_local_outcomes(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            path = tmp_path / "results.jsonl"
            self.assertEqual(report(path), {"count": 0, "groups": []})
            record(path, ROW)
            record(
                path, dict(ROW, escalated=True, rounds_to_clear=3, quota_pct_delta=1)
            )
            record(path, dict(ROW, model="alternate"))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(path.read_bytes().splitlines()[0]), ROW)
            result = report(path)
            self.assertEqual(result["count"], 3)
            self.assertEqual(len(result["groups"]), 2)
            self.assertEqual(
                result["groups"][1],
                {
                    "deterministic_tier": "T2_STANDARD",
                    "model": "standard",
                    "effort": "medium",
                    "count": 2,
                    "escalation_rate": 0.5,
                    "mean_rounds_to_clear": 2,
                    "mean_quota_pct_delta": 0.75,
                },
            )

    def test_invalid_input_never_written(self):
        for row in [
            None,
            list(ROW),
            [],
            1,
            "data",
            {},
            dict(ROW, prompt="private"),
            dict(ROW, model="invalid\nname"),
            dict(ROW, deterministic_tier=[]),
            dict(ROW, effort={}),
            dict(ROW, escalated=1),
            dict(ROW, rounds_to_clear=True),
            dict(ROW, rounds_to_clear=-1),
            dict(ROW, quota_pct_delta=True),
            dict(ROW, quota_pct_delta=float("inf")),
            dict(ROW, quota_pct_delta=101),
        ]:
            with self.subTest(row=row), tempfile.TemporaryDirectory() as directory:
                tmp_path = Path(directory)
                path = tmp_path / "results"
                with self.assertRaises(ValueError):
                    record(path, row)
                self.assertFalse(path.exists())

    def test_bad_jsonl_never_misreported(self):
        for bad in [b"[]\n", b"null\n", b'{"model":"x","model":"y"}\n', b'{"model"']:
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as directory:
                tmp_path = Path(directory)
                path = tmp_path / "results"
                record(path, ROW)
                with path.open("ab") as f:
                    f.write(bad)
                with self.assertRaises(ValueError):
                    report(path)

    def test_refuse_unsafe_outcome_file(self):
        for kind in ["symlink", "hardlink", "fifo", "mode"]:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                tmp_path = Path(directory)
                path = tmp_path / "results"
                target = tmp_path / "other"
                target.touch(mode=0o600)
                if kind == "symlink":
                    path.symlink_to(target)
                elif kind == "hardlink":
                    path.hardlink_to(target)
                elif kind == "fifo":
                    os.mkfifo(path, mode=0o600)
                else:
                    path.touch()
                    path.chmod(0o644)
                for function, args in ((report, (path,)), (record, (path, ROW))):
                    with self.assertRaises((ValueError, OSError)):
                        function(*args)
                self.assertFalse(target.read_bytes())

    def test_shift_and_session_suppression(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            event = {"host": {"active": {"modelName": "small"}}}
            self.assertIn("complex", _advice(tmp_path, event))
            self.assertIsNone(_advice(tmp_path, event))
            self.assertTrue(_advice(tmp_path, event, session="another"))
            self.assertIsNone(_advice(tmp_path, event))
            self.assertTrue(_advice(tmp_path, event, task_class="design-and-judgment"))
            self.assertTrue(_advice(tmp_path, event))
            self.assertFalse((tmp_path / "log").exists())
            for path in tmp_path.iterdir():
                self.assertNotIn(b"private-session", path.read_bytes())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_no_guessing_active_model(self):
        for event in [
            None,
            [],
            {},
            {"modelName": ""},
            {"modelName": "complex"},
            {"host": 0, "modelName": "small"},
            {"host": {"active": {"modelName": "other"}}, "modelName": "small"},
            {"host": {"active": None}, "modelName": "small"},
        ]:
            with self.subTest(event=event), tempfile.TemporaryDirectory() as directory:
                tmp_path = Path(directory)
                self.assertIsNone(_advice(tmp_path, event))

    def test_pace_tier_and_advisory_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            event = {"modelName": "small"}
            for pace in (None, float("nan"), True, -1, 1):
                self.assertIsNone(_advice(tmp_path, event, pace=pace))
            for tier in ("T0_MECHANICAL", "CYBER_SECURITY", "unknown"):
                self.assertIsNone(_advice(tmp_path, event, tier=tier))
            self.assertTrue(_advice(tmp_path, event, tier="T3_COMPLEX"))
            (tmp_path / "missing").touch()
            self.assertIsNone(_advice(tmp_path / "missing", event))

    def test_advice_contention_does_not_consume_suggestion(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)

            event = {"host": {"active": {"modelName": "small"}}, "model": "complex"}
            with locked_file(tmp_path / "log.advice", append=True):
                self.assertIsNone(_advice(tmp_path, event))
            self.assertTrue(_advice(tmp_path, event))

    def test_torn_outcome_refuses_append(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            path = tmp_path / "results"
            path.touch(mode=0o600)
            path.write_bytes(b'{"incomplete":')
            with self.assertRaises(ValueError):
                record(path, ROW)
            self.assertEqual(path.read_bytes(), b'{"incomplete":')

    def test_symlink_directory_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            link = tmp_path / "symlink"
            link.symlink_to(tmp_path, target_is_directory=True)
            with self.assertRaises((ValueError, OSError)):
                record(link / "results", ROW)
            self.assertFalse((tmp_path / "results").exists())
