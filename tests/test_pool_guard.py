"""Tests for shit/pool_guard.py and `shit pool-guard` (#351).

Covers strict policy validation (unknown keys, bounds, duplicate JSON keys, symlinks, size, bad syntax),
snapshot loading in both schemas (staleness, future skew, symlink, FIFO, oversize, NaN, duplicate keys),
imbalance enforcement for lead and worker pools, security immunity, exempt subagents, warn mode, missing
snapshots, the CLI exit-code contract (including --help), a live run through scripts/failclosed_run.py for
Antigravity, and a revert proof that removing the spread check makes the core imbalance test fail.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import chdir
from dataclasses import replace
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

from shit import cli, cli_pool_guard, config, pool_guard
from shit.errors import ContractError

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "scripts" / "failclosed_run.py"
NOW = 1_800_000_000.0

POLICY = {
    "mode": "block",
    "pools": {
        "lead": {
            "role": "lead",
            "priority": 0,
            "command_hint": "launch the worker-a client",
            "match_models": ["lead-model", "lead-large*"],
        },
        "worker-a": {
            "role": "worker",
            "priority": 1,
            "command_hint": "run worker-a-cli",
            "match_models": ["a-model"],
            "match_commands": ["worker-a-cli"],
        },
        "worker-b": {
            "role": "worker",
            "priority": 2,
            "command_hint": "run worker-b-cli",
            "match_models": ["b-model"],
            "match_commands": ["worker-b-cli", "tools/run-b"],
        },
        "spill": {
            "role": "security",
            "priority": 3,
            "command_hint": "run sec-cli",
            "match_models": ["sec-model"],
            "match_commands": ["sec-cli"],
        },
    },
    "exempt_subagents": ["research"],
}


def policy(**overrides):
    raw = json.loads(json.dumps(POLICY))
    raw.update(overrides)
    return pool_guard.validate_policy(raw)


def snapshot(**pools):
    """Generic-schema snapshot: name -> (weekly, short) or (weekly, short, as_of)."""
    doc = {"pools": {}}
    for name, values in pools.items():
        weekly, short = values[0], values[1]
        as_of = values[2] if len(values) > 2 else NOW - 60
        doc["pools"][name.replace("_", "-")] = {
            "weekly_used_pct": weekly,
            "short_used_pct": short,
            "as_of": as_of,
        }
    return doc


def usage_of(doc, now=NOW):
    return pool_guard.Usage(pool_guard.parse_snapshot(json.dumps(doc).encode(), now))


def agent(model="lead-model", subagent="implementer", **extra):
    tool_input = {"model": model, "subagent_type": subagent, "prompt": "do the work"}
    tool_input.update(extra)
    return {"tool_name": "Agent", "tool_input": tool_input}


def shell(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def verdict(event, doc, pol=None, now=NOW):
    return pool_guard.evaluate_pool_event(
        event, pol or policy(), usage_of(doc, now), now=now
    )


class Workdir(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="pool-guard-test-")))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data, mode=0o600):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def config_file(self, raw=None, name="policy.json", **overrides):
        body = json.loads(json.dumps(POLICY)) if raw is None else raw
        body.update(overrides)
        return self.write(name, json.dumps({"pool_guard": body}))

    def snapshot_file(self, doc, name="snap.json"):
        return self.write(name, json.dumps(doc))


class PolicyValidation(Workdir):
    def test_defaults_match_the_documented_values(self):
        pol = pool_guard.default_policy()
        self.assertEqual(pol.mode, "block")
        self.assertEqual(pol.spread_pct, 8.0)
        self.assertEqual(
            (pol.short_window_hot_pct, pol.short_window_cool_pct), (80.0, 50.0)
        )
        self.assertEqual((pol.weekly_high_pct, pol.lockdown_pct), (70.0, 95.0))
        self.assertEqual(pol.stale_seconds, 1800)
        self.assertIsNone(pol.highwater_path)
        self.assertEqual(pol.highwater_jitter_seconds, 60)
        self.assertFalse(pol.fail_closed_on_missing)
        self.assertIs(pol.readiness_enabled, False)
        self.assertIs(pol.readiness_fail_closed, True)
        self.assertEqual(pol.readiness_stale_after_s, 300)
        self.assertEqual(pol.pools, ())
        self.assertEqual(
            pol.security_exempt_flags,
            ("--class security", "--class=security", "--class security-review"),
        )

    def test_unknown_keys_are_rejected_everywhere(self):
        for raw in (
            {"bogus": 1},
            {"pools": {"a": {"role": "worker", "bogus": 1}}},
        ):
            with self.subTest(raw=raw), self.assertRaises(pool_guard.PolicyError):
                pool_guard.validate_policy(raw)

    def test_invalid_bounds_and_types_are_rejected(self):
        bad = [
            {"mode": "maybe"},
            {"mode": True},
            {"spread_pct": 0},
            {"spread_pct": -1},
            {"spread_pct": 100.5},
            {"spread_pct": True},
            {"spread_pct": "8"},
            {"spread_pct": float("nan")},
            {"spread_pct": float("inf")},
            {"short_window_hot_pct": 101},
            {"short_window_hot_pct": 40, "short_window_cool_pct": 40},
            {"weekly_high_pct": 96},
            {"lockdown_pct": 0},
            {"stale_seconds": 0},
            {"stale_seconds": -5},
            {"fail_closed_on_missing": "yes"},
            {"readiness_enabled": 1},
            {"readiness_fail_closed": "false"},
            {"readiness_stale_after_s": True},
            {"readiness_stale_after_s": 0},
            {"readiness_stale_after_s": "300"},
            {"snapshot_path": ""},
            {"snapshot_path": 5},
            {"highwater_path": ""},
            {"highwater_path": 5},
            {"highwater_jitter_seconds": -1},
            {"highwater_jitter_seconds": 3601},
            {"highwater_jitter_seconds": True},
            {"pools": []},
            {"pools": {"Bad Name": {"role": "worker"}}},
            {"pools": {"a": {"role": "boss"}}},
            {"pools": {"a": {"priority": -1}}},
            {"pools": {"a": {"priority": 1.5}}},
            {"pools": {"a": {"command_hint": "two\nlines"}}},
            {"pools": {"a": {"match_models": ["x", "X"]}}},
            {"pools": {"a": {"match_models": ["a*b"]}}},
            {"pools": {"a": {"match_models": ["m"]}, "b": {"match_models": ["M"]}}},
            {"pools": {"a": {"match_commands": ["c"]}, "b": {"match_commands": ["c"]}}},
            {"default_pool": "ghost"},
            {"exempt_subagents": "research"},
            {"security_exempt_flags": [""]},
        ]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(pool_guard.PolicyError):
                pool_guard.validate_policy(raw)

    def test_valid_toml_and_json_files_load(self):
        for jitter in (0, 3600):
            self.assertEqual(
                policy(highwater_jitter_seconds=jitter).highwater_jitter_seconds, jitter
            )
        toml = (
            'schema_version = 1\n[pool_guard]\nmode = "warn"\nspread_pct = 12\n'
            '[pool_guard.pools.alpha]\nrole = "worker"\nmatch_commands = ["alpha-cli"]\n'
        )
        path = self.write("policy.toml", toml)
        pol = pool_guard.load_policy_file(str(path))
        self.assertEqual((pol.mode, pol.spread_pct), ("warn", 12.0))
        self.assertEqual([p.name for p in pol.pools], ["alpha"])
        pol_json = pool_guard.load_policy_file(str(self.config_file()))
        self.assertEqual(len(pol_json.pools), 4)

    def test_file_failures_fail_closed(self):
        dup = self.write(
            "dup.json", '{"pool_guard": {"mode": "block", "mode": "warn"}}'
        )
        nan = self.write("nan.json", '{"pool_guard": {"spread_pct": NaN}}')
        bad_json = self.write("bad.json", "{not json")
        bad_toml = self.write("bad.toml", "[pool_guard\nmode = ")
        huge = self.write("huge.json", b" " * (pool_guard.MAX_CONFIG_BYTES + 1))
        nul = self.write("nul.json", b'{"pool_guard": {}}\x00')
        notutf = self.write("utf.json", b'{"pool_guard": {"snapshot_path": "\xff"}}')
        no_table = self.write("none.json", "{}")
        top = self.write("top.json", '{"pool_guard": {}, "extra": 1}')
        ver = self.write("ver.json", '{"schema_version": 2, "pool_guard": {}}')
        deep = self.write("deep.json", '{"pool_guard": ' + "[" * 40 + "]" * 40 + "}")
        ext = self.write("policy.yaml", "pool_guard: {}")
        for path in (
            dup,
            nan,
            bad_json,
            bad_toml,
            huge,
            nul,
            notutf,
            no_table,
            top,
            ver,
            deep,
            ext,
        ):
            with (
                self.subTest(path=path.name),
                self.assertRaises(pool_guard.PolicyError),
            ):
                pool_guard.load_policy_file(str(path))

    def test_symlink_fifo_and_directory_configs_are_refused(self):
        real = self.config_file()
        link = self.tmp / "link.json"
        link.symlink_to(real)
        real_dir = self.tmp / "realdir"
        real_dir.mkdir()
        shutil.copy(real, real_dir / "policy.json")
        link_dir = self.tmp / "linkdir"
        link_dir.symlink_to(real_dir)
        fifo = self.tmp / "fifo.json"
        os.mkfifo(fifo)
        hard = self.tmp / "hard.json"
        os.link(real, hard)
        for path in (link, link_dir / "policy.json", fifo, self.tmp, hard):
            with (
                self.subTest(path=path.name),
                self.assertRaises(pool_guard.PolicyError),
            ):
                pool_guard.load_policy_file(
                    str(path) if path != self.tmp else str(path) + "/x.json"
                )

    def test_relative_paths_are_confined_to_the_working_directory(self):
        self.config_file()
        pol = pool_guard.load_policy_file("policy.json", cwd=str(self.tmp))
        self.assertEqual(pol.mode, "block")
        with self.assertRaises(pool_guard.PolicyError):
            pool_guard.load_policy_file("../policy.json", cwd=str(self.tmp))

    def test_shared_config_parser_validates_pool_guard(self):
        base = (ROOT / "tests" / "test_config.py").read_text()
        good = base.split('GOOD = """\\\n', 1)[1].split('"""', 1)[0]
        parsed = config.parse(good + '\n[pool_guard]\nmode = "warn"\n')
        self.assertEqual(parsed["pool_guard"]["mode"], "warn")
        self.assertNotIn("pool_guard", config.parse(good))
        for extra in ("[pool_guard]\nbogus = 1\n", "[pool_guard]\nspread_pct = 0\n"):
            with self.subTest(extra=extra), self.assertRaises(ContractError):
                config.parse(good + "\n" + extra)


class SnapshotLoading(Workdir):
    def load(self, doc_or_bytes, now=NOW):
        data = (
            doc_or_bytes
            if isinstance(doc_or_bytes, bytes)
            else json.dumps(doc_or_bytes).encode()
        )
        path = self.write("snap.json", data)
        return pool_guard.load_usage(str(path), cwd=str(self.tmp), now=now)

    def test_generic_schema(self):
        usage = self.load(snapshot(lead=(17, 40), worker_a=(2, 5)))
        self.assertEqual(usage.problem, "")
        self.assertEqual(usage.readings["lead"].weekly, 17.0)
        self.assertEqual(usage.readings["worker-a"].short, 5.0)

    def test_generic_schema_top_level_as_of_and_iso_strings(self):
        doc = {
            "as_of": "2027-01-15T08:00:00+00:00",
            "pools": {"lead": {"weekly_used_pct": 1}},
        }
        usage = self.load(doc)
        self.assertIsNotNone(usage.readings["lead"].as_of)
        naive = {
            "pools": {"lead": {"weekly_used_pct": 1, "as_of": "2027-01-15T08:00:00"}}
        }
        self.assertIsNone(self.load(naive).readings["lead"].as_of)

    def test_fafo_shaped_quota_schema(self):
        doc = {
            "taken": NOW,
            "quota": {
                "codex": {
                    "plan": "plus",
                    "age_s": 120,
                    "stale": False,
                    "windows": [
                        {"label": "5h", "used_percent": 41.2},
                        {"label": "wk", "used_percent": 12},
                    ],
                },
                "claude": {
                    "age_s": 4000,
                    "stale": True,
                    "windows": [{"label": "wk", "used_percent": 90}],
                },
                "recommendation": "use codex",
            },
        }
        readings = self.load(doc).readings
        self.assertEqual(readings["codex"].weekly, 12.0)
        self.assertEqual(readings["codex"].short, 41.2)
        self.assertEqual(readings["codex"].as_of, NOW - 120)
        self.assertEqual(readings["claude"], pool_guard.Reading(None, None, None))
        self.assertNotIn("recommendation", readings)

    def test_fafo_flat_codex_and_per_window_claude_shapes(self):
        doc = {
            "quota": {
                "codex": {
                    "5h": 15.0,
                    "wk": 22.5,
                    "as_of": NOW - 60,
                    "stale": 0,
                },
                "codex_stale": {
                    "5h": 15.0,
                    "wk": 22.5,
                    "as_of": NOW - 60,
                    "stale": 1,
                },
                "claude": {
                    "windows": [
                        {
                            "label": "5h",
                            "used_percent": 41.4,
                            "captured_at": NOW - 60,
                        },
                        {
                            "label": "weekly",
                            "used_percent": 18.0,
                            "captured_at": NOW - 90,
                        },
                    ]
                },
            }
        }
        readings = self.load(doc).readings
        self.assertEqual(readings["codex"], pool_guard.Reading(22.5, 15.0, NOW - 60))
        self.assertEqual(readings["codex_stale"], pool_guard.Reading(None, None, None))
        self.assertEqual(readings["claude"], pool_guard.Reading(18.0, 41.4, NOW - 90))

    def test_overlapping_pool_patterns_are_rejected(self):
        bad_models = {
            "pools": {
                "a": {"match_models": ["lead-*"]},
                "b": {"match_models": ["lead-large"]},
            }
        }
        bad_commands = {
            "pools": {
                "a": {"match_commands": ["worker-a*"]},
                "b": {"match_commands": ["worker-a-cli"]},
            }
        }
        for raw in (bad_models, bad_commands):
            with self.subTest(raw=raw), self.assertRaises(pool_guard.PolicyError):
                pool_guard.validate_policy(raw)

    def fafo_doc(self, **top):
        entry = {
            "stale": False,
            "age_s": 0,
            "windows": [
                {"label": "5h", "used_percent": 10},
                {"label": "wk", "used_percent": 20},
            ],
        }
        return {**top, "quota": {"codex": entry}}

    def test_fafo_age_is_anchored_to_the_snapshot_taken_time_not_now(self):
        pol = policy()
        old = self.load(self.fafo_doc(taken=NOW - 7200)).readings["codex"]
        self.assertEqual(old.as_of, NOW - 7200)
        self.assertIsNone(pool_guard._usable(old, pol, NOW))
        fresh = self.load(self.fafo_doc(taken=NOW - 60)).readings["codex"]
        self.assertEqual(fresh.as_of, NOW - 60)
        self.assertIsNotNone(pool_guard._usable(fresh, pol, NOW))
        skewed = self.load(self.fafo_doc(taken=NOW + 4000)).readings["codex"]
        self.assertIsNone(pool_guard._usable(skewed, pol, NOW))

    def test_fafo_without_a_valid_taken_time_is_unknown_never_now_minus_age(self):
        pol = policy()
        for top in (
            {},
            {"taken": "garbage"},
            {"taken": -5},
            {"taken": "2027-01-01T00:00:00"},
        ):
            with self.subTest(top=top):
                reading = self.load(self.fafo_doc(**top)).readings["codex"]
                self.assertIsNone(reading.as_of)
                self.assertIsNone(pool_guard._usable(reading, pol, NOW))

    def test_out_of_range_and_wrong_types_become_unknown_never_zero(self):
        doc = {
            "pools": {
                "lead": {"weekly_used_pct": 120, "short_used_pct": "10", "as_of": NOW},
                "worker-a": {
                    "weekly_used_pct": True,
                    "short_used_pct": -1,
                    "as_of": NOW,
                },
                "worker-b": "garbage",
            }
        }
        readings = self.load(doc).readings
        self.assertEqual(readings["lead"].weekly, None)
        self.assertEqual(readings["lead"].short, None)
        self.assertEqual(readings["worker-a"].weekly, None)
        self.assertNotIn("worker-b", readings)

    def test_corrupt_snapshots_are_reported_as_a_problem_with_no_readings(self):
        cases = {
            "dup": b'{"pools": {"a": {"weekly_used_pct": 1}, "a": {"weekly_used_pct": 2}}}',
            "nan": b'{"pools": {"a": {"weekly_used_pct": NaN}}}',
            "inf": b'{"pools": {"a": {"weekly_used_pct": Infinity}}}',
            "bad": b"{nope",
            "list": b"[1, 2]",
            "neither": b"{}",
            "both": b'{"pools": {}, "quota": {}}',
            "oversize": b" " * (pool_guard.MAX_SNAPSHOT_BYTES + 1),
            "badtable": b'{"pools": 3}',
        }
        for name, raw in cases.items():
            usage = self.load(raw)
            with self.subTest(name=name):
                self.assertEqual(usage.readings, {})
                self.assertTrue(usage.problem)

    def test_symlink_fifo_missing_and_unconfigured_snapshots_are_problems(self):
        real = self.snapshot_file(snapshot(lead=(1, 1)))
        link = self.tmp / "link.json"
        link.symlink_to(real)
        fifo = self.tmp / "fifo.json"
        os.mkfifo(fifo)
        for path in (link, fifo, self.tmp / "missing.json"):
            usage = pool_guard.load_usage(str(path), cwd=str(self.tmp), now=NOW)
            with self.subTest(path=path.name):
                self.assertEqual(usage.readings, {})
                self.assertTrue(usage.problem)
        self.assertTrue(pool_guard.load_usage(None, cwd=str(self.tmp), now=NOW).problem)

    def test_symlink_parent_directory_is_refused(self):
        real_dir = self.tmp / "d"
        real_dir.mkdir()
        (real_dir / "snap.json").write_text(json.dumps(snapshot(lead=(1, 1))))
        (self.tmp / "ld").symlink_to(real_dir)
        usage = pool_guard.load_usage(
            str(self.tmp / "ld" / "snap.json"), cwd=None, now=NOW
        )
        self.assertTrue(usage.problem)

    def test_staleness_and_future_skew_make_a_reading_unknown(self):
        pol = policy()
        fresh = pool_guard.Reading(10.0, 10.0, NOW - 100)
        stale = pool_guard.Reading(10.0, 10.0, NOW - 1801)
        edge = pool_guard.Reading(10.0, 10.0, NOW - 1800)
        future_ok = pool_guard.Reading(10.0, 10.0, NOW + 299)
        future_bad = pool_guard.Reading(10.0, 10.0, NOW + 301)
        undated = pool_guard.Reading(10.0, 10.0, None)
        for reading, ok in (
            (fresh, True),
            (stale, False),
            (edge, True),
            (future_ok, True),
            (future_bad, False),
            (undated, False),
            (None, False),
        ):
            with self.subTest(reading=reading):
                self.assertEqual(pool_guard._usable(reading, pol, NOW) is not None, ok)


class HighWaterLoading(Workdir):
    def read(self, doc, pol):
        usage = pool_guard.load_usage(
            str(self.snapshot_file(doc)),
            cwd=str(self.tmp),
            now=NOW,
            policy=pol,
            persist=True,
        )
        self.assertEqual(usage.problem, "")
        lead = usage.readings["lead"]
        return lead.weekly, lead.short

    def test_only_fresh_configured_readings_update_state(self):
        pol = policy(highwater_path="private/state.json")
        doc = snapshot(lead=(88, 95, NOW - pol.stale_seconds - 1), unknown=(72, 81))
        for row in doc["pools"].values():
            row.update(weekly_resets_at=NOW + 3600, short_resets_at=NOW + 900)
        self.read(doc, pol)
        self.assertFalse((self.tmp / "private").exists())
        doc["pools"]["lead"]["as_of"] = NOW
        self.read(doc, policy())
        self.assertFalse((self.tmp / "private").exists())
        self.read(doc, pol)
        state = json.loads((self.tmp / "private/state.json").read_bytes())
        self.assertEqual(set(state), {"lead:weekly", "lead:short"})

    def test_relative_resets_use_each_windows_own_capture_time(self):
        windows = [
            {
                "label": "wk",
                "used_pct": 45,
                "captured_at": NOW - 300,
                "resets_in_s": 900,
            },
            {
                "label": "5h",
                "used_pct": 9,
                "captured_at": NOW - 100,
                "resets_in_s": 500,
            },
        ]
        raw = json.dumps({"quota": {"lead": {"windows": windows}}}).encode()
        reading = pool_guard.parse_snapshot(raw, NOW)["lead"]
        self.assertEqual(reading.weekly_resets_at, NOW + 600)
        self.assertEqual(reading.short_resets_at, NOW + 400)

    def test_quota_reset_formats_share_windows_with_generic_snapshots(self):
        # A delayed read must not shift a relative reset by the snapshot's age.
        stamp = NOW - 300
        weekly, short = stamp + 86400, stamp + 3600
        rows = [
            {
                "wk": 40,
                "5h": 85,
                "as_of": stamp,
                "weekly_resets_at": weekly,
                "short_resets_at": short,
            },
            {
                "wk": 40,
                "5h": 85,
                "as_of": stamp,
                "wk_resets_in_s": 86400,
                "5h_resets_in_s": 3600,
            },
            {
                "age_s": 0,
                "stale": False,
                "windows": [
                    {"label": "wk", "used_percent": 40, "resets_at": weekly},
                    {"label": "5h", "used_percent": 85, "reset_time": short},
                ],
            },
            {
                "age_s": 0,
                "stale": False,
                "windows": [
                    {"label": "wk", "used_percent": 40, "resets_in_s": 86400},
                    {"label": "5h", "used_percent": 85, "resets_in_s": 3600},
                ],
            },
        ]
        for index, row in enumerate(rows):
            with self.subTest(row=row):
                pol = policy(highwater_path=str(self.tmp / f"state-{index}.json"))
                doc = {"quota": {"lead": row}}
                if "age_s" in row:
                    doc["taken"] = stamp
                self.assertEqual(self.read(doc, pol), (40, 85))
                lower = snapshot(lead=(10, 15))
                lead = lower["pools"]["lead"]
                lead.update(weekly_resets_at=weekly, short_resets_at=short)
                self.assertEqual(self.read(lower, pol), (40, 85))
                lead["short_resets_at"] += 18000
                self.assertEqual(self.read(lower, pol), (40, 15))
                lead["weekly_resets_at"] += 604800
                self.assertEqual(self.read(lower, pol), (10, 15))


class Readiness(unittest.TestCase):
    def setUp(self):
        self.pol = policy(readiness_enabled=True)
        self.doc = snapshot(lead=(20, 5), worker_a=(1, 5), worker_b=(6, 5))
        self.pools = self.doc["pools"]
        for row in self.pools.values():
            row["readiness"] = {"runnable": True, "observed_at": NOW}

    def test_readiness_policy_round_trip(self):
        configured = policy(
            readiness_enabled=True,
            readiness_fail_closed=False,
            readiness_stale_after_s=15,
        )
        serialized = pool_guard.policy_to_dict(configured)
        self.assertEqual(pool_guard.validate_policy(serialized), configured)

    def test_quota_schema_and_conflicting_observations(self):
        ready = {"runnable": True, "observed_at": NOW}
        doc = {
            "quota": {
                "lead": {"wk": 30, "as_of": NOW, "readiness": ready},
                "worker-a": {"wk": 1, "as_of": NOW},
            },
            "readiness": {"worker-a": ready},
        }
        self.assertEqual(verdict(agent(), doc, self.pol).suggestion, "worker-a")
        doc["quota"]["worker-a"]["readiness"] = dict(ready, runnable=False)
        result = verdict(agent(), doc, self.pol)
        self.assertFalse(result.allowed)
        self.assertEqual(result.kind, "deny")
        self.assertIn("worker-a (unknown)", result.reason)

    def test_ready_lead_requires_at_least_one_available_worker(self):
        self.pools["worker-a"]["readiness"].update(runnable=False, reason="capacity")
        self.pools["worker-b"]["readiness"]["runnable"] = False
        for event in (agent(), agent(subagent="research")):
            result = verdict(event, self.doc, self.pol)
            self.assertFalse(result.allowed)
            self.assertEqual(result.kind, "deny")
            self.assertIn("all worker pools unavailable", result.reason)
            self.assertIn("worker-a (capacity)", result.reason)
            self.assertIn("worker-b (unavailable)", result.reason)
        warn = policy(readiness_enabled=True, mode="warn")
        self.assertEqual(verdict(agent(), self.doc, warn).kind, "warn")

    def test_local_disable_applies_without_snapshot_readiness(self):
        pools = {"lead": POLICY["pools"]["lead"]}
        self.assertTrue(verdict(agent(), self.doc, policy(pools=pools)).allowed)
        pools["worker-a"] = {**POLICY["pools"]["worker-a"], "enabled": False}
        result = verdict(agent(), self.doc, policy(pools=pools))
        self.assertFalse(result.allowed)
        self.assertIn("worker-a (disabled)", result.reason)

    def test_local_worker_constraints_override_ready_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / "missing")
            for options, reason in (
                ({"enabled": False}, "disabled"),
                ({"executable": missing}, "executable unavailable"),
                ({"config_path": missing}, "config unavailable"),
            ):
                with self.subTest(options=options):
                    pools = dict(POLICY["pools"])
                    pools["worker-a"] = {**pools["worker-a"], **options}
                    pol = policy(
                        pools=pools, readiness_enabled=True, readiness_fail_closed=False
                    )
                    self.assertEqual(
                        pool_guard.validate_policy(pool_guard.policy_to_dict(pol)), pol
                    )
                    result = verdict(agent("a-model"), self.doc, pol)
                    self.assertFalse(result.allowed)
                    self.assertIn(reason, result.reason)
                    self.assertNotIn(directory, result.reason)
                    self.assertEqual(result.suggestion, "worker-b")
                    self.assertTrue(verdict(agent("b-model"), self.doc, pol).allowed)
                    self.assertEqual(
                        verdict(agent(), self.doc, pol).suggestion, "worker-b"
                    )

    def test_unavailable_target_without_quota_only_routes_to_ready_workers(self):
        self.pools["lead"] = {
            "readiness": {"runnable": False, "observed_at": NOW, "reason": "disabled"}
        }
        self.pools["worker-a"]["short_used_pct"] = 80
        for event in (agent(), agent(subagent="research")):
            result = verdict(event, self.doc, self.pol)
            self.assertFalse(result.allowed)
            self.assertIn("disabled", result.reason)
            self.assertEqual(result.suggestion, "worker-b")
        self.pools["worker-b"]["readiness"]["runnable"] = False
        result = verdict(agent(), self.doc, self.pol)
        self.assertFalse(result.allowed)
        self.assertFalse(result.suggestion)

    def test_only_fresh_runnable_workers_compete_on_quota(self):
        worker = self.pools["worker-a"]
        worker["readiness"]["observed_at"] = NOW - 300
        self.assertEqual(verdict(agent(), self.doc, self.pol).suggestion, "worker-a")
        shorter = policy(readiness_enabled=True, readiness_stale_after_s=299)
        self.assertEqual(verdict(agent(), self.doc, shorter).suggestion, "worker-b")
        for reading in (
            {"runnable": False, "observed_at": NOW},
            {"runnable": True, "observed_at": NOW - 301},
            {"runnable": True, "observed_at": NOW + 5000},
            {"runnable": 1, "observed_at": NOW},
            {"runnable": True, "observed_at": str(NOW)},
            {"runnable": True},
            None,
        ):
            with self.subTest(reading=reading):
                worker["readiness"] = reading
                result = verdict(agent(), self.doc, self.pol)
                self.assertFalse(result.allowed)
                self.assertEqual(result.suggestion, "worker-b")

    def test_unavailable_and_unknown_workers_do_not_require_quota(self):
        strict = policy(readiness_enabled=True, fail_closed_on_missing=True)
        self.pools["lead"]["weekly_used_pct"] = 7
        self.pools["worker-a"]["weekly_used_pct"] = None
        self.assertFalse(verdict(agent(), self.doc, strict).allowed)
        self.pools["worker-a"]["readiness"]["runnable"] = False
        self.assertTrue(verdict(agent(), self.doc, strict).allowed)
        del self.pools["worker-a"]
        self.assertTrue(verdict(agent(), self.doc, strict).allowed)

    def test_target_unknown_is_independent_of_quota_failure_policy(self):
        self.pools["lead"]["weekly_used_pct"] = 2
        del self.pools["lead"]["readiness"]
        self.assertFalse(verdict(agent(), self.doc, self.pol).allowed)
        warn = policy(readiness_enabled=True, mode="warn")
        self.assertEqual(verdict(agent(), self.doc, warn).kind, "warn")
        permissive = policy(readiness_enabled=True, readiness_fail_closed=False)
        self.assertTrue(verdict(agent(), self.doc, permissive).allowed)
        self.pools["lead"]["readiness"] = {"runnable": False, "observed_at": NOW}
        self.assertFalse(verdict(agent(), self.doc, permissive).allowed)

    def test_lockdown_and_security_survive_missing_readiness(self):
        doc = snapshot(lead=(95, 5), worker_a=(1, 5))
        result = verdict(agent(subagent="research"), doc, self.pol)
        self.assertFalse(result.allowed)
        self.assertIn("lockdown", result.reason)
        self.assertFalse(result.suggestion)
        self.assertTrue(verdict(agent("sec-model"), doc, self.pol).allowed)
        self.assertTrue(
            verdict(shell("worker-a-cli --class security"), doc, self.pol).allowed
        )


class PrimaryPacing(unittest.TestCase):
    WEEK = 604800
    SETTINGS: ClassVar[dict] = {
        "primary_pool": "worker-a",
        "spillover_pools": ["worker-b"],
        "primary_pace_limit": 1,
        "window_seconds": WEEK,
    }

    def setUp(self):
        self.pol = policy(**self.SETTINGS)
        self.doc = snapshot(worker_a=(40, 5), worker_b=(5, 5))
        self.primary = self.doc["pools"]["worker-a"]
        self.spill = self.doc["pools"]["worker-b"]
        for row in self.doc["pools"].values():
            row["resets_in_s"] = self.WEEK // 2 + 60

    def test_policy_round_trip_and_invalid_settings(self):
        settings = {
            **self.SETTINGS,
            "primary_pace_limit": 0.9,
            "window_seconds": 86400,
            "min_elapsed_percent": 10.0,
            "min_used_percent": 5.0,
        }
        configured = policy(**settings)
        serialized = pool_guard.policy_to_dict(configured)
        for key, value in settings.items():
            self.assertEqual(serialized[key], value)
        self.assertEqual(pool_guard.validate_policy(serialized), configured)
        for change in (
            {"primary_pool": "ghost"},
            {"primary_pool": "lead"},
            {"primary_pool": "spill"},  # security pool
            {"spillover_pools": ["worker-a"]},
            {"spillover_pools": ["worker-b", "worker-b"]},
            {"spillover_pools": ["ghost"]},
            {"spillover_pools": ["lead"]},
            {"spillover_pools": ["spill"]},
            {"spillover_pools": "worker-b"},
            {"primary_pace_limit": 0},
            {"primary_pace_limit": True},
            {"primary_pace_limit": float("inf")},
            {"window_seconds": 0},
            {"window_seconds": True},
            {"min_elapsed_percent": -1},
            {"min_elapsed_percent": 100.5},
            {"min_elapsed_percent": True},
            {"min_elapsed_percent": float("nan")},
            {"min_used_percent": -1},
            {"min_used_percent": 100.5},
            {"min_used_percent": True},
            {"min_used_percent": float("inf")},
        ):
            with self.subTest(change=change), self.assertRaises(pool_guard.PolicyError):
                policy(**{**self.SETTINGS, **change})

    def assert_route(self, preferred, pol=None):
        for model, name in (("a-model", "worker-a"), ("b-model", "worker-b")):
            result = verdict(agent(model), self.doc, pol or self.pol)
            self.assertEqual(result.allowed, name == preferred, result)
            if name != preferred:
                self.assertEqual(result.suggestion, preferred, result)

    def test_primary_preference_overrides_spread_only_when_enabled(self):
        self.assert_route("worker-b", policy())
        self.assert_route("worker-a")

    def test_spill_at_limit_and_return_below_it(self):
        # Half a week elapsed. Keep both workers within the ordinary spread.
        self.spill["weekly_used_pct"] = 48
        for used, preferred in ((50, "worker-b"), (51, "worker-b"), (49, "worker-a")):
            with self.subTest(used=used):
                self.primary["weekly_used_pct"] = used
                self.assert_route(preferred)

    def test_early_window_damping_in_pool_guard(self):
        # One hour into a 7-day window: 10% used is damped below 1.0x under default 14.2857%.
        self.primary["resets_in_s"] = self.WEEK - 3600
        self.primary["weekly_used_pct"] = 10
        self.spill["weekly_used_pct"] = 5
        self.assert_route("worker-a")
        # Genuine Day-1 runaway burn (15% used) still spills over.
        self.primary["weekly_used_pct"] = 15
        self.assert_route("worker-b")
        # Disabling damping restores raw ratio spillover at 10% used.
        raw_pol = policy(**self.SETTINGS, min_elapsed_percent=0.0)
        self.primary["weekly_used_pct"] = 10
        self.assert_route("worker-b", raw_pol)
        # Lockdown remains unconditional even when weekly pace is damped.
        self.primary["weekly_used_pct"] = 2
        self.primary["short_used_pct"] = 95
        self.assert_route("worker-b")
        # Short-window hot remains unconditional on spillover pools.
        self.primary["short_used_pct"] = 5
        self.primary["weekly_used_pct"] = 15
        self.spill["short_used_pct"] = 85
        self.assertFalse(verdict(agent("a-model"), self.doc, self.pol).allowed)
        self.assertFalse(verdict(agent("b-model"), self.doc, self.pol).allowed)

    def test_spillover_without_reset_is_available_only_in_permissive_mode(self):
        self.primary["weekly_used_pct"] = 50
        del self.spill["resets_in_s"]
        self.assert_route("worker-b")
        strict = policy(**self.SETTINGS, fail_closed_on_missing=True)
        self.assertFalse(verdict(agent("b-model"), self.doc, strict).allowed)

    def test_window_as_of_expires_after_parsing(self):
        pol = policy(stale_seconds=100)
        for label in ("wk", "5h"):
            with self.subTest(label=label):
                windows = [
                    {"label": "wk", "used_pct": 10, "captured_at": 1000},
                    {"label": "5h", "used_pct": 5, "captured_at": 1000},
                ]
                next(w for w in windows if w["label"] == label)["as_of"] = 901
                doc = {"quota": {"lead": {"as_of": 1000, "windows": windows}}}
                raw = json.dumps(doc).encode()
                reading = pool_guard.parse_snapshot(raw, now=1000, policy=pol)["lead"]
                self.assertIs(pool_guard._usable(reading, pol, now=1001), reading)
                self.assertIsNone(pool_guard._usable(reading, pol, now=1002))
                self.assertEqual(reading.as_of, 901)
                self.assertEqual(reading.weekly_captured_at, 1000)

    def test_pool_timestamp_cannot_refresh_individual_windows(self):
        strict = policy(**self.SETTINGS, fail_closed_on_missing=True)
        for label in ("wk", "5h"):
            windows = [
                {"label": "wk", "used_pct": 10, "resets_in_s": self.WEEK // 2},
                {"label": "5h", "used_pct": 5},
            ]
            row = {"as_of": NOW, "stale": False, "windows": windows}
            doc = {"quota": {"worker-a": row}}
            item = next(w for w in windows if w["label"] == label)
            item["as_of"] = NOW
            for stamp in (NOW - 1801, NOW + 1, "bad", None, True):
                with self.subTest(label=label, stamp=stamp):
                    item["captured_at"] = stamp
                    self.assertFalse(verdict(agent("a-model"), doc, strict).allowed)
            item["captured_at"] = NOW - 1800
            self.assertTrue(verdict(agent("a-model"), doc, strict).allowed)
            tighter = replace(strict, stale_seconds=1799)
            self.assertFalse(verdict(agent("a-model"), doc, tighter).allowed)

    def test_overlong_reset_rejected_before_aging(self):
        stamp = NOW - 1000
        seconds = self.WEEK + 500
        self.primary.update(as_of=stamp, resets_in_s=seconds)
        flat = {"as_of": stamp, "wk": 1, "5h": 5, "wk_resets_in_s": seconds}
        windows = [
            {
                "label": "wk",
                "used_pct": 1,
                "captured_at": stamp,
                "resets_in_s": seconds,
            },
            {"label": "5h", "used_pct": 5, "captured_at": NOW},
        ]
        for doc in (
            self.doc,
            {"quota": {"worker-a": flat}},
            {"quota": {"worker-a": {"windows": windows}}},
        ):
            with self.subTest(doc=doc):
                self.assertIsNone(usage_of(doc).readings["worker-a"].weekly_resets_at)
        custom = replace(self.pol, window_seconds=86400)
        self.primary.update(resets_in_s=86900)
        self.spill.update(resets_in_s=43200)
        self.assert_route("worker-b", custom)
        raw = json.dumps(self.doc).encode()
        rows = pool_guard.parse_snapshot(raw, NOW, policy=custom)
        self.assertIsNone(rows["worker-a"].weekly_resets_at)
        self.assertEqual(rows["worker-b"].weekly_resets_at, NOW - 60 + 43200)

    def test_window_clocks_are_independent_and_use_configured_limits(self):
        weekly = {
            "label": "wk",
            "used_pct": 10,
            "as_of": NOW - 2000,
            "resets_in_s": 700000,
        }
        short = {"label": "5h", "used_pct": 5}
        doc = {"quota": {"worker-a": {"windows": [weekly, short]}}}
        configured = replace(self.pol, stale_seconds=2000, window_seconds=700000)
        raw = json.dumps(doc).encode()
        reading = pool_guard.parse_snapshot(raw, NOW, policy=configured)["worker-a"]
        self.assertEqual(reading.weekly, 10)
        self.assertEqual(reading.weekly_resets_at, NOW - 2000 + 700000)
        self.assertIsNone(reading.short)
        self.assertIsNone(usage_of(doc).readings["worker-a"].weekly)

    def test_relative_reset_uses_capture_time_and_first_hour_has_grace(self):
        self.primary["weekly_used_pct"] = 1
        self.primary["resets_in_s"] = self.WEEK - 3599 + 60
        reading = usage_of(self.doc).readings["worker-a"]
        self.assertEqual(reading.weekly_resets_at, NOW + self.WEEK - 3599)
        self.assert_route("worker-a")
        self.primary["resets_in_s"] -= 1
        # Default early-window damping (14.2857%) keeps 1% used at 1 hour on primary.
        self.assert_route("worker-a")
        # Disabling damping restores the raw ratio spillover at 1 hour.
        self.assert_route("worker-b", policy(**self.SETTINGS, min_elapsed_percent=0.0))

    def test_lockdown_overrides_grace(self):
        self.primary.update(resets_in_s=self.WEEK - 600, short_used_pct=95)
        result = verdict(agent("a-model"), self.doc, self.pol)
        self.assertFalse(result.allowed)
        self.assertIn("lockdown", result.reason)
        self.assertEqual(result.suggestion, "worker-b")

    def test_unready_primary_is_skipped_even_below_pace(self):
        self.primary["readiness"] = {"runnable": False, "observed_at": NOW}
        self.spill["readiness"] = {"runnable": True, "observed_at": NOW}
        self.assert_route("worker-b", policy(**self.SETTINGS, readiness_enabled=True))

    def test_strict_target_needs_both_windows_and_a_valid_weekly_reset(self):
        strict = policy(**self.SETTINGS, fail_closed_on_missing=True)
        self.assert_route("worker-a", strict)
        for field, value in (
            ("weekly_used_pct", None),
            ("short_used_pct", None),
            ("resets_in_s", None),
            ("resets_in_s", True),
            ("resets_in_s", 0),
            ("resets_in_s", -1),
            ("resets_in_s", 60),  # already expired
            ("resets_in_s", self.WEEK + 120),
        ):
            with self.subTest(field=field, value=value):
                changed = {**self.primary, field: value}
                doc = {"pools": {**self.doc["pools"], "worker-a": changed}}
                self.assertFalse(verdict(agent("a-model"), doc, strict).allowed)

    def test_lead_redirect_respects_pace_and_exemptions_keep_strict_checks(self):
        self.doc["pools"]["lead"] = snapshot(lead=(96, 5))["pools"]["lead"]
        self.assertEqual(verdict(agent(), self.doc, self.pol).suggestion, "worker-a")
        strict = policy(**self.SETTINGS, fail_closed_on_missing=True)
        del self.primary["short_used_pct"]
        self.assertFalse(
            verdict(agent("a-model", "research"), self.doc, strict).allowed
        )


def client_pools():
    pools = json.loads(json.dumps(POLICY["pools"]))
    pools["worker-a"].update(match_clients=["client-a"], match_models=["lead-model"])
    pools["worker-b"].update(match_clients=["client_b"], match_models=["lead-model"])
    return pools


class ClientRouting(unittest.TestCase):
    def test_specific_match_precedes_generic_in_either_order(self):
        usage = usage_of(snapshot(lead=(96, 5), worker_a=(2, 5), worker_b=(3, 5)))
        pools = client_pools()
        for order in (pools, dict(reversed(pools.items()))):
            pol = policy(pools=order)
            self.assertEqual(
                pool_guard.validate_policy(pool_guard.policy_to_dict(pol)), pol
            )
            for client, target in (
                ("Client-A", "worker-a"),
                ("CLIENT_B", "worker-b"),
                ("other", "lead"),
                (None, "lead"),
            ):
                with self.subTest(client=client, order=list(order)):
                    result = pool_guard.evaluate_pool_event(
                        agent("LEAD-MODEL"), pol, usage, now=NOW, host_client=client
                    )
                    self.assertEqual(result.target, target)
                    self.assertEqual(result.allowed, target != "lead")

    def test_client_filters_must_be_lists_of_lowercase_slugs(self):
        too_many = [f"client-{i}" for i in range(17)]
        for clients in ("a", [1], ["A"], [""], ["-a"], ["a*"], ["a" * 65], too_many):
            with (
                self.subTest(clients=clients),
                self.assertRaises(pool_guard.PolicyError),
            ):
                policy(pools={"a": {"match_models": ["m"], "match_clients": clients}})

    def test_shared_client_and_overlapping_model_patterns_are_ambiguous(self):
        pools = client_pools()
        pools["worker-b"].update(
            match_clients=["client_b", "client-a"], match_models=["lead-*"]
        )
        with self.assertRaises(pool_guard.PolicyError):
            policy(pools=pools)

    def test_host_filter_applies_to_default_pool_too(self):
        pol = policy(pools=client_pools(), default_pool="worker-a")
        usage = usage_of(snapshot(lead=(96, 5), worker_a=(2, 5), worker_b=(3, 5)))
        for client in (None, "client_b", "client-a"):
            with self.subTest(client=client):
                result = pool_guard.evaluate_pool_event(
                    agent("unmapped"), pol, usage, now=NOW, host_client=client
                )
                self.assertEqual(result.allowed, client == "client-a")


class SwarmRouting(unittest.TestCase):
    def setUp(self):
        self.doc = snapshot(lead=(96, 5), worker_a=(2, 5), worker_b=(3, 5))

    def test_dispatch_checks_default_and_selected_models(self):
        for tool, fields in (
            ("swarm", {"action": "add"}),
            ("swarm", {"action": "model"}),
            ("SwarmModel", {}),
        ):
            for model, target in (({}, "lead"), ({"model": "a-model"}, "worker-a")):
                with self.subTest(tool=tool, fields=fields, model=model):
                    event = {"tool_name": tool, "tool_input": {**fields, **model}}
                    result = verdict(event, self.doc)
                    self.assertEqual(result.target, target)
                    self.assertEqual(result.allowed, target == "worker-a")

    def test_management_actions_do_not_dispatch(self):
        for action in ("status", "models", "title", "kill"):
            with self.subTest(action=action):
                event = {"tool_name": "swarm", "tool_input": {"action": action}}
                self.assertEqual(
                    verdict(event, self.doc), pool_guard.Result(True, "allow")
                )

    def test_missing_unknown_or_malformed_action_is_denied_even_with_cool_default(self):
        for fields in (
            None,
            {},
            {"action": ""},
            {"action": 1},
            {"action": []},
            {"action": "unknown"},
            {"action": "add", "model": 1},
        ):
            with self.subTest(fields=fields):
                event = {"tool_name": "swarm", "tool_input": fields}
                result = verdict(event, self.doc, policy(default_pool="worker-a"))
                self.assertFalse(result.allowed)
                self.assertNotIn("failed closed", result.reason)

    def test_extra_models_keep_worst_verdict_regardless_of_order(self):
        for tool in ("Agent", "Task", "invoke_subagent"):
            for models in (
                ["lead-model", "a-model", "b-model"],
                ["a-model", "lead-model", "b-model"],
                ["a-model", "b-model", "lead-model"],
            ):
                with self.subTest(tool=tool, models=models):
                    event = agent(models[0], extra_models=models[1:])
                    event["tool_name"] = tool
                    for mode, kind in (("block", "deny"), ("warn", "warn")):
                        result = verdict(event, self.doc, policy(mode=mode))
                        self.assertEqual(result.kind, kind)
                        self.assertEqual(result.target, "lead")
        self.assertTrue(
            verdict(agent("a-model", extra_models=["b-model"]), self.doc).allowed
        )

    def test_extra_models_do_not_replace_implicit_default(self):
        event = {"tool_name": "Agent", "tool_input": {"extra_models": ["a-model"]}}
        result = verdict(event, self.doc)
        self.assertEqual((result.kind, result.target), ("deny", "lead"))

    def test_malformed_extra_models_are_denied(self):
        for extra in (None, "a-model", {}, [1], [""], ["  "], ["b-model", None]):
            with self.subTest(extra=extra):
                result = verdict(agent("a-model", extra_models=extra), self.doc)
                self.assertFalse(result.allowed)
                self.assertNotIn("failed closed", result.reason)


class Enforcement(unittest.TestCase):
    def test_hot_short_window_excludes_worker_even_without_readiness_checks(self):
        doc = snapshot(lead=(20, 5), worker_a=(1, 80), worker_b=(6, 5))
        self.assertEqual(verdict(agent(), doc).suggestion, "worker-b")
        doc["pools"]["worker-a"]["short_used_pct"] = 79
        self.assertEqual(verdict(agent(), doc).suggestion, "worker-a")

    def test_lead_hot_denies_and_recommends_the_coolest_worker(self):
        doc = snapshot(lead=(17, 10), worker_a=(2, 5), worker_b=(6, 5))
        res = verdict(agent(), doc)
        self.assertFalse(res.allowed)
        self.assertEqual(res.kind, "deny")
        self.assertEqual(res.suggestion, "worker-a")
        self.assertEqual(res.target, "lead")
        for needle in ("17.0", "2.0", "worker-a", "8.0", "run worker-a-cli"):
            self.assertIn(needle, res.reason)
        self.assertNotIn("\n", res.reason)

    def test_worker_hot_denies_and_recommends_the_other_worker(self):
        doc = snapshot(lead=(5, 5), worker_a=(40, 10), worker_b=(6, 5))
        res = verdict(shell("worker-a-cli review the thing"), doc)
        self.assertFalse(res.allowed)
        self.assertEqual(res.suggestion, "worker-b")
        self.assertIn("run worker-b-cli", res.reason)
        self.assertIn("40.0", res.reason)

    def test_balanced_pools_allow_silently(self):
        res = verdict(
            agent(), snapshot(lead=(10, 10), worker_a=(5, 5), worker_b=(9, 5))
        )
        self.assertEqual((res.allowed, res.kind, res.reason), (True, "allow", ""))

    def test_spread_boundary_is_inclusive(self):
        base = {"worker_a": (2, 5), "worker_b": (30, 5)}
        self.assertFalse(verdict(agent(), snapshot(lead=(10.0, 5), **base)).allowed)
        self.assertTrue(verdict(agent(), snapshot(lead=(9.9, 5), **base)).allowed)

    def test_weekly_high_with_a_pool_below_high_denies_inside_the_spread(self):
        res = verdict(
            agent(), snapshot(lead=(72, 5), worker_a=(66, 5), worker_b=(80, 5))
        )
        self.assertFalse(res.allowed)
        self.assertEqual(res.suggestion, "worker-a")
        self.assertIn("high", res.reason)

    def test_short_window_hot_with_a_cool_worker_denies(self):
        res = verdict(
            agent(), snapshot(lead=(30, 85), worker_a=(28, 20), worker_b=(29, 60))
        )
        self.assertFalse(res.allowed)
        self.assertEqual(res.suggestion, "worker-a")
        self.assertIn("short window", res.reason)

    def test_short_window_needs_a_confirmed_cool_eligible_worker(self):
        warm = snapshot(lead=(30, 85), worker_a=(28, 60), worker_b=(29, 55))
        self.assertTrue(verdict(agent(), warm).allowed)
        locked = snapshot(lead=(30, 85), worker_a=(96, 5), worker_b=(29, 55))
        self.assertTrue(verdict(agent(), locked).allowed)
        unconfirmed = snapshot(lead=(30, 85), worker_a=(28, None), worker_b=(29, 55))
        self.assertTrue(verdict(agent(), unconfirmed).allowed)

    def test_stale_cool_pool_is_never_used_as_a_zero(self):
        doc = snapshot(lead=(17, 5), worker_a=(0, 0, NOW - 5000), worker_b=(6, 5))
        res = verdict(agent(), doc)
        self.assertFalse(res.allowed)
        self.assertEqual(res.suggestion, "worker-b")

    def test_future_skewed_pool_is_ignored(self):
        doc = snapshot(lead=(17, 5), worker_a=(0, 0, NOW + 4000), worker_b=(6, 5))
        self.assertEqual(verdict(agent(), doc).suggestion, "worker-b")

    def test_exempt_subagent_is_allowed_until_lockdown(self):
        doc = snapshot(lead=(17, 10), worker_a=(2, 5), worker_b=(6, 5))
        self.assertTrue(verdict(agent(subagent="research"), doc).allowed)
        hot = snapshot(lead=(96, 10), worker_a=(2, 5), worker_b=(6, 5))
        res = verdict(agent(subagent="research"), hot)
        self.assertFalse(res.allowed)
        self.assertIn("lockdown", res.reason)
        edge = snapshot(lead=(95, 10), worker_a=(2, 5), worker_b=(6, 5))
        self.assertFalse(verdict(agent(subagent="research"), edge).allowed)
        self.assertFalse(verdict(agent(subagent="implementer"), edge).allowed)
        short_lock = snapshot(lead=(10, 96), worker_a=(2, 5), worker_b=(6, 5))
        res_short = verdict(agent(subagent="research"), short_lock)
        self.assertFalse(res_short.allowed)
        self.assertIn("lockdown", res_short.reason)
        short_edge = snapshot(lead=(10, 95), worker_a=(2, 5), worker_b=(6, 5))
        self.assertFalse(verdict(agent(subagent="research"), short_edge).allowed)

    def test_exempt_subagent_with_unknown_usage_is_allowed(self):
        res = pool_guard.evaluate_pool_event(
            agent(subagent="research"), policy(), pool_guard.Usage({}, "gone"), now=NOW
        )
        self.assertTrue(res.allowed)

    def test_security_commands_are_unconditionally_immune(self):
        doc = snapshot(lead=(90, 5), worker_a=(40, 5), worker_b=(1, 5), spill=(90, 5))
        for flag in ("--class security", "--class=security", "--class security-review"):
            with self.subTest(flag=flag):
                self.assertTrue(
                    verdict(shell(f"worker-a-cli review {flag} --x"), doc).allowed
                )
        self.assertTrue(verdict(shell("sec-cli run"), doc).allowed)
        self.assertTrue(verdict(agent(model="sec-model"), doc).allowed)
        for cls in ("security", "security-review", "SECURITY", "spill"):
            with self.subTest(task_class=cls):
                self.assertTrue(verdict(agent(task_class=cls), doc).allowed)
        self.assertTrue(verdict(agent(**{"class": "security"}), doc).allowed)
        self.assertFalse(
            verdict(shell("worker-a-cli review --class design"), doc).allowed
        )

    def test_agent_free_form_text_never_grants_security_immunity(self):
        doc = snapshot(lead=(90, 5), worker_a=(1, 5), worker_b=(1, 5))
        events = (
            agent(prompt="Please review this text: --class security"),
            agent(prompt="--class security"),
            agent(description="adversarial pass --class security"),
            agent(subagent="--class security"),
            agent(task_class="design", prompt="--class security"),
        )
        for event in events:
            with self.subTest(tool_input=event["tool_input"]):
                res = verdict(event, doc)
                self.assertFalse(res.allowed)
                self.assertEqual(res.target, "lead")
        res = verdict(agent(task_class=5), doc)
        self.assertEqual((res.allowed, res.kind), (False, "deny"))

    def test_security_flag_is_read_only_from_the_matched_command_own_arguments(self):
        doc = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5), spill=(90, 5))
        denied = (
            "worker-a-cli; echo --class security",
            "worker-a-cli && echo --class=security",
            'worker-a-cli --msg "--class security"',
            'worker-a-cli --msg "--class" security',
            "worker-a-cli --msg '--class=security'",
            "worker-a-cli # --class security",
            "worker-a-cli go #--class security",
            "worker-a-cli --class security --class implementer",
            "worker-a-cli --class implementer --class security",
            "worker-a-cli --class=security --class implementer",
            "worker-a-cli --class security; worker-a-cli go",
            "echo --class security; worker-a-cli go",
        )
        for command in denied:
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), doc).allowed)
        allowed = (
            "worker-a-cli --class security",
            "worker-a-cli go --class=security --x",
            "ls; worker-a-cli --class security",
            "FOO=1 worker-a-cli --class security-review",
        )
        for command in allowed:
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), doc).allowed)

    def test_every_command_segment_is_checked_and_any_denial_wins(self):
        doc = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        self.assertTrue(verdict(shell("worker-b-cli go"), doc).allowed)
        for command in (
            "worker-b-cli go; worker-a-cli go",
            "worker-a-cli go && worker-b-cli go",
            "worker-b-cli go | worker-a-cli go",
            "worker-b-cli --class security; worker-a-cli go",
        ):
            with self.subTest(command=command):
                res = verdict(shell(command), doc)
                self.assertFalse(res.allowed)
                self.assertEqual(res.target, "worker-a")

    def test_an_unquoted_newline_separates_commands(self):
        doc = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "true\nworker-a-cli go",
            "true\r\nworker-a-cli go",
            "worker-b-cli go\nworker-a-cli go",
            "ls\n\nworker-a-cli go",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), doc).allowed)
        for command in (
            'echo "true\nworker-a-cli go"',
            "ls \\\nworker-a-cli go",
            "# note\nls",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), doc).allowed)

    def test_security_task_class_on_the_direct_check_is_immune(self):
        pol = policy()
        usage = usage_of(snapshot(lead=(90, 5), worker_a=(1, 5), worker_b=(1, 5)))
        blocked = pool_guard.evaluate_target(pol, usage, "lead", None, now=NOW)
        self.assertFalse(blocked.allowed)
        for cls in ("security", "security-review"):
            res = pool_guard.evaluate_target(pol, usage, "lead", cls, now=NOW)
            self.assertTrue(res.allowed, cls)
        self.assertFalse(
            pool_guard.evaluate_target(pol, usage, "lead", "design", now=NOW).allowed
        )
        self.assertFalse(
            pool_guard.evaluate_target(pol, usage, "nope", None, now=NOW).allowed
        )
        self.assertFalse(
            pool_guard.evaluate_target(
                pol, usage, "lead", "bad class!", now=NOW
            ).allowed
        )

    def test_ordinary_tools_and_commands_are_allowed_immediately(self):
        doc = snapshot(lead=(99, 99), worker_a=(1, 1), worker_b=(1, 1))
        events = [
            {"tool_name": "Read", "tool_input": {"file_path": "/x"}},
            {"tool_name": "Write", "tool_input": {"file_path": "/x", "content": "y"}},
            {"tool_name": "Edit"},
            shell("ls -la"),
            shell("echo worker-a-cli"),
            shell("git commit -m 'worker-a-cli'"),
        ]
        for event in events:
            with self.subTest(event=event):
                res = verdict(event, doc)
                self.assertEqual(
                    (res.allowed, res.kind, res.reason), (True, "allow", "")
                )

    def test_command_matching_covers_prefixes_chains_and_environment(self):
        doc = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "worker-a-cli go",
            "/opt/bin/worker-a-cli go",
            "FOO=1 BAR=2 worker-a-cli go",
            "ls && worker-a-cli go",
            "ls;worker-a-cli go",
            "cat x | worker-a-cli go",
            "(worker-a-cli go)",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), doc).allowed)
        self.assertFalse(
            verdict(
                shell("tools/run-b x"),
                snapshot(lead=(5, 5), worker_a=(1, 5), worker_b=(40, 5)),
            ).allowed
        )
        for command in (
            'echo "x; worker-a-cli go"',
            "worker-a-cli-other go",
            "ls worker-a-cli",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), doc).allowed)

    def test_model_matching_is_case_insensitive_exact_or_trailing_star(self):
        doc = snapshot(lead=(17, 5), worker_a=(2, 5), worker_b=(6, 5))
        self.assertFalse(verdict(agent(model="LEAD-MODEL"), doc).allowed)
        self.assertFalse(verdict(agent(model="lead-large-2"), doc).allowed)
        # A model that matches nothing, or no model at all, falls back to the only lead pool.
        self.assertFalse(verdict(agent(model="lead-modelx"), doc).allowed)
        self.assertFalse(
            verdict({"tool_name": "Agent", "tool_input": {"prompt": "x"}}, doc).allowed
        )

    def test_unmapped_agent_without_default_fails_closed(self):
        pools = {"worker-a": POLICY["pools"]["worker-a"]}
        doc = snapshot(worker_a=(1, 5))
        for event in (agent("mystery"), {"tool_name": "Agent", "tool_input": {}}):
            with self.subTest(event=event):
                result = verdict(event, doc, policy(pools=pools))
                self.assertFalse(result.allowed)
                self.assertEqual(result.kind, "deny")
                self.assertIn("no configured pool", result.reason)
                warn = verdict(event, doc, policy(pools=pools, mode="warn"))
                self.assertTrue(warn.allowed)
                self.assertEqual(warn.kind, "notice")

    def test_default_pool_is_used_when_no_model_matches(self):
        pol = policy(default_pool="worker-a")
        doc = snapshot(lead=(1, 5), worker_a=(40, 5), worker_b=(1, 5))
        self.assertFalse(verdict(agent(model="mystery"), doc, pol).allowed)

    def test_warn_mode_allows_with_a_warning(self):
        doc = snapshot(lead=(17, 5), worker_a=(2, 5), worker_b=(6, 5))
        res = verdict(agent(), doc, policy(mode="warn"))
        self.assertEqual((res.allowed, res.kind), (True, "warn"))
        self.assertIn("worker-a", res.reason)

    def test_off_mode_allows_everything(self):
        doc = snapshot(lead=(99, 5), worker_a=(1, 5), worker_b=(1, 5))
        self.assertEqual(verdict(agent(), doc, policy(mode="off")).kind, "allow")

    def test_missing_snapshot_follows_fail_closed_on_missing(self):
        gone = pool_guard.Usage({}, "snapshot file not found")
        lenient = pool_guard.evaluate_pool_event(agent(), policy(), gone, now=NOW)
        self.assertEqual((lenient.allowed, lenient.kind), (True, "notice"))
        self.assertIn("unknown", lenient.reason)
        strict = pool_guard.evaluate_pool_event(
            agent(), policy(fail_closed_on_missing=True), gone, now=NOW
        )
        self.assertEqual((strict.allowed, strict.kind), (False, "deny"))

    def test_all_comparison_pools_unknown_is_missing_not_allow_silently(self):
        doc = snapshot(
            lead=(50, 5), worker_a=(1, 1, NOW - 9999), worker_b=(1, 1, NOW - 9999)
        )
        res = verdict(agent(), doc)
        self.assertEqual((res.allowed, res.kind), (True, "notice"))
        strict = verdict(agent(), doc, policy(fail_closed_on_missing=True))
        self.assertFalse(strict.allowed)

    def test_stale_target_is_unknown_not_zero(self):
        doc = snapshot(lead=(99, 5, NOW - 9999), worker_a=(1, 5), worker_b=(1, 5))
        self.assertEqual(verdict(agent(), doc).kind, "notice")
        self.assertFalse(
            verdict(agent(), doc, policy(fail_closed_on_missing=True)).allowed
        )

    def test_warn_mode_never_denies_on_missing(self):
        gone = pool_guard.Usage({}, "x")
        res = pool_guard.evaluate_pool_event(
            agent(), policy(mode="warn", fail_closed_on_missing=True), gone, now=NOW
        )
        self.assertTrue(res.allowed)

    def test_target_at_lockdown_denies_even_when_every_worker_is_locked_too(self):
        doc = snapshot(lead=(95, 5), worker_a=(95, 5), worker_b=(95, 5))
        res = verdict(agent(), doc)
        self.assertEqual((res.allowed, res.kind), (False, "deny"))
        self.assertIn("lockdown", res.reason)
        warn = verdict(agent(), doc, policy(mode="warn"))
        self.assertEqual((warn.allowed, warn.kind), (True, "warn"))
        short = snapshot(lead=(10, 96), worker_a=(95, 5), worker_b=(95, 5))
        self.assertFalse(verdict(agent(), short).allowed)

    def test_fail_closed_denies_when_a_configured_worker_is_missing(self):
        doc = snapshot(lead=(60, 5), worker_a=(59, 5))
        strict = policy(fail_closed_on_missing=True)
        res = verdict(agent(), doc, strict)
        self.assertEqual((res.allowed, res.kind), (False, "deny"))
        self.assertEqual(
            res.reason,
            "pool_guard: missing or stale telemetry for configured worker pool",
        )
        self.assertTrue(verdict(agent(), doc).allowed)
        stale = snapshot(lead=(60, 5), worker_a=(59, 5), worker_b=(1, 1, NOW - 9999))
        self.assertFalse(verdict(agent(), stale, strict).allowed)
        full = snapshot(lead=(60, 5), worker_a=(59, 5), worker_b=(58, 5))
        self.assertTrue(verdict(agent(), full, strict).allowed)

    def test_command_wrappers_do_not_hide_a_pool_command(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        commands = (
            "env worker-a-cli go",
            "env -u FOO worker-a-cli go",
            "env FOO=1 -u BAR worker-a-cli go",
            "env -S 'worker-a-cli go'",
            "nice -n 5 worker-a-cli go",
            "nice --adjustment=5 worker-a-cli go",
            "timeout -k 5 -s KILL 30 worker-a-cli go",
            "sudo -u root -g wheel worker-a-cli go",
            "nohup worker-a-cli go",
            "command worker-a-cli go",
            "exec -a x worker-a-cli go",
            "time worker-a-cli go",
            "ionice -c 2 -n 4 worker-a-cli go",
            "stdbuf -oL worker-a-cli go",
            "sudo nice -n 5 env FOO=1 /usr/bin/worker-a-cli go",
        )
        for command in commands:
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        flagged = "env -u FOO worker-a-cli --class security"
        self.assertTrue(verdict(shell(flagged), hot).allowed)
        self.assertTrue(verdict(shell("env echo hello"), hot).allowed)

    def test_command_substitution_of_a_pool_command_is_checked(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            'echo "$(worker-a-cli go)"',
            "echo `worker-a-cli go`",
            'echo "it\'s $(worker-a-cli go)"',
            'echo "$(echo "$(worker-a-cli go)")"',
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        self.assertTrue(verdict(shell("echo '$(worker-a-cli go)'"), hot).allowed)
        self.assertTrue(verdict(shell('echo "$(date)"'), hot).allowed)
        # A substitution naming a pool command is refused outright, even with a security flag.
        refused = verdict(shell('echo "$(worker-a-cli --class security)"'), hot)
        self.assertFalse(refused.allowed)
        self.assertIn("command substitution", refused.reason)

    def test_substitution_cannot_hide_a_pool_command_by_parsing_tricks(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "echo \"$(printf ')'; worker-a-cli go)\"",
            "echo " + '"$(true) " ' * 70 + '"$(worker-a-cli)"',
            "echo " + "$(true) " * 70 + "$(worker-a-cli go)",
            'echo "$(wor""ker-a-cli go)"',
            "echo `printf '`; worker-a-cli go`",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        many = "echo " + "$(true) " * 70
        self.assertTrue(verdict(shell(many), hot).allowed)
        warn = verdict(shell('echo "$(worker-a-cli go)"'), hot, policy(mode="warn"))
        self.assertEqual((warn.allowed, warn.kind), (True, "warn"))

    def test_dynamic_command_names_are_refused(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "wo$(printf rker-a-cli) go",
            'wo"$(printf rker-a-cli)" go',
            "wo`printf rker-a-cli` go",
            "c=worker-a-cli; $c go",
            '"$c" go',
            "$c go",
            "env $c go",
            "env -S '$c go'",
            "$(printf worker-a-cli) go",
            'echo "$(a=worker-a; b=-cli; $a$b go)"',
            "$a=b go",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        refused = verdict(shell("wo$(printf rker-a-cli) go"), hot)
        self.assertIn("dynamically built", refused.reason)
        for command in (
            'echo "hello $USER"',
            'echo "$(date)"',
            "echo $(date) $(date)",
            'git commit -m "$(cat f)"',
            "FOO=$(date) echo hi",
            "echo \\$USER",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), hot).allowed)
        warn = verdict(shell("wo$(printf rker-a-cli) go"), hot, policy(mode="warn"))
        self.assertEqual((warn.allowed, warn.kind), (True, "warn"))
        warn = verdict(
            shell('echo "$(a=worker-a; b=-cli; $a$b go)"'), hot, policy(mode="warn")
        )
        self.assertEqual((warn.allowed, warn.kind), (True, "warn"))

    def test_eval_and_shell_c_are_checked(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "eval 'worker-a-cli go'",
            "eval worker-a-cli go",
            'eval "$x"',
            "eval $x",
            'eval "wor""ker-a-cli go"',
            'bash -c "$x"',
            "bash -c 'worker-a-cli go'",
            "sh -lc 'worker-a-cli go'",
            "bash -o pipefail -c 'worker-a-cli go'",
            "bash -c \"bash -c 'worker-a-cli go'\"",
            "sudo bash -c 'worker-a-cli go'",
            'echo "$(eval \'echo hi\'; eval "$x")"',
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        for command in (
            "eval 'worker-a-cli --class security'",
            "eval 'echo hi'",
            "bash -c 'echo hi'",
            "bash -c 'worker-a-cli --class security'",
            "bash -c",
            "echo eval $x",
            "echo \"$(eval 'echo hi')\"",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), hot).allowed)
        warn = verdict(shell('eval "$x"'), hot, policy(mode="warn"))
        self.assertEqual((warn.allowed, warn.kind), (True, "warn"))

    def test_substitution_span_does_not_bleed_into_later_commands(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            'echo "$(date)"; worker-a-cli --class security',
            "echo $(date); worker-a-cli --class security",
            "echo `date`; worker-a-cli --class security",
            "echo $(printf ')'); worker-a-cli --class security",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), hot).allowed)
        self.assertFalse(verdict(shell('echo "$(date)"; worker-a-cli go'), hot).allowed)
        # Unbalanced or absurdly nested substitutions fail closed.
        for command in (
            "echo $(date",
            "echo `date",
            "echo " + "$(" * 40 + "date" + ")" * 40,
        ):
            with self.subTest(command=command[:30]):
                self.assertFalse(verdict(shell(command), hot).allowed)
        self.assertTrue(verdict(shell("echo $(echo $(echo $(date)))"), hot).allowed)

    def test_env_split_string_spellings_do_not_hide_a_pool_command(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "env -Sworker-a-cli",
            "env --split-string=worker-a-cli",
            'env -S "worker-a-cli --arg"',
            "env --split-string 'worker-a-cli go'",
            "env -iSworker-a-cli",
            "env -u FOO -Sworker-a-cli go",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        self.assertTrue(verdict(shell("env -S 'echo hello'"), hot).allowed)
        self.assertTrue(verdict(shell("env -Secho"), hot).allowed)

    def test_end_of_options_stops_security_flag_scanning(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "worker-a-cli -- --class security",
            "worker-a-cli -- --class=security",
            "worker-a-cli go -- --class security",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        self.assertTrue(
            verdict(shell("worker-a-cli --class security -- go"), hot).allowed
        )

    def test_script_files_are_unverifiable(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            job = Path("job.sh")
            job.write_text("worker-a-cli go\n", encoding="utf-8")
            Path("link.sh").symlink_to(job)
            Path("unreadable.sh").touch(mode=0)
            for wrapper in ("bash", "sh", "zsh", "dash", "ksh", "source", "."):
                for name in ("job.sh", "link.sh", "unreadable.sh", "missing.sh"):
                    command = f"{wrapper} ./{name}"
                    with self.subTest(command=command):
                        self.assertFalse(verdict(shell(command), hot).allowed)
            for command in (
                "bash script.sh",
                "bash scripts/build.sh",
                "sh tools/check.sh 2>&1",
                "bash -e scripts/build.sh",
                "source ./env.sh",
                ". ./env.sh",
                "bash -- ./job.sh",
                "echo $(source ./job.sh)",
            ):
                with self.subTest(command=command):
                    self.assertFalse(verdict(shell(command), hot).allowed)
            event = shell("bash ./job.sh")
            self.assertEqual(verdict(event, hot, policy(mode="warn")).kind, "warn")
            pools = json.loads(json.dumps(POLICY["pools"]))
            for pool in pools.values():
                pool.pop("match_commands", None)
            self.assertTrue(verdict(event, hot, policy(pools=pools)).allowed)

    def test_builtin_and_stdin_shells_cannot_hide_a_pool_command(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "x='worker-a-cli go'; builtin eval \"$x\"",
            "builtin eval 'worker-a-cli go'",
            "setsid worker-a-cli go",
            "bash <<< 'worker-a-cli go'",
            "echo 'worker-a-cli go' | bash",
            "echo 'worker-a-cli go' |& sh",
            "sh <<EOF\nworker-a-cli go\nEOF",
            "bash -s < script.sh",
            "bash < script.sh",
            "bash -es",
            "bash",
            "bash <(printf 'worker-a-cli go')",
            "source <(printf 'worker-a-cli go')",
            ". <(echo 'worker-a-cli go')",
            'source "$f"',
            "echo \"$(echo 'worker-a-cli go' | bash)\"",
            "./worker-a-cl? go",
            './"worker-a"-cl? go',
            "/usr/bin/worker-a-* go",
            "./worker-a-cl[i] go",
            "{worker-a-cli,echo} go",
            "worker-a-{cli,foo} go",
            "bash --rcfile /dev/null -c 'worker-a-cli go'",
            "bash --init-file /dev/null -c 'worker-a-cli go'",
            "bash \"$OP\" 'worker-a-cli go'",
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        for command in (
            "builtin eval 'worker-a-cli --class security'",
            "builtin echo hello",
            "echo hi | cat",
            "[ -f README.md ]",
            "ls *.py",
            "echo {1..3}",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), hot).allowed)
        warn = verdict(shell("bash <<< 'echo hi'"), hot, policy(mode="warn"))
        self.assertEqual((warn.allowed, warn.kind), (True, "warn"))

    def test_dynamic_argument_cannot_forge_the_security_exemption(self):
        hot = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        for command in (
            "EXTRA='--class design'; worker-a-cli --class security $EXTRA",
            "EXTRA='--class=design'; worker-a-cli --class security \"$EXTRA\"",
            "worker-a-cli $EXTRA --class security",
            "worker-a-cli --class security $(echo --class design)",
            "worker-a-cli --class security '--class=design'",
            "worker-a-cli --class security '--class' design",
            "worker-a-cli --class security '--cla=design'",
            "worker-a-cli --class security --{class=design,foo}",
            'worker-a-cli --class security --{class="design",foo}',
        ):
            with self.subTest(command=command):
                self.assertFalse(verdict(shell(command), hot).allowed)
        for command in (
            "worker-a-cli --class security --prompt /tmp/brief.md",
            'worker-a-cli --class security -- "$MSG"',
            "worker-a-cli --class security -- '--class=design' '{a,b}'",
        ):
            with self.subTest(command=command):
                self.assertTrue(verdict(shell(command), hot).allowed)

    def test_lockdown_with_a_cool_worker_denies(self):
        doc = snapshot(lead=(96, 5), worker_a=(60, 5), worker_b=(97, 5))
        res = verdict(agent(), doc)
        self.assertFalse(res.allowed)
        self.assertEqual(res.suggestion, "worker-a")
        # A worker whose short window is at lockdown is not eligible as an alternative.
        short_locked = snapshot(lead=(40, 5), worker_a=(2, 96), worker_b=(6, 95))
        self.assertTrue(verdict(agent(), short_locked).allowed)
        one_open = snapshot(lead=(40, 5), worker_a=(2, 96), worker_b=(10, 5))
        routed = verdict(agent(), one_open)
        self.assertFalse(routed.allowed)
        self.assertEqual(routed.suggestion, "worker-b")

    def test_antigravity_payload_shapes(self):
        doc = snapshot(lead=(17, 5), worker_a=(2, 5), worker_b=(6, 5))
        sub = {
            "toolName": "invoke_subagent",
            "toolInput": {"model": "lead-model", "subagentType": "x"},
        }
        self.assertFalse(verdict(sub, doc).allowed)
        run = {
            "toolName": "run_command",
            "toolInput": {"CommandLine": "worker-a-cli go"},
        }
        busy = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        self.assertFalse(verdict(run, busy).allowed)

    def test_malformed_events_are_denied(self):
        doc = snapshot(lead=(5, 5), worker_a=(5, 5), worker_b=(5, 5))
        bad = [
            "text",
            [],
            {},
            {"tool_name": 5},
            {"tool_name": ""},
            {"tool_name": "Agent"},
            {"tool_name": "Agent", "tool_input": "x"},
            {"tool_name": "Agent", "tool_input": {"model": 5}},
            {"tool_name": "Bash", "tool_input": {}},
            {"tool_name": "Bash", "tool_input": {"command": 5}},
        ]
        for event in bad:
            with self.subTest(event=event):
                res = verdict(event, doc)
                self.assertFalse(res.allowed)
                self.assertEqual(res.kind, "deny")

    def test_reasons_never_carry_prompt_command_or_secret_text(self):
        doc = snapshot(lead=(17, 5), worker_a=(2, 5), worker_b=(6, 5))
        res = verdict(agent(prompt="TOPSECRET-TOKEN-123 do things"), doc)
        self.assertNotIn("TOPSECRET", res.reason)
        busy = snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        res = verdict(shell("worker-a-cli --token TOPSECRET-TOKEN-123"), busy)
        self.assertNotIn("TOPSECRET", res.reason)

    def test_tie_breaks_prefer_lower_priority_number_then_name(self):
        doc = snapshot(lead=(30, 5), worker_a=(2, 5), worker_b=(2, 5))
        self.assertEqual(verdict(agent(), doc).suggestion, "worker-a")

    def test_tokenizer(self):
        self.assertEqual(
            pool_guard._tokens('a "b c" d\\ e;f&&g'),
            ["a", "b c", "d e", ";", "f", "&&", "g"],
        )
        self.assertEqual(pool_guard._tokens('x "unterminated'), ["x", "unterminated"])
        self.assertEqual(pool_guard._tokens("a\nb\r\nc"), ["a", ";", "b", ";", "c"])
        self.assertEqual(pool_guard._tokens("a # c d\nb"), ["a", ";", "b"])
        self.assertEqual(pool_guard._tokens("a#b c"), ["a#b", "c"])
        self.assertEqual(
            pool_guard._lex('a ";" "--x" \\-y'),
            [
                ("a", False, False),
                (";", True, False),
                ("--x", True, False),
                ("-y", True, False),
            ],
        )
        self.assertEqual(
            pool_guard._segments(pool_guard._lex('a ";" b; c')),
            [
                [("a", False, False), (";", True, False), ("b", False, False)],
                [("c", False, False)],
            ],
        )

    def test_tokenizer_marks_dynamic_tokens(self):
        lex = pool_guard._lex
        self.assertEqual(
            lex("wo$(printf rker-a-cli) go"),
            [("wo$(printf rker-a-cli)", False, True), ("go", False, False)],
        )
        self.assertEqual(lex('"$c" go')[0], ("$c", True, True))
        self.assertEqual(lex("wo`printf rker-a-cli` go")[0][2], True)
        self.assertEqual(lex('echo "hello $USER"')[1], ("hello $USER", True, True))
        self.assertEqual(lex("echo '$USER'")[1], ("$USER", True, False))
        self.assertEqual(lex("echo \\$USER")[1], ("$USER", True, False))
        self.assertEqual(lex('echo "\\$USER"')[1], ("$USER", True, False))
        # A whole substitution stays in its token; text after its real end is a separate token.
        self.assertEqual(
            lex('echo "$(date)"; ls'),
            [
                ("echo", False, False),
                ("$(date)", True, True),
                (";", False, False),
                ("ls", False, False),
            ],
        )

    def test_sanitize_strips_control_characters(self):
        self.assertEqual(pool_guard.sanitize("a\nb\tc\x1b[31m d"), "a b c[31m d")
        self.assertEqual(pool_guard.sanitize(5), "pool guard failed closed")
        self.assertEqual(
            len(pool_guard.sanitize("x" * 5000)), pool_guard.MAX_REASON_CHARS
        )


class Cli(Workdir):
    def test_pace_routing_on_launcher_path(self):
        self.config_file(**PrimaryPacing.SETTINGS, fail_closed_on_missing=True)
        doc = snapshot(worker_a=(30, 5, NOW), worker_b=(35, 5, NOW))
        for row in doc["pools"].values():
            row["resets_in_s"] = 483840
        self.snapshot_file(doc)
        args = self.base + ["--json", "--target-pool"]
        code, out, _ = self.run_cli([*args, "worker-a"])
        self.assertEqual((code, json.loads(out)["suggested_pool"]), (2, "worker-b"))
        self.assertEqual(self.run_cli([*args, "worker-b"])[0], 0)
        doc["pools"]["worker-a"]["resets_in_s"] = 302400
        self.snapshot_file(doc)
        self.assertEqual(self.run_cli([*args, "worker-a"])[0], 0)

    def run_cli(self, argv, stdin=b"", cwd=None):
        out, err = io.StringIO(), io.StringIO()
        code = cli_pool_guard.main(
            argv,
            cwd=str(cwd or self.tmp),
            stdout=out,
            stderr=err,
            stdin=io.BytesIO(stdin),
            now=NOW,
        )
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        super().setUp()
        self.cfg = self.config_file()
        self.snap = self.snapshot_file(
            snapshot(lead=(17, 10), worker_a=(2, 5), worker_b=(6, 5))
        )
        self.base = ["--config", str(self.cfg), "--snapshot", str(self.snap)]

    def event(self, payload):
        return json.dumps(payload).encode()

    def test_help_exits_two_in_every_mode(self):
        for argv in (
            ["--help"],
            ["-h"],
            ["--hook", "--help"],
            ["--target-pool", "lead", "-h"],
            ["--help", "--json"],
        ):
            with self.subTest(argv=argv):
                code, out, _ = self.run_cli(argv)
                self.assertEqual(code, 2)
                self.assertTrue(out)
        code, out, _ = self.run_cli(["--help", "--json"])
        self.assertFalse(json.loads(out)["allowed"])

    def test_argument_errors_exit_two(self):
        for argv in (
            [],
            self.base,
            self.base + ["--hook", "--status"],
            self.base + ["--hook", "--target-pool", "lead"],
            self.base + ["--task-class", "security"],
            self.base + ["--hook", "--json"],
            self.base + ["--bogus"],
            self.base + ["--stat"],
            self.base + ["--target-pool"],
            self.base + ["--status", "--host-client", "client-a"],
            self.base + ["--target-pool", "worker-a", "--host-client=client-a"],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_cli(argv, self.event(shell("ls")))[0], 2)

    def test_only_host_client_flag_can_select_client_specific_pool(self):
        self.config_file(pools=client_pools())
        argv = [*self.base, "--hook"]
        event = self.event({**agent(host_client="client-a"), "host_client": "client-a"})
        env = {"SHIT_HOST_CLIENT": "client-a", "HOST_CLIENT": "client-a"}
        with patch.dict(os.environ, env):
            for flags in ([], ["--host-client=other"]):
                with self.subTest(flags=flags):
                    self.assertEqual(self.run_cli(argv + flags, event)[0], 2)
        for flags in (["--host-client", "Client-A"], ["--host-client=client_b"]):
            with self.subTest(flags=flags):
                self.assertEqual(
                    self.run_cli(argv + flags, self.event(agent())), (0, "", "")
                )

    def test_malformed_or_duplicate_host_client_is_rejected_before_dispatch(self):
        for flags in (
            ["--host-client"],
            ["--host-client="],
            ["--host-client", "bad client"],
            ["--host-client=K"],
            ["--host-client=" + "a" * 65],
            ["--host-client=one", "--host-client", "two"],
        ):
            with self.subTest(flags=flags):
                code, out, err = self.run_cli(
                    [*self.base, "--hook", *flags], self.event(shell("ls"))
                )
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err)

    def test_hook_deny_exits_two_with_a_stderr_reason_and_empty_stdout(self):
        code, out, err = self.run_cli(self.base + ["--hook"], self.event(agent()))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("worker-a", err)
        self.assertEqual(len(err.strip().splitlines()), 1)

    def test_hook_allow_is_silent(self):
        code, out, err = self.run_cli(self.base + ["--hook"], self.event(shell("ls")))
        self.assertEqual((code, out, err), (0, "", ""))

    def test_hook_warn_and_notice_exit_zero_with_stderr_text(self):
        warn_cfg = self.config_file(mode="warn", name="warn.json")
        code, out, err = self.run_cli(
            ["--config", str(warn_cfg), "--snapshot", str(self.snap), "--hook"],
            self.event(agent()),
        )
        self.assertEqual((code, out), (0, ""))
        self.assertIn("warn:", err)
        code, out, err = self.run_cli(
            [
                "--config",
                str(self.cfg),
                "--snapshot",
                str(self.tmp / "none.json"),
                "--hook",
            ],
            self.event(agent()),
        )
        self.assertEqual((code, out), (0, ""))
        self.assertIn("notice:", err)
        strict = self.config_file(fail_closed_on_missing=True, name="strict.json")
        code, _, err = self.run_cli(
            [
                "--config",
                str(strict),
                "--snapshot",
                str(self.tmp / "none.json"),
                "--hook",
            ],
            self.event(agent()),
        )
        self.assertEqual(code, 2)
        self.assertIn("unknown", err)

    def test_hook_rejects_bad_events(self):
        for raw in (
            b"",
            b"not json",
            b"[1]",
            b'{"tool_name": "Bash", "tool_name": "Read"}',
            b'{"tool_name": NaN}',
            b'{"tool_name": "Bash"}\x00',
            b" " * (pool_guard.MAX_EVENT_BYTES + 1),
        ):
            with self.subTest(raw=raw[:30]):
                code, out, err = self.run_cli(self.base + ["--hook"], raw)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.strip())

    def test_corrupt_config_always_fails_closed_even_in_off_or_warn(self):
        bad = {
            "dup.json": '{"pool_guard": {"mode": "off", "mode": "off"}}',
            "unknown.json": '{"pool_guard": {"mode": "off", "zzz": 1}}',
            "bounds.json": '{"pool_guard": {"mode": "off", "spread_pct": 0}}',
            "syntax.json": "{",
            "syntax.toml": "[pool_guard",
        }
        for name, body in bad.items():
            path = self.write(name, body)
            for mode in (["--hook"], ["--status"], ["--target-pool", "lead"]):
                with self.subTest(name=name, mode=mode):
                    code, out, _ = self.run_cli(
                        ["--config", str(path), "--snapshot", str(self.snap)] + mode,
                        self.event(shell("ls")),
                    )
                    self.assertEqual(code, 2)
                    if mode == ["--hook"]:
                        self.assertEqual(out, "")
        link = self.tmp / "linked.json"
        link.symlink_to(self.cfg)
        self.assertEqual(self.run_cli(["--config", str(link), "--status"])[0], 2)
        huge = self.write("huge.json", b" " * (pool_guard.MAX_CONFIG_BYTES + 1))
        self.assertEqual(self.run_cli(["--config", str(huge), "--status"])[0], 2)

    def test_target_pool_check(self):
        code, _, err = self.run_cli(self.base + ["--target-pool", "lead"])
        self.assertEqual(code, 2)
        self.assertIn("worker-a", err)
        self.assertEqual(self.run_cli(self.base + ["--target-pool", "worker-b"])[0], 0)
        self.assertEqual(
            self.run_cli(
                self.base + ["--target-pool", "lead", "--task-class", "security"]
            )[0],
            0,
        )
        self.assertEqual(self.run_cli(self.base + ["--target-pool", "ghost"])[0], 2)
        code, out, _ = self.run_cli(self.base + ["--target-pool", "lead", "--json"])
        doc = json.loads(out)
        self.assertEqual(
            (code, doc["allowed"], doc["suggested_pool"]), (2, False, "worker-a")
        )

    def test_status_prints_trusted_usage(self):
        code, out, _ = self.run_cli(self.base + ["--status"])
        self.assertEqual(code, 0)
        self.assertIn(
            "pool=lead role=lead priority=0 weekly=17.0% short=10.0% state=ok", out
        )
        self.assertIn(
            "pool=spill role=security priority=3 weekly=unknown short=unknown state=missing",
            out,
        )
        code, out, _ = self.run_cli(self.base + ["--status", "--json"])
        doc = json.loads(out)
        self.assertEqual((code, doc["mode"], doc["snapshot"]), (0, "block", "ok"))
        stale = self.snapshot_file(
            snapshot(lead=(17, 10, NOW - 9999)), name="stale.json"
        )
        code, out, _ = self.run_cli(
            ["--config", str(self.cfg), "--snapshot", str(stale), "--status"]
        )
        self.assertEqual(code, 0)
        self.assertIn("weekly=unknown", out)
        self.assertIn("state=stale", out)

    def test_status_separates_readiness_from_quota_only_when_enabled(self):
        args = self.base + ["--status"]
        doc = snapshot(lead=(17, 10), worker_a=(2, 5), worker_b=(6, 5))
        doc["pools"]["lead"]["readiness"] = {"runnable": True, "observed_at": NOW}
        doc["pools"]["worker-a"]["readiness"] = {
            "runnable": False,
            "observed_at": NOW,
            "reason": "capacity",
        }
        doc["pools"]["worker-b"]["readiness"] = {
            "runnable": True,
            "observed_at": NOW,
            "reason": "private diagnostic",
        }
        self.snapshot_file(doc)
        self.assertNotIn("readiness", self.run_cli(args + ["--json"])[1])
        self.config_file(readiness_enabled=True)
        code, out, err = self.run_cli(args + ["--json"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("private diagnostic", out + err)
        rows = {row["pool"]: row for row in json.loads(out)["pools"]}
        for name, status in (
            ("lead", "ready"),
            ("worker-a", "capacity"),
            ("worker-b", "unknown"),
        ):
            self.assertEqual(rows[name]["state"], "ok")
            self.assertEqual(rows[name]["readiness"], status)
        code, out, err = self.run_cli(args)
        self.assertEqual(code, 0, err)
        self.assertIn("readiness=capacity", out)
        self.assertNotIn("private diagnostic", out + err)

    def test_status_persists_policy_highwater_for_gate_until_rollover(self):
        state = self.tmp / "state.json"
        self.config_file(highwater_path=str(state), highwater_jitter_seconds=5)
        doc = snapshot(lead=(5, 90, NOW - 120), worker_a=(5, 5))
        lead = doc["pools"]["lead"]
        lead["short_resets_at"] = NOW + 900
        self.snapshot_file(doc)
        self.assertEqual(self.run_cli(self.base + ["--status"])[0], 0)
        self.assertTrue(state.is_file())
        gate = self.base + ["--target-pool", "lead"]
        lead.update(short_used_pct=10, as_of=NOW - 60)
        lead["short_resets_at"] += 4
        self.snapshot_file(doc)
        code, _, err = self.run_cli(gate)
        self.assertEqual(code, 2)
        self.assertIn("worker-a", err)
        lead["short_resets_at"] += 10
        self.snapshot_file(doc)
        self.assertEqual(self.run_cli(gate)[0], 0)

    def test_gate_persists_highwater_override_and_status_reads_it(self):
        configured = self.tmp / "configured.json"
        override = self.tmp / "override.json"
        self.config_file(highwater_path=str(configured))
        args = self.base + ["--highwater", str(override)]
        doc = snapshot(lead=(40, 5, NOW - 120), worker_a=(5, 5))
        lead = doc["pools"]["lead"]
        lead["weekly_resets_at"] = NOW + 86400
        self.snapshot_file(doc)
        self.assertEqual(self.run_cli(args + ["--target-pool", "lead"])[0], 2)
        self.assertTrue(override.is_file())
        lead.update(weekly_used_pct=5, as_of=NOW - 60)
        self.snapshot_file(doc)
        code, out, _ = self.run_cli(args + ["--status"])
        self.assertEqual(code, 0)
        self.assertIn("pool=lead role=lead priority=0 weekly=40.0%", out)
        self.assertFalse(configured.exists())

    def test_snapshot_path_comes_from_the_policy_and_the_flag_overrides_it(self):
        cfg = self.config_file(snapshot_path=str(self.snap), name="withsnap.json")
        code, _, _err = self.run_cli(["--config", str(cfg), "--target-pool", "lead"])
        self.assertEqual(code, 2)
        quiet = self.snapshot_file(
            snapshot(lead=(5, 5), worker_a=(5, 5), worker_b=(5, 5)), name="quiet.json"
        )
        self.assertEqual(
            self.run_cli(
                [
                    "--config",
                    str(cfg),
                    "--snapshot",
                    str(quiet),
                    "--target-pool",
                    "lead",
                ]
            )[0],
            0,
        )

    def test_project_config_is_the_default_policy_source(self):
        project = self.tmp / "proj"
        (project / ".shit").mkdir(parents=True)
        (project / ".shit" / "config.toml").write_text(
            'schema_version = 1\n[project]\nname = "x"\n[pool_guard]\nmode = "block"\n'
            '[pool_guard.pools.lead]\nrole = "lead"\nmatch_models = ["lead-model"]\n'
            '[pool_guard.pools.w]\nrole = "worker"\n'
        )
        snap = self.snapshot_file(
            snapshot(lead=(50, 5), w=(1, 5)), name="proj-snap.json"
        )
        code, _, err = self.run_cli(
            ["--snapshot", str(snap), "--target-pool", "lead"], cwd=project
        )
        self.assertEqual(code, 2)
        self.assertIn("w ", err)
        empty = self.tmp / "empty"
        empty.mkdir()
        code, _, err = self.run_cli(["--status"], cwd=empty)
        self.assertEqual(code, 2)
        self.assertIn("no policy found", err)

    def test_project_config_over_the_project_limit_fails_closed(self):
        project = self.tmp / "big"
        (project / ".shit").mkdir(parents=True)
        body = 'schema_version = 1\n[pool_guard]\nmode = "off"\n'
        padded = body + "# " + "x" * (config.MAX_BYTES - len(body)) + "\n"
        self.assertGreater(len(padded), config.MAX_BYTES)
        self.assertLess(len(padded), pool_guard.MAX_CONFIG_BYTES)
        cfg_path = project / ".shit" / "config.toml"
        cfg_path.write_text(padded)
        code, _, err = self.run_cli(["--status"], cwd=project)
        self.assertEqual(code, 2)
        self.assertIn("size limit", err)
        # The same policy as a standalone --config file may use up to 64 KiB.
        standalone = self.write("big.toml", padded)
        code, _, _ = self.run_cli(
            ["--config", str(standalone), "--snapshot", str(self.snap), "--status"]
        )
        self.assertEqual(code, 0)
        # And a project file at exactly the limit is still read.
        exact = body + "# " + "x" * (config.MAX_BYTES - len(body) - 3) + "\n"
        self.assertEqual(len(exact), config.MAX_BYTES)
        cfg_path.write_text(exact)
        code, _, _ = self.run_cli(["--status"], cwd=project)
        self.assertEqual(code, 0)

    def test_the_unified_command_routes_pool_guard(self):
        self.assertIn("pool-guard", cli.ROUTES)
        self.assertEqual(cli.main(["pool-guard", "--help"]), 2)


class Integration(Workdir):
    def run_wrapped(self, client, event, extra_policy=None):
        cfg = self.config_file(**(extra_policy or {}))
        snap = self.snapshot_file(
            snapshot(
                lead=(17, 10, time.time() - 30),
                worker_a=(2, 5, time.time() - 30),
                worker_b=(6, 5, time.time() - 30),
            )
        )
        guard = [
            sys.executable,
            "-m",
            "shit",
            "pool-guard",
            "--config",
            str(cfg),
            "--snapshot",
            str(snap),
            "--hook",
        ]
        argv = [
            sys.executable,
            str(RUNNER),
            "--client",
            client,
            "--timeout",
            "10",
            "--silent-allow",
            "--",
            *guard,
        ]
        env = {"PATH": os.environ.get("PATH", "")}
        return subprocess.run(
            argv,
            input=json.dumps(event),
            capture_output=True,
            text=True,
            cwd=ROOT,
            env=env,
            timeout=60,
            check=False,
        )

    def test_antigravity_deny_is_exit_zero_with_a_deny_object(self):
        done = self.run_wrapped(
            "antigravity",
            {"tool_name": "invoke_subagent", "tool_input": {"model": "lead-model"}},
        )
        self.assertEqual(done.returncode, 0, (done.stdout, done.stderr))
        payload = json.loads(done.stdout)
        self.assertEqual(payload["decision"], "deny")
        self.assertEqual(payload["reason"], "shit fail-closed: denied: hook-denied")
        self.assertNotIn("worker-a", done.stdout + done.stderr)

    def test_antigravity_allow_is_an_allow_object_with_exit_zero(self):
        done = self.run_wrapped(
            "antigravity", {"tool_name": "run_command", "tool_input": {"command": "ls"}}
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), {"decision": "allow"})

    def test_codex_and_claude_style_deny_is_exit_two(self):
        done = self.run_wrapped(
            "codex", {"tool_name": "Agent", "tool_input": {"model": "lead-model"}}
        )
        self.assertEqual(done.returncode, 2, (done.stdout, done.stderr))
        self.assertEqual(done.stderr, "shit fail-closed: denied: hook-denied\n")
        self.assertNotIn("worker-a", done.stdout + done.stderr)
        warn = self.run_wrapped(
            "codex",
            {"tool_name": "Agent", "tool_input": {"model": "lead-model"}},
            {"mode": "warn"},
        )
        self.assertEqual((warn.returncode, warn.stdout), (0, ""), warn.stderr)

    def test_a_corrupt_policy_denies_through_the_wrapper(self):
        cfg = self.write("bad.json", "{")
        argv = [
            sys.executable,
            str(RUNNER),
            "--client",
            "antigravity",
            "--timeout",
            "10",
            "--silent-allow",
            "--",
            sys.executable,
            "-m",
            "shit",
            "pool-guard",
            "--config",
            str(cfg),
            "--hook",
        ]
        done = subprocess.run(
            argv,
            input=json.dumps(shell("ls")),
            capture_output=True,
            text=True,
            cwd=ROOT,
            env={"PATH": os.environ.get("PATH", "")},
            timeout=60,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout)["decision"], "deny")


def _mutant_module(old, new):
    """Load pool_guard from source with one statement replaced; the revert proof removes a check this way."""
    source = (ROOT / "shit" / "pool_guard.py").read_text(encoding="utf-8")
    assert source.count(old) == 1, "the check to remove must appear exactly once"
    name = "shit.pool_guard_mutant"
    spec = importlib.util.spec_from_loader(name, loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "shit"
    sys.modules[name] = module
    try:
        exec(compile(source.replace(old, new), name, "exec"), module.__dict__)  # noqa: S102
    finally:
        sys.modules.pop(name, None)
    return module


def core_imbalance_denies(mod):
    pol = mod.validate_policy(json.loads(json.dumps(POLICY)))
    raw = json.dumps(snapshot(lead=(17, 10), worker_a=(2, 5), worker_b=(6, 5))).encode()
    usage = mod.Usage(mod.parse_snapshot(raw, NOW))
    res = mod.evaluate_pool_event(agent(), pol, usage, now=NOW)
    return not res.allowed and res.suggestion == "worker-a"


class RevertProof(unittest.TestCase):
    def test_the_core_imbalance_test_passes_on_the_real_module(self):
        self.assertTrue(core_imbalance_denies(pool_guard))

    def test_removing_the_spread_check_fails_the_core_imbalance_test(self):
        mutant = _mutant_module("if gap >= policy.spread_pct:", "if False:")
        self.assertFalse(
            core_imbalance_denies(mutant), "the spread check is what denies this case"
        )

    def test_removing_the_security_immunity_fails_the_security_test(self):
        mutant = _mutant_module(
            'if policy.mode == "off" or security or target.role == "security":',
            'if policy.mode == "off":',
        )
        pol = mutant.validate_policy(json.loads(json.dumps(POLICY)))
        raw = json.dumps(
            snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        ).encode()
        usage = mutant.Usage(mutant.parse_snapshot(raw, NOW))
        event = shell("worker-a-cli review --class security")
        self.assertFalse(mutant.evaluate_pool_event(event, pol, usage, now=NOW).allowed)
        self.assertTrue(
            pool_guard.evaluate_pool_event(
                event,
                policy(),
                usage_of(snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))),
                now=NOW,
            ).allowed
        )

    def test_removing_the_dynamic_command_check_fails_the_splicing_test(self):
        mutant = _mutant_module(
            '    if dynamic or (word != "[" and any(ch in word for ch in "*?[{}")):\n        return True, None\n',
            "    if False:\n        return True, None\n",
        )
        pol = mutant.validate_policy(json.loads(json.dumps(POLICY)))
        raw = json.dumps(
            snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))
        ).encode()
        usage = mutant.Usage(mutant.parse_snapshot(raw, NOW))
        event = shell("wo$(printf rker-a-cli) go")
        self.assertTrue(mutant.evaluate_pool_event(event, pol, usage, now=NOW).allowed)
        self.assertFalse(
            pool_guard.evaluate_pool_event(
                event,
                policy(),
                usage_of(snapshot(lead=(5, 5), worker_a=(40, 5), worker_b=(1, 5))),
                now=NOW,
            ).allowed
        )

    def test_removing_the_staleness_check_fails_the_stale_test(self):
        mutant = _mutant_module(
            "if age < -FUTURE_SKEW_SECONDS or age > policy.stale_seconds:",
            "if False:",
        )
        pol = mutant.validate_policy(json.loads(json.dumps(POLICY)))
        raw = json.dumps(
            snapshot(lead=(17, 5), worker_a=(0, 0, NOW - 5000), worker_b=(6, 5))
        ).encode()
        usage = mutant.Usage(mutant.parse_snapshot(raw, NOW))
        res = mutant.evaluate_pool_event(agent(), pol, usage, now=NOW)
        self.assertNotEqual(
            res.suggestion, "worker-b", "a stale zero would wrongly win"
        )


class WorkflowRouting(unittest.TestCase):
    def setUp(self):
        self.usage = usage_of(snapshot(worker_a=(2, 5), worker_b=(98, 5)))

    def workflow(self, script, pol=None, client=None, **extra):
        return pool_guard.judge_event(
            {"tool_name": "run_workflow", "tool_input": {"Script": script, **extra}},
            pol or policy(default_pool="worker-a"),
            self.usage,
            now=NOW,
            host_client=client,
        )

    def test_literal_models_and_default(self):
        for script in (
            "agent(model='a-model')",
            "steps = [{'Model': 'a-model'}]",
            "Model = 'a-model'",
            "agent(prompt='model is not a field here')",
        ):
            with self.subTest(script=script):
                result = self.workflow(script)
                self.assertEqual((result.kind, result.target), ("allow", "worker-a"))
        default = self.workflow("agent()", policy(default_pool="worker-b"))
        self.assertEqual((default.kind, default.target), ("deny", "worker-b"))

    def test_only_direct_workflow_calls_are_allowed(self):
        for script in (
            """f = eval; await f('swarm(model="hot")')""",
            """f = eval; f('swarm(model="hot")')""",
            'agents = [{"model": "cool"}]; agents[0].update(dict([("model", "hot")]))',
            'g = swarm; g(model="hot")',
            "g = swarm",
            "agent = other",
            "f = other; f()",
            "dispatch()",
            "dict(model='a-model')",
            "opts.update()",
            "method = opts.setdefault",
            "await result",
            "await f()",
            "f = __builtins__",
            "f = exec",
            "f = os",
        ):
            with self.subTest(script=script):
                result = self.workflow(script)
                self.assertEqual(result.kind, "deny")
                self.assertIn("unsupported workflow", result.reason)

    def test_literal_workflow_calls_account_for_all_pools(self):
        for name in (
            "agent",
            "parallel",
            "pipeline",
            "phase",
            "call_tool",
            "invoke_subagent",
            "swarm",
        ):
            with self.subTest(name=name):
                script = f"await {name}(model='a-model')"
                result = self.workflow(script)
                self.assertEqual((result.kind, result.target), ("allow", "worker-a"))
                result = self.workflow(script + "\nawait swarm(model='b-model')")
                self.assertEqual((result.kind, result.target), ("deny", "worker-b"))

    def test_primary_fallback_for_native_dispatch(self):
        pol = policy(primary_pool="worker-b")
        for tool, data in (
            ("run_workflow", {"Script": "agent()"}),
            ("run_workflow", {"Script": "agent()\nagent(model='a-model')"}),
            ("run_workflow", {"Script": "parallel(agent(), agent(model='a-model'))"}),
            ("run_workflow", {"Script": "agent(prompt={'model': 'a-model'})"}),
            ("run_workflow", {"Script": "agent({'model': 'a-model'})"}),
            ("swarm", {"action": "add"}),
        ):
            with self.subTest(tool=tool, data=data):
                result = pool_guard.judge_event(
                    {"tool_name": tool, "tool_input": data}, pol, self.usage, now=NOW
                )
                self.assertEqual((result.kind, result.target), ("deny", "worker-b"))

    def test_client_routing_for_native_tools(self):
        pol = policy(pools=client_pools())
        for tool, data in (
            ("run_workflow", {"Script": "agent(Model='lead-model')"}),
            ("swarm", {"action": "model", "model": "lead-model"}),
            ("SwarmModel", {"model": "lead-model"}),
        ):
            with self.subTest(tool=tool):
                result = pool_guard.judge_event(
                    {"tool_name": tool, "tool_input": data},
                    pol,
                    self.usage,
                    now=NOW,
                    host_client="CLIENT_B",
                )
                self.assertEqual((result.kind, result.target), ("deny", "worker-b"))

    def test_worst_verdict_across_keyword_and_dict_models(self):
        cool = "agent(model='a-model')"
        missing = "agent(**{'model': 'lead-model'})"
        hot = "agent(**{'Model': 'b-model'})"
        for lines in ([cool, missing], [missing, cool]):
            with self.subTest(lines=lines):
                notice = self.workflow("\n".join(lines))
                self.assertEqual((notice.kind, notice.target), ("notice", "lead"))
                for sequence in ([hot, *lines], [*lines, hot]):
                    denied = self.workflow("\n".join(sequence))
                    self.assertEqual((denied.kind, denied.target), ("deny", "worker-b"))

    def test_nested_and_non_unpack_dicts_not_treated_as_dispatch_model(self):
        # Nested/prompt dict keys must not route as dispatch models.
        for script in (
            "agent(prompt={'model': 'b-model'})",
            "agent(model='a-model', prompt={'model': 'b-model'})",
            "agent(**{'model': 'a-model', 'prompt': {'model': 'b-model'}})",
            "agent([{'Model': 'b-model'}])",
        ):
            with self.subTest(script=script):
                result = self.workflow(script, policy(default_pool="worker-a"))
                self.assertEqual((result.kind, result.target), ("allow", "worker-a"))
        # Non-unpack literal containers fall back to default/primary instead of using nested cool values.
        for script in (
            "steps = [{'Model': 'a-model'}]",
            "agent([{'Model': 'a-model'}])",
            "agent(prompt={'model': 'a-model'})",
        ):
            with self.subTest(fallback_script=script):
                result = self.workflow(script, policy(default_pool="worker-b"))
                self.assertEqual((result.kind, result.target), ("deny", "worker-b"))
        # Direct top-level ** unpack dict still extracts its model.
        unpacked = self.workflow(
            "agent(**{'model': 'b-model'})", policy(default_pool="worker-a")
        )
        self.assertEqual((unpacked.kind, unpacked.target), ("deny", "worker-b"))

    def test_pace_readiness_fail_open_and_raw_percentage_fallback(self):
        pol = policy(
            primary_pool="worker-a",
            spillover_pools=["worker-b"],
            readiness_enabled=True,
            readiness_fail_closed=False,
            fail_closed_on_missing=False,
        )
        # Missing readiness (unknown) and missing weekly reset on primary: falls back to raw % and allows within spread.
        usage = usage_of(snapshot(worker_a=(50, 5), worker_b=(48, 5)))
        res = pool_guard.judge_event(agent(model="a-model"), pol, usage, now=NOW)
        self.assertEqual((res.kind, res.target), ("allow", "worker-a"))
        # When spread exceeds limit without reset, spills to worker-b.
        hot_usage = usage_of(snapshot(worker_a=(65, 5), worker_b=(48, 5)))
        denied = pool_guard.judge_event(agent(model="a-model"), pol, hot_usage, now=NOW)
        self.assertEqual((denied.kind, denied.target), ("deny", "worker-a"))
        self.assertEqual(denied.suggestion, "worker-b")

    def test_script_must_be_inline_bounded_and_parseable(self):
        limit = "agent() #".ljust(65536, "x")
        self.assertTrue(self.workflow(limit).allowed)
        self.assertFalse(self.workflow("agent()", ScriptPath="private").allowed)
        for script in (
            None,
            5,
            "",
            "  ",
            "agent(",
            limit[:-1] + "é",
            "agent()\n" * 2500,
        ):
            with self.subTest(size=len(str(script))):
                self.assertFalse(self.workflow(script).allowed)

    def test_unverifiable_models_fail_closed_even_with_a_cool_literal(self):
        for statement in (
            "opts['model'] = 'b-model'",
            "opts |= {'model': 'b-model'}",
            "merged = opts | other",
            "opts.update(other)",
            "setattr(opts, 'model', name)",
            "exec(source)",
            "agent(**opts)",
            "agent({**opts})",
            "agent({key: 'b-model'})",
            "agent(model=name)",
            "agent(Model='b-' + 'model')",
            "agent({'model': f'{name}'})",
            "agent(model=None)",
            "agent(model=(name := 'b-model'))",
            "models = [x for x in choices]",
            "opts = {k: v for k, v in entries}",
        ):
            with self.subTest(statement=statement):
                result = self.workflow("opts = {'model': 'a-model'}\n" + statement)
                self.assertFalse(result.allowed)
                self.assertNotIn("failed closed", result.reason)
                self.assertNotIn(statement, result.reason)


if __name__ == "__main__":
    unittest.main()
