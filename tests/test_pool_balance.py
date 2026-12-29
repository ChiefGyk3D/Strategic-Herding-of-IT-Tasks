# SPDX-License-Identifier: Apache-2.0
"""Tests for portable multi-pool balancer (SHIT #365)."""

from __future__ import annotations

import runpy
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit.pool_balance import (
    LocalWorker,
    PoolBalanceConfig,
    PoolBalanceError,
    PoolReadiness,
    PoolSnapshot,
    PoolWindow,
    _available_file,
    format_status_table,
    judge_pool,
    merge_monotonic_window,
    readiness_status,
    validate_config,
    weekly_pace,
)

NOW = 1_750_000_000.0


def _cfg(**kw: object) -> PoolBalanceConfig:
    defaults = {
        "pools": ("pool-a", "pool-b", "pool-c"),
        "weekly_spread_pp": 8.0,
        "five_hour_min_headroom_pp": 15.0,
        "stale_after_s": 1800.0,
        "fail_closed_on_missing": False,
        "tie_band_pp": 1.0,
    }
    defaults.update(kw)
    return PoolBalanceConfig(**defaults)  # type: ignore[arg-type]


class PoolReadinessTests(unittest.TestCase):
    def test_import_without_unix_modules(self):
        path = Path(__file__).resolve().parents[1] / "shit" / "pool_balance.py"
        with patch.dict("sys.modules", {"pwd": None, "shit.gate_paths": None}):
            module = runpy.run_path(str(path), run_name="shit.portable_balance")
            self.assertFalse(module["_available_file"](str(path), executable=True))
            self.assertEqual(module["weekly_pace"](50, 30, 60), 1)

    def setUp(self) -> None:
        self.cfg = _cfg(readiness_enabled=True)
        self.snaps = {
            "pool-a": PoolSnapshot("pool-a", PoolWindow(5, NOW), PoolWindow(0, NOW)),
            "pool-b": PoolSnapshot("pool-b", PoolWindow(20, NOW)),
            "pool-c": PoolSnapshot("pool-c", PoolWindow(40, NOW)),
        }
        self.ready = PoolReadiness(True, NOW)
        self.down = PoolReadiness(False, NOW)
        self.readings = {
            "pool-a": self.down,
            "pool-b": self.ready,
            "pool-c": self.ready,
        }

    def test_freshness_and_malformed_observations(self) -> None:
        for reading, expected in (
            (self.down, "unavailable"),
            (PoolReadiness(False, NOW, "capacity"), "capacity"),
            (PoolReadiness(True, NOW, "disabled"), "unknown"),
            (PoolReadiness(True, NOW, "free text"), "unknown"),
            (PoolReadiness(True, NOW - 300), "ready"),
            (PoolReadiness(True, NOW - 301), "unknown"),
            (PoolReadiness(False, NOW + 1), "unknown"),
            (PoolReadiness(True, float("nan")), "unknown"),
            (PoolReadiness(True, True), "unknown"),
            (PoolReadiness(True, float("inf")), "unknown"),
            (PoolReadiness(True, 10**400), "unknown"),
            (PoolReadiness("false", NOW), "unknown"),  # type: ignore[arg-type]
            (None, "unknown"),
        ):
            with self.subTest(reading=reading):
                self.assertEqual(
                    readiness_status(reading, now=NOW, stale_after_s=300), expected
                )

    def test_execute_permission_uses_owner_primary_group_or_other(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory).resolve() / "worker"
            binary.touch()
            actual = binary.stat()
            opened = SimpleNamespace(st_dev=actual.st_dev, st_ino=actual.st_ino)
            with (
                patch("os.geteuid", return_value=1000),
                patch(
                    "pwd.getpwuid", return_value=SimpleNamespace(pw_gid=3000)
                ) as account,
                patch("os.fstat", return_value=opened),
            ):
                for mode, uid, gid, expected in (
                    (0o744, 0, 0, False),
                    (0o711, 0, 0, True),
                    (0o755, 0, 0, True),
                    (0o700, 1000, 0, True),
                    (0o611, 1000, 3000, False),
                    (0o701, 0, 3000, False),
                    (0o710, 0, 3000, True),
                    (0o710, 0, 2000, False),
                ):
                    with self.subTest(mode=oct(mode), uid=uid, gid=gid):
                        opened.st_mode = stat.S_IFREG | mode
                        opened.st_uid, opened.st_gid = uid, gid
                        self.assertEqual(
                            _available_file(str(binary), executable=True), expected
                        )
                account.assert_called_with(1000)
                account.side_effect = KeyError
                opened.st_mode = stat.S_IFREG | 0o755
                self.assertFalse(_available_file(str(binary), executable=True))

    def test_local_requirements_rechecked_for_each_decision(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory).resolve() / "worker"
            binary.touch(mode=0o700)
            config = binary.with_name("settings")
            config.touch()
            cfg = _cfg(
                readiness_enabled=True,
                local_workers={
                    "pool-a": LocalWorker(enabled=False),
                    "pool-b": LocalWorker(
                        executable=str(binary), config_path=str(config)
                    ),
                },
            )
            self.readings["pool-a"] = self.ready

            def decide(name):
                return judge_pool(
                    name, self.snaps, cfg, now=NOW, readiness=self.readings
                )

            self.assertTrue(decide("pool-b").allow)
            self.assertFalse(decide("pool-a").allow)
            self.assertEqual(decide("pool-c").recommended_pool, "pool-b")
            binary.unlink()
            self.assertFalse(decide("pool-b").allow)
            self.assertTrue(decide("pool-c").allow)
            self.assertIn("pool-a (disabled)", decide("pool-c").reason)
            self.assertIn("pool-b (executable unavailable)", decide("pool-c").reason)
            binary.touch(mode=0o700)
            config.unlink()
            config.symlink_to(binary)
            self.assertFalse(decide("pool-b").allow)
            self.assertIn(
                "config unavailable",
                format_status_table(cfg, self.snaps, now=NOW, readiness=self.readings)[
                    2
                ],
            )

    def test_readiness_expires_independently_of_weekly_usage(self) -> None:
        self.readings["pool-a"] = PoolReadiness(True, NOW - 61)
        cfg = _cfg(readiness_enabled=True, readiness_stale_after_s=60)
        dec = judge_pool("pool-a", self.snaps, cfg, now=NOW, readiness=self.readings)
        self.assertEqual((dec.allow, dec.recommended_pool), (False, "pool-b"))
        lines = format_status_table(cfg, self.snaps, now=NOW, readiness=self.readings)
        self.assertEqual(
            [line.split()[-1] for line in lines],
            ["readiness", "unknown", "ready", "ready"],
        )

    def test_filter_before_spread_and_headroom_ties(self) -> None:
        for used, allow, pool in (
            (27, True, "pool-c"),
            (28, False, "pool-b"),
        ):
            with self.subTest(used=used):
                self.snaps["pool-c"] = PoolSnapshot("pool-c", PoolWindow(used, NOW))
                dec = judge_pool(
                    "pool-c", self.snaps, self.cfg, now=NOW, readiness=self.readings
                )
                self.assertEqual((dec.allow, dec.recommended_pool), (allow, pool))
        self.snaps["pool-b"] = PoolSnapshot("pool-b", PoolWindow(5.5, NOW))
        dec = judge_pool(
            "pool-c", self.snaps, self.cfg, now=NOW, readiness=self.readings
        )
        self.assertEqual((dec.allow, dec.recommended_pool), (False, "pool-b"))

    def test_only_runnable_target_and_no_runnable_pools(self) -> None:
        self.readings["pool-b"] = self.down
        for status, expected in (
            (self.ready, (True, "pool-c")),
            (self.down, (False, None)),
        ):
            with self.subTest(status=status):
                self.readings["pool-c"] = status
                dec = judge_pool(
                    "pool-c", self.snaps, self.cfg, now=NOW, readiness=self.readings
                )
                self.assertEqual((dec.allow, dec.recommended_pool), expected)

    def test_missing_policy_only_applies_to_unknown_target(self) -> None:
        for closed in (True, False):
            with self.subTest(closed=closed):
                cfg = _cfg(readiness_enabled=True, readiness_fail_closed=closed)
                missing = judge_pool("pool-a", self.snaps, cfg, now=NOW)
                self.assertIs(missing.allow, not closed)
                for target, readings in (
                    ("pool-a", self.readings),
                    ("pool-c", {"pool-b": self.ready, "pool-c": self.ready}),
                ):
                    dec = judge_pool(
                        target, self.snaps, cfg, now=NOW, readiness=readings
                    )
                    self.assertEqual(
                        (dec.allow, dec.recommended_pool), (False, "pool-b")
                    )

    def test_disabled_and_security_exempt(self) -> None:
        legacy = judge_pool("pool-c", self.snaps, _cfg(), now=NOW)
        self.assertEqual((legacy.allow, legacy.recommended_pool), (False, "pool-a"))
        self.assertEqual(
            judge_pool("pool-c", self.snaps, _cfg(), now=NOW, readiness=self.readings),
            legacy,
        )
        exempt = judge_pool(
            "pool-a",
            self.snaps,
            self.cfg,
            now=NOW,
            readiness=self.readings,
            security_exempt=True,
        )
        self.assertEqual((exempt.allow, exempt.recommended_pool), (True, "pool-a"))

    def test_hot_replacement_excluded_even_with_readiness_disabled(self) -> None:
        for used, expected in ((79, "pool-a"), (80, "pool-b")):
            with self.subTest(used=used):
                self.snaps["pool-a"] = PoolSnapshot(
                    "pool-a", PoolWindow(5, NOW), PoolWindow(used, NOW)
                )
                dec = judge_pool("pool-c", self.snaps, _cfg(), now=NOW)
                self.assertEqual((dec.allow, dec.recommended_pool), (False, expected))

    def test_invalid_config_rejected_before_exemption(self) -> None:
        for field, value in (
            ("readiness_enabled", 1),
            ("readiness_fail_closed", "false"),
            ("readiness_stale_after_s", True),
            ("readiness_stale_after_s", 0),
            ("readiness_stale_after_s", float("inf")),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(PoolBalanceError),
            ):
                judge_pool(
                    "pool-a", {}, _cfg(**{field: value}), now=NOW, security_exempt=True
                )


class PoolPaceTests(unittest.TestCase):
    WEEK = 604800

    def setUp(self) -> None:
        self.cfg = _cfg(
            primary_pool="pool-a",
            spillover_pools=("pool-c", "pool-b"),
            fail_closed_on_missing=True,
        )
        # The first spillover is deliberately busier and later in cfg.pools.
        self.snaps = {
            "pool-a": self.snapshot("pool-a", 11, 27),
            "pool-b": self.snapshot("pool-b", 0, 50),
            "pool-c": self.snapshot("pool-c", 15, 50),
        }

    def snapshot(self, name: str, used: float, elapsed_pct: float) -> PoolSnapshot:
        remaining = self.WEEK * (100 - elapsed_pct) / 100
        return PoolSnapshot(
            name, PoolWindow(used, NOW, resets_at=NOW + remaining), PoolWindow(5, NOW)
        )

    def assert_route(
        self, winner: str | None, readiness: dict[str, PoolReadiness] | None = None
    ) -> None:
        for target in self.cfg.pools:
            with self.subTest(target=target):
                dec = judge_pool(
                    target, self.snaps, self.cfg, now=NOW, readiness=readiness
                )
                self.assertEqual(
                    (dec.allow, dec.recommended_pool), (target == winner, winner)
                )

    def test_primary_spills_at_limit_and_recovers_as_time_passes(self) -> None:
        self.assert_route("pool-a")
        for used, elapsed, winner in (
            (20, 20, "pool-c"),
            (30, 20, "pool-c"),
            (30, 30, "pool-c"),
            (30, 31, "pool-a"),
        ):
            with self.subTest(used=used, elapsed=elapsed):
                self.snaps["pool-a"] = self.snapshot("pool-a", used, elapsed)
                self.assert_route(winner)

    def test_pace_is_opt_in(self) -> None:
        self.cfg = _cfg(fail_closed_on_missing=True)
        dec = judge_pool("pool-b", self.snaps, self.cfg, now=NOW)
        self.assertEqual((dec.allow, dec.recommended_pool), (True, "pool-b"))

    def test_custom_window_and_limit(self) -> None:
        self.cfg = replace(self.cfg, window_seconds=86400, primary_pace_limit=1.5)
        self.snaps = {
            name: PoolSnapshot(
                name, PoolWindow(30, NOW, resets_at=NOW + 69120), PoolWindow(5, NOW)
            )
            for name in self.cfg.pools
        }
        self.assert_route("pool-c")
        self.cfg = replace(self.cfg, primary_pace_limit=1.51)
        self.assert_route("pool-a")

    def test_window_limits_and_proportional_grace(self):
        maximum = 366 * 86400
        for seconds in (59, maximum + 1, 1e308):
            with self.subTest(seconds=seconds):
                with self.assertRaises(PoolBalanceError):
                    validate_config(replace(self.cfg, window_seconds=seconds))
                with self.assertRaises(PoolBalanceError):
                    weekly_pace(50, seconds / 2, seconds)
        self.assertEqual(weekly_pace(50, maximum / 2, maximum), 1)
        self.assertEqual(weekly_pace(10, 58, 60), 0)
        self.assertEqual(weekly_pace(10, 57, 60), 2)

    def test_absolute_reset_was_in_range_at_capture(self):
        weekly = PoolWindow(1, NOW - 1000, resets_at=NOW + self.WEEK - 500)
        self.snaps["pool-a"] = replace(self.snaps["pool-a"], weekly=weekly)
        self.assert_route("pool-c")

    def test_first_hour_grace(self) -> None:
        # Legacy 3-argument weekly_pace preserves the proportional first-hour grace.
        self.assertEqual(weekly_pace(10, self.WEEK - 3599), 0)
        self.assertAlmostEqual(weekly_pace(10, self.WEEK - 3600), 16.8)
        # Configurable early-window damping (default 14.2857%) prevents post-reset spikes.
        for elapsed, winner in ((0, "pool-a"), (3599, "pool-a"), (3600, "pool-a")):
            with self.subTest(elapsed=elapsed):
                weekly = PoolWindow(10, NOW, resets_at=NOW + self.WEEK - elapsed)
                self.snaps["pool-a"] = replace(self.snaps["pool-a"], weekly=weekly)
                self.assert_route(winner)
        # Genuine Day-1 runaway burn still spills over under default damping.
        self.snaps["pool-a"] = replace(
            self.snaps["pool-a"],
            weekly=PoolWindow(15, NOW, resets_at=NOW + self.WEEK - 3600),
        )
        self.assert_route("pool-c")
        # Setting min_elapsed_percent=0 disables damping and restores the raw ratio.
        self.cfg = replace(self.cfg, min_elapsed_percent=0.0)
        self.snaps["pool-a"] = replace(
            self.snaps["pool-a"],
            weekly=PoolWindow(10, NOW, resets_at=NOW + self.WEEK - 3600),
        )
        self.assert_route("pool-c")
        # Zero elapsed with damping disabled yields None (unavailable pace), even if used < min_used_percent.
        self.assertIsNone(
            weekly_pace(10, self.WEEK, self.WEEK, min_elapsed_percent=0.0)
        )
        self.assertIsNone(
            weekly_pace(
                1,
                self.WEEK,
                self.WEEK,
                min_elapsed_percent=0.0,
                min_used_percent=2.0,
            )
        )
        # min_used_percent floors pace at 0.0 below the configured usage threshold.
        self.cfg = replace(self.cfg, min_elapsed_percent=0.0, min_used_percent=15.0)
        self.snaps["pool-a"] = replace(
            self.snaps["pool-a"],
            weekly=PoolWindow(14.9, NOW, resets_at=NOW + self.WEEK - 3600),
        )
        self.assert_route("pool-a")
        self.snaps["pool-a"] = replace(
            self.snaps["pool-a"],
            weekly=PoolWindow(15.0, NOW, resets_at=NOW + self.WEEK - 3600),
        )
        self.assert_route("pool-c")

    def test_grace_does_not_override_five_hour_lockdown(self) -> None:
        self.cfg = replace(self.cfg, lockdown_pct=90)
        self.snaps["pool-a"] = replace(
            self.snapshot("pool-a", 1, 0), five_hour=PoolWindow(90, NOW)
        )
        self.assert_route("pool-c")

    def test_lockdown_overrides_pace_and_excludes_spillovers(self) -> None:
        self.snaps["pool-a"] = self.snapshot("pool-a", 94, 99)
        self.assert_route("pool-a")
        for name, winner in (
            ("pool-a", "pool-c"),
            ("pool-c", "pool-b"),
            ("pool-b", None),
        ):
            self.snaps[name] = self.snapshot(name, 95, 99)
            self.assert_route(winner)

    def test_skip_unready_and_hot_pools(self) -> None:
        self.cfg = replace(self.cfg, readiness_enabled=True)
        readings = {name: PoolReadiness(True, NOW) for name in self.cfg.pools}
        readings["pool-a"] = PoolReadiness(False, NOW)
        self.assert_route("pool-c", readings)
        readings["pool-c"] = PoolReadiness(True, NOW - 301)
        self.assert_route("pool-b", readings)
        readings["pool-c"] = PoolReadiness(True, NOW)
        self.snaps["pool-c"] = replace(
            self.snaps["pool-c"], five_hour=PoolWindow(80, NOW)
        )
        self.assert_route("pool-b", readings)

    def test_pace_honors_readiness_fail_closed_false_for_unknown_only(self) -> None:
        self.cfg = replace(
            self.cfg, readiness_enabled=True, readiness_fail_closed=False
        )
        # Missing/stale readiness (unknown) on primary still allows primary.
        stale = {"pool-a": PoolReadiness(True, NOW - 301)}
        self.assert_route("pool-a", stale)
        self.assert_route("pool-a", None)
        # When primary spills, an unknown spillover is still eligible.
        self.snaps["pool-a"] = self.snapshot("pool-a", 30, 20)
        self.assert_route("pool-c", {"pool-a": PoolReadiness(True, NOW)})
        # Explicit unavailable/disabled readiness is still rejected even when fail_closed is False.
        self.snaps["pool-a"] = self.snapshot("pool-a", 11, 27)
        self.assert_route(
            "pool-c",
            {
                "pool-a": PoolReadiness(False, NOW, "unavailable"),
                "pool-c": PoolReadiness(True, NOW - 301),
            },
        )
        disabled_cfg = replace(
            self.cfg, local_workers={"pool-a": LocalWorker(enabled=False)}
        )
        dec = judge_pool("pool-a", self.snaps, disabled_cfg, now=NOW)
        self.assertEqual((dec.allow, dec.recommended_pool), (False, "pool-c"))

    def test_pace_falls_back_to_raw_percentages_when_reset_missing_or_invalid(
        self,
    ) -> None:
        self.cfg = replace(self.cfg, fail_closed_on_missing=False)
        for bad_reset in (None, NOW - 1, NOW + self.WEEK + 1, float("nan")):
            with self.subTest(bad_reset=bad_reset):
                # 50% primary vs 48% spillover is within the 8pp spread: primary stays eligible.
                snaps = {
                    "pool-a": PoolSnapshot(
                        "pool-a",
                        PoolWindow(50, NOW, resets_at=bad_reset),
                        PoolWindow(5, NOW),
                    ),
                    "pool-c": PoolSnapshot(
                        "pool-c", PoolWindow(48, NOW), PoolWindow(5, NOW)
                    ),
                    "pool-b": PoolSnapshot(
                        "pool-b", PoolWindow(60, NOW), PoolWindow(5, NOW)
                    ),
                }
                dec = judge_pool("pool-a", snaps, self.cfg, now=NOW)
                self.assertEqual((dec.allow, dec.recommended_pool), (True, "pool-a"))
                # When primary exceeds the spread without 5h headroom unlock, it spills to pool-c.
                hot_snaps = dict(
                    snaps,
                    **{
                        "pool-a": PoolSnapshot(
                            "pool-a",
                            PoolWindow(65, NOW, resets_at=bad_reset),
                            PoolWindow(90, NOW),
                        )
                    },
                )
                spill = judge_pool("pool-a", hot_snaps, self.cfg, now=NOW)
                self.assertEqual(
                    (spill.allow, spill.recommended_pool), (False, "pool-c")
                )
        # Primary at lockdown still cannot use raw-percentage fallback.
        locked = {
            "pool-a": PoolSnapshot("pool-a", PoolWindow(95, NOW), PoolWindow(5, NOW)),
            "pool-c": PoolSnapshot("pool-c", PoolWindow(48, NOW), PoolWindow(5, NOW)),
            "pool-b": PoolSnapshot("pool-b", PoolWindow(60, NOW), PoolWindow(5, NOW)),
        }
        dec = judge_pool("pool-a", locked, self.cfg, now=NOW)
        self.assertEqual((dec.allow, dec.recommended_pool), (False, "pool-c"))

    def test_strict_policy_requires_a_current_weekly_reset(self) -> None:
        self.snaps["pool-c"] = replace(self.snaps["pool-c"], weekly=PoolWindow(1, NOW))
        for reset in (
            None,
            NOW - 1,
            NOW,
            NOW + self.WEEK + 1,
            float("nan"),
            float("inf"),
            10**400,
            True,
        ):
            with self.subTest(reset=reset):
                self.snaps["pool-a"] = replace(
                    self.snaps["pool-a"], weekly=PoolWindow(1, NOW, resets_at=reset)
                )
                self.assert_route("pool-b")

    def test_strict_policy_requires_both_windows_on_primary_and_spillover(self) -> None:
        for name, winner in (("pool-a", "pool-c"), ("pool-c", "pool-b")):
            if name == "pool-c":
                self.snaps["pool-a"] = self.snapshot("pool-a", 30, 20)
            good = self.snaps[name]
            for field in ("weekly", "five_hour"):
                for window in (
                    None,
                    PoolWindow(1, NOW - 1801, NOW + 86400),
                    PoolWindow(1, NOW, NOW + 86400, stale=True),
                    PoolWindow(float("nan"), NOW, NOW + 86400),
                    PoolWindow(float("inf"), NOW, NOW + 86400),
                    PoolWindow(1, float("nan"), NOW + 86400),
                ):
                    with self.subTest(name=name, field=field, window=window):
                        self.snaps[name] = replace(good, **{field: window})
                        self.assert_route(winner)

    def test_bad_policy_rejected_before_exemption(self) -> None:
        for field, value in (
            ("primary_pool", "unknown"),
            ("spillover_pools", ("pool-a",)),
            ("spillover_pools", ("pool-b", "pool-b")),
            ("spillover_pools", ("unknown",)),
            ("primary_pace_limit", 0),
            ("primary_pace_limit", float("inf")),
            ("window_seconds", True),
            ("window_seconds", 0),
            ("min_elapsed_percent", -1),
            ("min_elapsed_percent", 100.1),
            ("min_elapsed_percent", True),
            ("min_elapsed_percent", float("nan")),
            ("min_elapsed_percent", float("inf")),
            ("min_used_percent", -1),
            ("min_used_percent", 100.1),
            ("min_used_percent", True),
            ("min_used_percent", float("nan")),
            ("lockdown_pct", float("nan")),
            ("lockdown_pct", 101),
        ):
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(PoolBalanceError),
            ):
                cfg = replace(self.cfg, **{field: value})
                judge_pool("pool-a", {}, cfg, now=NOW, security_exempt=True)


class PoolBalanceTests(unittest.TestCase):
    def test_security_exemption_still_validates_config_first(self) -> None:
        bad_cfg = PoolBalanceConfig(pools=(), weekly_spread_pp=8.0)
        with self.assertRaises(PoolBalanceError):
            judge_pool("pool-a", {}, bad_cfg, now=NOW, security_exempt=True)
        ok = judge_pool("pool-a", {}, _cfg(), now=NOW, security_exempt=True)
        self.assertIs(ok.allow, True)

    def test_container_stale_rejects_fresh_window_flag(self) -> None:
        snaps = {
            "pool-a": PoolSnapshot(
                "pool-a", weekly=PoolWindow(40.0, NOW - 10, stale=False)
            ),
            "pool-b": PoolSnapshot(
                "pool-b",
                weekly=PoolWindow(5.0, NOW - 10, stale=False),
                container_stale=True,
            ),
        }
        dec = judge_pool("pool-a", snaps, _cfg(fail_closed_on_missing=True), now=NOW)
        self.assertIs(dec.allow, True)
        self.assertEqual(dec.recommended_pool, "pool-a")

    def test_true_min_weekly_used_for_threshold_before_tie_break(self) -> None:
        # Target 18.2%, pool-a 10.9%, pool-b 10.0% -> true spread is 8.2 >= 8.0 (deny),
        # and pool-a wins configured tie order within 1.0pp of 10.0%.
        snaps = {
            "pool-a": PoolSnapshot("pool-a", weekly=PoolWindow(10.9, NOW - 5)),
            "pool-b": PoolSnapshot("pool-b", weekly=PoolWindow(10.0, NOW - 5)),
            "pool-c": PoolSnapshot("pool-c", weekly=PoolWindow(18.2, NOW - 5)),
        }
        dec = judge_pool("pool-c", snaps, _cfg(), now=NOW)
        self.assertIs(dec.allow, False)
        self.assertEqual(dec.recommended_pool, "pool-a")

    def test_five_hour_headroom_unlock_allows_moderate_spread_and_blocks_extreme(
        self,
    ) -> None:
        snaps = {
            "pool-a": PoolSnapshot("pool-a", weekly=PoolWindow(10.0, NOW - 5)),
            "pool-b": PoolSnapshot(
                "pool-b",
                weekly=PoolWindow(22.0, NOW - 5),
                five_hour=PoolWindow(0.0, NOW - 5),
            ),
        }
        # Spread 12pp < 2*8pp and 5h headroom 100pp >= 15pp -> unlocked!
        dec_ok = judge_pool("pool-b", snaps, _cfg(), now=NOW)
        self.assertIs(dec_ok.allow, True)
        self.assertIn("5h headroom", dec_ok.reason)

        # Spread 20pp >= 2*8pp -> still denied even with 5h headroom.
        snaps_hot = {
            "pool-a": PoolSnapshot("pool-a", weekly=PoolWindow(10.0, NOW - 5)),
            "pool-b": PoolSnapshot(
                "pool-b",
                weekly=PoolWindow(30.0, NOW - 5),
                five_hour=PoolWindow(0.0, NOW - 5),
            ),
        }
        dec_deny = judge_pool("pool-b", snaps_hot, _cfg(), now=NOW)
        self.assertIs(dec_deny.allow, False)
        self.assertEqual(dec_deny.recommended_pool, "pool-a")

    def test_monotonic_merge_prevents_flapping_in_same_window_and_resets_on_new_window(
        self,
    ) -> None:
        prev = PoolWindow(38.0, NOW - 60, resets_at=NOW + 86400)
        stale_low = PoolWindow(6.0, NOW, resets_at=NOW + 86420)
        merged = merge_monotonic_window(prev, stale_low)
        self.assertEqual(merged.used_percent, 38.0)

        new_win = PoolWindow(2.0, NOW + 100, resets_at=NOW + 86400 * 7)
        reset = merge_monotonic_window(prev, new_win)
        self.assertEqual(reset.used_percent, 2.0)

    def test_reset_jitter_is_symmetric_and_inclusive(self) -> None:
        reset = NOW + 3600
        prev = PoolWindow(80, NOW - 10, reset)
        for jitter, delta, expected in (
            (0, 0, 80),
            (0, -1, 5),
            (0, 1, 5),
            (12, -13, 5),
            (12, -12, 80),
            (12, -1, 80),
            (12, 1, 80),
            (12, 12, 80),
            (12, 13, 5),
        ):
            with self.subTest(jitter=jitter, delta=delta):
                incoming = PoolWindow(5, NOW, reset + delta)
                self.assertEqual(
                    merge_monotonic_window(prev, incoming, jitter_s=jitter),
                    PoolWindow(expected, NOW, reset + delta),
                )

    def test_unknown_reset_on_either_side_preserves_incoming_reading(self) -> None:
        reset = NOW + 3600
        for old, new in ((None, None), (None, reset), (reset, None)):
            with self.subTest(old=old, new=new):
                prev = PoolWindow(90, NOW - 10, old, stale=True)
                incoming = PoolWindow(2, NOW, new)
                self.assertEqual(merge_monotonic_window(prev, incoming), incoming)

    def test_pool_names_reject_controls_at_every_input(self) -> None:
        controls = (
            *range(32),
            *range(127, 160),
            *range(0x2028, 0x202F),
            *range(0x2066, 0x206A),
            0x200B,
            0xFEFF,
        )
        for code in controls:
            bad = "pool" + chr(code) + "name"
            with self.subTest(code=code):
                cfg = _cfg(pools=(bad,))
                with self.assertRaises(PoolBalanceError):
                    validate_config(cfg)
                with self.assertRaises(PoolBalanceError):
                    format_status_table(cfg, {}, now=NOW)
                with self.assertRaises(PoolBalanceError):
                    judge_pool(bad, {}, _cfg(), now=NOW)
                for snaps in ({bad: PoolSnapshot(bad)}, {"pool-a": PoolSnapshot(bad)}):
                    with self.assertRaises(PoolBalanceError):
                        judge_pool("pool-a", snaps, _cfg(), now=NOW)
                    with self.assertRaises(PoolBalanceError):
                        format_status_table(_cfg(), snaps, now=NOW)

    def test_status_escapes_unicode_and_distinguishes_literal_escapes(self) -> None:
        cfg = _cfg(pools=("café", r"caf\xe9"))
        header, first, second = format_status_table(cfg, {}, now=NOW)
        self.assertTrue(
            all(
                line.isascii() and line.isprintable()
                for line in (header, first, second)
            )
        )
        self.assertEqual(first.split()[0], r"caf\xe9")
        self.assertEqual(second.split()[0], r"caf\\xe9")

    def test_status_table_formatting(self) -> None:
        snaps = {
            "pool-a": PoolSnapshot(
                "pool-a",
                weekly=PoolWindow(12.5, NOW - 5),
                five_hour=PoolWindow(0.0, NOW - 5),
            ),
            "pool-b": PoolSnapshot("pool-b", weekly=PoolWindow(30.0, NOW - 5000)),
        }
        lines = format_status_table(_cfg(pools=("pool-a", "pool-b")), snaps, now=NOW)
        self.assertEqual(len(lines), 3)
        self.assertIn("12.5%", lines[1])
        self.assertIn("0.0%", lines[1])
        self.assertIn("n/a", lines[2])
