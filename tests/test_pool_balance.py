# SPDX-License-Identifier: Apache-2.0
"""Tests for portable multi-pool balancer (SHIT #365)."""

from __future__ import annotations

import unittest

from shit.pool_balance import (
    PoolBalanceConfig,
    PoolBalanceError,
    PoolSnapshot,
    PoolWindow,
    format_status_table,
    judge_pool,
    merge_monotonic_window,
    validate_config,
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
