# SPDX-License-Identifier: Apache-2.0
"""Portable, configurable multi-pool load balancer with 5-hour headroom preference (SHIT #365).

Zero hardcoded vendor accounts, hosts, or machine paths. Organizations declare their own worker
pools, weekly/5-hour telemetry windows, spread thresholds, and tie-break order.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass

DEFAULT_WEEKLY_SPREAD_PP = 8.0
DEFAULT_FIVE_HOUR_MIN_HEADROOM_PP = 15.0
DEFAULT_STALE_AFTER_S = 1800.0


class PoolBalanceError(ValueError):
    """Raised when pool balancer configuration or telemetry contract is invalid."""


@dataclass(frozen=True)
class PoolWindow:
    used_percent: float
    captured_at: float
    resets_at: float | None = None
    stale: bool = False


@dataclass(frozen=True)
class PoolSnapshot:
    name: str
    weekly: PoolWindow | None = None
    five_hour: PoolWindow | None = None
    container_stale: bool = False


@dataclass(frozen=True)
class PoolBalanceConfig:
    pools: tuple[str, ...]
    weekly_spread_pp: float = DEFAULT_WEEKLY_SPREAD_PP
    five_hour_min_headroom_pp: float = DEFAULT_FIVE_HOUR_MIN_HEADROOM_PP
    stale_after_s: float = DEFAULT_STALE_AFTER_S
    fail_closed_on_missing: bool = False
    tie_band_pp: float = 1.0


@dataclass(frozen=True)
class BalanceDecision:
    allow: bool
    recommended_pool: str | None
    reason: str


def _valid_pct(val: object) -> float:
    if (
        type(val) not in (int, float)
        or not math.isfinite(val)
        or not 0.0 <= float(val) <= 100.0
    ):
        raise PoolBalanceError("percentage must be a finite number in [0, 100]")
    return float(val)


def _valid_ts(val: object) -> float:
    if type(val) not in (int, float) or not math.isfinite(val) or float(val) <= 0.0:
        raise PoolBalanceError("timestamp must be a positive finite number")
    return float(val)


def _validate_name(name: object) -> None:
    if type(name) is not str or not name.strip() or not name.isprintable():
        raise PoolBalanceError("pool names must be non-empty printable strings")


def _validate_snapshots(snapshots: Mapping[str, PoolSnapshot]) -> None:
    for key, snapshot in snapshots.items():
        _validate_name(key)
        _validate_name(snapshot.name)


def _display_name(name: str) -> str:
    return name.encode("unicode_escape").decode("ascii")


def validate_config(cfg: PoolBalanceConfig) -> PoolBalanceConfig:
    if not isinstance(cfg, PoolBalanceConfig):
        raise PoolBalanceError("expected PoolBalanceConfig")
    if (
        isinstance(cfg.pools, str | bytes)
        or not isinstance(cfg.pools, tuple | list)
        or not cfg.pools
    ):
        raise PoolBalanceError(
            "pools must be a non-empty sequence of distinct non-empty names"
        )
    for name in cfg.pools:
        _validate_name(name)
    if len(set(cfg.pools)) != len(cfg.pools):
        raise PoolBalanceError(
            "pools must be a non-empty sequence of distinct non-empty names"
        )
    if (
        type(cfg.weekly_spread_pp) not in (int, float)
        or not math.isfinite(cfg.weekly_spread_pp)
        or not 0.0 < float(cfg.weekly_spread_pp) <= 100.0
    ):
        raise PoolBalanceError("weekly_spread_pp must be in (0, 100]")
    if (
        type(cfg.five_hour_min_headroom_pp) not in (int, float)
        or not math.isfinite(cfg.five_hour_min_headroom_pp)
        or not 0.0 <= float(cfg.five_hour_min_headroom_pp) <= 100.0
    ):
        raise PoolBalanceError("five_hour_min_headroom_pp must be in [0, 100]")
    if (
        type(cfg.stale_after_s) not in (int, float)
        or not math.isfinite(cfg.stale_after_s)
        or float(cfg.stale_after_s) <= 0.0
    ):
        raise PoolBalanceError("stale_after_s must be positive")
    if (
        type(cfg.tie_band_pp) not in (int, float)
        or not math.isfinite(cfg.tie_band_pp)
        or not 0.0 <= float(cfg.tie_band_pp) <= 10.0
    ):
        raise PoolBalanceError("tie_band_pp must be in [0, 10]")
    return cfg


def merge_monotonic_window(
    previous: PoolWindow | None,
    candidate: PoolWindow,
    *,
    jitter_s: float = 60.0,
) -> PoolWindow:
    """Enforce monotonic max(used_percent) within the same reset window to prevent multi-session flapping."""
    cand_used = _valid_pct(candidate.used_percent)
    cand_cap = _valid_ts(candidate.captured_at)
    cand_reset = (
        _valid_ts(candidate.resets_at) if candidate.resets_at is not None else None
    )
    if previous is None:
        return PoolWindow(cand_used, cand_cap, cand_reset, bool(candidate.stale))
    prev_used = _valid_pct(previous.used_percent)
    prev_reset = (
        _valid_ts(previous.resets_at) if previous.resets_at is not None else None
    )
    same_window = (
        prev_reset is not None
        and cand_reset is not None
        and abs(cand_reset - prev_reset) <= jitter_s
    )
    if same_window and cand_used < prev_used:
        return PoolWindow(
            used_percent=prev_used,
            captured_at=max(cand_cap, _valid_ts(previous.captured_at)),
            resets_at=cand_reset,
            stale=bool(previous.stale or candidate.stale),
        )
    return PoolWindow(cand_used, cand_cap, cand_reset, bool(candidate.stale))


def _fresh_window(
    window: PoolWindow | None,
    *,
    container_stale: bool,
    now: float,
    stale_after_s: float,
) -> float | None:
    if window is None or container_stale or window.stale:
        return None
    used = _valid_pct(window.used_percent)
    captured = _valid_ts(window.captured_at)
    age = now - captured
    if age < -60.0 or age > stale_after_s:
        return None
    return used


def judge_pool(
    target_pool: str,
    snapshots: Mapping[str, PoolSnapshot],
    cfg: PoolBalanceConfig,
    *,
    now: float,
    security_exempt: bool = False,
) -> BalanceDecision:
    """Decide whether launching a worker on target_pool is balanced; validates config BEFORE exemptions."""
    validate_config(cfg)
    now = _valid_ts(now)
    _validate_name(target_pool)
    if target_pool not in cfg.pools:
        return BalanceDecision(
            False, cfg.pools[0], f"unknown target pool {target_pool!a}"
        )
    if security_exempt:
        return BalanceDecision(
            True, target_pool, "security-tier balance exemption (config validated)"
        )

    _validate_snapshots(snapshots)
    weekly_fresh: dict[str, float] = {}
    five_hour_fresh: dict[str, float] = {}
    for pool in cfg.pools:
        snap = snapshots.get(pool)
        if snap is None:
            continue
        wk = _fresh_window(
            snap.weekly,
            container_stale=snap.container_stale,
            now=now,
            stale_after_s=cfg.stale_after_s,
        )
        if wk is not None:
            weekly_fresh[pool] = wk
        fh = _fresh_window(
            snap.five_hour,
            container_stale=snap.container_stale,
            now=now,
            stale_after_s=cfg.stale_after_s,
        )
        if fh is not None:
            five_hour_fresh[pool] = fh

    if target_pool not in weekly_fresh:
        if cfg.fail_closed_on_missing:
            alt = _pick_replacement(cfg, weekly_fresh, five_hour_fresh)
            return BalanceDecision(
                False,
                alt,
                f"missing or stale weekly telemetry for {_display_name(target_pool)}",
            )
        return BalanceDecision(
            True,
            target_pool,
            f"missing or stale weekly telemetry for {_display_name(target_pool)} (fail-open)",
        )

    # 5-hour headroom unlock: a pool with abundant short-window headroom stays eligible unless far hotter weekly.
    target_wk = weekly_fresh[target_pool]
    target_5h = five_hour_fresh.get(target_pool)
    min_wk = min(weekly_fresh.values())
    spread = target_wk - min_wk
    replacement = _pick_replacement(cfg, weekly_fresh, five_hour_fresh)

    if spread < cfg.weekly_spread_pp:
        return BalanceDecision(
            True,
            target_pool,
            f"balanced (spread {spread:.1f}pp < {cfg.weekly_spread_pp:.1f}pp)",
        )
    if (
        target_5h is not None
        and (100.0 - target_5h) >= cfg.five_hour_min_headroom_pp
        and spread < (2.0 * cfg.weekly_spread_pp)
    ):
        return BalanceDecision(
            True,
            target_pool,
            f"5h headroom unlock ({100.0 - target_5h:.1f}pp >= {cfg.five_hour_min_headroom_pp:.1f}pp, spread {spread:.1f}pp)",
        )
    replacement = _pick_replacement(
        cfg, weekly_fresh, five_hour_fresh, exclude=target_pool
    )
    if replacement is None:
        return BalanceDecision(True, target_pool, "target pool is already coolest")
    return BalanceDecision(
        False,
        replacement,
        f"pool {_display_name(target_pool)} ({target_wk:.1f}%) exceeds coolest pool ({min_wk:.1f}%) by {spread:.1f}pp; route to {_display_name(replacement)}",
    )


def _pick_replacement(
    cfg: PoolBalanceConfig,
    weekly_fresh: Mapping[str, float],
    five_hour_fresh: Mapping[str, float],
    *,
    exclude: str | None = None,
) -> str | None:
    eligible = {p: v for p, v in weekly_fresh.items() if p != exclude}
    if not eligible:
        return None
    min_wk = min(eligible.values())
    # Prefer pools within tie_band_pp of true minimum weekly, breaking ties by 5h headroom then configured order.
    candidates = [
        p
        for p in cfg.pools
        if p in eligible and (eligible[p] - min_wk) <= cfg.tie_band_pp
    ]
    if not candidates:
        return None
    with_5h = [
        p
        for p in candidates
        if p in five_hour_fresh
        and (100.0 - five_hour_fresh[p]) >= cfg.five_hour_min_headroom_pp
    ]
    if with_5h:
        return min(with_5h, key=lambda p: (five_hour_fresh[p], cfg.pools.index(p)))
    return candidates[0]


def format_status_table(
    cfg: PoolBalanceConfig,
    snapshots: Mapping[str, PoolSnapshot],
    *,
    now: float,
) -> list[str]:
    """Render a clean, portable ASCII pool table with weekly and 5h percentages."""
    validate_config(cfg)
    now = _valid_ts(now)
    _validate_snapshots(snapshots)
    lines = ["pool                 weekly      5h"]
    for pool in cfg.pools:
        snap = snapshots.get(pool)
        wk = (
            _fresh_window(
                snap.weekly,
                container_stale=snap.container_stale,
                now=now,
                stale_after_s=cfg.stale_after_s,
            )
            if snap is not None
            else None
        )
        fh = (
            _fresh_window(
                snap.five_hour,
                container_stale=snap.container_stale,
                now=now,
                stale_after_s=cfg.stale_after_s,
            )
            if snap is not None
            else None
        )
        wk_s = f"{wk:5.1f}%" if wk is not None else "   n/a"
        fh_s = f"{fh:5.1f}%" if fh is not None else "   n/a"
        lines.append(f"{_display_name(pool):<20} {wk_s}  {fh_s}")
    return lines
