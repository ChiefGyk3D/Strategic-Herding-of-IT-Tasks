# SPDX-License-Identifier: Apache-2.0
"""Portable, configurable multi-pool load balancer with 5-hour headroom preference (SHIT #365).

Zero hardcoded vendor accounts, hosts, or machine paths. Organizations declare their own worker
pools, weekly/5-hour telemetry windows, spread thresholds, and tie-break order.
"""

from __future__ import annotations

import math
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field, replace

try:
    import pwd
except ImportError:
    pwd = None

DEFAULT_WEEKLY_SPREAD_PP = 8.0
DEFAULT_FIVE_HOUR_MIN_HEADROOM_PP = 15.0
DEFAULT_STALE_AFTER_S = 1800.0
DEFAULT_SHORT_WINDOW_HOT_PCT = 80.0
DEFAULT_WINDOW_SECONDS = 604800.0
DEFAULT_MIN_ELAPSED_PERCENT = 14.2857
DEFAULT_MIN_USED_PERCENT = 0.0
READINESS_REASONS = frozenset(
    {"ready", "disabled", "unavailable", "capacity", "configuration", "unknown"}
)


class PoolBalanceError(ValueError):
    """Raised when pool balancer configuration or telemetry contract is invalid."""


@dataclass(frozen=True)
class PoolReadiness:
    """A local observation with its own clock, independent of quota telemetry."""

    runnable: bool
    observed_at: float
    reason: str = "unknown"


@dataclass(frozen=True)
class LocalWorker:
    """Trusted pool settings. File paths must be absolute and symlink-free."""

    enabled: bool = True
    executable: str | None = None
    config_path: str | None = None


DEFAULT_LOCAL_WORKER = LocalWorker()


def _available_file(path: str, *, executable: bool = False) -> bool:
    """Verify a readable regular file without following links or reading contents."""
    if pwd is None:
        return False
    # gate_paths requires Unix directory flags even during import.
    from .gate_paths import PathError, open_directory

    parent, name = os.path.split(path)
    try:
        directory = open_directory(parent)
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                return False
            fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
            )
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode):
                    return False
                if not executable:
                    return True
                uid = os.geteuid()
                if opened.st_uid == uid:
                    bit = stat.S_IXUSR
                else:
                    # Only the account's primary group can grant group execution.
                    try:
                        gid = pwd.getpwuid(uid).pw_gid
                    except KeyError:
                        return False
                    bit = stat.S_IXGRP if opened.st_gid == gid else stat.S_IXOTH
                if not opened.st_mode & bit:
                    return False
                current = os.stat(name, dir_fd=directory, follow_symlinks=False)
                return (opened.st_dev, opened.st_ino) == (
                    current.st_dev,
                    current.st_ino,
                )
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    except (OSError, ValueError, PathError, NotImplementedError):
        return False


def readiness_status(
    reading: PoolReadiness | None,
    *,
    now: float,
    stale_after_s: float,
    local: LocalWorker = DEFAULT_LOCAL_WORKER,
    require_observation: bool = True,
) -> str:
    """Return only a fixed code. An invalid observation cannot certify a pool."""
    now = _valid_ts(now)
    stale_after_s = _valid_ts(stale_after_s)
    if local.enabled is not True:
        return "disabled"
    if local.executable is not None and not _available_file(
        local.executable, executable=True
    ):
        return "executable unavailable"
    if local.config_path is not None and not _available_file(local.config_path):
        return "config unavailable"
    if not require_observation:
        return "ready"
    if (
        type(reading) is not PoolReadiness
        or type(reading.runnable) is not bool
        or type(reading.reason) is not str
        or reading.reason not in READINESS_REASONS
    ):
        return "unknown"
    try:
        observed = _valid_ts(reading.observed_at)
    except PoolBalanceError:
        return "unknown"
    if not 0 <= now - observed <= stale_after_s:
        return "unknown"
    if reading.runnable:
        return "ready" if reading.reason in ("ready", "unknown") else "unknown"
    return "unavailable" if reading.reason in ("ready", "unknown") else reading.reason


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


@dataclass(frozen=True, kw_only=True)
class PacePolicy:
    """Setting a primary replaces spread balancing with ordered routing."""

    primary_pool: str | None = None
    spillover_pools: tuple[str, ...] = ()
    primary_pace_limit: float = 1.0
    window_seconds: float = DEFAULT_WINDOW_SECONDS
    min_elapsed_percent: float = DEFAULT_MIN_ELAPSED_PERCENT
    min_used_percent: float = DEFAULT_MIN_USED_PERCENT

    def validate_pace(self, pools: tuple[str, ...]) -> None:
        _validate_window(self.window_seconds)
        try:
            _valid_ts(self.primary_pace_limit)
        except PoolBalanceError:
            raise PoolBalanceError(
                "primary_pace_limit must be positive and finite"
            ) from None
        try:
            _valid_pct(self.min_elapsed_percent)
        except PoolBalanceError:
            raise PoolBalanceError(
                "min_elapsed_percent must be a finite number in [0, 100]"
            ) from None
        try:
            _valid_pct(self.min_used_percent)
        except PoolBalanceError:
            raise PoolBalanceError(
                "min_used_percent must be a finite number in [0, 100]"
            ) from None
        if type(self.spillover_pools) not in (tuple, list):
            raise PoolBalanceError("spillover_pools must be an ordered list")
        if self.primary_pool is None and not self.spillover_pools:
            return
        order = (self.primary_pool, *self.spillover_pools)
        if any(type(p) is not str or p not in pools for p in order) or len(
            set(order)
        ) != len(order):
            raise PoolBalanceError(
                "primary and spillover pools must be distinct configured workers"
            )


@dataclass(frozen=True)
class PoolBalanceConfig(PacePolicy):
    pools: tuple[str, ...]
    weekly_spread_pp: float = DEFAULT_WEEKLY_SPREAD_PP
    five_hour_min_headroom_pp: float = DEFAULT_FIVE_HOUR_MIN_HEADROOM_PP
    stale_after_s: float = DEFAULT_STALE_AFTER_S
    fail_closed_on_missing: bool = False
    tie_band_pp: float = 1.0
    readiness_enabled: bool = False
    readiness_stale_after_s: float = 300.0
    readiness_fail_closed: bool = True
    short_window_hot_pct: float = DEFAULT_SHORT_WINDOW_HOT_PCT
    local_workers: Mapping[str, LocalWorker] = field(default_factory=dict)
    lockdown_pct: float = 95.0


@dataclass(frozen=True)
class BalanceDecision:
    allow: bool
    recommended_pool: str | None
    reason: str


def _valid_pct(val: object) -> float:
    if type(val) not in (int, float) or not 0.0 <= val <= 100.0:
        raise PoolBalanceError("percentage must be a finite number in [0, 100]")
    return float(val)


def _valid_ts(val: object) -> float:
    if type(val) not in (int, float) or not 0 < val < math.inf:
        raise PoolBalanceError("timestamp must be a positive finite number")
    try:
        return float(val)
    except OverflowError:
        raise PoolBalanceError("timestamp is out of range") from None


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
    for flag in (cfg.readiness_enabled, cfg.readiness_fail_closed):
        if type(flag) is not bool:
            raise PoolBalanceError("readiness flags must be boolean")
    if not isinstance(cfg.local_workers, Mapping):
        raise PoolBalanceError("local_workers must be a mapping")
    for name, worker in cfg.local_workers.items():
        if (
            name not in cfg.pools
            or not isinstance(worker, LocalWorker)
            or type(worker.enabled) is not bool
        ):
            raise PoolBalanceError("invalid local worker settings")
        for path in (worker.executable, worker.config_path):
            if path is not None and (type(path) is not str or not os.path.isabs(path)):
                raise PoolBalanceError("local worker paths must be absolute")
    _valid_ts(cfg.readiness_stale_after_s)
    _valid_pct(cfg.short_window_hot_pct)
    if not _valid_pct(cfg.lockdown_pct):
        raise PoolBalanceError("lockdown_pct must be positive")
    cfg.validate_pace(cfg.pools)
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


def _validate_window(seconds: float) -> float:
    if type(seconds) not in (int, float) or not 60 <= seconds <= 366 * 86400:
        raise PoolBalanceError("window_seconds must be between 60 seconds and 366 days")
    return float(seconds)


def weekly_pace(
    used_pct: float,
    resets_in_s: float,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    *,
    min_elapsed_percent: float | None = None,
    min_used_percent: float = DEFAULT_MIN_USED_PERCENT,
) -> float | None:
    """Compute weekly pace with configurable early-window damping.

    When `min_elapsed_percent` is provided (0..100), effective elapsed percent is
    `max(elapsed_pct, min_elapsed_percent)` and `used_pct < min_used_percent` returns `0.0`.
    When `min_elapsed_percent` is omitted (`None`), falls back to the proportional
    first-5%-of-window grace (capped at one hour).
    """
    window_seconds = _validate_window(window_seconds)
    if type(resets_in_s) not in (int, float) or not 0 < resets_in_s <= window_seconds:
        return None
    used_pct = _valid_pct(used_pct)
    min_used = _valid_pct(min_used_percent)
    if min_elapsed_percent is not None:
        min_elapsed = _valid_pct(min_elapsed_percent)
        if used_pct < min_used:
            return 0.0
        # Subtract before dividing to keep exact pace boundaries such as 30/30.
        elapsed = window_seconds - resets_in_s
        elapsed_pct = 100.0 * (elapsed / window_seconds)
        effective_pct = max(elapsed_pct, min_elapsed)
        if effective_pct <= 0.0:
            return None
        pace = used_pct / effective_pct
        return pace if math.isfinite(pace) else None
    if used_pct < min_used:
        return 0.0
    # Subtract before dividing to keep exact pace boundaries such as 30/30.
    elapsed = window_seconds - resets_in_s
    if elapsed < min(3600, window_seconds * 0.05):
        return 0.0
    return used_pct / (100.0 * (elapsed / window_seconds))


@dataclass(frozen=True)
class PaceReading:
    weekly: float | None
    five_hour: float | None
    resets_at: float | None
    captured_at: float | None = None

    def pace(
        self,
        now: float,
        window_seconds: float,
        *,
        min_elapsed_percent: float | None = None,
        min_used_percent: float = DEFAULT_MIN_USED_PERCENT,
    ) -> float | None:
        if self.weekly is None or self.five_hour is None:
            return None
        try:
            reset = _valid_ts(self.resets_at)
            if self.captured_at is not None:
                captured = _valid_ts(self.captured_at)
                if not 0 < reset - captured <= window_seconds:
                    return None
            remaining = reset - now
        except PoolBalanceError:
            return None
        return weekly_pace(
            self.weekly,
            remaining,
            window_seconds,
            min_elapsed_percent=min_elapsed_percent,
            min_used_percent=min_used_percent,
        )


def primary_pace_unavailable(
    policy: PacePolicy,
    readings: Mapping[str, PaceReading],
    statuses: Mapping[str, str],
    *,
    now: float,
    lockdown: float,
    strict: bool,
    readiness_fail_closed: bool = True,
) -> bool:
    """True when non-strict pace routing should fall back to raw percentage balancing."""
    primary = policy.primary_pool
    if strict or primary is None:
        return False
    status = statuses.get(primary, "ready")
    if status != "ready" and (status != "unknown" or readiness_fail_closed):
        return False
    reading = readings.get(primary)
    if reading is None or reading.weekly is None or reading.five_hour is None:
        return False
    if reading.weekly >= lockdown or reading.five_hour >= lockdown:
        return False
    return (
        reading.pace(
            now,
            policy.window_seconds,
            min_elapsed_percent=policy.min_elapsed_percent,
            min_used_percent=policy.min_used_percent,
        )
        is None
    )


def judge_pace(
    target: str,
    policy: PacePolicy,
    readings: Mapping[str, PaceReading],
    statuses: Mapping[str, str],
    *,
    now: float,
    lockdown: float,
    short_hot: float,
    strict: bool,
    readiness_fail_closed: bool = True,
) -> BalanceDecision:
    """Choose one destination independently of which pool requested work."""
    primary = policy.primary_pool
    assert primary is not None
    winner = None
    reason = "primary unavailable"
    for name in (primary, *policy.spillover_pools):
        status = statuses.get(name, "ready")
        reading = readings.get(name)
        if status != "ready" and (status != "unknown" or readiness_fail_closed):
            problem = f"readiness: {status}"
        elif reading is None:
            problem = "missing or stale telemetry"
        elif any(
            v is not None and v >= lockdown for v in (reading.weekly, reading.five_hour)
        ):
            problem = "at lockdown"
        elif reading.weekly is None or reading.five_hour is None:
            problem = "missing weekly or five-hour telemetry"
        elif name != primary and reading.five_hour >= short_hot:
            problem = "short window hot"
        else:
            pace = reading.pace(
                now,
                policy.window_seconds,
                min_elapsed_percent=policy.min_elapsed_percent,
                min_used_percent=policy.min_used_percent,
            )
            if pace is None and strict:
                problem = "missing or invalid weekly reset"
            elif (
                name == primary
                and pace is not None
                and pace >= policy.primary_pace_limit
            ):
                problem = f"pace {pace:.3f}x meets or exceeds limit"
            else:
                winner = name
                if name == primary:
                    reason = (
                        f"primary pace {pace:.3f}x below limit"
                        if pace is not None
                        else "primary pace unavailable (raw-percentage fallback)"
                    )
                break
        if name == primary:
            reason = f"primary {_display_name(name)} {problem}"
    return BalanceDecision(winner == target, winner, reason)


def judge_pool(
    target_pool: str,
    snapshots: Mapping[str, PoolSnapshot],
    cfg: PoolBalanceConfig,
    *,
    now: float,
    security_exempt: bool = False,
    readiness: Mapping[str, PoolReadiness] | None = None,
) -> BalanceDecision:
    """Decide whether launching a worker on target_pool is balanced; validates config BEFORE exemptions."""
    validate_config(cfg)
    now = _valid_ts(now)
    _validate_name(target_pool)
    if target_pool not in cfg.pools:
        return BalanceDecision(
            False,
            None
            if cfg.primary_pool or cfg.readiness_enabled or cfg.local_workers
            else cfg.pools[0],
            f"unknown target pool {target_pool!a}",
        )
    if security_exempt:
        return BalanceDecision(
            True, target_pool, "security-tier balance exemption (config validated)"
        )

    _validate_snapshots(snapshots)
    skipped = []
    statuses = {}
    pace_readings = {}
    target_status = "ready"
    weekly_fresh: dict[str, float] = {}
    five_hour_fresh: dict[str, float] = {}
    for pool in cfg.pools:
        if cfg.readiness_enabled or cfg.local_workers:
            status = readiness_status(
                readiness.get(pool) if readiness is not None else None,
                now=now,
                stale_after_s=cfg.readiness_stale_after_s,
                local=cfg.local_workers.get(pool, DEFAULT_LOCAL_WORKER),
                require_observation=cfg.readiness_enabled,
            )
            statuses[pool] = status
            if pool == target_pool:
                target_status = status
            elif status != "ready" and (
                cfg.primary_pool is None
                or status != "unknown"
                or cfg.readiness_fail_closed
            ):
                skipped.append(f"{_display_name(pool)} ({status})")
                continue
        snap = snapshots.get(pool)
        if snap is None:
            continue
        try:
            wk, fh = (
                _fresh_window(
                    window,
                    container_stale=snap.container_stale,
                    now=now,
                    stale_after_s=cfg.stale_after_s,
                )
                for window in (snap.weekly, snap.five_hour)
            )
        except PoolBalanceError:
            if cfg.primary_pool is None:
                raise
            continue
        if cfg.primary_pool is not None:
            pace_readings[pool] = PaceReading(
                wk,
                fh,
                snap.weekly.resets_at if snap.weekly else None,
                snap.weekly.captured_at if snap.weekly else None,
            )
        if fh is not None:
            if pool != target_pool and fh >= cfg.short_window_hot_pct:
                continue
            five_hour_fresh[pool] = fh
        if wk is not None:
            weekly_fresh[pool] = wk

    if cfg.primary_pool is not None and not primary_pace_unavailable(
        cfg,
        pace_readings,
        statuses,
        now=now,
        lockdown=cfg.lockdown_pct,
        strict=cfg.fail_closed_on_missing,
        readiness_fail_closed=cfg.readiness_fail_closed,
    ):
        decision = judge_pace(
            target_pool,
            cfg,
            pace_readings,
            statuses,
            now=now,
            lockdown=cfg.lockdown_pct,
            short_hot=cfg.short_window_hot_pct,
            strict=cfg.fail_closed_on_missing,
            readiness_fail_closed=cfg.readiness_fail_closed,
        )
    elif target_status != "ready" and (
        target_status != "unknown" or cfg.readiness_fail_closed
    ):
        decision = BalanceDecision(
            False,
            _pick_replacement(cfg, weekly_fresh, five_hour_fresh, exclude=target_pool),
            f"readiness for {_display_name(target_pool)}: {target_status}",
        )
    elif cfg.primary_pool is not None:
        fallback_weekly = {
            p: v
            for p, v in weekly_fresh.items()
            if v < cfg.lockdown_pct and five_hour_fresh.get(p, 0.0) < cfg.lockdown_pct
        }
        fallback_five_hour = {
            p: v for p, v in five_hour_fresh.items() if p in fallback_weekly
        }
        target_reading = pace_readings.get(target_pool)
        if target_reading is not None and any(
            v is not None and v >= cfg.lockdown_pct
            for v in (target_reading.weekly, target_reading.five_hour)
        ):
            decision = BalanceDecision(
                False,
                _pick_replacement(
                    cfg, fallback_weekly, fallback_five_hour, exclude=target_pool
                ),
                f"pool {_display_name(target_pool)} at lockdown",
            )
        else:
            decision = _judge_usage(
                target_pool, cfg, fallback_weekly, fallback_five_hour
            )
    else:
        decision = _judge_usage(target_pool, cfg, weekly_fresh, five_hour_fresh)
    if skipped:
        return replace(
            decision, reason=decision.reason + "; skipped " + ", ".join(skipped)
        )
    return decision


def _judge_usage(
    target_pool: str,
    cfg: PoolBalanceConfig,
    weekly_fresh: Mapping[str, float],
    five_hour_fresh: Mapping[str, float],
) -> BalanceDecision:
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
    readiness: Mapping[str, PoolReadiness] | None = None,
) -> list[str]:
    """Render a clean, portable ASCII pool table with weekly and 5h percentages."""
    validate_config(cfg)
    now = _valid_ts(now)
    _validate_snapshots(snapshots)
    lines = [
        "pool                 weekly      5h"
        + ("  readiness" if cfg.readiness_enabled or cfg.local_workers else "")
    ]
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
        row = f"{_display_name(pool):<20} {wk_s}  {fh_s}"
        if cfg.readiness_enabled or cfg.local_workers:
            status = readiness_status(
                readiness.get(pool) if readiness is not None else None,
                now=now,
                stale_after_s=cfg.readiness_stale_after_s,
                local=cfg.local_workers.get(pool, DEFAULT_LOCAL_WORKER),
                require_observation=cfg.readiness_enabled,
            )
            row += f"  {status}"
        lines.append(row)
    return lines
