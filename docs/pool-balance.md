# Multi-Pool Load Balancing (`shit.pool_balance`)

`shit.pool_balance` provides a portable, configurable multi-pool load balancer for teams running multiple AI worker pools (for example primary coding agents, secondary review pools, and burst short-window pools).

## Stage 1 library and CLI scope

This PR provides a standalone Python library. The [pool-guard CLI](pool-guard.md) still uses
`shit.pool_guard`. At the weekly spread limit, the guard denies a launch in block mode even
when the target has ample short-window headroom. The library can allow that launch.
The guard also uses `shit.highwater.clamp` for optional persistent peaks. It retains the
cached peak when a reset moves backward beyond jitter, treating the reading as older.
Wiring these helpers into the CLI would change both behaviors. CLI integration remains
open under [#365](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/365).

## Key Design Invariants

- **Zero hardcoded providers or hosts:** Teams declare their own pool names, weekly spread threshold (`weekly_spread_pp`), 5-hour headroom threshold (`five_hour_min_headroom_pp`), staleness window (`stale_after_s`), and tie-break order.
- **Fail-closed config validation before exemptions:** `judge_pool()` validates `PoolBalanceConfig` and `now` before applying any `security_exempt` balance exemption.
- **Container and window staleness:** A reading is rejected if either its container snapshot (`container_stale=True`) or the individual window (`window.stale=True`) is marked stale, or if its timestamp falls outside `stale_after_s`.
- **True minimum spread before tie-breaking:** Weekly spread is computed against the true minimum weekly utilization across fresh pools, and replacement selection excludes the overheated target pool before applying `tie_band_pp` and 5-hour headroom tie-breaking.
- **Monotonic window merging** keeps the higher usage only when both reset times are known and their absolute difference is at most `jitter_s` (60 seconds by default). A larger change in either direction or a missing reset time on either side preserves the incoming reading.
- **Pool names** must be printable and nonblank. Configuration, targets, telemetry keys and snapshot names reject control characters, format controls and line separators. Status rows escape non-ASCII characters and literal backslashes.
