# Multi-Pool Load Balancing (`shit.pool_balance`)

`shit.pool_balance` provides a portable, configurable multi-pool load balancer for teams running multiple AI worker pools (for example primary coding agents, secondary review pools, and burst short-window pools).

## Key Design Invariants

- **Zero hardcoded providers or hosts:** Teams declare their own pool names, weekly spread threshold (`weekly_spread_pp`), 5-hour headroom threshold (`five_hour_min_headroom_pp`), staleness window (`stale_after_s`), and tie-break order.
- **Fail-closed config validation before exemptions:** `judge_pool()` validates `PoolBalanceConfig` and `now` before applying any `security_exempt` balance exemption.
- **Container and window staleness:** A reading is rejected if either its container snapshot (`container_stale=True`) or the individual window (`window.stale=True`) is marked stale, or if its timestamp falls outside `stale_after_s`.
- **True minimum spread before tie-breaking:** Weekly spread is computed against the true minimum weekly utilization across fresh pools, and replacement selection excludes the overheated target pool before applying `tie_band_pp` and 5-hour headroom tie-breaking.
- **Monotonic window merging (`merge_monotonic_window`):** Multi-session flapping within the same quota reset window never lowers `used_percent`; usage resets only when a genuine new reset window begins.
