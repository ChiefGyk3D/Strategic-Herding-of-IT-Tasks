# Local-first observability and benchmark diffs

SHIT provides a 100% offline, hardware-agnostic Tier-0 observability toolkit over local JSONL ledgers
(`hooks/log.jsonl`, `worker-runs.jsonl`, optional client ledgers `codex-runs.jsonl`, `agy-runs.jsonl`,
`claude-runs.jsonl`, `outcomes.jsonl`, `egress-audit.jsonl`, and `hooks/contextrot/*.json`), plus
deterministic side-by-side experiment snapshot diffs. All counting, grouping, threshold detection,
read-only SQL querying, and score comparison run strictly in code with zero GPU or network assumptions.

State directory resolution is 100% configurable via `--state-dir`, `$SHIT_STATE_DIR`,
`$XDG_STATE_HOME/shit`, or `$HOME/.local/state/shit`.

## Commands

| Command | What it does |
|---|---|
| `shit trace [--since WINDOW] [--issue REF] [--session ID] [--limit N] [--state-dir DIR] [--json]` | Stitches local JSONL ledgers by `parent_run_id`, `run_id`, `session_id`, and `issue` into one deterministic hierarchical execution tree (runs, guard decisions, retries, egress events, outcomes, latency, and tokens). Caps tree depth at 64 by promoting deep subtrees to sibling roots under their effective anchor without dropping nodes. |
| `shit hooks status [--since WINDOW] [--client auto\|NAME] [--repo OWNER/NAME] [--rule RULE] [--state-dir DIR] [--json]` | Filters retained dispatch guard rows by time window, client, repository, and rule, and emits human lines or the uniform `--json` contract. Note: `--since` and `--rule` match all retained rows; `--client` and `--repo` match rows carrying those metadata fields. |
| `shit query [--tables] ["SELECT ..."] [--since WINDOW] [--limit N] [--timeout S] [--state-dir DIR] [--json]` | Lists the 7 virtual ledger table schemas (`--tables`) and statically validates read-only `SELECT` / non-recursive `WITH` query plans inside the pure package (zero database connections or subprocesses). |
| `python3 scripts/ledger_query.py "SELECT ..." [--tables] [--since WINDOW] [--limit N] [--timeout S] [--state-dir DIR] [--json]` | Runs one strictly read-only SQLite `SELECT` (or non-recursive `WITH`) query over local JSONL ledgers loaded into an ephemeral `:memory:` database outside the core package (preserving the store-confinement rule that only `shit/store.py` imports `sqlite3`). |
| `shit digest --anomalies [--since WINDOW] [--prose] [--on-unavailable degrade_to_deterministic\|fail] [--fail-on-anomalies] [--state-dir DIR] [--json]` | Computes deterministic threshold alerts in code (client lockouts, daily rule denial spikes, repeated retry loops, pace override spikes, rework round spikes, context bloat, degraded guard health, malformed lines, truncated ledgers) and maps recurring friction back to SHIT rules and docs. Exits 14 when `--fail-on-anomalies` triggers. |
| `shit eval snapshot --runs DIR/runs.jsonl --out SNAP.json [--model M] [--quant Q] [--context-length N] [--prompt-sha256 HEX] [--label L] [--overwrite] [--json]` | Seals a `runs.jsonl` benchmark into an immutable `0600` `shit-eval-snapshot-1` JSON document with a required 64-hex SHA-256 integrity digest (refuses to overwrite existing snapshots unless `--overwrite` is explicitly passed). |
| `shit eval diff BASELINE CANDIDATE [--model-a M] [--model-b M] [--fail-on-regression] [--out FILE] [--overwrite] [--json]` | Compares two sealed `shit-eval-snapshot-1` snapshots (or `runs.jsonl` files) side-by-side: pass-rate delta, mean recall delta, median latency delta, tok/s delta, context window delta, cost delta, per-task deltas, and per-fixture regressions, improvements, and `inconclusive` (`busy`) cases. Exits 14 when `--fail-on-regression` triggers. |

## Uniform `--json` contract

Every observability and eval CLI with `--json` emits one ASCII-encoded JSON line with a consistent envelope:

- `schema_version`: `1`
- `command`: canonical command name (for example `"shit trace"`, `"shit hooks status"`, `"shit query"`, `"shit digest"`, `"shit eval snapshot"`, `"shit eval diff"`)
- `generated_at`: UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
- `ok`: boolean status
- Command-specific fields (`summary`, `roots`, `rows`, `anomalies`, `attributions`, `deltas`, `regressions`, `improvements`)

Double-colon sequences (`::`) are encoded as `:\u003a` so JSON output remains valid while preventing workflow command injection.

## Hardware-agnostic Tier-0 baseline and 6-state availability

- **Tier-0 deterministic baseline:** `shit trace`, `shit hooks status`, `shit query` / `scripts/ledger_query.py`, `shit digest --anomalies`, and `shit eval diff` run completely offline without a local GPU, external server, or cloud API.
- **Optional prose availability:** `shit digest --anomalies` reports an explicit 6-state `prose_state` (`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`) and explicit `on_unavailable` policy (`degrade_to_deterministic` by default, or `fail`). When `--prose` is enabled, it binds strictly to the operator's configured local model ([local-models.md](local-models.md)) and sends only sanitized aggregate counts and anomaly kinds; private local logs are never silently routed to cloud endpoints.

## Security and CIA triad invariants

- **Confidentiality:** Local ledgers and sealed snapshots use `0600` private permissions on write; `scripts/ledger_query.py` loads ledgers into an ephemeral `:memory:` SQLite database and never writes temporary database files to disk.
- **Integrity:** Every JSONL and snapshot file is opened via component-by-component `O_NOFOLLOW | O_NONBLOCK` traversal and descriptor `fstat` checks (regular single-link file, owner-matched, not group/world writable, strict byte cap). Duplicate JSON keys, non-finite floats, and tampered or stripped `snapshot_sha256` digests fail closed. `scripts/ledger_query.py` enforces C-level SQLite `setlimit` caps before population, bounded population row count and wall-clock deadline, `PRAGMA query_only = ON`, `enable_load_extension(False)`, a strict allowlist `set_authorizer` (denying writes, `ATTACH`, `PRAGMA`, `DROP`, `sqlite_master`, `WITH RECURSIVE`, `load_extension`, `zeroblob`, and `randomblob`), a wall-clock plus VM-step progress handler, and a 4 MiB total result byte cap during incremental row fetch.
- **Availability:** Deterministic anomaly alerts surface client lockouts, retry loops, malformed/truncated ledgers, and guard degradation without external dependencies, while iterative tree traversals and `MAX_TRACE_DEPTH = 64` depth capping prevent deep chains from exhausting recursion limits.
