# Tools and approved-artifact registry

SHIT tracks configurable external CLI version pins, enforces a configurable post-release supply-chain cooldown (default 7 days), reads offline update advisories without touching the network, verifies post-upgrade CLI flag contracts, and checks installed skills, hooks, plugins, MCP definitions, and binaries against pinned SHA-256 digests.

To preserve the pure-package boundary (`shit/` makes zero network calls and launches zero subprocesses), strictly offline commands run directly through `shit tools` and `shit registry`, while live upstream HTTP checks and live `--version` / `--help` subprocess probes run outside the package through `/usr/bin/python3 -I scripts/tools_run.py`.

## Commands

```sh
# Pure offline commands (zero network, zero subprocesses)
shit tools advisory [--manifest PATH] [--cache PATH] [--cooldown-days N] [--json]
shit tools check [--manifest PATH] [--cache PATH] [--cooldown-days N] [--timeout S] [--tool NAME] [--json]
shit tools verify [TOOL] [--manifest PATH] [--json]
shit registry verify [--manifest PATH] [--json]

# Isolated runner for live upstream queries and live CLI flag probes
/usr/bin/python3 -I scripts/tools_run.py check [--manifest PATH] [--cache PATH] [--cooldown-days N] [--timeout S] [--tool NAME] [--json]
/usr/bin/python3 -I scripts/tools_run.py verify [TOOL] [--manifest PATH] [--json]
```

## Offline advisory (`shit tools advisory`)

Strictly offline, non-blocking fast path designed for startup, launcher, and health-check integration:

- Zero network calls, zero subprocesses, and zero disk writes.
- Reads only the optional `0600` local manifest (`~/.config/shit/approved-tools.json`, `$SHIT_APPROVED_TOOLS`, or `--manifest`) and the optional `0600` local cache (`~/.local/state/shit/tool-updates-cache.json`, `$SHIT_TOOLS_CACHE`, or `--cache`).
- Verifies cached binary `mtime_ns` and byte size with `lstat` so stale advisories are suppressed whenever a binary changed on disk.
- Silent (exit `0`, empty stdout) when the cache is absent, all tools are current, or a newer release is still inside the cooldown window (`now - published_at < cooldown_days`).
- Prints one concise line on stdout only when at least one release clears cooldown or an API registry check triggers, distinguishing:
  - `past <N>d cooldown, ready for inspection` (not yet approved in the manifest)
  - `approved update ready; run shit tools verify <tool>` (approved by `approved_versions`, `approved_ranges`, or `approval_verdict`)
- Versions marked `rejected` in `approval_verdict` are never recommended for upgrade.
- Corrupt, oversize, symlinked, hardlinked, or non-`0600` cache files are refused fail-closed without blocking startup: stdout stays free of untrusted cache data and a sanitized diagnostic goes to stderr (or `--json`).

## Approved-artifact digest verification (`shit registry verify`)

Requires an operator-configured `0600` manifest (`--manifest`, `$SHIT_APPROVED_TOOLS`, or `~/.config/shit/approved-tools.json`). Fails closed when the manifest is missing (exit `9`), violates file confinement (exit `5`), exceeds limits (exit `7`), or is malformed (exit `3`).

Hashes every pinned `skill`, `hook`, `plugin`, `mcp`, and `binary` entry (plus any `tools.<name>.binary_sha256` pin) using descriptor-relative `O_NOFOLLOW | O_NONBLOCK` opens, `S_ISREG` and `st_nlink == 1` enforcement, bounded reads, before/after stat snapshot checks, and constant-time comparison (`hmac.compare_digest`). Exits `8` (failed closed) on any digest mismatch, missing required artifact, symlink, hardlink, FIFO, or unreadable path.

## Out-of-band upstream cooldown check (`scripts/tools_run.py check`)

`shit tools check` validates the manifest, cooldown, timeout, tool filter, and upstream URLs offline and prints the execution plan. Running `/usr/bin/python3 -I scripts/tools_run.py check` performs the live check and atomically writes the `0600` local cache under an advisory file lock:

- HTTPS only in production with TLS 1.2 minimum and verified system CAs.
- Single DNS resolution per hop: every resolved IP is validated against public-IP SSRF rules (blocking RFC1918 private networks, CGNAT `100.64.0.0/10`, cloud metadata endpoints, link-local, multicast, reserved, unspecified, loopback in production, and IPv6 transition forms carrying blocked IPv4 addresses), then connected directly by pinned IP literal.
- Bounded wall-clock timeout (`--timeout`, 1 to 30 seconds), 1 MiB response cap, identity `Content-Encoding` only, and at most 3 redirects. HTTPS-to-HTTP downgrades are refused, and any cross-origin redirect (scheme, host, or port change) unconditionally strips `Authorization`, `Proxy-Authorization`, and `Cookie` headers.
- `custom_json` URLs reject query strings and fragments so credentials never enter the cache or JSON output.
- Pinned `binary_sha256` digests are verified before any `--version` subprocess probe executes.
- Transient upstream errors preserve prior valid cached `latest_version` and `published_at` entries so offline advisories are not silently suppressed, while exiting `8` when any checked tool is `unavailable`.

## Post-upgrade CLI contract verification (`shit tools verify` / `scripts/tools_run.py verify`)

- `shit tools verify [TOOL]` performs offline trusted-`PATH` discovery and `binary_sha256` verification without spawning subprocesses, failing closed immediately (exit `8`) on binary digest drift or a missing required/named tool.
- `/usr/bin/python3 -I scripts/tools_run.py verify [TOOL]` additionally verifies pinned `binary_sha256` before executing live `--version` and configured `--help` probes (closed stdin, scrubbed allowlisted environment, process-group cleanup, 5-second timeout, 128 KiB output cap, `/proc/self/fd` execution where supported) and checks minimum semver floors, approved versions/ranges, rejected verdicts, and strict boundary flag/subcommand tokens.

## Hardware-agnostic 6-state availability model

Every tool and API registry supports an explicit 6-state availability value with zero local-GPU assumption: `disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, and `unknown`. Optional local-model runtimes such as `ollama` and `llama-swap` default to `unconfigured` so hosts without local GPUs degrade cleanly.

## Manifest schema (`~/.config/shit/approved-tools.json`)

The manifest must be a user-owned regular file with mode `0600` and `st_nlink == 1` inside a user-owned, non-group/world-writable directory. Duplicate JSON keys, BOM, non-finite numbers, deep nesting, unknown fields, and control/bidi characters are rejected.

```json
{
  "schema_version": 1,
  "cooldown_days": 7,
  "tools": {
    "codex": {
      "min_version": "0.164.0",
      "approved_versions": ["0.177.4"],
      "approved_ranges": [">=0.164.0,<1.0.0"],
      "approval_verdict": {
        "verdict": "approved",
        "ref": "review-board#43",
        "pinned_version": "0.177.4",
        "reviewed_at": "2026-12-28"
      }
    },
    "llama-swap": {
      "availability": "unconfigured"
    }
  },
  "artifacts": [
    {
      "id": "skill:example-check",
      "kind": "skill",
      "path": "~/.config/shit/skills/example-check/SKILL.md",
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "verdict_ref": "review-board#12",
      "required": true
    }
  ],
  "api_registries": {
    "provider-a": {
      "availability": "ready",
      "pricing_updated_at": "2026-12-15",
      "max_pricing_age_days": 30,
      "configured_models": ["model-v2"],
      "deprecated_models": ["model-v1"],
      "remaining_budget_microdollars": 5000000,
      "low_budget_threshold_microdollars": 1000000
    }
  }
}
```

## Exit codes

Shared codes from [exit-codes.md](exit-codes.md):

- `0`: Verification passed, plan generated, or non-blocking advisory completed.
- `2`: Invalid CLI arguments, invalid timeout, or unknown tool name.
- `3`: Malformed manifest/cache/upstream JSON, duplicate keys, unknown fields, or invalid schema values.
- `5`: Confinement violation (symlink, hardlink, FIFO, non-`0600` permissions, writable parent directory, path traversal, or blocked redirect/IP).
- `7`: Input or response exceeds byte, nesting depth, or count limits.
- `8`: Verification failed closed (SHA-256 drift, version/flag drift, missing required/named binary or artifact, unreadable probe, or unavailable upstream).
- `9`: Required manifest file does not exist (`shit registry verify`).

## CIA triad impact

- **Confidentiality**: Blocks uninspected or tampered skills, hooks, MCP definitions, and binaries; requires mode `0600` manifests and caches; strips sensitive headers on cross-origin HTTP redirects; rejects query strings/fragments on `custom_json` URLs.
- **Integrity**: Enforces configurable supply-chain cooldowns, semver floors/ranges, SHA-256 digest pins before subprocess probes, and post-upgrade CLI flag verification.
- **Availability**: Offline advisory reads stay non-blocking with zero network calls and fail-safe diagnostics; optional local-model tools degrade cleanly via the 6-state availability model without assuming local GPU hardware.
