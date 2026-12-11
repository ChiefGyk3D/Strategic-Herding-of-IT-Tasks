# Approval tier record

The approval commands record an optional no-key acknowledgement in a local chained file. The chain detects accidental damage and naive edits; it is not authentication against a same-user writer. There is no hardware-key support and no enforcement. A terminal check is not an independent channel and does not prove that a human typed the phrase.

- `shit approval status` prints the current tier and any expired, revoked or unverified reason.
- `shit approval acknowledge-no-key` requires terminal stdin and stdout, displays the risks and asks for the exact phrase `I HAVE NO HARDWARE KEY`.
- `shit approval revoke-no-key` revokes an active acknowledgement without requiring a terminal.
- `shit approval enable-key` is unavailable and writes nothing.

Status lines are `approval-tier: unset`, `approval-tier: no-key (acknowledged YYYY-MM-DD)`, or `approval-tier: no-key (expired YYYY-MM-DD)`. `shit check` also prints the status and fails verification for a damaged chain. A missing record is fine.

Acknowledgements expire after `[approval] no_key_ack_days` days (default 90, range 1–365). Revocation takes effect immediately. See the [hardware-key gate design](design/hardware-key-gate.md).

Writers hold an exclusive lock while verifying and appending, and sync both files. An incomplete final log record or an unchained final record is ignored and removed by the next writer. The store directory is opened once and child files are opened relative to that directory descriptor without following symlinks.

The future reason-based approval command has a pre-prompt helper, `gate_preflight.require_ready`; it does not yet have a command or enforce approvals. Its caller must provide configuration containing `method`, `key_location`, and `lifetime_seconds` (30–3600), a terminal status, and a probe that checks the configured signing method and key or token location. The helper refuses before prompting when configuration, the probe, or the terminal is unusable. Its refusal explains setup, says a prompt without a terminal cannot approve, and reports the configured challenge lifetime. The future command must call it before requesting confirmation or a reason and handle refusal as a non-zero exit.
