# Optional overflow provider

The library sends one non-streaming chat completion only when both the operator
and the project opt in. The optional project table has these defaults.

```toml
[overflow]
enabled = false
allowed_sensitivity = ["public"]
require_approval = true
prepaid_only = true
max_request_cost_microunits = 0
max_prompt_bytes = 16384
max_response_bytes = 262144
max_output_tokens = 1024
timeout_seconds = 15
```

Pass the parsed table to `overflow.resolve(section, env)`. Supply a trusted
environment outside the repository. The process environment is the default.
Each operator setting below has the prefix `SHIT_OVERFLOW_`.

| Setting | Operator grant |
| --- | --- |
| `ENABLED` | Exactly `1` to permit use |
| `ENDPOINT` | Complete HTTPS URL including the completion path |
| `MODEL`, `ALLOWED_MODELS` | Selected name and comma-separated exact names |
| `CREDENTIAL_REF` | Lookup reference beginning with `ref/` |
| `ALLOWED_SENSITIVITY` | Only `public` is accepted (default `public`) |
| `MAX_REQUEST_COST_MICROUNITS` | Positive integer ceiling per request |
| `PRICE_MICROUNITS` | Positive integer upper bound on the full charge for one request |

The lower cost ceiling applies. Operators can set byte, token and time limits
using the same prefix and uppercase table keys. The lower limit applies for
each, with the table defaults on either side when omitted. Only prompts labeled `public` can ever be sent. Any other
label (`private`, `sensitive`, `unknown`) in the project `allowed_sensitivity`
or the operator `ALLOWED_SENSITIVITY` fails validation, and `generate` and
`authorize` also refuse any non-`public` request before the transport is
called, whatever the configuration says. Approval and prepayment must stay on.

The code is split in two. `shit/overflow.py` is offline logic only: settings,
URL, sensitivity and privacy checks, request construction, approval and budget
authorization, response validation and fixed diagnostics. It imports no network
module. `scripts/overflow_run.py` owns the HTTPS transport (`urllib` and `ssl`)
and passes it in.

Call `overflow_run.generate(prompt, policy, sensitivity=..., approval=...,
budget=..., credential_provider=..., ledger=..., repo=...)` with the policy
returned by `overflow.resolve(section, env)` and trusted callbacks. Direct
construction or mutation of `Policy` is refused by `authorize` and `generate`.
`overflow_run.generate` calls `shit.overflow.generate(..., transport=overflow_run.post)`.
The library call refuses when no transport or ledger is supplied, before any
approval, budget debit or credential lookup. A transport is
`transport(message, timeout=, max_bytes=)` and returns the raw response body bytes.
Supply `ledger` as an `OverflowLedger(path)` (backed by `shit.audit_chain`), a
filesystem path, or a callback accepting a redacted `LedgerEntry` with counts,
estimated spend, and status (`ok`, `failed`, `unknown`, `refused`) and never
prompt text or credentials. Supply the repository root when a privacy deny file
is configured.

- **Confidentiality**. The privacy scan precedes credential lookup. The provider
  resolves the reference to a bearer credential. TLS verification is required,
  non-public IP literals and non-public DNS answers are refused, and each
  connection is pinned to a validated public IP with TLS hostname verification.
  Redirects and environment proxies are disabled by the launcher transport.
- **Integrity**. `approval(request, policy)` receives the prompt digest, byte count,
  sensitivity and effective policy. It must return `True`. Then
  `budget.reserve(price_microunits)` must atomically debit prepaid funds and
  return `True`. Share one `PrepaidBudget` within a process. Use a durable atomic
  ledger for multiple processes or restarts. Treat returned text as untrusted data.
- **Availability**. The client fails closed with bounded response reads and a
  caller deadline. Up to eight exchanges can remain in flight, including blocked
  system calls after timeout. No automatic retry or refund occurs. This can
  consume a reservation even if credential lookup fails. Reconcile separately.
