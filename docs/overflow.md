# Optional overflow provider

Use `shit overflow` for a single brokered request. The [prepaid library flow](#prepaid-library-flow-in-project-configtoml) has its own public-only project settings.

## One completion through the lease broker

Add the following tables to the broker's private [shit.toml](config.md#lease-broker)
and restart the broker. Replace the example repository, endpoint, model,
environment variable name and rates with approved settings. Each provider needs every
field shown. To leave broker overflow off, omit the entire `[overflow]`
section and its subtables, or set `enabled = false`.

```toml
[repos."org/project"]
data_class = "public"

[overflow]
enabled = true

[overflow.providers.example]
base_url = "https://example.invalid/v1"
allowed_hosts = ["example.invalid"]
model = "example-model"
pricing = { input_usd_per_million = 1, output_usd_per_million = 2 }
timeout_seconds = 15
max_prompt_bytes = 4096
max_response_bytes = 262144
max_input_tokens = 8192
max_output_tokens = 1024
secrets_backend = "env"
secret_key = "EXAMPLE_API_KEY"
data_classes_allowed = ["public"]

[budgets]
max_calls = 5
max_microusd = 51200
```

The broker appends `/chat/completions` to the base URL. Use exact host names.
The provider name starts with a lowercase letter and allows lowercase letters,
digits and hyphens up to 64 characters. Each positive rate is in USD per
million tokens and may be fractional, up to 1,000,000. All five limits are
positive integers. The ceilings are 300 seconds, 65,536 prompt bytes,
1,048,576 raw response bytes, 1,048,576 input tokens and 65,536 output
tokens. The broker also limits completion text to 65,536 UTF-8 bytes.

Give the caller an [api-overflow lease](approval.md#task-scoped-leases)
for the exact issue. The caller supplies an absolute client configuration
path, the lease ID, an issue such as `org/project#1`, and a provider name.
Read the prompt from UTF-8 standard input. Skip any separate `shit lease authorize` call. The broker debits the lease as part of this request.

```sh
shit overflow --config PATH --lease-id ID --issue 'org/project#1' --provider example --data-class public
```

The command prints a JSON object with one `content` string. A broker
refusal exits 12. Classify the input before invoking the command.

### How the broker classifies a request

The broker takes the repository from the exact issue on the lease. For
`org/project#1` it looks up `org/project` in its own `shit.toml`. There is
no separate caller-supplied repository. An existing
`[dlp.repos."org/project"]` entry also works. If both tables apply, the
stricter class wins. A missing or unknown classification defaults to
`private`, so unclassified repositories cannot use overflow.

Scope each lease to an issue in the intended source repository. The issue
binding cannot verify where the bytes on standard input came from.

The broker uses the strictest of the repository class, `--data-class` and
every `data_class:`, `sensitivity:` and `classification:` header in the
prompt. In increasing order of restriction, the classes are `public`,
`internal`, `private` and `sensitive`. Only `public` and `internal` can leave
the broker, and the provider's `data_classes_allowed` must explicitly
include the effective class. Add `internal` only with approval to send it.

For example, a prompt containing `sensitivity: internal` followed by
`classification: public` is still internal for the example repository.
The public-only provider above cannot receive it. The broker checks the
provider policy and requires a matching lease before debiting the budget,
reading the provider credential or sending an HTTP request.

### Spending and safeguards

- **Confidentiality.** Callers and prompt headers can only tighten the
  repository class. The broker checks prompts and replies with the
  deterministic content scanner, including the broker's optional
  `SHIT_DENY_FILE`. It withholds the entire reply on a hit, a private or
  sensitive classification header, or an echoed credential. Scanning cannot
  identify every secret. Only the broker reads the [environment key](secrets-backends.md).
  Transport requires verified HTTPS to an allowed public destination and
  refuses redirects and environment proxies.
- **Integrity.** The broker checks the signed lease, caller, issue, scope,
  expiration and revocation and atomically consumes one call and the maximum
  configured charge before key lookup or network access. The optional
  `[budgets]` limits apply per lease, across providers. Either positive integer
  limit can tighten the lease. Treat all returned content as untrusted data.
- **Availability.** New repositories must have an explicit eligible class
  before overflow can run. Requests have a deadline and bounded reads. A missing
  credential, timeout, rejected reply or other failure after debit still
  consumes the reservation. There is no automatic retry or refund.
  The broker uses a 16-worker thread pool with limits of four connections
  per PID and eight per UID. Unknown peers share a limit of four, leaving
  at least four slots for the operator. Only the configured caller UID can
  request overflow, so up to eight provider calls can be in flight at once
  across multiple processes. Slow calls occupy slots that other requests
  from the same caller need. The broker closes connections that exceed a
  limit. Set the client's `[leases] timeout_seconds` above the provider
  timeout with room for signing and contention. A client timeout does not
  cancel a request the broker has accepted.

The example reserves 8,192 × 1 + 1,024 × 2 = 10,240 microdollars per call.
The broker rounds the sum up to a whole microdollar. It requires the serialized
JSON request byte count to fit the input token ceiling and sends the output
ceiling as `max_tokens`. This conservative check can reject a prompt that a
tokenizer would accept. Confirm that the ceilings and rates cover the
provider's tokenizer, message overhead and billing rules before enabling it.
Lease accounting cannot enforce a provider's actual invoice.

## Prepaid library flow in project config.toml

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
