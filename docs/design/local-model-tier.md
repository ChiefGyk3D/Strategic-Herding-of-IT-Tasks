# Design: local model tier

Issue: ChiefGyk3D/Strategic-Herding-of-IT-Tasks#25 (epic #1)
Status: DRAFT for owner review. No measurements have been run for this document. Section 12 is the Stage 1 decision (the client, built under #25); sections 1 to 11 are the measurement and routing plan.

## 1. Purpose and scope

The local model tier is a self-hosted model that handles text-in, text-out work
(summaries, triage, drafts, skeletons) before any external model is used. It is a
built-in differentiator of the portable edition, and it must be used far more than
a typical setup uses its local tier today.

This document covers:

- which tasks route to the local tier first;
- how the context window is configured and measured;
- the truncation guard and input caps;
- the hardware-class choice (owner decision);
- the self-hosted setup and the fallback tiers;
- the local-share metric per project;
- the measurement protocol and acceptance criteria.

Out of scope: model benchmarks from vendors, and any claim about hardware that has
not been measured on the owner's machines.

Evidence labels used below:

- MEASURED: observed in a run, with the run recorded. None exist for this document yet.
- SOURCE: taken from the issue text or from three companion-tool issues as quoted
  in issue #25. Those issues were not re-read for this draft.
- INFERRED: a design judgment, not checked against a vendor document.

No vendor behavior is stated as fact here. Any vendor behavior (Ollama context
options, model limits) must be read from the vendor docs, with the read date, before
it is used in a brief or in public text.

## 2. Owner requirement and status

- Owner requirement (2026-11-26, issue #25): the local tier is a differentiator and
  must be used far more than a typical setup uses it (SOURCE).
- Direction: self-hosted Ollama is the likely runtime; the same gemma4 model family,
  run at a smaller context window of 32K or 64K instead of 128K (SOURCE).
- Status: design only. The hardware class and the measurements depend on owner
  hardware and are not started (SOURCE, issue #25 and SHIT plan).

## 3. Task routing

Routing rule: a task goes to the local tier first only when its output is checked
before use. The local model drafts; a deterministic check or a human accepts. Routes
that skip the check are not allowed.

| Task | Route | Basis |
|---|---|---|
| PR summary | local draft, then check | SOURCE (issue #25, item 1) |
| Issue triage | local draft, then check | SOURCE |
| Issue draft | local draft, then check | SOURCE |
| Doc skeleton | local draft, then check | SOURCE |
| Commit message | external or human only | SOURCE: not routed |
| CI digest | external or human only | SOURCE: not routed |

INFERRED: commit messages and CI digests are excluded because they are short,
machine-consumed, and easy to get subtly wrong, so a local draft saves little and
the check costs as much as the draft. Owner to confirm.

Each routed task names its check in the routing table (for example: schema check on
triage labels, link check on PR summary references). A task without a named check
cannot be routed.

## 4. Context size as a configuration value

Rules:

- The context window is a config value per deployment. It is never hard-coded in the
  code, the prompts, or the docs.
- A deployment declares the window it loaded. The tool reads that value and never
  assumes a default size.
- The reference deployment uses a configured 128K (131072) window (SOURCE).
  The portable edition's default profile is 32K and 64K is an opt-in profile
  (section 6, DECIDED 2026-11-27). Neither is a recall promise until its matrix row
  is measured.

Measurement matrix (protocol only; NOT RUN):

| Window | Input sizes | Recall at end of input | Recall at start of input | Speed | Memory |
|---|---|---|---|---|---|
| 16K | nominal sweep | to measure | to measure | to measure | to measure |
| 32K | nominal sweep | to measure | to measure | to measure | to measure |
| 64K | nominal sweep | to measure | to measure | to measure | to measure |
| near 100K | nominal sweep | to measure | to measure | to measure | to measure |

Prior evidence (SOURCE, per issue #25): intact recall was measured only to about
8k nominal tokens in a prior run, plus one pass at 28.9k. No size above that is
promised until the matrix above is run. The portable edition promises only what the
matrix shows, per window.

Recall probe design (INFERRED): plant a unique fact at the start, middle and end of
a filler document of the target size, ask for each fact, and score exact matches.
Repeat with at least three seeds. The probe must not include owner identifiers or
real private data.

## 5. Truncation guard and input caps (from day one)

- Every call to the local tier computes the input token count before sending.
- If the count is above the declared window, the call fails closed. The tool must
  not send the prompt, because the server can keep only the tail of a prompt that
  exceeds its loaded window and discard the start without an error (SOURCE, issue
  #25, item 3).
- Per-model input caps are declared in the same config as the window. The cap is the
  lower of the model limit and the loaded window minus an output reserve (INFERRED).
- After each call, the tool compares the server's reported prompt token count with
  its own count. A mismatch is logged as a guard failure and the output is not used.

Test requirement: a hostile-input fixture with an over-window prompt must be refused,
with the refusal visible in the log.

## 6. Hardware class: DECIDED (32K default, 64K opt-in)

Status: DECIDED, 2026-11-27. Owner answer, multiple-choice, to the question on the
window for the portable edition: "32K default, 64K opt-in (Recommended)".

Decision:
- Default profile for the shared-machine profile: 32K tokens.
- Opt-in profile for capable hardware: 64K tokens. Documented, not the default.
- The window stays a config value per deployment (section 4). Neither profile is
  promised for recall until its matrix row in section 4 is measured. The 32K default
  is a configuration choice; it is not a recall claim.

The options below are kept as the record of what was weighed.

Option A: 32K window.
- For: smaller memory footprint; more machines qualify; lower latency per call
  (INFERRED).
- Against: fewer routed tasks fit whole (for example, long PR diffs); more chunking
  logic is needed; recall at this size is not yet measured (MEASURED: none).

Option B: 64K window.
- For: more of a PR or an issue thread fits in one call; less chunking; closer to the
  reference deployment (SOURCE: reference is 128K).
- Against: higher memory need, so fewer self-hosted machines qualify; slower per call
  (INFERRED); recall not yet measured (MEASURED: none).

Recommendation (INFERRED, adopted by the owner on 2026-11-27, see the decision above):
plan the code for both, with the window as config. Make the portable edition's
default profile 32K, and make 64K a documented opt-in profile, because the
self-hosted audience is small teams on ordinary hardware. The recall evidence for
the routed tasks at 32K still comes from the matrix in section 4; until that row is
measured, no recall level is promised at 32K.

## 7. Self-hosted setup for a small team, and honest tiers

Tiers, in the order a task falls through them:

1. Primary local model at the owner-chosen window.
2. Smaller fallback model, only when the primary is not present. Its window is
   declared in config and is subject to the same guard in section 5 (INFERRED).
3. No local model. The task goes to the external route if the task is routable
   externally, or waits for a human. The tool reports the tier it actually used.

Honest-tier rule: the output records which tier produced it. A fallback draft is
labeled as such. The tool never reports a smaller model's output as the primary's.

Local-model absence is reported to the owner at once, not worked around silently.
This follows the owner's runner and local-LLM rules (CLAUDE.md, the "Local LLM not
seen" and "Runner broken" rules).

Setup scope for a small team without a GPU server: a single machine, documented
steps, no shared server required (INFERRED). Actual install steps must be read from
the runtime's docs with the read date before they are written for users.

## 8. Local-share metric per project

- Each routed call records: project, task type, tier used, and whether the check
  accepted the output.
- Local share = routed calls accepted at tier 1 or 2, divided by all calls for the
  task types in section 3, per project per period.
- Stored per project, not as a global aggregate, so the savings are measured per
  repo (INFERRED).
- The metric is shown in the project's status output. No content of prompts or
  outputs is stored in the metric, only counts (INFERRED).

## 9. Measurement plan and acceptance criteria

Protocol:

1. Run the matrix in section 4 at 16K, 32K, 64K and near 100K on the owner's hardware.
2. Record every run with its window, model tag, seed, input size, scores and timing.
   Raw runs stay outside the repo (see the repo's `.gitignore` rules for local
   evidence).
3. Run the routed-task set from section 3 at the chosen window. Score each output
   against its named check.

Acceptance (INFERRED, owner to confirm the numbers):

- Intact recall at the chosen window, for the routed-task inputs, meets the bar the
  owner sets (a threshold is not chosen in this draft).
- The truncation guard refuses every over-window hostile fixture (section 5).
- The local-share metric is produced for at least one real project run.

## 10. Owner decisions needed

1. DECIDED (2026-11-27): 32K default, 64K opt-in. Owner words: "32K default, 64K
   opt-in (Recommended)". Record in section 6.
2. Model family: confirm gemma4 as the primary family, or name another. OWNER DECISION.
3. Routing exclusions: confirm that commit messages and CI digests stay external or
   human only (section 3). OWNER DECISION.
4. Recall acceptance bar: the threshold for intact recall that a window must meet.
   OWNER DECISION.
5. Measurement hardware: which machine runs the matrix, and whether the run is allowed
   to use the owner's local server. OWNER DECISION.
6. Metric visibility: whether the local-share metric is shown only in private status
   output or also in public project pages. OWNER DECISION.

## 11. Risks

- Silent tail truncation past the loaded window (section 5). Mitigation: fail closed
  and compare counts.
- A window chosen before measurement overpromises recall. Mitigation: no size is
  promised until its matrix row is measured (section 4).
- Near-100K windows may not fit consumer memory (INFERRED). Mitigation: the matrix
  records memory, and near-100K is not offered as a profile until measured.
- Fallback model output mistaken for primary output. Mitigation: honest-tier record
  (section 7).
- Check cost equals draft cost for short tasks. Mitigation: the routing table names
  the check per task, and exclusions follow from it (section 3).

## 12. Stage 1 decision: the client and its CIA record

Status: DECIDED for Stage 1 of the MVP (#288). Code: `shit/local_model.py`, the `[local_model]` table in
`shit/config.py`, and the wiring in `shit/digest.py`. Evidence labels as in section 1.

### Decision

- The local tier is optional. Unless the user turns it on in their own environment (`SHIT_LOCAL_MODEL_ENABLED=1`),
  the product makes no connection and behaves exactly as without this section. The settings that grant trust
  (on or off, the endpoint, the trusted host and port list, the cleartext opt-in) are read only from the user's
  environment, never from a repository's `config.toml` (R2 below).
- Runtime: any Ollama-compatible endpoint. Ollama is one example, not a requirement. The client posts to
  `/api/generate` with `stream` false and the options `num_ctx` and `num_predict` (SOURCE: Ollama API
  documentation, read 2026-12-11; `stream` defaults to true there, so the client sets it). A different server
  that speaks the same request and reply shape works; nothing else is assumed.
- Everything that varies is a setting: `model`, `context_tokens` (32768 or 65536, section 6),
  `timeout_seconds`, `max_prompt_bytes`, `max_response_bytes`, `max_output_tokens` in `config.toml`; the endpoint,
  the on switch, the trusted `host:port` list and the cleartext opt-in in the user's environment
  (keys, variables and bounds in [config](../config.md)). No host, port, account, vendor or hardware is built in.
- Standard library only (`http.client`); no new dependency. It is the only module allowed to import it (a named,
  tested exception to the no-network-import rule, plus its row in the model-path registry).
- The first and only caller is `shit digest` with `mode = "local"`; each future caller opts in separately and
  needs its own registry row. Using a model is never implied by turning the tier on for another command.

### What may be sent (data class)

- Nothing by default. A call needs the tier enabled, a caller that asked, and text that passes the checks below.
- Only the text the caller built for that task. For the digest that is the already cleaned, capped digest lines
  (not the saved file, not the repository, not configuration). Data class: project command output, treated as
  internal. It can still hold sensitive text, which is why the checks below exist.
- Secrets never: the prompt, and the raw input it was cut from (before any cleaning or truncation), go through
  the same secret patterns as `shit privacy-scan` (`scan_text`), plus the owner's deny terms when
  `SHIT_DENY_FILE` is set; any hit means nothing is sent (`fallback=sensitive-text`). A deny file that is set but
  cannot be read or loaded refuses the send too (fail closed). This is pattern matching, not proof; output that holds a
  secret in a form no pattern knows would be sent to your own server. The endpoint is therefore yours to choose
  and to keep private, and a person decides to enable the tier knowing that (INFERRED residual risk).
- No credential is sent to the endpoint and none is read from the environment. A server that needs
  authentication is out of scope for Stage 1.
- The prompt is capped at `max_prompt_bytes`, which must fit the window with the reply (one byte is at least one
  token, so the cap is a sound bound without a tokenizer). Over the cap is a refusal, never a cut.

### Failure behavior

A down, slow, refusing or confused endpoint is not an error of the product. The call raises one of a closed set of
reasons (`disabled`, `repo-settings-ignored`, `prompt-too-large`, `sensitive-text`, `endpoint-invalid`, `endpoint-not-trusted`, `cleartext-remote`, `unreachable`,
`timeout`, `redirect`, `http-error`, `response-too-large`, `bad-response`, `truncated`, `bad-output`), the caller
uses its plain code path, and the output says so (`requested=local fallback=REASON` in the digest header). The
exit status of the command is not changed by the model. The reason never carries server text, so a hostile
server cannot write into logs or headers. A broken client is treated like a failed one.

### Untrusted-output rule

- The reply is data, never executed, never an instruction, never trusted. The envelope is parsed with the shared
  validator (`parse_json_reply`, closed schema, byte and depth limits, duplicate keys refused); the text with
  `bounded_text` (control and bidirectional characters, backticks and shell constructs are refused).
- A reply cut at the output limit, or from a prompt that filled the window (the server may then have kept only
  the tail, section 5), is refused.
- The text is printed only inside the digest frame: its own labelled section, at most 8 lines, each cleaned and
  cut at 200 characters, every line prefixed `| `, within a quarter of the output cap. It cannot end or forge the
  frame. It gets no tool, no file and no secret access: the model is only ever a text-in, text-out call.

### CIA record

Confidentiality
- Risk: command output leaves the machine. Controls (review round 1 added the four marked R1): off by default; explicit per-command use; secret patterns
  block the send; only the capped digest text is sent; the destination is a configured endpoint; plain `http`
  to any host except this machine is refused unless the user sets `SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT=1`; no proxy from the environment, no
  redirect followed, no credential attached, so text cannot be bounced to a third party by a server or an
  environment variable.
- R2, trust comes only from the user (automated review of PR 318, two Medium findings): R1 trusted every
  loopback port by default and let a repository's `config.toml` turn the tier on, pick the endpoint and set
  `allow_cleartext`. A checkout could so aim command output at any loopback service, or downgrade the
  transport. Now the on switch (`SHIT_LOCAL_MODEL_ENABLED=1`), the endpoint (`SHIT_LOCAL_MODEL_ENDPOINT`), the
  trusted list (`SHIT_LOCAL_MODEL_HOSTS`) and the cleartext opt-in (`SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT=1`) are read only
  from the user's environment (`local_model.resolve`; SHIT has no user-level config file yet, so the environment
  is the user-scoped place, as for `SHIT_DENY_FILE`). A repository may still name the model and the limits. If it
  sets `enabled`, `endpoint` or `allow_cleartext` to anything but the default, the value is not used: `shit
  digest` writes one fixed line on standard error with the key names (never the values), and unless the user
  enabled the tier the header says `requested=local fallback=repo-settings-ignored` and nothing is sent. Loopback
  is no longer trusted by default: the endpoint must match, on host and port, an entry the user listed, and an
  entry needs an explicit port (`127.0.0.1:11434`, `[::1]:11434`, `localhost:11434`; the name `localhost` and the
  address `127.0.0.1` are separate entries). Tests: `Resolve`, `Trust` and the `CommandLine` cases in
  `tests/test_local_model.py` and `tests/test_digest.py`. Residual: an address and port the user listed is
  trusted for every repository they work in, and a user who exports the variables in a shell profile enables
  the tier everywhere; both are the user's own choice.
- R1, repository-controlled settings: `config.toml` can sit in a repository, so a hostile repository could name
  an endpoint that collects captured output. (Superseded by R2 for what is trusted by default: nothing is.)
  Every host is refused (`endpoint-not-trusted`) unless it is
  an IP address the user lists in `SHIT_LOCAL_MODEL_HOSTS`, an environment variable outside the repository (the
  same trust model as `SHIT_DENY_FILE`). That includes private-range addresses. IPv6 forms that carry an IPv4 address
  (IPv4-mapped, 6to4, Teredo, NAT64) are never loopback, and IPv4 spellings the standard library does not
  accept (decimal, octal, hex, short forms) are treated as names. The list matches exactly (addresses compare
  in normalised form). Residual: an address the user listed is trusted for every repository they work in.
- R1, names and lookups: a trusted name could resolve to another address by the time of the connection, and a
  lookup cannot be interrupted by the deadline. So no name is ever looked up: `localhost` is mapped to the
  literal 127.0.0.1 (the name stays in the Host header and in TLS certificate verification, which is never disabled), and every other name is refused, even if listed. This
  closes rebinding and slow-lookup stalls by removing the lookup. Cost: a self-hosted server must be reached by
  IP address (for TLS, a certificate that names the address).
- R1, scan coverage: the scan runs on the raw input and on the prompt, not only on the cleaned and truncated
  text, so a secret in a cut or rewritten part stops the send. Parity with `shit privacy-scan`: the deny file
  terms are applied, and an unusable deny file refuses.
- Residual: secrets no pattern recognizes; a configured endpoint that is not private; cleartext on an opted-in
  LAN. These are the operator's settings and are documented as such.

Integrity
- Risk: a hostile or buggy server changes what a person reads or acts on. Controls: reply validated, capped and
  framed as untrusted; deterministic digest always printed beside the summary, so the facts are not replaced;
  the summary is labelled model output; truncated or unusable replies are refused; the exit status never comes
  from the model.
- Residual: a plausible but wrong summary. Same rule as everywhere: verify against the digest and the saved file.

Availability
- Risk: a slow or dead endpoint stalls or breaks the command. Controls: one wall-clock deadline for the whole
  exchange (`timeout_seconds`, at most 300): a timer wakes whatever the call is blocked on (connect, send,
  status line, headers, body), so a server that sends nothing, or one byte at a time, ends at the deadline plus
  scheduling delay (R1; tests: stall after the headers, drip a body, drip the headers, never answer, each
  within the limit plus 1.5 s); reads are 8 KiB; byte caps on prompt and reply; one call per run, no retry loop; every
  failure maps to a reason and the plain digest, never an exception to the user, never a false success.
- No name is looked up, so nothing is outside the deadline. The test margin is not a measured guarantee on
  slow hosts.

### Out of scope for Stage 1

- Routing tasks to the local tier, the local-share metric and the measurement matrix (sections 3, 4, 8, 9).
- Running, installing or pulling models, or managing a server: the product only calls one you run.
- Authentication to the server, TLS client certificates, streaming replies, chat or tool-calling APIs.
- Any model decision about security, approval or merge: a model never makes one.
- Other runtimes' native APIs (an OpenAI-style `/v1` endpoint is not called; it may be a later adapter).
- Measured recall, speed and memory at 32K and 64K (section 4 still stands as the plan).

### Port and sibling note

SAFO has its own, owner-specific local tier. Nothing here copies its hosts, accounts or hardware.
