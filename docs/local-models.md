# Local models

Local models are optional. They can do text-in, text-out helper work such as
triage drafts, summaries, and digests. They do not replace a person or a
security-focused review, and they must never make a security decision.

This guide is for someone who wants to try that helper tier on a workstation or
small team server. Every endpoint, port, model, and context window is a local
choice. Nothing in this guide hard-codes a GPU, port, or model.

## Linux with Ollama

Use [Ollama's Linux installation page](https://docs.ollama.com/linux) and follow
the current vendor instructions. The page provides an installation command that
pipes a script to a shell; this guide prefers reading both the page and the
script before running it. (Vendor documentation read 2026-11-28.)

The Linux documentation names the systemd service `ollama` and places its unit
file under `/etc/systemd/system`. Check it without changing anything. (Source:
[Ollama Linux documentation](https://docs.ollama.com/linux), read 2026-11-28.)

```console
systemctl status ollama
```

Use `systemctl start ollama` or `systemctl enable --now ollama` only if you want
the service started now or at every boot. The exact effects of these generic
systemd commands were not separately verified in Ollama's vendor documentation.
The vendor documents environment overrides with `sudo systemctl edit ollama`
and logs with `journalctl -e -u ollama`. (Source:
[Ollama Linux documentation](https://docs.ollama.com/linux), read 2026-11-28.)

Do not expose the port to networks you do not trust. The vendor pages read on
2026-11-28 do not describe authentication for the local server, so put your own
access control in front of it if you expose it. Ollama's network binding and
authentication behavior remain unverified here. Restrict access with controls
appropriate to your environment, and do not expose the port directly to the
public internet.

The exact model-pull behavior was not verified against vendor documentation for
this review. A commonly used command is:

```console
ollama pull <model-tag>
```

The local tags endpoint and its response behavior were not re-verified against
vendor documentation on 2026-11-28. If your installation provides it, a
read-only check is:

```console
curl --fail --silent --show-error http://127.0.0.1:<port>/api/tags
```

Context length is the maximum number of tokens that the model has access to in
memory. Ollama documents defaults by VRAM: 4K context below 24 GiB, 32K from 24
through 48 GiB, and 256K at 48 GiB or more. It recommends at least 64,000 tokens
for large-context tasks such as web search, agents, and coding tools. Set the
server-wide value with the slider in the Ollama app settings or by serving with
`OLLAMA_CONTEXT_LENGTH=64000 ollama serve`. Use `ollama ps` to inspect its
`CONTEXT` column and processor split after loading. (Source: [Ollama context
length documentation](https://docs.ollama.com/context-length), read
2026-11-28.)

Per-request `num_ctx` semantics and reload behavior were NOT verified in the
vendor documentation reviewed here. Do not rely on either as a rule; check the
effective context with `ollama ps` after loading. A model's trained limit is not
proof that the chosen window fits in available memory.

### Point this edition at Ollama

Ollama is the default backend. Start with the required context setting.

```toml
[local_model]
context_tokens = 32768
```

The accepted values are `32768` for the default 32K profile and `65536` for the
64K opt-in profile. Whether this value must match a per-request Ollama `num_ctx`
was NOT verified; use `ollama ps` to check the effective context after loading.
To let this edition call the server, turn the tier on in your own environment,
outside any repository (everything is off until you do), and name the model in
`config.toml`:

```console
export SHIT_LOCAL_MODEL_ENABLED=1
export SHIT_LOCAL_MODEL_ENDPOINT=http://127.0.0.1:11434
export SHIT_LOCAL_MODEL_HOSTS=127.0.0.1:11434
```

```toml
[local_model]
context_tokens = 32768
model = "example-model"
```

Why the environment: `config.toml` can sit in a repository you did not write,
and a repository must not decide where your command output is sent. So whether
the tier is on, the endpoint, the trusted host and port, and the cleartext
opt-in are read only from your environment. Nothing is trusted by default, not
even this machine: a loopback port may be some other service, so the endpoint
must match a `host:port` you listed in `SHIT_LOCAL_MODEL_HOSTS`. If a repository
sets `enabled`, `endpoint` or `allow_cleartext`, the value is ignored and
`shit digest` says so on standard error (key names only) and, unless you enabled
the tier yourself, reports `requested=local fallback=repo-settings-ignored`.

For Ollama, the client posts to `/api/generate` with `stream` false and the options
`num_ctx` and `num_predict` (Ollama API documentation, read 2026-12-11).
Used today only by `shit digest` with `mode = "local"`. A down, slow or
refusing server is not an error: you get the plain digest and the header says
why. The full key list is in [config](config.md), the rules in the
[design](design/local-model-tier.md). Plain `http` to a host other than this
machine needs `SHIT_LOCAL_MODEL_ALLOW_CLEARTEXT=1` in your environment; prefer a
TLS front end.

## llama.cpp and llama-swap

Use one of the following examples in place of the existing `[local_model]`
table. Replace the model ID with the exact name advertised by your server and
use the port you control. These examples describe the SHIT client contract.
Check compatibility with your deployment before sending project data.

For a single llama.cpp server (`llama-server`), set `PRIMARY_PORT` to its
listening port and use the base URL without `/v1`.

```console
export SHIT_LOCAL_MODEL_ENABLED=1
export SHIT_LOCAL_MODEL_ENDPOINT=http://127.0.0.1:${PRIMARY_PORT}
export SHIT_LOCAL_MODEL_HOSTS=127.0.0.1:${PRIMARY_PORT}
```

```toml
[local_model]
backend = "llama-cpp"
model = "draft"
context_tokens = 32768
timeout_seconds = 30
```

For a single llama-swap endpoint, set `backend = "llama-swap"` and use its
advertised model ID. Both backends use a non-streaming
`POST /v1/chat/completions` with one user message. The client requires a
single complete answer with `finish_reason = "stop"` and a nonnegative
integer `usage.prompt_tokens`. For compatible templates, `thinking_off = true`
requests `chat_template_kwargs.enable_thinking = false`. Leave it off unless
you have verified the template honors it.

### Ordered fallback across servers

Set `PRIMARY_PORT` to the llama-swap port and `BACKUP_PORT` to the Ollama
port. This pool tries llama-swap first and Ollama second. It looks up each
endpoint by its uppercase node ID in the environment. The single-server
endpoint cannot fill in for a missing node endpoint. Each node inherits the
table settings unless it overrides them.

```console
export SHIT_LOCAL_MODEL_ENABLED=1
export SHIT_LOCAL_MODEL_ENDPOINT_PRIMARY=http://127.0.0.1:${PRIMARY_PORT}
export SHIT_LOCAL_MODEL_ENDPOINT_BACKUP=http://127.0.0.1:${BACKUP_PORT}
export SHIT_LOCAL_MODEL_HOSTS=127.0.0.1:${PRIMARY_PORT},127.0.0.1:${BACKUP_PORT}
```

```toml
[local_model]
context_tokens = 32768
timeout_seconds = 30

[[local_model.nodes]]
id = "PRIMARY"
backend = "llama-swap"
model = "draft"
cold_load_timeout_seconds = 120
ram_offload_timeout_seconds = 180

[[local_model.nodes]]
id = "BACKUP"
backend = "ollama"
model = "draft:latest"
```

The pool probes in order without sending a prompt. llama.cpp and llama-swap
must answer `GET /health` and `GET /v1/models`. llama-swap also supplies
`GET /running`. Ollama supplies `GET /api/tags` and `GET /api/ps`. The model
must be advertised but may be cold. A failed probe, missing model or failed
connection before sending lets the next node try. Once the prompt might have
been sent, the client stops to avoid duplicate work. A single endpoint skips
the pool probes.

The pool shares one deadline across all nodes, starting at the first probe
and lasting for the top-level `timeout_seconds`. Each probe request gets
the smaller of the node's `timeout_seconds` and the time left. Once the
deadline expires, the pool stops trying nodes. Generation gets the largest of
the three timeout settings. In the example the primary gets 180 seconds even
on a warm request. The two optional allowances default to zero. Set them from
measured cold starts and RAM offload times.

The new backends, pool, probes and unload operations accept only loopback,
RFC 1918 IPv4 or unique local IPv6 destinations. Each address and port still
needs explicit trust. Use HTTPS off the machine. The client ignores proxies
and refuses redirects.

### Context and memory

Set the server's effective per-request context to match `context_tokens`.
The chat request limits output with `max_tokens`. It cannot enlarge the
server's context. Leave room for the template, prompt and reply. If a
chat prompt leaves too little space for the full reply budget or a server
reports truncation, the digest falls back to plain text. Shorten the input
or reduce the reply budget before increasing context.

Budget VRAM for model weights, working buffers and the key/value (KV) cache
at the longest context and concurrency you plan to use. If the deployment
supports KV cache quantization, compare memory use, latency and answer
quality with the unquantized cache on the same workload. Quantizing weights
alone does not establish the cache size. If the workload overflows VRAM,
reduce concurrency, context or model size. Measure RAM offload separately
before increasing timeouts.

### Releasing models

Prefer the server's idle timeout (TTL). Normal digests never trigger an
explicit unload. Before using the Python helper `local_model.unload(cfg)`,
stop new requests and drain all clients of the affected server. SHIT processes
sharing a user state directory coordinate by scheme, dial address, and port
across models and URL prefixes. Generation holds a shared lock during HTTP
and waits up to `timeout_seconds` for an active unload. Unload requires an
exclusive lock and returns `busy` immediately on contention. Other clients
and users are outside this protection.

The empty lock files (0600) stay in `$XDG_STATE_HOME/shit/local-model-locks`
(0700), using `~/.local/state` by default. If SHIT cannot safely open a lock,
it refuses the request with `lock-unavailable`. Pass one resolved
node. Ollama receives `keep_alive = 0`. For llama-swap with `model = "draft"`,
set `unload_path = "/api/models/unload/draft"` to send a POST to that path.
The helper rejects global `/unload` and model names containing slashes.
If a node overrides the parent model, update its inherited route to match
or set `unload_path = ""` to disable it. Without a configured route, or for
plain llama.cpp, use server-side idle management.

## macOS with Ollama

Download Ollama from the [vendor download page](https://ollama.com/download) and
follow its current macOS instructions. The download, model-pull, and local API
behavior in this paragraph were not re-verified against vendor documentation on
2026-11-28. Use the same `ollama ps` check described for Linux; there is no
verified exact per-request `num_ctx` rule in this guide.

Apple silicon uses unified memory, so the operating system, applications, model
weights, and context cache all compete for the same pool. Apple silicon was not
part of this project's measurements. Run a representative workload on your own
machine before relying on a model or context size.

Running local models is NOT recommended on any MacBook with less than 32 GB of
memory. An AMD or Nvidia GPU with 8 GB or more of VRAM may start to see real
benefits. Below that, use a hosted service instead.

## LM Studio: the simpler path

[Download LM Studio from its vendor site](https://lmstudio.ai/download) for
macOS, Windows, or Linux. The server can be started from the Developer tab or
with `lms server start`, and the vendor's OpenAI-compatible examples use
`http://localhost:1234/v1`. The documentation says the server can run on
localhost or on the network. (Sources: [LM Studio local server
documentation](https://lmstudio.ai/docs/developer/core/server) and [OpenAI
compatibility documentation](https://lmstudio.ai/docs/developer/openai-compat),
read 2026-11-28.) Do not expose it to networks you do not trust.

The default bind address and the way context length is set at load were NOT
verified. Check the vendor's [server settings
page](https://lmstudio.ai/docs/developer/core/server/settings) and [model load
page](https://lmstudio.ai/docs/developer/rest/load) before relying on either
behavior.

The status display and model-list response behavior were NOT verified against
the vendor documentation reviewed here. Check the Developer tab, and, if the
OpenAI-compatible server is running, probe the conventional model-list path:

```console
curl --fail --silent --show-error http://127.0.0.1:<port>/v1/models
```

Whether LM Studio runs as a system service by default was NOT verified in the
vendor documentation reviewed here. Prefer LM Studio when you want a graphical
workflow, and prefer Ollama when you want the documented Linux systemd service
or a CLI-first workflow. Context-at-load behavior for both products remains
unverified except for Ollama's documented server-wide setting above.

This edition does not yet have endpoint or model-name settings for LM Studio.
Its OpenAI-compatible API is a candidate for the planned local-model module, not
a working integration today.

## Rough hardware sizing guidance

This is rough guidance, not measured by this project yet; the project's
measurements will be published with its evidence write-up, tracked in the
project issues. Model architecture, quantization, context length, and other
workloads all affect what fits and how well it runs.

| Memory or VRAM tier | Rough model size class | Plain advice |
|---|---|---|
| 8 GB | Small models, a few billion parameters | Start small, keep context modest, and verify that the workload stays within memory. |
| 12 GB | Small-to-mid-size models | Expect more choice than at 8 GB, but test the exact model and context together. |
| 16 GB | Mid-size models | Suitable for experimenting with broader model choices; leave room for context and other workloads. |
| 24 GB | Mid-size to larger models | A practical tier for heavier local use, subject to quantization and context requirements. |
| 32 GB | Larger models or more context | Offers useful headroom, but still validate latency, quality, and full-workload memory use. |
| 64 GB | Large models or demanding context | Supports more ambitious workloads; measure the complete workflow before relying on it. |

Every row is rough guidance, not measured by this project yet; the project's
measurements will be published with its evidence write-up, tracked in the
project issues. Do not infer fit from a model's advertised context limit.

Apple marketing has performed an incredible trick: convincing people that memory stops being memory when the case is thin enough and the price has enough commas. It does not. Put a MacBook under a real workload instead of asking it to look expensive beside a latte, and the same laws of computing come back from lunch. I say this as a scorned former Apple user who deployed Xserve and remembers when Apple knew how to do business, not just arithmetic theater. Buy for the workload: 32 GB minimum for a MacBook and 8 GB VRAM on AMD or Nvidia.

## Safety

Treat every model response as untrusted text. Check facts against the source,
validate structured output with code, and have a person review anything that
could change state. Never let a local model's answer decide a security question,
approve access, dismiss a finding, or choose a security control.

Resilience work, including truncation guards and honest fallback reporting, is
tracked in the project issues and the [local-model design](design/local-model-tier.md).

## Troubleshooting

**Model not found:** The behavior of `ollama list` and LM Studio's loaded-model
view was NOT verified against vendor documentation for this review. Use the
product's documented status tools to confirm the exact model identifier.

**Context too small:** Confirm the client setting, then inspect the effective
Ollama value with `ollama ps`. For this edition, `context_tokens` must be either
`32768` or `65536`. Per-request `num_ctx` and reload behavior remain unverified;
do not raise context past the model's trained limit or the memory you have
tested.

**Out of memory:** Stop other model workloads, unload models you do not need, or
choose a smaller model or context. A model fitting at 8K does not prove it fits
at 32K or 64K.

**Slow first token:** Loading or allocation as the cause is unverified vendor
behavior. Repeat one representative request before judging steady-state speed,
and inspect the product's status tools.

**Server unreachable:** Check the service or application first, then run the
read-only model-list request from the same machine as the client. Confirm the
listen address, port, tunnel, and firewall rule. Do not solve a connection error
by exposing the server port to an untrusted network. Network binding and
authentication behavior remain unverified as noted above.
