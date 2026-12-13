# Model-output validation

Model replies are untrusted input. `shit.modelout` provides the shared, standard-library-only boundary that a
future adapter must use before it reads a reply. The only caller today is the optional local model client
(`shit/local_model.py`), which validates the server's reply envelope and the reply text with it. Any future registered model path that parses output must pass through this validator.

## Rules

| Input | Rule | Rejection reason |
|---|---|---|
| JSON reply | Check its UTF-8 byte count before parsing. Parse strictly; only after that fails, remove exactly one outer `json` or plain Markdown fence and parse once more. Never repair a preamble, truncation, double fence, or other malformed reply. | `input_too_large` or `invalid_json` |
| JSON values | Refuse duplicate object keys, non-finite numbers (including overflowing literals such as `1e1000000`), unpaired surrogates, excessive nesting, and values outside the declared `Schema`. Nesting is bounded by a bracket scan outside strings before `json.loads` runs, and a parser recursion failure also counts as `max_depth`. Object schemas are closed by default. `parse_json_reply` refuses a top-level `Schema.any()` with a `ValueError`: the caller must declare the top-level type, and `any()` is for nested positions only. A non-object top level needs an explicit scalar or array schema. | `duplicate_key`, `non_finite_number`, `text_encoding`, `max_depth`, `top_level`, or a `schema_*` reason |
| Closed labels | Accept only an exact text member of the caller's allowlist. Do not normalize or guess. | `closed_label` |
| Bounded text | Refuse overlong or non-text values and unpaired surrogates. `allow_links` and `allow_markup` must be real booleans; any other value is refused, never read by truthiness. Unless explicitly enabled, refuse links in scheme, `www`, email, and domain-like forms, and refuse rendering HTML and Markdown. | `text_type`, `text_too_long`, `text_encoding`, `policy_type`, `link`, or `markup` |
| Dangerous text | Always refuse control characters, bidirectional controls, backticks, command substitution, and pipes into command shells. These checks remain active when links or markup are enabled. | `control_character`, `bidi_control`, or `shell_construct` |

`ModelOutputRejected` contains a fixed reason, an exit code, and numeric counts only. The code is derived from the reason (7 for `input_too_large` and `max_depth`, otherwise 3); a constructor `code` that disagrees is refused. It never contains the
input. `RejectionCounter` retains counts per reason and never retains text or exception objects.

## Configuration

The optional `[model_output]` table is strict. Unknown keys and wrong types are refused with the configuration
conventions in [exit-codes.md](exit-codes.md). When the table or a key is absent, these defaults apply:

| Key | Default | Meaning |
|---|---:|---|
| `max_bytes` | `65536` | Maximum UTF-8 bytes checked before JSON parsing. |
| `max_depth` | `20` | Maximum JSON nesting depth. |
| `allow_links` | `false` | Permit links in a field only when that field's policy allows them too. |
| `allow_markup` | `false` | Permit rendering HTML or Markdown only when that field's policy allows it too. |
| `on_reject` | `"block"` | `"block"` rejects normally. `"flag"` also counts and logs the reason for review, but still rejects the text for use. There is no allow-through mode. |

## Adapter use

A future adapter reads the validated configuration, calls `parse_json_reply` with its closed `Schema`, byte
limit, and depth limit, then applies `closed_label` and `bounded_text` to the fields it consumes. Configuration
may narrow a field policy; it must not make a schema open or bypass the always-on dangerous-text rules. On a
rejection, the adapter records only the reason and numeric counts. Raw model text must not enter logs.

Size and depth limits use exit code 7 (`input_limit`). Other model-output refusals use exit code 3
(`record_rejected`). The module is a library boundary and does not itself exit a process.
