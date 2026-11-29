# Configurable model routing

SHIT maps a task class to operator-defined model names. It does not ship a preferred provider, model, price,
benchmark, or measured claim about a model. Routing is optional and uses the strict `config.toml` loader.

## Configuration

The operator owns every name, ordering decision, gate, pace rule, and evidence note:

```toml
[routing]
models = ["model-a", "model-b", "local-model", "cyber-model-x"]
local_models = ["local-model"]
cyber_model = "cyber-model-x"
gated_models = { model-b = "name the project and reason" }
# Optional. With no threshold, the pace rule is off.
pace_threshold = 1.0

[routing.tasks.public-voice]
models = ["model-a"]
fallbacks = ["model-b"]
pace_models = ["model-a"]
evidence = "none"

[routing.tasks.internal-text]
models = ["local-model"]
fallbacks = ["model-a"]
pace_models = []
evidence = "strong: operator note"

[routing.tasks.implementer-well-specified]
models = ["model-a"]
fallbacks = ["model-b"]
pace_models = ["model-b"]
evidence = "measured-screening: operator note"

[routing.tasks.implementer-ambiguous]
models = ["model-b"]
fallbacks = ["model-a"]
pace_models = ["model-a"]
evidence = "thin: operator note"

[routing.tasks.review-non-security]
models = ["model-a"]
fallbacks = ["model-b"]
pace_models = ["model-b"]
evidence = "none"

[routing.tasks.adversarial-security-review]
models = ["cyber-model-x"]
fallbacks = []
pace_models = ["cyber-model-x"]
evidence = "none"

[routing.tasks.design-and-judgment]
models = ["model-a"]
fallbacks = ["model-b"]
pace_models = ["model-a"]
evidence = "thin: operator note"

[routing.tasks.lead]
models = ["model-a"]
fallbacks = []
pace_models = ["model-a"]
evidence = "none"

[routing.tasks.cheap-mechanical]
models = ["model-a"]
fallbacks = ["local-model"]
pace_models = ["model-b"]
evidence = "measured-screening: operator note"

[routing.tasks.local-text]
models = ["local-model"]
fallbacks = []
pace_models = []
evidence = "strong: operator note"
```

Every name used by `models`, `fallbacks`, `pace_models`, `local_models`, `cyber_model`, or `gated_models`
must occur in `routing.models`. Lists are ordered. Duplicate names, unknown keys or classes, unlisted names,
and invalid types are refused.

The ten recognized task classes are `public-voice`, `internal-text`, `implementer-well-specified`,
`implementer-ambiguous`, `review-non-security`, `adversarial-security-review`, `design-and-judgment`, `lead`,
`cheap-mechanical`, and `local-text`.

The optional `evidence` value is free text retained with the row. Suggested vocabulary is:

- `strong`: repeated or production evidence the operator considers persuasive.
- `measured-screening`: a measured screening result that may not separate candidates or generalize.
- `thin`: limited examples, judgment, or documentation rather than substantial comparative evidence.
- `none`: no supporting evidence recorded.

These labels are operator notes, not tool judgments. SHIT validates only that the note is bounded text and never
ships measured claims about any model.

## Resolution

Call `shit.routing.resolve(settings, task_class)` with settings returned by `shit.config.read` or
`shit.config.parse`. It returns a structured result:

```python
{
    "models": ["model-a"],
    "ask_first": [{"model": "model-b", "reason": "name the project and reason"}],
}
```

`models` contains automatic choices. A model named in `gated_models` is never placed there; it appears only in
`ask_first`, together with the operator-supplied reason requirement. The caller must obtain the required approval
outside this resolver.

The resolver is a standalone API: a worker or wrapper calls it to pick a model and records the choice in a
report. The shipped adapters do not call it and keep taking a model from their caller, so adding `[routing]` to the
configuration changes nothing until a caller consults it.

The names `any-model` and `local-only` are reserved for the degraded results below and cannot be listed as models.

Without an active pace rule, resolution uses `models` followed by `fallbacks`. Pass `current_pace=<number>` to
supply the operator's measurement. When `pace_threshold` exists and the value is strictly above it, resolution
uses `pace_models` followed by `fallbacks`; a route with no `pace_models` keeps its `models`. Equal values do not switch. Omitting the threshold keeps the pace rule
off by default.

The adversarial-security route must name exactly the configured `cyber_model` as its primary. It has no implicit
fallback; a fallback exists only when the operator writes one. Its pace list, when present, may only repeat that
same cyber model. Setting `cyber_model` requires a security route.

Pass `local_only=True` for a worker marked local-only. It receives only the configured `local_models` list,
subject to the same ask-first gate. If that list is empty, the explicit result is `local-only`. With no route for a
known class, the result is `any-model`. Degraded results carry `excluded`, the gated models that the caller must
not pick without the ask-first approval. An unknown class fails closed with exit code 3.

## Outcome logging

SHIT already has report records as its outcome mechanism. A report may include `model`. For a gated-model use it
may also include the complete group `gated_project`, `gated_reason`, `gated_first_pass_ci_result`,
`gated_findings`, and non-negative integer `gated_rework_rounds`. The gated group is all-or-none and requires
`model`; partial gated metadata is refused. The `shit-tasks report add` command exposes matching optional flags.
