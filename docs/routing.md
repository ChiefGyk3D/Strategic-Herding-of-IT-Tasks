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

The sixteen recognized task classes are `public-voice`, `internal-text`, `implementer-well-specified`,
`implementer-ambiguous`, `review-non-security`, `security-review`, `adversarial-security-review`,
`security-findings-report`, `security-handoff`, `security-remediation-advice`, `design-and-judgment`, `lead`,
`cheap-mechanical`, `local-text`, `web-read`, and `live-host`.

The optional `evidence` value is free text retained with the row. Suggested vocabulary is:

- `strong`: repeated or production evidence the operator considers persuasive.
- `measured-screening`: a measured screening result that may not separate candidates or generalize.
- `thin`: limited examples, judgment, or documentation rather than substantial comparative evidence.
- `none`: no supporting evidence recorded.

These labels are operator notes, not tool judgments. SHIT validates only that the note is bounded text and never
ships measured claims about any model.

Configure `web_read_roles = ["researcher"]` in `[routing]` to allow named read-only roles to use
`web-read`; the default empty list refuses every role. Define a `[routing.tasks.web-read]` route using
general models, including any pace choices. The configured cyber model is excluded in every mode.
The role is an operator assertion, not a permissions or network access control.

## Live-host class

Some workers run in a sandbox with no network by default. Work that needs the network, a live host or a real
install is the `live-host` class and must reach a worker that has network access. Everything is operator
configuration; SHIT names no provider:

```toml
[routing]
no_network_models = ["model-b", "local-model"]  # workers with no network; each must be in models
live_host_roles = ["operator"]                   # roles allowed to use live-host; empty refuses every role

[routing.tasks.live-host]
models = ["model-a"]
fallbacks = []
pace_models = ["model-a"]   # the route per pace mode
```

The resolver judges `models`, `fallbacks` and `pace_models` together, so the class never reaches a no-network
worker in any pace mode. A route that lists a no-network model is refused when the configuration loads and again
by `resolve`, with an error naming `live-host`. With no route the class is refused (never the `any-model`
degraded result), and a local-only worker receives only a configured local model that is in the route and not
marked no-network. Pass `role=` as for `web-read`. The role is an operator assertion, not an access control.
The class name is fixed at `live-host`.

## Resolution

Call `shit.routing.resolve(settings, task_class)` with settings returned by `shit.config.read` or
`shit.config.parse`. For `web-read`, pass `role="researcher"` (or another configured role);
a missing or unlisted role is refused. It returns a structured result:

```python
{
    "models": ["model-a"],
    "ask_first": [{"model": "model-b", "reason": "name the project and reason"}],
}
```

`models` contains automatic choices. A model named in `gated_models` is never placed there; it appears only in
`ask_first`, together with the operator-supplied reason requirement. The caller must obtain the required approval
outside this resolver.

The launch boundary uses it. `Adapter.prepare(brief, settings=..., task_class=...)` runs `routing.select_model`,
which calls the resolver. A model the brief names must be the resolver's result: a security class naming any other
model is refused, and a general class naming the cyber model (in any spelling that folds to it) is refused. A brief
with no model gets the routed one. Pass `settings` from `shit.config`; when a `cyber_model` is configured a known task
class is required. With no `cyber_model` and no task class nothing is routed, so one-provider, several-provider and
no-routing setups keep working and general work is unchanged.

The names `any-model` and `local-only` are reserved for the degraded results below and cannot be listed as models.

Without an active pace rule, resolution uses `models` followed by `fallbacks`. Pass `current_pace=<number>` to
supply the operator's measurement. When `pace_threshold` exists and the value is strictly above it, resolution
uses `pace_models` followed by `fallbacks`; a route with no `pace_models` keeps its `models`. Equal values do not switch. Omitting the threshold keeps the pace rule
off by default.

Every security class (the five listed below) needs a configured `cyber_model`. Each security row, in `models`,
`fallbacks` and `pace_models`, may list only that exact id (case-sensitive, nothing folded), with `models` equal to
it. Setting `cyber_model` requires an `adversarial-security-review` route. For a security class the resolver returns
only that id; when it cannot (no cyber model, no route, a lookalike or other model in a row, or `local_only=True`)
it refuses with exit code 3. It never returns `any-model`, `local-only`, or another model for security work.

Pass `local_only=True` for a worker marked local-only. It receives only the configured `local_models` list,
subject to the same ask-first gate. If that list is empty, the explicit result is `local-only`. With no route for a
known non-security class, the result is `any-model`. Both degraded results apply to non-security classes only. With a `cyber_model` configured, a launch under `any-model` must name its model (the tool's own default is refused). Degraded results carry `excluded`, the gated models that the caller must
not pick without the ask-first approval. An unknown class fails closed with exit code 3.

## Cyber-tier model: security work only

The name in `cyber_model` is the operator's own; SHIT ships no default and works with one provider, another
provider, or both. The rule follows the purpose of the work, not the verb. The cyber model may be used for security
work and its reports: `security-review`, `adversarial-security-review`, `security-findings-report`,
`security-handoff`, and `security-remediation-advice`. Writing that is part of that security work (findings,
review tables, suggestions, handoffs) is allowed. General work is not: documents, issue or pull request text
unrelated to a security review, copy, drafts, summaries, design text, and code implementation never receive it.

It is enforced in two places, both reading one set, `shit.routing.SECURITY_CLASSES`:

- `shit.config` refuses the cyber model in `models`, `fallbacks` or `pace_models` of any class outside that set, and
  in `local_models`. Case and surrounding spaces do not matter. The error names the class only.
- `shit.routing.resolve` drops the cyber model from every list for a class outside the set, in every path: primary,
  fallback, pace switch and `local_only`. When nothing else is left, the result is the degraded `any-model` or
  `local-only`, and `excluded` lists the cyber model with the gated models. It never falls through to it.

A class not in the set, including a class added later, is not allowed by default. Adding a class to the set is a
code change reviewed as one.

## Outcome logging

SHIT already has report records as its outcome mechanism. A report may include `model`. For a gated-model use it
may also include the complete group `gated_project`, `gated_reason`, `gated_first_pass_ci_result`,
`gated_findings`, and non-negative integer `gated_rework_rounds`. The gated group is all-or-none and requires
`model`; partial gated metadata is refused. The `shit report add` command exposes matching optional flags.
