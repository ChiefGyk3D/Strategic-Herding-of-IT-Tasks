# Multi-Framework Security Review Enforcement (`shit.frameworks`)

`shit.frameworks` enforces the CIA triad as an unwaivable floor and deterministically layers additional security frameworks based on changed repository paths:

- **CIA** (mandatory, never waivable): Confidentiality, Integrity, Availability.
- **STRIDE**: trust boundaries, auth, RBAC/ACL, guards, hooks, containers, web/API surfaces.
- **MITRE ATT&CK**: subprocess/shell execution, hooks, credentials, CI/CD, supply chain.
- **MITRE ATLAS & OWASP LLM**: AI runners, prompts, hooks, memory stores, MCP servers, pool balancers.
- **OWASP Web/API**: web templates, routes, GraphQL, HTTP handlers.
- **OWASP CI/CD**: GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Jenkinsfile, Dockerfiles/Containerfiles, lockfiles, Dependabot.

## Enterprise Configurability

- `enabled`: teams may select a subset of frameworks, while `CIA` remains mandatory.
- `extra_rules`: teams may map additional literal path substrings to any supported framework without regex injection risk.

Infrastructure as code (IaC) adds `STRIDE`, `MITRE_ATTACK`, and `OWASP_CICD`
when enabled. For example, `infra/main.tf` requires all three plus `CIA` by
default. The rules match `.tf`, `.tfvars`, and `.hcl` files, paths under
`infra/`, `terraform/`, `tofu/`, `k8s/`, `kubernetes/`, `helm/`, `ansible/`,
or `pulumi/`, and paths containing `docker-compose`, `compose.yml`, or
`compose.yaml`. Other matching rules still apply.

## Stage 1 and gate integration

PR #375 delivers the configurable pure-library classifier and receipt validator.
It does not enforce coverage in the review runner. Integration into
`scripts/review_gate_run.py` (#369 / PR #377) follows once both merge.

## Receipt format

Start exactly one line at column one with `FRAMEWORKS_COVERED:`. List canonical
names separated by commas. Use full STRIDE category names and include a
technique name or finding description in every row containing IDs. Use
versioned web and API IDs such as `A01:2021` and `API1:2023`.
Raw HTML tags and comments invalidate the entire report, even when closed,
split across lines, or placed after valid coverage. Code examples MUST use
fenced code blocks with three or more backticks or tildes.
Four spaces or a tab leave a line visible
to the validator. Inline code spans with matching backticks on the same line
cannot supply evidence either.

Only lines explicitly prefixed with `>` after optional whitespace count as
quotes. The next unquoted line is evaluated independently. Invisible format
characters and combining marks (Unicode categories Cf, Mn, and Me) invalidate
the entire receipt, including quotes and fenced code.

Severity detection checks prose and each table cell after Unicode NFKC
normalization, HTML entity decoding, and removal of backslash escapes and
emphasis markers. Keep framework names and IDs in their canonical form.
Use a table for findings and plain text for empty counts such as `High: 0`.

Rows with IDs need at least two distinct descriptive words of three or more
letters totaling at least ten letters. Labels, IDs, placeholders, and filler
such as `notes` do not count. For example, `High | Integrity | T1195 | Supply
chain compromise in lockfile` provides context.

## Trusted waivers

By default, `approved_waivers=None` rejects exclusions in declarations and
individual findings. The caller must obtain approval independently of the
report and pass canonical names as a collection. Never derive this argument
from the report. CIA can never be waived.

```python
from shit.frameworks import validate_framework_coverage

report = "FRAMEWORKS_COVERED: CIA, STRIDE N/A: scope: documentation edits because no executable files changed"
verdict = validate_framework_coverage(
    report, ("CIA", "STRIDE"), approved_waivers=("STRIDE",)
)
```

Approval alone does not remove a requirement. Include the structured reason
in the declaration or in the corresponding finding's ID cell, for example
`MITRE_ATTACK N/A: scope: documentation edits because no executable files changed`.
A finding-level waiver applies only to that row and requires approval for
that ID framework. Use only ASCII characters in waiver reasons.
Give two distinct scope words and three distinct
explanation words, each at least two letters long. The explanation needs
at least ten letters total. Avoid commas and semicolons in declarations.
Placeholder phrases such as `unspecified`, `missing`, `not provided`, and
`without justification` invalidate even an approved waiver. Reviewers
verify the explanation against the changed files.
