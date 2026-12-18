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
- Receipt validation rejects code-fence, lazy Markdown blockquote, and HTML block (`<blockquote>`, `<!-- -->`, `<pre>`, `<code>`, `<details>`) injections, validates non-table finding lines, rejects placeholder `N/A` waivers, and enforces canonical technique ID ranges.
