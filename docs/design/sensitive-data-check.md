# Design: configurable sensitive-data checks

Issue: ChiefGyk3D/Strategic-Herding-of-IT-Tasks#111  
Status: design only. Nothing in this document is implemented. SELF-REVIEW: a human peer review is required before implementation.

## Existing surface and scope

[privacy-scan](../privacy-scan.md) scans a repository for built-in secret-shaped content, credential-like names, and an optional private deny list. Its text matcher normalizes Unicode and returns line numbers and rule labels; the tree scanner reports sanitized paths and never matched text. Its deny file is outside the repository, owned by the operator, mode 0600, and explicitly selected. This design extends that matcher for text about to be published or sent to an outside service. A repository scan is not evidence that a separately constructed outbound payload was checked, and a clean check cannot prove that text is safe.

The new check is opt-in; existing scans and deny-list behavior remain unchanged. An enabled integration must check the exact bytes it will send after rendering, and refuse the send on a blocking result or an incomplete check. The check returns a decision to the caller; it does not transmit, publish, edit, or silently redact text. A caller that cannot guarantee the checked bytes are the sent bytes must not claim enforcement. There is no automatic interception of arbitrary tools.

## Configuration and rule format

A future optional repository configuration selects a confined repository-relative rule-file path, a strictness level, and named destinations or integration points. Absence disables the outbound extension, not the existing scan. Package reads use the verified repository descriptor, reject absolute paths, traversal, symlinks and non-regular or multiply linked files, and enforce size and depth limits. The existing explicit external deny file retains its current separate access contract; a configured repository path must not be used to bypass confinement. Sensitive operator terms belong in that private deny file, not in a committed rule file. No account, host, service, or operator identity is built in.

The proposed versioned TOML rule file has an exact schema; this illustrative data is synthetic:

```toml
version = 1

[[rules]]
id = "internal-label"
kind = "literal"
value = "SYNTHETIC-PRIVATE-LABEL"
destinations = ["public", "external"]
severity = "high"

[[allowlists]]
id = "fixture-label"
rule = "internal-label"
value = "SYNTHETIC-PRIVATE-LABEL"
destinations = ["public"]
justification = "Synthetic example in documentation"
owner = "documentation-team"
expires = "2030-01-01"
```

The destination labels are operator-defined identifiers, not URLs; a caller supplies one explicitly. IDs are unique bounded safe identifiers, not secrets. Version 1 supports literal matching only, using the existing deny-list folding semantics; it does not accept arbitrary regular expressions, whose runtime and semantics would need a separate design. Built-in content rules and the private deny list remain active when configured; filename rules apply to tree scans, not payload text. A future extension may add bounded pattern types with explicit complexity guarantees and tests. Values, identifiers, counts, and text lengths have documented fixed limits; reject malformed UTF-8 or TOML, duplicate or unknown keys, unsupported versions or kinds, empty or too-short normalized literals, duplicate IDs, unknown references and destinations, invalid dates, excessive nesting or size, and unsafe file types. Do not echo rejected input. A configured but invalid or unreadable rule file is an incomplete check, never a clean result.

An allowlist is an exact normalized match scoped to one rule and destination, not a substring exemption, whole-file exemption, or global bypass. It can suppress only that rule's match for that exact matched span; other rules still apply. Built-in credential rules and private deny entries cannot be allowlisted in version 1. Each entry requires a bounded justification, accountable owner, and expiry date in UTC; it is valid through that date and refused from the next UTC day. Missing, invalid, or expired entries make the configured check incomplete until fixed; clock failure also refuses. Justifications and owners must contain no sensitive data. The check does not establish that a justification is truthful: review is required.

## Strictness and decisions

All levels evaluate the same configured rules and enforce input and validation bounds. Findings are classified by configured severity, with built-in rules and private deny matches treated as high. Levels affect disposition, not rule coverage:

- **observe** reports a sanitized finding and permits the caller to proceed; false positives do not block work, but all findings may become disclosures if ignored. It is unsuitable as an enforcement gate.
- **standard** blocks high findings and reports lower findings; this reduces disruption but can miss a sensitive item classified lower or absent from the rules.
- **strict** blocks every finding; this catches more configured matches at the cost of more false-positive blocks. It still misses unconfigured patterns and transformations outside the matcher's normalization.

When the feature is enabled, standard is the default. A blocking result refuses the integration's send; an incomplete check refuses at every level, including observe, so observe cannot disguise a broken check. The caller must explicitly choose a destination; missing or unknown destinations refuse. No level makes a statistical detection guarantee. Operators should use synthetic trials to choose severity and review false positives before enabling a blocking integration.

## Output, audit, and privacy

Responses contain only a bounded status, safe fixed error code, safe rule ID, and line number or count; private deny hits use their existing ordinal label. They never print, log, persist, or include in errors the payload, matched span, pattern value, deny term, allowlist value or justification, raw parser error, arbitrary destination input, or an unsafe path. Rule IDs and destination identifiers are validated before display. Existing tree path reporting remains unchanged. No payload is sent to an external service by the checker.

Rule edits are reviewed through the repository's normal version-control review and history, with a separate private change record for the external deny list. A future audit command compares explicit, bounded rule-file revisions and reports only added, removed, or changed safe IDs, categories, expiry status, and a digest of the whole file; it never outputs values or diffs. A digest is a change marker, not proof of approval or protection for low-entropy secrets. The audit must distinguish unavailable history from no changes, flag expired exemptions and broadening scope, and require a human to review justification and expiry. It does not create an immutable audit trail or claim authorship verification. Audit records and retention policy are operator-controlled; audit failures cannot make an enabled blocking check pass.

## Synthetic verification

Fixtures contain only invented values, including a synthetic label and made-up credential-shaped strings, never real credentials, names, or private deny terms. Cover positive and negative cases for each built-in and configured rule; case, width, combining marks, zero-width characters and whitespace; unrelated text; exact and partial allowlist matches; overlapping rules; wrong destination; expiry boundary and clock failure; each strictness level; malformed, oversized, duplicate-key and unknown-version files; unsafe paths, links and changing files; and sanitized stdout, stderr, logs and audit output. Test the integration with a fake sender: a blocking or incomplete result sends zero bytes, a permitted result sends precisely the checked bytes, and payload mutation between check and send is refused. Test the existing tree scan and external deny list for unchanged behavior. For every new guard, remove it in an isolated copy and show the corresponding test fails.

## Staged follow-up issues

Each item needs its own issue and board card under the appropriate epic, after human review of this design. Sizes are estimates, not commitments.

1. **S:** Specify final bounded schema, destination contract, and synthetic acceptance fixtures; review privacy and false-positive policy.
2. **M:** Add confined rule loading and validation with accepted and refused cases; preserve the existing deny-file contract.
3. **M:** Extend the existing text matcher with literal rules, scoped expiring allowlists, and strictness decisions; prove each guard bites.
4. **M:** Add a bounded, content-free rule audit and tests for edits, unavailable history and expired entries.
5. **M:** Integrate one explicit outbound boundary with exact-byte checking and a fake sender; document limitations and configuration.
6. **S:** Run synthetic trials, review outcomes and publish operator guidance; only then consider further integrations as separate issues.

Parity: the configurable outbound check and content-free audit belong in the companion tool as well. Its implementation and private tracking remain separate; no companion issue number is available in this offline brief, so a parity issue must be filed or linked there before implementation.
