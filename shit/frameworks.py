# SPDX-License-Identifier: Apache-2.0
"""Portable, configurable multi-framework review classification and receipt validation (SHIT #370, #432).

Enforces the CIA triad as an unwaivable floor and adds STRIDE, MITRE ATT&CK, MITRE ATLAS,
OWASP LLM, OWASP Agentic (ASI01-ASI10), OWASP Web/API, and OWASP CI/CD deterministically
from changed repository paths. Zero hardcoded personal hosts, accounts, or proprietary paths;
teams configure enabled frameworks and optional extra path rules.
"""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass

MAX_BYTES = 262_144
FRAMEWORKS = (
    "CIA",
    "STRIDE",
    "MITRE_ATTACK",
    "MITRE_ATLAS",
    "OWASP_LLM",
    "OWASP_AGENTIC",
    "OWASP_WEB_API",
    "OWASP_CICD",
)

OWASP_AGENTIC_RISKS: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue and Unbounded Agency",
}


class FrameworkError(ValueError):
    """Raised when paths, config, or review report cannot establish required framework coverage."""


@dataclass(frozen=True)
class FrameworkVerdict:
    errors: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.errors

    def __bool__(self) -> bool:
        return self.ok


def _canonical_names(names: Collection[str]) -> set[str]:
    if (
        not isinstance(names, Collection)
        or isinstance(names, str | bytes | bytearray | Mapping)
        or len(names) > len(FRAMEWORKS)
    ):
        raise FrameworkError("Expected a collection of distinct framework names")
    if any(not isinstance(name, str) or name not in FRAMEWORKS for name in names):
        raise FrameworkError("Unknown framework name")
    if len(set(names)) != len(names):
        raise FrameworkError("Duplicate framework name")
    return set(names)


def _names(names: Sequence[str]) -> set[str]:
    if not isinstance(names, Sequence):
        raise FrameworkError("Expected a sequence of framework names")
    result = _canonical_names(names)
    if "CIA" not in result:
        raise FrameworkError("CIA is mandatory")
    return result


def _size(value: str) -> int:
    if not isinstance(value, str) or len(value) > MAX_BYTES:
        raise FrameworkError("Expected bounded text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError as exc:
        raise FrameworkError("Invalid UTF-8 text") from exc
    if size > MAX_BYTES:
        raise FrameworkError("Input exceeds byte limit")
    return size


_BOUNDARY = re.compile(
    r"trust|boundar|auth|guard|hook|approval|yubikey|passkey|review[_-]?gate|precheck|ipc|mcp|"
    r"framework|governance|access[_-]?control|rbac|abac|acl|gate|oidc|jwt|token|crypto|sign|key|vault|"
    r"container|podman|docker|bwrap|seccomp|selinux|apparmor|firewall|nftables|iptables|sudo|pam|ssh|"
    r"gpg|pgp|fido|perm|privilege|audit|policy|policies|exemption|sandbox|api|route|middleware|"
    r"security|socket|session|credential|secret"
)
_EXEC = re.compile(
    r"exec|subprocess|shell|command|runner|spawn|popen|credential|secret|token|passkey|yubikey|password|"
    r"hook|persist|audit|detect|deploy|release|"
    r"(?:^|[^a-z])(?:host|env|environment|run|bash|sh|ps1)(?:[^a-z]|$)"
)
_AI = re.compile(
    r"codex|claude|gemini|antigravity|poolguard|pool[_-]?balance|brief|prompt|llm|ollama|mcp|memory|"
    r"agent|skill|model|harness|memstore|(?:^|[^a-z])(?:ai|mem|pace)(?:[^a-z]|$)"
)
_AGENTIC = re.compile(
    r"agent|subagent|hook|mcp|orchestrat|swarm|dispatch|skill|harness|memory|memstore|"
    r"pool[_-]?guard|pool[_-]?balance|failclosed|denial[_-]?breaker|approval[_-]?broker|"
    r"review[_-]?gate|run[_-]?workflow|framework|tool[_-]?(?:call|use|registry)|"
    r"brief|prompt|(?:^|[^a-z])(?:guard|mem|llm)(?:[^a-z]|$)"
)
_WEB = re.compile(
    r"html|jinja|jsx|tsx|vue|svelte|api|routes?(?:[^a-z]|$)|(?:^|[^a-z])views?|http|graphql|auth|session|"
    r"web|site|hugo|nginx|caddy|template|static|middleware|\.j2\b"
)
_IAC = re.compile(
    r"\.(?:tf|tfvars|hcl)$|(?:^|/)(?:infra|terraform|tofu|k8s|kubernetes|helm|ansible|pulumi)/|"
    r"docker-compose|compose\.ya?ml"
)
_CICD = re.compile(
    r"\.github/(?:actions|workflows)/|gitlab-ci|\.circleci/|azure-pipelines|jenkinsfile|bitbucket-pipelines|"
    r"\.buildkite/|\.travis\.yml|makefile|dockerfile|containerfile|justfile|release|deploy|"
    r"pyproject\.toml|package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|cargo\.lock|go\.sum|"
    r"(?:^|/)requirements[^/]*\.txt|dependabot\.ya?ml"
)


def required_frameworks(
    paths: Sequence[str],
    *,
    enabled: Sequence[str] | None = None,
    extra_rules: Mapping[str, Sequence[str]] | None = None,
) -> tuple[str, ...]:
    """Return ordered required frameworks for repository-relative paths under configurable policy."""
    allowed = _names(FRAMEWORKS if enabled is None else enabled)
    if not isinstance(paths, Sequence) or isinstance(paths, str | bytes) or not paths:
        raise FrameworkError("Provide at least one changed path")
    compiled_extra: list[tuple[str, re.Pattern[str]]] = []
    if extra_rules is not None:
        if not isinstance(extra_rules, Mapping):
            raise FrameworkError(
                "extra_rules must be a mapping of framework name to path patterns"
            )
        for fw, pats in extra_rules.items():
            if fw not in FRAMEWORKS:
                raise FrameworkError(f"Unknown framework in extra_rules: {fw}")
            if (
                isinstance(pats, str | bytes)
                or not isinstance(pats, Sequence)
                or len(pats) > 32
            ):
                raise FrameworkError(
                    "extra_rules patterns must be a bounded sequence of strings"
                )
            for pat in pats:
                if not isinstance(pat, str) or not pat or len(pat) > 200:
                    raise FrameworkError("Invalid pattern in extra_rules")
                compiled_extra.append((fw, re.compile(re.escape(pat.lower()))))

    found = {"CIA"}
    total = 0
    for path in paths:
        total += _size(path) + 1
        if (
            total > MAX_BYTES
            or not path
            or path.startswith(("/", "\\"))
            or "\x00" in path
            or "\n" in path
            or "\r" in path
            or ".." in path.replace("\\", "/").split("/")
        ):
            raise FrameworkError("Expected repository-relative paths without traversal")
        low = path.replace("\\", "/").lower()
        if _BOUNDARY.search(low):
            found.update(("STRIDE", "MITRE_ATTACK"))
        if _EXEC.search(low):
            found.add("MITRE_ATTACK")
        if _AI.search(low):
            found.update(("MITRE_ATLAS", "OWASP_LLM"))
        if _AGENTIC.search(low):
            found.add("OWASP_AGENTIC")
        if _WEB.search(low):
            found.update(("STRIDE", "OWASP_WEB_API"))
        if _IAC.search(low):
            found.update(("STRIDE", "MITRE_ATTACK", "OWASP_CICD"))
        if _CICD.search(low):
            found.update(("MITRE_ATTACK", "OWASP_CICD"))
        for fw, rx in compiled_extra:
            if rx.search(low):
                found.add(fw)
    return tuple(fw for fw in FRAMEWORKS if fw in found and fw in allowed)


_IDS = {
    "MITRE_ATTACK": r"T\d{4}(?:\.\d{3})?",
    "MITRE_ATLAS": r"AML\.T\d{4}(?:\.\d{3})?",
    "OWASP_LLM": r"LLM(?:0[1-9]|10)",
    "OWASP_AGENTIC": r"ASI(?:0[1-9]|10)",
    "OWASP_WEB_API": r"(?:A(?:0[1-9]|10):2021|API(?:[1-9]|10):2023)",
    "OWASP_CICD": r"CICD-SEC-(?:[1-9]|10)",
}
_CANDIDATE = re.compile(
    r"(?i)(?<!\w)(?:AML[.:-]|CICD-SEC|(?:LLM|ASI|API|A|T)(?=[.:-]?\d))[\w.:-]*"
)
_CIA = {"CIA", "Confidentiality", "Integrity", "Availability"}
_STRIDE = {
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
}
_SEVERITY = re.compile(r"\b(critical|high|medium|low)\b", re.IGNORECASE)
_REPORT_METADATA = re.compile(
    r"^(?:FRAMEWORKS_COVERED|COVERED|NOT COVERED|Stop rule)\s*:", re.IGNORECASE
)
_DECL = re.compile(r"FRAMEWORKS_COVERED:[ \t]*(.*)")
_NA = re.compile(r"([A-Z_]+)(?:\s*+:\s*+|\s++)N/A:\s*+(.*)")
_FINDING_NA = re.compile(
    r"(?:([A-Z_]+)(?:\s*+:\s*+|\s++))?N/A(?:\s*+:\s*+(.*)|\s*+\((.*)\))?"
)
_MARKER = re.compile(r"^(?:(?:#{1,6}|[-*+]|[0-9]+[.)])\s++)*+[*_`]*")
_ZERO_ITEM = (
    r"(?:(?:critical|high|medium|low)(?:\s+findings?)?\s*[:=-]?\s*(?:0|none|zero)"
    r"|(?:0|no|zero)\s+(?:critical|high|medium|low))(?:\s+findings?)?"
)
_ZERO_CLAUSE = re.compile(rf"\b{_ZERO_ITEM}\b(?!\.\d)", re.IGNORECASE)
_ZERO_COUNT = re.compile(
    rf"(?:Result\s*:\s*)?{_ZERO_ITEM}(?:\s*,\s*{_ZERO_ITEM})*\.?",
    re.IGNORECASE,
)
_FILLER = {
    "note",
    "notes",
    "info",
    "misc",
    "item",
    "items",
    "issue",
    "issues",
    "finding",
    "findings",
    "detail",
    "details",
    "comment",
    "comments",
    "description",
    "remark",
    "remarks",
    "summary",
    "entry",
    "row",
    "cell",
    "see",
    "ref",
    "refs",
    "link",
    "general",
    "other",
    "yes",
    "no",
    "ok",
    "pass",
    "fail",
    "true",
    "false",
    "critical",
    "high",
    "medium",
    "low",
}
_CONTEXT_WORD = re.compile(r"[^\W\d_]{3,}")
for _label in _CIA | _STRIDE | set(FRAMEWORKS):
    _FILLER.update(_CONTEXT_WORD.findall(_label.casefold()))
_HTML = re.compile(r"<(?:/?[A-Za-z]|[!?])|--!?>")
_WAIVER = re.compile(r"scope:\s++(.+?)(?<!\s)\s++because\s++(.+)", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"\b(?:no reason|no justification|not applicable|does not apply|not needed|not required|"
    r"unspecified|not provided|missing|omitted|without reason|without justification|"
    r"n a|n/a|na|xxx|none|nothing|skip|skipped|tbd|todo|placeholder|unknown|irrelevant|unused|unneeded|deferred)\b",
    re.IGNORECASE,
)


def _substantive(reason: str) -> bool:
    if not reason.isascii():
        return False
    match = _WAIVER.fullmatch(reason)
    normalized = " ".join(re.findall(r"[^\W_]+", reason.casefold()))
    if not match or _PLACEHOLDER.search(normalized):
        return False
    scope, explanation = match.groups()
    words = re.findall(r"[^\W\d_]{2,}", explanation.casefold())
    return (
        len(set(re.findall(r"[^\W\d_]{2,}", scope.casefold()))) >= 2
        and len(set(words)) >= 3
        and len("".join(words)) >= 10
    )


def _outside_inline_code(line: str) -> str:
    """Pair equal-length backtick runs without repeatedly scanning unmatched suffixes."""
    if "`" not in line:
        return line
    runs = list(re.finditer(r"`+", line))
    following: dict[int, int] = {}
    next_run: dict[int, int] = {}
    for i in reversed(range(len(runs))):
        width = len(runs[i][0])
        if width in next_run:
            following[i] = next_run[width]
        next_run[width] = i

    visible = []
    start = 0
    for i, run in enumerate(runs):
        if run.start() < start or i not in following:
            continue
        pos = run.start()
        while pos > start and line[pos - 1] == "\\":
            pos -= 1
        if (run.start() - pos) % 2:
            continue
        visible.append(line[start : run.start()])
        start = runs[following[i]].end()
    visible.append(line[start:])
    return " ".join(visible).strip()


def _check_unicode(text: str) -> None:
    if any(unicodedata.category(ch) in ("Cf", "Mn", "Me") for ch in text):
        raise FrameworkError(
            "Invisible or combining Unicode characters are not allowed in review receipts"
        )


def _checked_unescape(text: str) -> str:
    try:
        text = html.unescape(text)
    except ValueError as exc:
        raise FrameworkError("Invalid HTML character reference") from exc
    _check_unicode(text)
    return text


def _render_plain(text: str) -> str:
    """Render only for severity detection. Keep the original evidence for validation."""
    if "&" in text:
        text = unicodedata.normalize("NFKC", _checked_unescape(text))
    text = re.sub(r"\\(.)", r"\1", text)
    text = text.replace("*", "").replace("~", "")
    if "_" not in text:
        return text

    def strip_emphasis(match: re.Match[str]) -> str:
        word = match[0].strip("_")
        if word in FRAMEWORKS or word == "FRAMEWORKS_COVERED":
            return word
        return word.replace("_", "")

    return re.sub(r"\w+", strip_emphasis, text)


def _has_severity(text: str) -> bool:
    # Markers may separate words as well as split a single severity.
    return bool(
        _SEVERITY.search(text.replace("_", " "))
        or _SEVERITY.search(_render_plain(text))
    )


def _visible_lines(report: str) -> list[tuple[int, str]]:
    """Only recognize fence delimiters after zero to three leading spaces."""
    _size(report)
    _check_unicode(report)
    if "&" in report:
        _checked_unescape(report)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)", report):
        raise FrameworkError("Invalid report control character")
    lines = []
    fence = ""
    for number, raw in enumerate(report.split("\n"), 1):
        line = raw.strip(" \t\r")
        indented = raw.lstrip(" ").startswith("\t") or raw.startswith("    ")
        if fence:
            if not indented and line.startswith(fence) and not line.strip(fence[0]):
                fence = ""
            continue
        if not indented and (match := re.match(r"`{3,}+(?=[^`]*$)|~{3,}", line)):
            fence = match[0]
            continue
        visible = _outside_inline_code(line)
        if _HTML.search(visible):
            raise FrameworkError("raw HTML markup is not allowed in review receipts")
        if line.startswith(">"):
            continue
        if _DECL.fullmatch(visible) and not raw.startswith("FRAMEWORKS_COVERED:"):
            raise FrameworkError("Start FRAMEWORKS_COVERED: at column one")
        lines.append((number, visible))
    if fence:
        raise FrameworkError("Close the report code fence")
    return lines


def _check_waiver(key: str, reason: str, approved: set[str]) -> None:
    if key == "CIA":
        raise FrameworkError("CIA can never be N/A")
    if key not in approved:
        raise FrameworkError("N/A requires explicit caller approval")
    if not _substantive(reason):
        raise FrameworkError("Give each N/A framework a substantive reason")


def _coverage(
    lines: list[tuple[int, str]], required: set[str], approved: set[str]
) -> set[str]:
    covered: set[str] = set()
    waived: set[str] = set()
    declared = False
    for _, line in lines:
        if match := _DECL.fullmatch(line):
            if declared:
                raise FrameworkError("Provide exactly one FRAMEWORKS_COVERED line")
            declared = True
            entries = re.split(r"[,;]", match[1])
        elif re.match(r"[A-Z_]+[ \t:]+N/A\b", line):
            entries = [line]
        else:
            continue
        for entry in entries:
            if waiver := _NA.fullmatch(entry.strip()):
                key, reason = waiver.groups()
                _check_waiver(key, reason, approved)
                if key in waived:
                    raise FrameworkError("Duplicate waiver")
                waived.add(key)
            else:
                keys = entry.split()
                if not keys or any(key not in FRAMEWORKS for key in keys):
                    raise FrameworkError(
                        "Use canonical framework names or NAME N/A: scope: documentation edits because no executable files changed"
                    )
                for key in keys:
                    if key in covered:
                        raise FrameworkError(f"Duplicate coverage for {key}")
                    covered.add(key)
    if not declared:
        raise FrameworkError("Add a FRAMEWORKS_COVERED: line outside code blocks")
    for key in FRAMEWORKS:
        if key in covered and key in waived:
            raise FrameworkError(f"Choose coverage or N/A for {key}")
        if key in required and key not in covered | waived:
            raise FrameworkError(f"Add {key} to FRAMEWORKS_COVERED")
    return required - waived


def _cells(line: str) -> list[str]:
    return [
        cell.strip().strip("*`").strip()
        for cell in re.split(r"(?<!\\)\|", line.removeprefix("|").removesuffix("|"))
    ]


def _finding(
    cells: list[str], header: list[str], active: set[str], approved: set[str]
) -> None:
    def indices(name: str) -> Sequence[int]:
        return [header.index(name)] if name in header else range(len(cells))

    if header and len(header) != len(cells):
        raise FrameworkError("Match the finding table header width")
    if not any(cells[i] in _CIA for i in indices("CIA")):
        raise FrameworkError("Add CIA, Confidentiality, Integrity or Availability")
    if "STRIDE" in active and not any(cells[i] in _STRIDE for i in indices("STRIDE")):
        raise FrameworkError("Add a full STRIDE category")

    evidence = set()
    context: set[str] = set()
    has_id = False
    for i, cell in enumerate(cells):
        column = header[i] if header else ""
        if match := _FINDING_NA.fullmatch(cell):
            key = match[1] or column
            _check_waiver(key, match[2] or match[3] or "", approved)
            if key not in _IDS or (column in _IDS and column != key):
                raise FrameworkError(
                    "Identify the ID framework for N/A in its own cell"
                )
            evidence.add(key)
            continue
        description = _CANDIDATE.sub(" ", cell).strip()
        if not _PLACEHOLDER.search(description):
            context.update(_CONTEXT_WORD.findall(description.casefold()))
        for token in _CANDIDATE.finditer(cell):
            for key, pattern in _IDS.items():
                if re.fullmatch(pattern, token[0], re.ASCII):
                    if column in _IDS and column != key:
                        raise FrameworkError(f"Move the {key} ID to its own column")
                    has_id = True
                    evidence.add(key)
                    break
            else:
                raise FrameworkError(
                    "Replace malformed framework ID with a canonical ID"
                )
    context.difference_update(_FILLER)
    if has_id and (len(context) < 2 or sum(map(len, context)) < 10):
        raise FrameworkError("Include a technique name or finding description with IDs")
    for key in _IDS:
        if key in active and key not in evidence:
            raise FrameworkError(f"Add a canonical {key} ID or explain N/A")


def validate_framework_coverage(
    report_text: str,
    required: Sequence[str],
    *,
    approved_waivers: Collection[str] | None = None,
) -> FrameworkVerdict:
    """Return the first actionable error without echoing untrusted report contents."""
    try:
        names = _names(required)
        approved = _canonical_names(
            () if approved_waivers is None else approved_waivers
        )
        if "CIA" in approved:
            raise FrameworkError("CIA can never be N/A")
        lines = _visible_lines(report_text)
        active = _coverage(lines, names, approved)
        header: list[str] = []
        for number, line in lines:
            content = _MARKER.sub("", unicodedata.normalize("NFKC", line).strip())
            if _REPORT_METADATA.match(content):
                header = []
                remainder = _ZERO_CLAUSE.sub(" ", content.replace("_", " "))
                if not _has_severity(remainder):
                    continue
            cells = _cells(content)
            if "|" not in content:
                header = []
                plain = re.sub(r"^[\W_]+", "", content)
                if not _has_severity(plain) or _ZERO_COUNT.fullmatch(
                    plain.replace("_", " ")
                ):
                    continue
            elif not any(_has_severity(cell) for cell in cells):
                if any(cell.lower() in {"severity", "sev"} for cell in cells):
                    header = [cell.upper() for cell in cells]
                continue
            try:
                # Normalization can turn non-ASCII waiver text into plain ASCII.
                if "N/A" in content and not line.isascii():
                    cells = _cells(_MARKER.sub("", line.strip()))
                _finding(cells, header, active, approved)
            except FrameworkError as exc:
                raise FrameworkError(f"Line {number}: {exc}") from exc
    except FrameworkError as exc:
        return FrameworkVerdict((str(exc),))
    return FrameworkVerdict(())


def format_framework_prompt(
    paths: Sequence[str],
    *,
    enabled: Sequence[str] | None = None,
    extra_rules: Mapping[str, Sequence[str]] | None = None,
    extra_required: Sequence[str] | None = None,
) -> str:
    """Build the multi-framework review prompt block without interpolating repository paths."""
    base_required = set(
        required_frameworks(paths, enabled=enabled, extra_rules=extra_rules)
    )
    if extra_required is not None:
        base_required.update(_canonical_names(extra_required))
    required = tuple(fw for fw in FRAMEWORKS if fw in base_required)
    lines = [
        "FRAMEWORKS: " + ", ".join(required),
        "Return one FRAMEWORKS_COVERED: line starting at column one listing the covered names, separated by commas.",
        "Only for a caller-approved exclusion use NAME N/A: scope: <changed surface> because <reason>. Replace both placeholders. Avoid commas and semicolons.",
        "CIA is mandatory and can never be N/A. Every N/A needs two distinct scope words and three distinct explanation words (at least 10 letters total).",
        "Avoid placeholder reasons and raw HTML tags or comments. Put examples in code blocks.",
        "Use a Markdown findings table with Severity (Critical, High, Medium, Low) and CIA.",
        "Use CIA, Confidentiality, Integrity or Availability.",
    ]
    if "STRIDE" in required:
        lines.append(
            "Include a separate STRIDE column (full category name) unless excluded."
        )
    for key, pattern in _IDS.items():
        if key in required:
            lines.append(
                f"Unless excluded, give each finding an ID for {key} matching {pattern} with two distinct descriptive words of at least three letters each (10 letters total), or a structured '{key} N/A:' cell using the same scope and reason format."
            )
    return "\n".join(lines)
