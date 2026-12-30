"""Portable 3-axis decoupled DLP policy, path confinement, and doctor drift checks (issue #425).

Enforcement in `shit dispatch-check` is opt-in: it activates when `[dlp]` is present in `config.toml`
or when any DLP CLI/API option (`--data-class`, `--repo`, `--target-path`) is supplied. Once active,
any omitted keys inside `[dlp]` fail closed to `default_data_class = "private"` and `local_providers`
only (`["local"]`).

Axis 1 (provider allowlist matrix):
    Maps each `data_class` (`public`, `internal`, `private`, `sensitive`) to operator-configured
    provider pool slugs. Fail-closed defaults keep `private` and `sensitive` restricted to
    configured `local_providers`. `sensitive` never permits non-local providers, `public_only_providers`
    are rejected on `internal`/`private`/`sensitive`, wildcard `"*"` is disallowed on `private` and
    `sensitive`, and unclassified/unbound repositories stay restricted to `local_providers` even when
    `providers.private` allows paid zero-training cloud pools.

Axis 2 (per-class rule strictness):
    Configures `block`, `warn`, or `off` per `data_class` for non-immutable workflow rules only.
    Immutable security rules (`IMMUTABLE_BLOCK_RULES`) can never be weakened below `block`.

Axis 3 (sub-repo path overrides and content DLP):
    Evaluates `sensitive_paths`, `private_paths`, and `public_paths` with segment-aware linear-time
    globs and descriptor-relative `O_NOFOLLOW` confinement. Traversal (`..`), absolute/home paths,
    backslashes, NFKC lookalikes, symlinks, special files (FIFO/socket/device), multi-link hardlinks
    and directory targets under tightening policies, and omitted `target_paths`/`repo_root` under
    tightening policies all fail closed. Deterministic Tier-0 content DLP (`privacy.scan_text`,
    folded custom terms, and one-way prompt downgrade headers) runs 100% offline with zero GPU
    assumption; optional model-backed classifiers use explicit 6-state availability and
    `on_unavailable` policies without weakening cloud provider restrictions.
"""

from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import re
import stat
import tomllib
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import privacy
from ._text import check_text, decode
from .errors import (
    CONFINEMENT,
    INPUT_LIMIT,
    PRECONDITION,
    ShitError,
    rejected,
)

DATA_CLASSES: tuple[str, ...] = ("public", "internal", "private", "sensitive")
DEFAULT_DATA_CLASS_CHOICES: tuple[str, ...] = ("private", "sensitive")
CLASS_RANK: Mapping[str, int] = {
    "public": 0,
    "internal": 1,
    "private": 2,
    "sensitive": 3,
}

DEFAULT_LOCAL_PROVIDERS: tuple[str, ...] = ("local",)
DEFAULT_PUBLIC_ONLY_PROVIDERS: tuple[str, ...] = ()
PROVIDER_WILDCARD = "*"

STRICTNESS_LEVELS: tuple[str, ...] = ("block", "warn", "off")
# Security rules that must never be weakened to warn or off via Axis 2 configuration.
IMMUTABLE_BLOCK_RULES: frozenset[str] = frozenset(
    {
        "local-only",
        "provider-disallowed",
        "unclassified",
        "path-unconfined",
        "secret-shape",
        "private-term",
        "privacy-scan",
        "no-model",
        "unknown-model",
        "denied-model",
        "cyber-model",
        "approval-required",
        "approval-unavailable",
        "classifier-unavailable",
    }
)
# Non-immutable workflow rules eligible for per-class strictness overrides (block | warn | off).
CONFIGURABLE_RULES: frozenset[str] = frozenset(
    {
        "missing-issue-ref",
        "unverified-issue-ref",
        "missing-kind",
        "strict-brief-format",
        "missing-capability",
        "local-step",
        "research-route",
        "pace-route",
    }
)

CLASSIFIER_STATES: tuple[str, ...] = (
    "disabled",
    "unconfigured",
    "ready",
    "busy",
    "unavailable",
    "unknown",
)
ON_UNAVAILABLE_POLICIES: tuple[str, ...] = (
    "degrade_to_deterministic",
    "fail_closed",
    "prompt_owner",
)

MAX_PATH_PATTERNS = 64
MAX_GLOB_LENGTH = 256
MAX_GLOB_STARS = 4
MAX_GLOB_WILDCARDS = 16
MAX_PATH_SEGMENTS = 32
MAX_TARGET_PATHS = 256
MAX_PROVIDERS = 64
MAX_CLASSIFIER_ENDPOINTS = 16
MAX_REPOS = 256
MAX_EXPECTED_CLASSES = 500
MAX_CUSTOM_TERMS = 128
MIN_TERM_LENGTH = 3
MAX_TERM_LENGTH = 128
MAX_STANDALONE_CONFIG_BYTES = 65536
MAX_JSON_DEPTH = 16
MAX_TARGET_DIGEST_BYTES = privacy.MAX_FILE_BYTES

SENSITIVE_PATH_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".ssh",
        ".env",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".config",
        ".claude",
        ".codex",
        ".gemini",
        "secrets",
        "credentials",
    }
)

_PROVIDER_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_ENDPOINT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_REPO_SLUG = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/(?!-{1}|\.{1,2}$)[A-Za-z0-9._-]{1,100}"
)
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_PROMPT_DOWNGRADE_RE = re.compile(
    r"(?im)^[ \t]*(?:data[-_ ]class|sensitivity|classification)[ \t]*:[ \t]*(private|sensitive)\b"
)
_WILDCARD_CHARS = frozenset("*?[]")
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC

_DLP_KEYS = frozenset(
    {
        "default_data_class",
        "data_class",
        "local_providers",
        "public_only_providers",
        "providers",
        "rule_strictness",
        "private_paths",
        "sensitive_paths",
        "public_paths",
        "repos",
        "tracked_repos",
        "custom_terms",
        "classifier",
    }
)
_REPO_ENTRY_KEYS = frozenset(
    {"data_class", "private_paths", "sensitive_paths", "public_paths"}
)
_CLASSIFIER_KEYS = frozenset({"enabled", "endpoints", "on_unavailable"})


@dataclass(frozen=True)
class ClassifierConfig:
    """Optional model-backed DLP classifier capability chain (Tier-0 works 100% offline)."""

    enabled: bool = False
    endpoints: tuple[str, ...] = ()
    on_unavailable: str = "degrade_to_deterministic"


@dataclass(frozen=True)
class ClassifierStatus:
    """6-state availability and resulting policy action for an optional DLP classifier."""

    state: str
    action: str  # "deterministic", "ready", "deny", "prompt_owner"
    audit_note: str = ""


@dataclass(frozen=True)
class PathPolicy:
    """Confined sub-repo path overrides (Axis 3)."""

    private_paths: tuple[str, ...] = ()
    sensitive_paths: tuple[str, ...] = ()
    public_paths: tuple[str, ...] = ()

    @property
    def configured(self) -> bool:
        return bool(self.private_paths or self.sensitive_paths or self.public_paths)


@dataclass(frozen=True)
class PathClassification:
    """Result of classifying one or more repo-relative paths against a PathPolicy."""

    data_class: str
    matched_rule: str
    confined: bool
    reason: str = ""
    path_digests: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class RepoPolicy:
    """Per-repository classification and sub-repo path overrides."""

    repo: str
    data_class: str = "private"
    data_class_explicit: bool = False
    paths: PathPolicy = field(default_factory=PathPolicy)


def _default_providers_matrix(
    local_providers: tuple[str, ...] = DEFAULT_LOCAL_PROVIDERS,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    return (
        ("public", (PROVIDER_WILDCARD,)),
        ("internal", (PROVIDER_WILDCARD,)),
        ("private", local_providers),
        ("sensitive", local_providers),
    )


@dataclass(frozen=True)
class DlpPolicy:
    """3-axis portable DLP configuration parsed from `[dlp]` in config.toml or standalone file."""

    default_data_class: str = "private"
    data_class: str | None = None
    local_providers: tuple[str, ...] = DEFAULT_LOCAL_PROVIDERS
    public_only_providers: tuple[str, ...] = DEFAULT_PUBLIC_ONLY_PROVIDERS
    providers: tuple[tuple[str, tuple[str, ...]], ...] = field(
        default_factory=_default_providers_matrix
    )
    rule_strictness: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = ()
    paths: PathPolicy = field(default_factory=PathPolicy)
    repos: tuple[RepoPolicy, ...] = ()
    tracked_repos: tuple[str, ...] = ()
    custom_terms: tuple[str, ...] = ()
    classifier: ClassifierConfig = field(default_factory=ClassifierConfig)

    @property
    def data_class_explicit(self) -> bool:
        return self.data_class is not None

    def is_local_provider(self, provider: object) -> bool:
        return type(provider) is str and provider in self.local_providers

    def allowed_providers(self, data_class: str) -> tuple[str, ...]:
        """Return allowed provider slugs for `data_class`; unknown classes fail closed to local."""
        if data_class not in CLASS_RANK:
            return self.local_providers
        for cls_name, pool in self.providers:
            if cls_name == data_class:
                return pool
        return self.local_providers

    def provider_allowed(
        self,
        data_class: str,
        provider: object,
        *,
        unclassified: bool = False,
    ) -> bool:
        """True iff `provider` is permitted for `data_class`. Fails closed on unknown/unclassified."""
        if type(provider) is not str or not _PROVIDER_SLUG.fullmatch(provider):
            return False
        if data_class not in CLASS_RANK:
            return (
                provider in self.local_providers
                and provider in self.allowed_providers("sensitive")
            )
        if unclassified:
            if provider not in self.local_providers:
                return False
            allowed = self.allowed_providers(data_class)
            if allowed != (PROVIDER_WILDCARD,):
                return provider in allowed
            return True
        if data_class == "sensitive":
            return (
                provider in self.local_providers
                and provider in self.allowed_providers("sensitive")
            )
        if data_class != "public" and provider in self.public_only_providers:
            return False
        allowed = self.allowed_providers(data_class)
        if allowed == (PROVIDER_WILDCARD,):
            return data_class in ("public", "internal")
        return provider in allowed

    def strictness_for(self, data_class: str, rule: str) -> str | None:
        """Return configured strictness (`block`, `warn`, `off`) or None if unconfigured.

        Immutable security rules always return `"block"` and can never be weakened.
        """
        if rule in IMMUTABLE_BLOCK_RULES:
            return "block"
        if data_class not in CLASS_RANK or rule not in CONFIGURABLE_RULES:
            return None
        for cls_name, overrides in self.rule_strictness:
            if cls_name == data_class:
                for rule_id, level in overrides:
                    if rule_id == rule:
                        return level
        return None

    def repo_policy(self, repo: object) -> RepoPolicy | None:
        """Case-insensitive lookup in `[dlp.repos]`, or None when unlisted."""
        if type(repo) is not str or not repo:
            return None
        wanted = repo.lower()
        for entry in self.repos:
            if entry.repo.lower() == wanted:
                return entry
        return None


@dataclass(frozen=True)
class DlpDecision:
    """Result of evaluating all 3 DLP axes (repo_class, path_class, content_dlp)."""

    allowed: bool
    repo_class: str
    path_class: str
    effective_class: str
    unclassified: bool
    path_result: PathClassification | None
    content_categories: tuple[str, ...]
    classifier_status: ClassifierStatus
    rules: tuple[str, ...]
    reasons: tuple[str, ...]
    findings: tuple[tuple[str, str], ...] = ()

    def telemetry_event(self) -> dict[str, Any]:
        """Return a counts-only telemetry payload. Never logs secrets, paths, or prompt text."""
        rule_counts: dict[str, int] = {}
        for rule in self.rules:
            rule_counts[rule] = rule_counts.get(rule, 0) + 1
        cat_counts: dict[str, int] = {}
        for cat in self.content_categories:
            cat_counts[cat] = cat_counts.get(cat, 0) + 1
        return {
            "allowed": self.allowed,
            "repo_class": self.repo_class,
            "path_class": self.path_class,
            "effective_class": self.effective_class,
            "unclassified": self.unclassified,
            "finding_count": len(self.rules),
            "rule_counts": rule_counts,
            "content_category_counts": cat_counts,
            "classifier_state": self.classifier_status.state,
        }


@dataclass(frozen=True)
class DriftFinding:
    """One read-only `data_class` drift finding for `shit doctor`."""

    repo: str
    kind: str  # "unlisted-tracking-repo", "missing-data-class", "missing-repo", "classification-mismatch"
    actual: str | None
    expected: str | None
    explicit: bool
    message: str


def stricter_class(left: object, right: object) -> str:
    """Return the stricter of two data classes; unknown values fail closed to `sensitive`."""
    if type(left) is not str or type(right) is not str:
        return "sensitive"
    if left not in CLASS_RANK or right not in CLASS_RANK:
        return "sensitive"
    return left if CLASS_RANK[left] >= CLASS_RANK[right] else right


def prompt_downgrade_class(text: object) -> str | None:
    """Parse one-way sensitivity downgrade headers from prompt text.

    Only `private` and `sensitive` are recognized; a prompt header can never upgrade trust
    to `public` or `internal`. When multiple downgrade headers appear, the strictest wins.
    """
    if type(text) is not str or not text:
        return None
    strictest: str | None = None
    for match in _PROMPT_DOWNGRADE_RE.finditer(text):
        found = match.group(1).lower()
        strictest = found if strictest is None else stricter_class(strictest, found)
    return strictest


def _has_forbidden_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if (
            code < 32
            or code == 127
            or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        ):
            return True
    return False


def _is_sensitive_segment(segment: str) -> bool:
    low = unicodedata.normalize("NFKC", segment).casefold()
    return low in SENSITIVE_PATH_NAMES or low.startswith(
        (".env.", "credentials.", "secrets.")
    )


def _check_bracket_syntax(segment: str) -> bool:
    """Validate `[...]` glob character classes inside one segment. False on unbalanced or empty."""
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "]":
            return False
        if ch == "[":
            j = i + 1
            if j < n and segment[j] in ("!", "^"):
                j += 1
            if j >= n or segment[j] == "]":
                return False
            close = segment.find("]", j)
            if close == -1:
                return False
            i = close + 1
            continue
        i += 1
    return True


def validate_path_glob(value: object, *, public_asset: bool = False) -> str:
    """Validate one repo-relative confined glob pattern. Never echoes the rejected value."""
    if type(value) is not str or not value or value != value.strip():
        raise rejected("dlp: path glob must be a non-empty trimmed string")
    if len(value) > MAX_GLOB_LENGTH:
        raise rejected("dlp: path glob exceeds maximum length")
    if _has_forbidden_chars(value):
        raise rejected("dlp: path glob contains forbidden characters")
    if "\\" in value:
        raise rejected("dlp: path glob must use POSIX forward slashes")
    if value.startswith(("/", "~")) or _WINDOWS_DRIVE.match(value):
        raise rejected("dlp: path glob must be repo-relative")
    nfkc = unicodedata.normalize("NFKC", value)
    if nfkc != value:
        raise rejected("dlp: path glob must be NFKC-normalized")
    if "\\" in nfkc or nfkc.startswith(("/", "~")) or _WINDOWS_DRIVE.match(nfkc):
        raise rejected("dlp: path glob contains disallowed path prefix")
    if any(seg in ("", ".", "..") for seg in nfkc.split("/")):
        raise rejected("dlp: path glob must not contain traversal segments")

    segments = value.split("/")
    if len(segments) > MAX_PATH_SEGMENTS:
        raise rejected("dlp: path glob exceeds maximum segment count")

    double_stars = 0
    wildcards = 0
    for idx, seg in enumerate(segments):
        if seg in ("", ".", "..") or "~" in seg:
            raise rejected("dlp: path glob contains invalid segment")
        if "**" in seg:
            if seg != "**":
                raise rejected("dlp: '**' is only allowed as a whole path segment")
            double_stars += 1
            if double_stars > MAX_GLOB_STARS:
                raise rejected("dlp: path glob exceeds maximum '**' segments")
            continue
        if not _check_bracket_syntax(seg):
            raise rejected("dlp: path glob contains invalid bracket expression")
        wildcards += sum(1 for ch in seg if ch in "*?[")
        if wildcards > MAX_GLOB_WILDCARDS:
            raise rejected("dlp: path glob exceeds maximum wildcard count")
        if public_asset:
            if idx == 0 and any(ch in _WILDCARD_CHARS for ch in seg):
                raise rejected("dlp: public_paths must start with a literal segment")
            if _is_sensitive_segment(seg):
                raise rejected("dlp: public_paths cannot target sensitive segments")
    if public_asset and segments[0] == "**":
        raise rejected("dlp: public_paths must start with a literal segment")
    return value


def _validate_path_list(
    value: object, *, public_asset: bool = False
) -> tuple[str, ...]:
    if value is None:
        return ()
    if type(value) is not list or len(value) > MAX_PATH_PATTERNS:
        raise rejected("dlp: path list is invalid or exceeds maximum entries")
    seen: set[str] = set()
    parsed: list[str] = []
    for item in value:
        pattern = validate_path_glob(item, public_asset=public_asset)
        if pattern in seen:
            raise rejected("dlp: duplicate path pattern")
        seen.add(pattern)
        parsed.append(pattern)
    return tuple(parsed)


def _validate_provider_slug_list(
    value: object, *, allow_empty: bool, label: str
) -> tuple[str, ...]:
    if type(value) is not list or len(value) > MAX_PROVIDERS:
        raise rejected(f"dlp: {label} must be a list of provider slugs")
    if not allow_empty and not value:
        raise rejected(f"dlp: {label} must not be empty")
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if type(item) is not str or not _PROVIDER_SLUG.fullmatch(item):
            raise rejected(f"dlp: invalid provider slug in {label}")
        if item in seen:
            raise rejected(f"dlp: duplicate provider slug in {label}")
        seen.add(item)
        out.append(item)
    return tuple(out)


def _validate_providers_matrix(
    value: object,
    local_providers: tuple[str, ...],
    public_only_providers: tuple[str, ...],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    defaults = dict(_default_providers_matrix(local_providers))
    if value is None:
        return _default_providers_matrix(local_providers)
    if type(value) is not dict:
        raise rejected("dlp: providers must be a table")
    if any(type(k) is not str or k not in CLASS_RANK for k in value):
        raise rejected("dlp: unknown data_class in providers")
    local_set = set(local_providers)
    public_only_set = set(public_only_providers)
    result = dict(defaults)
    for cls_name in DATA_CLASSES:
        if cls_name not in value:
            continue
        raw_list = value[cls_name]
        if type(raw_list) is not list or not raw_list or len(raw_list) > MAX_PROVIDERS:
            raise rejected("dlp: provider allowlist must be a non-empty list")
        if PROVIDER_WILDCARD in raw_list:
            if len(raw_list) != 1 or cls_name not in ("public", "internal"):
                raise rejected(
                    "dlp: wildcard provider is only allowed alone on public or internal"
                )
            result[cls_name] = (PROVIDER_WILDCARD,)
            continue
        seen: set[str] = set()
        providers: list[str] = []
        for item in raw_list:
            if type(item) is not str or not _PROVIDER_SLUG.fullmatch(item):
                raise rejected("dlp: invalid provider slug in providers")
            if item in seen:
                raise rejected("dlp: duplicate provider in providers")
            if cls_name == "sensitive" and item not in local_set:
                raise rejected("dlp: sensitive data_class allows only local providers")
            if cls_name != "public" and item in public_only_set:
                raise rejected(
                    "dlp: public-only provider is not allowed for non-public data_class"
                )
            seen.add(item)
            providers.append(item)
        result[cls_name] = tuple(providers)
    return tuple((cls_name, result[cls_name]) for cls_name in DATA_CLASSES)


def _validate_rule_strictness(
    value: object,
) -> tuple[tuple[str, tuple[tuple[str, str], ...]], ...]:
    if value is None:
        return ()
    if type(value) is not dict:
        raise rejected("dlp: rule_strictness must be a table")
    if any(type(k) is not str or k not in CLASS_RANK for k in value):
        raise rejected("dlp: unknown data_class in rule_strictness")
    allowed_rules = CONFIGURABLE_RULES | IMMUTABLE_BLOCK_RULES
    out: list[tuple[str, tuple[tuple[str, str], ...]]] = []
    for cls_name in DATA_CLASSES:
        if cls_name not in value:
            continue
        raw_rules = value[cls_name]
        if type(raw_rules) is not dict:
            raise rejected("dlp: rule_strictness class entry must be a table")
        if any(type(k) is not str or k not in allowed_rules for k in raw_rules):
            raise rejected("dlp: unknown rule in rule_strictness")
        parsed_rules: list[tuple[str, str]] = []
        for rule_id in sorted(raw_rules):
            level = raw_rules[rule_id]
            if type(level) is not str or level not in STRICTNESS_LEVELS:
                raise rejected("dlp: rule_strictness level must be block, warn, or off")
            if rule_id in IMMUTABLE_BLOCK_RULES and level != "block":
                raise rejected("dlp: immutable security rule cannot be weakened")
            if rule_id in CONFIGURABLE_RULES:
                parsed_rules.append((rule_id, level))
        if parsed_rules:
            out.append((cls_name, tuple(parsed_rules)))
    return tuple(out)


def _validate_repos(value: object, default_data_class: str) -> tuple[RepoPolicy, ...]:
    if value is None:
        return ()
    if type(value) is not dict or len(value) > MAX_REPOS:
        raise rejected("dlp: repos must be a table")
    seen_lower: set[str] = set()
    out: list[RepoPolicy] = []
    for repo_name, raw_entry in value.items():
        if type(repo_name) is not str or not _REPO_SLUG.fullmatch(repo_name):
            raise rejected("dlp: invalid repository slug in repos")
        low = repo_name.lower()
        if low in seen_lower:
            raise rejected("dlp: duplicate repository in repos")
        seen_lower.add(low)
        if type(raw_entry) is not dict or any(
            type(k) is not str or k not in _REPO_ENTRY_KEYS for k in raw_entry
        ):
            raise rejected("dlp: invalid repository policy entry")
        explicit = "data_class" in raw_entry
        cls_val = raw_entry.get("data_class", default_data_class)
        if type(cls_val) is not str or cls_val not in CLASS_RANK:
            raise rejected("dlp: invalid repository data_class")
        private_paths = _validate_path_list(raw_entry.get("private_paths"))
        sensitive_paths = _validate_path_list(raw_entry.get("sensitive_paths"))
        public_paths = _validate_path_list(
            raw_entry.get("public_paths"), public_asset=True
        )
        if cls_val == "sensitive" and public_paths:
            raise rejected("dlp: a sensitive repository cannot declare public_paths")
        out.append(
            RepoPolicy(
                repo=repo_name,
                data_class=cls_val,
                data_class_explicit=explicit,
                paths=PathPolicy(private_paths, sensitive_paths, public_paths),
            )
        )
    return tuple(out)


def _validate_tracked_repos(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if type(value) is not list or len(value) > MAX_REPOS:
        raise rejected("dlp: tracked_repos must be a list of repository slugs")
    seen_lower: set[str] = set()
    out: list[str] = []
    for item in value:
        if type(item) is not str or not _REPO_SLUG.fullmatch(item):
            raise rejected("dlp: invalid repository slug in tracked_repos")
        low = item.lower()
        if low in seen_lower:
            raise rejected("dlp: duplicate repository in tracked_repos")
        seen_lower.add(low)
        out.append(item)
    return tuple(out)


def _validate_custom_terms(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if type(value) is not list or len(value) > MAX_CUSTOM_TERMS:
        raise rejected("dlp: custom_terms must be a list of bounded strings")
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if type(item) is not str or len(item) > MAX_TERM_LENGTH:
            raise rejected("dlp: invalid custom term")
        check_text(item)
        folded = privacy._fold(item)
        if len(folded) < MIN_TERM_LENGTH:
            raise rejected("dlp: custom term is too short")
        if folded in seen:
            raise rejected("dlp: duplicate custom term")
        seen.add(folded)
        out.append(folded)
    return tuple(out)


def _validate_classifier(
    value: object, known_local_nodes: frozenset[str] | None = None
) -> ClassifierConfig:
    default = ClassifierConfig()
    if value is None:
        return default
    if type(value) is not dict or any(
        type(k) is not str or k not in _CLASSIFIER_KEYS for k in value
    ):
        raise rejected("dlp: invalid classifier table")
    enabled = value.get("enabled", default.enabled)
    if type(enabled) is not bool:
        raise rejected("dlp: classifier.enabled must be true or false")
    raw_endpoints = value.get("endpoints", [])
    if type(raw_endpoints) is not list or len(raw_endpoints) > MAX_CLASSIFIER_ENDPOINTS:
        raise rejected("dlp: classifier.endpoints must be a bounded list")
    seen: set[str] = set()
    endpoints: list[str] = []
    for item in raw_endpoints:
        if type(item) is not str or not _ENDPOINT_ID.fullmatch(item):
            raise rejected("dlp: invalid classifier endpoint id")
        if item in seen:
            raise rejected("dlp: duplicate classifier endpoint id")
        if known_local_nodes is not None and item not in known_local_nodes:
            raise rejected("dlp: unknown classifier endpoint id")
        seen.add(item)
        endpoints.append(item)
    on_unavailable = value.get("on_unavailable", default.on_unavailable)
    if type(on_unavailable) is not str or on_unavailable not in ON_UNAVAILABLE_POLICIES:
        raise rejected("dlp: invalid classifier.on_unavailable policy")
    return ClassifierConfig(enabled, tuple(endpoints), on_unavailable)


def validate_policy(
    raw: object,
    *,
    known_local_nodes: frozenset[str] | None = None,
) -> DlpPolicy:
    """Validate a `[dlp]` mapping into an immutable `DlpPolicy`. Raises ContractError(3)."""
    if raw is None:
        return DlpPolicy()
    if type(raw) is not dict or any(
        type(k) is not str or k not in _DLP_KEYS for k in raw
    ):
        raise rejected("dlp: invalid table or unknown key")

    default_data_class = raw.get("default_data_class", "private")
    if (
        type(default_data_class) is not str
        or default_data_class not in DEFAULT_DATA_CLASS_CHOICES
    ):
        raise rejected("dlp: default_data_class must be private or sensitive")

    data_class: str | None = None
    if "data_class" in raw:
        cls_val = raw["data_class"]
        if type(cls_val) is not str or cls_val not in CLASS_RANK:
            raise rejected("dlp: invalid data_class")
        data_class = cls_val

    local_providers = (
        _validate_provider_slug_list(
            raw["local_providers"], allow_empty=False, label="local_providers"
        )
        if "local_providers" in raw
        else DEFAULT_LOCAL_PROVIDERS
    )
    public_only_providers = (
        _validate_provider_slug_list(
            raw["public_only_providers"],
            allow_empty=True,
            label="public_only_providers",
        )
        if "public_only_providers" in raw
        else DEFAULT_PUBLIC_ONLY_PROVIDERS
    )
    if set(local_providers) & set(public_only_providers):
        raise rejected(
            "dlp: local_providers and public_only_providers must be disjoint"
        )

    providers = _validate_providers_matrix(
        raw.get("providers"), local_providers, public_only_providers
    )
    rule_strictness = _validate_rule_strictness(raw.get("rule_strictness"))

    private_paths = _validate_path_list(raw.get("private_paths"))
    sensitive_paths = _validate_path_list(raw.get("sensitive_paths"))
    public_paths = _validate_path_list(raw.get("public_paths"), public_asset=True)
    effective_project_class = (
        data_class if data_class is not None else default_data_class
    )
    if effective_project_class == "sensitive" and public_paths:
        raise rejected("dlp: a sensitive repository cannot declare public_paths")
    paths = PathPolicy(private_paths, sensitive_paths, public_paths)

    repos = _validate_repos(raw.get("repos"), default_data_class)
    tracked_repos = _validate_tracked_repos(raw.get("tracked_repos"))
    custom_terms = _validate_custom_terms(raw.get("custom_terms"))
    classifier = _validate_classifier(
        raw.get("classifier"), known_local_nodes=known_local_nodes
    )

    return DlpPolicy(
        default_data_class=default_data_class,
        data_class=data_class,
        local_providers=local_providers,
        public_only_providers=public_only_providers,
        providers=providers,
        rule_strictness=rule_strictness,
        paths=paths,
        repos=repos,
        tracked_repos=tracked_repos,
        custom_terms=custom_terms,
        classifier=classifier,
    )


def policy_to_dict(policy: DlpPolicy) -> dict[str, Any]:
    """Serialize a validated `DlpPolicy` into plain Python dicts/lists for `config.parse()`."""
    out: dict[str, Any] = {
        "default_data_class": policy.default_data_class,
        "local_providers": list(policy.local_providers),
        "public_only_providers": list(policy.public_only_providers),
        "providers": {cls: list(pool) for cls, pool in policy.providers},
        "rule_strictness": {cls: dict(rules) for cls, rules in policy.rule_strictness},
        "private_paths": list(policy.paths.private_paths),
        "sensitive_paths": list(policy.paths.sensitive_paths),
        "public_paths": list(policy.paths.public_paths),
        "repos": {
            entry.repo: {
                **(
                    {"data_class": entry.data_class}
                    if entry.data_class_explicit
                    else {}
                ),
                "private_paths": list(entry.paths.private_paths),
                "sensitive_paths": list(entry.paths.sensitive_paths),
                "public_paths": list(entry.paths.public_paths),
            }
            for entry in policy.repos
        },
        "tracked_repos": list(policy.tracked_repos),
        "custom_terms": list(policy.custom_terms),
        "classifier": {
            "enabled": policy.classifier.enabled,
            "endpoints": list(policy.classifier.endpoints),
            "on_unavailable": policy.classifier.on_unavailable,
        },
    }
    if policy.data_class is not None:
        out["data_class"] = policy.data_class
    return out


def policy_from_dict(raw: object) -> DlpPolicy:
    """Re-validate a plain dict (for example from `settings['dlp']`) into a `DlpPolicy`."""
    if isinstance(raw, DlpPolicy):
        return raw
    return validate_policy(raw)


def _check_json_depth(root: object, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[object, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ShitError(INPUT_LIMIT, "dlp: policy nesting depth exceeded")
        if isinstance(node, dict):
            for val in node.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(node, list):
            for val in node:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))


def _load_json_strict(text: str) -> Any:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dupes)
    except (ValueError, RecursionError):
        raise rejected("dlp: policy file is not valid JSON") from None
    _check_json_depth(parsed)
    return parsed


def _open_regular_bounded(
    path: str | Path,
    max_bytes: int,
    *,
    base: str | Path | None = None,
) -> bytes:
    """Open and read a regular single-link file with O_NOFOLLOW + O_NONBLOCK and size cap."""
    raw_path = os.fspath(path)
    if type(raw_path) is not str or not raw_path or "\x00" in raw_path:
        raise ShitError(CONFINEMENT, "dlp: policy path is invalid")
    if raw_path.endswith(os.sep):
        raise ShitError(CONFINEMENT, "dlp: policy path must be a regular file")
    raw_parts = raw_path.split(os.sep)
    if ".." in raw_parts:
        raise ShitError(CONFINEMENT, "dlp: policy path must not contain '..'")
    parts = [p for p in raw_parts if p not in ("", ".")]
    if not parts:
        raise ShitError(CONFINEMENT, "dlp: policy path is invalid")

    is_abs = os.path.isabs(raw_path)
    dfd: int | None = None
    fd: int | None = None
    try:
        if is_abs:
            if base is not None:
                raw_base = os.fspath(base)
                if type(raw_base) is not str or not raw_base or "\x00" in raw_base:
                    raise ShitError(CONFINEMENT, "dlp: trusted base path is invalid")
                if ".." in raw_base.split(os.sep):
                    raise ShitError(
                        CONFINEMENT, "dlp: trusted base path must not contain '..'"
                    )
                abs_base = Path(raw_base).absolute()
                abs_path = Path(raw_path).absolute()
                try:
                    rel_parts = abs_path.relative_to(abs_base).parts
                except ValueError:
                    raise ShitError(
                        CONFINEMENT, "dlp: policy path escapes trusted base"
                    ) from None
                dfd = open_dir_nofollow(abs_base)
                if dfd is None:
                    raise ShitError(
                        CONFINEMENT, "dlp: trusted base failed O_NOFOLLOW confinement"
                    )
                parts = list(rel_parts)
                if not parts:
                    os.close(dfd)
                    dfd = None
                    raise ShitError(CONFINEMENT, "dlp: policy path is invalid")
            else:
                dfd = os.open(os.sep, _DIR_OPEN_FLAGS)
        elif base is not None:
            dfd = open_dir_nofollow(base)
            if dfd is None:
                raise ShitError(
                    CONFINEMENT, "dlp: trusted base failed O_NOFOLLOW confinement"
                )
        else:
            dfd = os.open(".", _DIR_OPEN_FLAGS)

        for comp in parts[:-1]:
            nfd = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], _FILE_OPEN_FLAGS, dir_fd=dfd)
    except ShitError:
        raise
    except FileNotFoundError:
        raise ShitError(PRECONDITION, "dlp: policy file not found") from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
            raise ShitError(
                CONFINEMENT, "dlp: policy file failed confinement"
            ) from None
        raise ShitError(CONFINEMENT, "dlp: policy file could not be opened") from None
    finally:
        if dfd is not None:
            os.close(dfd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ShitError(
                CONFINEMENT, "dlp: policy file must be a regular single-link file"
            )
        if st.st_size > max_bytes:
            raise ShitError(INPUT_LIMIT, "dlp: policy file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, limit - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ShitError(INPUT_LIMIT, "dlp: policy file exceeds size limit")
        return data
    except ShitError:
        raise
    except OSError:
        raise ShitError(CONFINEMENT, "dlp: policy file could not be read") from None
    finally:
        os.close(fd)


def read_policy_file(
    path: str | Path,
    *,
    base: str | Path | None = None,
    max_bytes: int = MAX_STANDALONE_CONFIG_BYTES,
) -> tuple[DlpPolicy, str | None]:
    """Read and validate a standalone TOML or JSON DLP policy file safely with O_NOFOLLOW.

    Returns `(policy, tracker_repo)`. Rejects symlinks, FIFOs, hardlinks, oversize files,
    duplicate keys, deep JSON nesting, and unknown top-level tables.
    """
    data = _open_regular_bounded(path, max_bytes, base=base)
    if b"\x00" in data:
        raise rejected("dlp: policy file contains forbidden characters")
    text = decode(data)
    check_text(text)
    suffix = Path(os.fspath(path)).suffix.lower()
    if suffix == ".json":
        doc = _load_json_strict(text)
    elif suffix in (".toml", ""):
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            raise rejected("dlp: policy file is not valid TOML") from None
    else:
        raise rejected("dlp: unsupported policy file format (use .toml or .json)")

    if type(doc) is not dict:
        raise rejected("dlp: policy file must contain a top-level table")

    allowed_top = {"schema_version", "dlp", "tracker"}
    # If full config.toml tables are present, parse only validated tracker + dlp strictly.
    if "schema_version" in doc and (
        type(doc["schema_version"]) is not int or doc["schema_version"] != 1
    ):
        raise rejected("dlp: schema_version must be the integer 1")
    extra = set(doc) - allowed_top
    if extra:
        raise rejected("dlp: standalone policy file has unexpected top-level keys")

    tracker_repo: str | None = None
    if "tracker" in doc:
        tracker = doc["tracker"]
        if type(tracker) is not dict or set(tracker) != {"repository"}:
            raise rejected("dlp: invalid tracker table")
        repo = tracker["repository"]
        if type(repo) is not str or not _REPO_SLUG.fullmatch(repo):
            raise rejected("dlp: invalid tracker.repository")
        tracker_repo = repo

    policy = validate_policy(doc.get("dlp"))
    return policy, tracker_repo


def glob_match(rel_path: str, pattern: str) -> bool:
    """Segment-aware POSIX glob matcher (`*`/`?`/`[...]` stay in one segment; `**` matches 0+ segments).

    Uses an O(N * M) memoized table so nested `**` patterns cannot backtrack exponentially.
    """
    parts = rel_path.split("/")
    pats = pattern.split("/")
    n_parts = len(parts)
    n_pats = len(pats)
    memo: dict[tuple[int, int], bool] = {}

    def _match(pi: int, si: int) -> bool:
        key = (pi, si)
        cached = memo.get(key)
        if cached is not None:
            return cached
        if si == n_pats:
            ans = pi == n_parts
        elif pats[si] == "**":
            ans = (
                True
                if si + 1 == n_pats
                else _match(pi, si + 1) or (pi < n_parts and _match(pi + 1, si))
            )
        elif pi < n_parts and fnmatch.fnmatchcase(parts[pi], pats[si]):
            ans = _match(pi + 1, si + 1)
        else:
            ans = False
        memo[key] = ans
        return ans

    return _match(0, 0)


def open_dir_nofollow(path: str | Path) -> int | None:
    """Open `path` component-by-component with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`.

    Returns the open directory file descriptor, or None if any component is a symlink,
    not a directory, contains `..` or NUL, or cannot be opened. Never calls `.resolve()`.
    """
    try:
        raw = os.fspath(path)
    except TypeError:
        return None
    if type(raw) is not str or not raw or "\x00" in raw:
        return None
    raw_parts = raw.split(os.sep)
    if ".." in raw_parts:
        return None
    parts = [part for part in raw_parts if part not in ("", ".")]
    dfd: int | None = None
    try:
        dfd = os.open(os.sep if os.path.isabs(raw) else ".", _DIR_OPEN_FLAGS)
        for comp in parts:
            nfd = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        res, dfd = dfd, None
        return res
    except OSError:
        return None
    finally:
        if dfd is not None:
            os.close(dfd)


def _hash_open_regular(fd: int, max_bytes: int = MAX_TARGET_DIGEST_BYTES) -> str | None:
    """Compute SHA-256 of an already-opened regular file descriptor up to `max_bytes`."""
    hasher = hashlib.sha256()
    total = 0
    try:
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            hasher.update(chunk)
    except OSError:
        return None
    return hasher.hexdigest()


def _inspect_repo_path(
    rel_path: object,
    repo_root: Path | None = None,
    *,
    repo_root_fd: int | None = None,
    compute_digest: bool = False,
) -> tuple[str | None, str, int, str]:
    """Single-walk descriptor-confined inspection of `rel_path` inside `repo_root`/`repo_root_fd`.

    Returns `(normalized_rel, leaf_kind, nlink, sha256_hex)` where `leaf_kind` is:
    - `"invalid"`: syntax error, symlink, special file, non-directory ancestor, oversize, or bad root
    - `"unverified"`: syntax-valid when neither `repo_root` nor `repo_root_fd` is supplied
    - `"reg"`: existing regular file verified via `O_NOFOLLOW | O_NONBLOCK` + `os.fstat`
    - `"dir"`: existing non-symlink directory verified via `os.lstat`
    - `"missing"`: non-existent leaf under verified non-symlink directory ancestors
    """
    if type(rel_path) is not str or not rel_path or rel_path != rel_path.strip():
        return None, "invalid", 0, ""
    if (
        len(rel_path) > MAX_GLOB_LENGTH
        or _has_forbidden_chars(rel_path)
        or "\\" in rel_path
    ):
        return None, "invalid", 0, ""
    if rel_path.startswith(("/", "~")) or _WINDOWS_DRIVE.match(rel_path):
        return None, "invalid", 0, ""
    nfkc = unicodedata.normalize("NFKC", rel_path)
    if nfkc != rel_path:
        return None, "invalid", 0, ""
    if "\\" in nfkc or nfkc.startswith(("/", "~")) or _WINDOWS_DRIVE.match(nfkc):
        return None, "invalid", 0, ""
    if any(seg in ("", ".", "..") for seg in nfkc.split("/")):
        return None, "invalid", 0, ""

    segments = rel_path.split("/")
    if len(segments) > MAX_PATH_SEGMENTS or any(
        seg in ("", ".", "..") for seg in segments
    ):
        return None, "invalid", 0, ""

    normalized = "/".join(segments)
    if repo_root is None and repo_root_fd is None:
        return normalized, "unverified", 0, ""

    dir_fd: int | None = None
    owns_dir_fd = False
    if repo_root_fd is not None:
        if type(repo_root_fd) is not int or repo_root_fd < 0:
            return None, "invalid", 0, ""
        try:
            root_info = os.fstat(repo_root_fd)
            if not stat.S_ISDIR(root_info.st_mode):
                return None, "invalid", 0, ""
        except OSError:
            return None, "invalid", 0, ""
        dir_fd = repo_root_fd
        owns_dir_fd = False
    else:
        assert repo_root is not None
        dir_fd = open_dir_nofollow(repo_root)
        if dir_fd is None:
            return None, "invalid", 0, ""
        owns_dir_fd = True

    try:
        for idx, seg in enumerate(segments):
            is_last = idx == len(segments) - 1
            if is_last:
                try:
                    info = os.lstat(seg, dir_fd=dir_fd)
                except FileNotFoundError:
                    return normalized, "missing", 0, ""
                except OSError:
                    return None, "invalid", 0, ""
                if stat.S_ISLNK(info.st_mode):
                    return None, "invalid", 0, ""
                if stat.S_ISDIR(info.st_mode):
                    return normalized, "dir", 0, ""
                if not stat.S_ISREG(info.st_mode):
                    return None, "invalid", 0, ""
                try:
                    leaf_fd = os.open(seg, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
                except OSError:
                    return None, "invalid", 0, ""
                try:
                    finfo = os.fstat(leaf_fd)
                    if not stat.S_ISREG(finfo.st_mode):
                        return None, "invalid", 0, ""
                    digest = ""
                    if compute_digest and finfo.st_nlink == 1:
                        if finfo.st_size > MAX_TARGET_DIGEST_BYTES:
                            return None, "invalid", 0, ""
                        computed = _hash_open_regular(leaf_fd)
                        if computed is None:
                            return None, "invalid", 0, ""
                        digest = computed
                except OSError:
                    return None, "invalid", 0, ""
                finally:
                    os.close(leaf_fd)
                return normalized, "reg", finfo.st_nlink, digest
            try:
                nxt = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
            except FileNotFoundError:
                return normalized, "missing", 0, ""
            except OSError:
                return None, "invalid", 0, ""
            if owns_dir_fd:
                os.close(dir_fd)
            dir_fd = nxt
            owns_dir_fd = True
    finally:
        if owns_dir_fd and dir_fd is not None:
            os.close(dir_fd)

    return None, "invalid", 0, ""


def confine_repo_path(
    rel_path: object,
    repo_root: Path | None = None,
    *,
    repo_root_fd: int | None = None,
    reject_multi_hardlink: bool = False,
    require_regular_file: bool = False,
    reject_directory: bool = False,
) -> str | None:
    """Validate and confine `rel_path` strictly inside `repo_root` / `repo_root_fd`.

    Uses a single descriptor-relative `O_NOFOLLOW` walk (never calling `.resolve()`).
    Returns the normalized repo-relative POSIX path on success, or None on any invalid syntax,
    traversal (`..`), absolute/home path, symlink component (including in `repo_root`), special
    file (FIFO/device/socket), or constraint violation.
    """
    normalized, leaf_kind, nlink, _ = _inspect_repo_path(
        rel_path, repo_root=repo_root, repo_root_fd=repo_root_fd
    )
    if normalized is None or leaf_kind == "invalid":
        return None
    if leaf_kind == "unverified":
        return normalized
    if leaf_kind == "missing":
        return None if require_regular_file else normalized
    if leaf_kind == "dir":
        return None if (require_regular_file or reject_directory) else normalized
    if leaf_kind == "reg":
        if reject_multi_hardlink and nlink != 1:
            return None
        return normalized
    return None


def classify_path(
    base_class: str,
    policy: PathPolicy,
    candidate: object,
    *,
    repo_root: Path | None = None,
    repo_root_fd: int | None = None,
    compute_digest: bool = True,
) -> PathClassification:
    """Classify one repo-relative path against `policy` and `base_class` in a single walk.

    Precedence (strictest always wins):
    1. Unknown base_class, missing repo_root/repo_root_fd under tightening policy, or unconfined/
       symlink/multi-link-hardlink/special-file/directory path -> fail closed.
    2. `sensitive_paths` match -> `sensitive`.
    3. `private_paths` match -> `stricter_class(base_class, "private")`.
    4. `public_paths` match on `internal` or `private` ONLY when `repo_root` or `repo_root_fd`
       is supplied and the target is verified in the same walk as an existing single-link regular
       file with no sensitive segments -> `public`.
    5. Repository default `base_class`.
    """
    if base_class not in CLASS_RANK:
        return PathClassification(
            "sensitive", "invalid-base-class", False, "unknown base data_class"
        )

    has_root = repo_root is not None or repo_root_fd is not None
    has_tightening = bool(policy.sensitive_paths or policy.private_paths)
    if has_tightening and not has_root:
        if policy.sensitive_paths:
            return PathClassification(
                "sensitive",
                "unverified-sensitive_paths",
                False,
                "sensitive_paths configured without repo_root verification",
            )
        downgraded = stricter_class(base_class, "private")
        return PathClassification(
            downgraded,
            "unverified-private_paths",
            False,
            "private_paths configured without repo_root verification",
        )

    confined, leaf_kind, nlink, digest = _inspect_repo_path(
        candidate,
        repo_root=repo_root,
        repo_root_fd=repo_root_fd,
        compute_digest=compute_digest and has_root,
    )
    if confined is None or leaf_kind == "invalid":
        return PathClassification(
            "sensitive",
            "path-unconfined",
            False,
            "target path failed confinement, symlink, hardlink, or directory check",
        )
    # Multi-link regular files always fail closed regardless of tightening rules.
    if leaf_kind == "reg" and nlink != 1:
        return PathClassification(
            "sensitive",
            "path-unconfined",
            False,
            "target path failed hardlink confinement check",
        )
    if has_tightening and leaf_kind == "dir":
        return PathClassification(
            "sensitive",
            "path-unconfined",
            False,
            "target path failed directory confinement check",
        )

    digests = ((confined, digest),) if digest else ()

    if any(glob_match(confined, pattern) for pattern in policy.sensitive_paths):
        return PathClassification(
            "sensitive", "sensitive_paths", True, "matched sensitive_paths", digests
        )
    if any(glob_match(confined, pattern) for pattern in policy.private_paths):
        return PathClassification(
            stricter_class(base_class, "private"),
            "private_paths",
            True,
            "matched private_paths",
            digests,
        )
    if (
        base_class in ("internal", "private")
        and has_root
        and policy.public_paths
        and not any(_is_sensitive_segment(seg) for seg in confined.split("/"))
        and any(glob_match(confined, pattern) for pattern in policy.public_paths)
    ):
        if leaf_kind != "reg":
            return PathClassification(
                base_class,
                "public-paths-requires-regular-file",
                True,
                "public_paths relaxation requires an existing single-link regular file",
                digests,
            )
        return PathClassification(
            "public", "public_paths", True, "matched configured public_paths", digests
        )
    return PathClassification(base_class, "repo-default", True, "", digests)


def classify_paths(
    base_class: str,
    policy: PathPolicy,
    candidates: Sequence[object],
    *,
    repo_root: Path | None = None,
    repo_root_fd: int | None = None,
    compute_digest: bool = True,
) -> PathClassification:
    """Classify a set of target paths; strictest classification across all paths always wins."""
    if base_class not in CLASS_RANK:
        return PathClassification(
            "sensitive", "invalid-base-class", False, "unknown base data_class"
        )
    if isinstance(candidates, (str, bytes, bytearray)):
        return PathClassification(
            "sensitive",
            "invalid-target-paths",
            False,
            "target_paths must be a sequence of path strings",
        )
    if not candidates:
        return PathClassification(base_class, "repo-default", True)
    if len(candidates) > MAX_TARGET_PATHS:
        return PathClassification(
            "sensitive",
            "path-limit",
            False,
            "target_paths exceeds maximum path limit",
        )
    opened_root_fd: int | None = None
    active_root_fd = repo_root_fd
    if active_root_fd is None and repo_root is not None:
        opened_root_fd = open_dir_nofollow(repo_root)
        if opened_root_fd is None:
            return PathClassification(
                "sensitive",
                "path-unconfined",
                False,
                "repository root failed O_NOFOLLOW verification",
            )
        active_root_fd = opened_root_fd
    worst: PathClassification | None = None
    all_digests: dict[str, str] = {}
    try:
        for item in candidates:
            result = classify_path(
                base_class,
                policy,
                item,
                repo_root=None if active_root_fd is not None else repo_root,
                repo_root_fd=active_root_fd,
                compute_digest=compute_digest,
            )
            if not result.confined:
                return result
            for rel_p, sha in result.path_digests:
                all_digests[rel_p] = sha
            if (
                worst is None
                or CLASS_RANK[result.data_class] > CLASS_RANK[worst.data_class]
            ):
                worst = result
    finally:
        if opened_root_fd is not None:
            os.close(opened_root_fd)
    if worst is None:
        return PathClassification(base_class, "repo-default", True)
    return PathClassification(
        worst.data_class,
        worst.matched_rule,
        worst.confined,
        worst.reason,
        tuple(sorted(all_digests.items())),
    )


def scan_content_dlp(
    text: object,
    *,
    privacy_terms: Sequence[str] = (),
    custom_terms: Sequence[str] = (),
) -> tuple[tuple[str, ...], str | None]:
    """Run Tier-0 deterministic content DLP scan and one-way prompt downgrade parsing.

    Returns `(categories, prompt_downgrade)`. Never echoes matched secrets or prompt text.
    """
    if type(text) is not str:
        return ("invalid-content",), "sensitive"
    downgrade = prompt_downgrade_class(text)
    categories: list[str] = []
    hits = privacy.scan_text(text, terms=tuple(privacy_terms))
    for _, label in hits:
        cat = label.split(" ", 1)[0]
        if cat not in categories:
            categories.append(cat)
    if custom_terms:
        folded_text = privacy._fold(text)
        if any(term in folded_text for term in custom_terms) and (
            "custom-term" not in categories
        ):
            categories.append("custom-term")
    return tuple(categories), downgrade


def apply_rule_strictness(
    policy: DlpPolicy,
    data_class: str,
    rules: Sequence[str],
    reasons: Sequence[str],
    *,
    skip_rules: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str], tuple[str, ...], tuple[str, ...]]:
    """Apply Axis-2 per-class rule strictness (`block` | `warn` | `off`) to non-immutable rules.

    Immutable rules (`IMMUTABLE_BLOCK_RULES`) and `skip_rules` are never suppressed or downgraded.
    Fails closed (drops nothing) if `rules` and `reasons` lengths disagree.
    """
    if len(rules) != len(reasons):
        return list(rules), list(reasons), (), ()
    kept_rules: list[str] = []
    kept_reasons: list[str] = []
    block_rules: list[str] = []
    warn_rules: list[str] = []
    for rule, reason in zip(rules, reasons, strict=True):
        if rule in IMMUTABLE_BLOCK_RULES or rule in skip_rules:
            kept_rules.append(rule)
            kept_reasons.append(reason)
            continue
        strictness = policy.strictness_for(data_class, rule)
        if strictness == "off":
            continue
        kept_rules.append(rule)
        kept_reasons.append(reason)
        if strictness == "block" and rule not in block_rules:
            block_rules.append(rule)
        elif strictness == "warn" and rule not in warn_rules:
            warn_rules.append(rule)
    return kept_rules, kept_reasons, tuple(block_rules), tuple(warn_rules)


def evaluate_classifier(
    cfg: ClassifierConfig,
    probes: Mapping[str, Any] | None = None,
) -> ClassifierStatus:
    """Evaluate the hardware-agnostic 6-state classifier availability and on_unavailable action."""
    if not cfg.enabled:
        return ClassifierStatus("disabled", "deterministic", "")
    if not cfg.endpoints:
        state = "unconfigured"
    elif probes is None:
        state = "unknown"
    else:
        seen_any = False
        seen_busy = False
        ready = False
        for ep_id in cfg.endpoints:
            probe = probes.get(ep_id)
            if probe is None:
                continue
            seen_any = True
            reachable = getattr(probe, "reachable", None)
            if reachable is None and isinstance(probe, Mapping):
                reachable = probe.get("reachable")
            error = getattr(probe, "error", "")
            if not error and isinstance(probe, Mapping):
                error = str(probe.get("error", ""))
            if reachable is True:
                ready = True
                break
            if isinstance(error, str) and "busy" in error.lower():
                seen_busy = True
        if ready:
            state = "ready"
        elif seen_busy:
            state = "busy"
        elif seen_any:
            state = "unavailable"
        else:
            state = "unknown"

    if state == "ready":
        return ClassifierStatus("ready", "ready", "")

    if cfg.on_unavailable == "fail_closed":
        return ClassifierStatus(
            state,
            "deny",
            f"dlp classifier state={state} (on_unavailable=fail_closed): dispatch blocked",
        )
    if cfg.on_unavailable == "prompt_owner":
        return ClassifierStatus(
            state,
            "prompt_owner",
            f"dlp classifier state={state} (on_unavailable=prompt_owner): owner decision required",
        )
    return ClassifierStatus(
        state,
        "deterministic",
        f"dlp classifier state={state}: degraded to Tier-0 deterministic DLP baseline",
    )


def evaluate_dlp(
    policy: DlpPolicy,
    provider: object,
    text: object,
    *,
    repo: str | None = None,
    tracker_repo: str | None = None,
    data_class: str | None = None,
    target_paths: Sequence[object] = (),
    repo_root: Path | None = None,
    repo_root_fd: int | None = None,
    privacy_terms: Sequence[str] = (),
    classifier_probes: Mapping[str, Any] | None = None,
    scan_content: bool = True,
) -> DlpDecision:
    """Evaluate all 3 decoupled DLP axes (`repo_class`, `path_class`, `content_dlp`).

    Precedence is strictly fail-closed:
    - Configured project (`tracker_repo` / `policy.data_class`) and repository (`[dlp.repos]`)
      classifications are resolved first. Caller flags (`--data-class` or `--repo`) may only
      tighten (`stricter_class`), never downgrade below a configured project or repo class.
    - Unlisted/unbound repositories or invalid explicit `--data-class` stay unclassified
      and restricted to `local_providers`.
    - Tightening sub-repo path policies (`sensitive_paths`, `private_paths`) fail closed when
      `target_paths` or `repo_root`/`repo_root_fd` is missing, or when a path fails confinement.
    - Explicit CLI `data_class` cannot be relaxed via `public_paths`.
    - Prompt headers only downgrade trust to `private` or `sensitive`, never upgrade.
    - Detected secrets, deny-list terms, and custom terms always block (immutable).
    """
    # Axis 1: resolve configured project/repo class first so CLI flags can only tighten.
    active_repo = repo if repo is not None else tracker_repo
    repo_entry = policy.repo_policy(active_repo) if active_repo is not None else None
    matches_project = repo is None or (
        tracker_repo is not None
        and type(repo) is str
        and repo.lower() == tracker_repo.lower()
    )

    project_entry = (
        policy.repo_policy(tracker_repo) if tracker_repo is not None else None
    )
    if project_entry is not None and project_entry.data_class_explicit:
        configured_project_class: str | None = project_entry.data_class
    else:
        configured_project_class = policy.data_class

    configured_class: str | None = None
    if repo_entry is not None and repo_entry.data_class_explicit:
        configured_class = repo_entry.data_class
        if configured_project_class is not None:
            configured_class = stricter_class(
                configured_project_class, configured_class
            )
    elif matches_project and configured_project_class is not None:
        configured_class = configured_project_class

    if data_class is not None:
        if type(data_class) is str and data_class.strip().lower() in CLASS_RANK:
            cli_class = data_class.strip().lower()
            if configured_class is not None:
                repo_class = stricter_class(configured_class, cli_class)
                unclassified = False
            elif configured_project_class is not None:
                repo_class = stricter_class(configured_project_class, cli_class)
                unclassified = False
            else:
                # Without an explicit configured repo/project classification, CLI --data-class
                # can only tighten against default_data_class and never widen unclassified dispatch.
                repo_class = stricter_class(policy.default_data_class, cli_class)
                unclassified = True
        else:
            base_fail = (
                configured_class
                if configured_class is not None
                else (
                    configured_project_class
                    if configured_project_class is not None
                    else policy.default_data_class
                )
            )
            repo_class = stricter_class(base_fail, policy.default_data_class)
            unclassified = True
    elif configured_class is not None:
        repo_class = configured_class
        unclassified = False
    else:
        repo_class = (
            stricter_class(configured_project_class, policy.default_data_class)
            if configured_project_class is not None
            else policy.default_data_class
        )
        unclassified = True

    # Axis 2: resolve sub-repo path_class.
    path_result: PathClassification | None = None
    has_target_paths = isinstance(target_paths, (str, bytes, bytearray)) or bool(
        target_paths
    )
    named_unlisted = (
        repo is not None
        and repo_entry is None
        and not (
            tracker_repo is not None
            and type(repo) is str
            and repo.lower() == tracker_repo.lower()
            and (policy.data_class is not None or policy.paths.configured)
        )
    )
    if repo_entry is not None:
        # Preserve project-level tightening globs even when caller specifies --repo.
        merged_private = tuple(
            dict.fromkeys(
                (*repo_entry.paths.private_paths, *policy.paths.private_paths)
            )
        )
        merged_sensitive = tuple(
            dict.fromkeys(
                (*repo_entry.paths.sensitive_paths, *policy.paths.sensitive_paths)
            )
        )
        merged_public = (
            repo_entry.paths.public_paths
            if configured_project_class != "sensitive"
            else ()
        )
        raw_path_policy = PathPolicy(merged_private, merged_sensitive, merged_public)
    elif matches_project:
        raw_path_policy = policy.paths
    else:
        raw_path_policy = PathPolicy(
            policy.paths.private_paths, policy.paths.sensitive_paths, ()
        )

    # Explicit CLI --data-class cannot be widened by repo public_paths.
    can_relax_public = (
        data_class is None
        and not unclassified
        and (
            repo_entry is not None
            or (matches_project and policy.data_class is not None)
        )
    )
    effective_path_policy = (
        raw_path_policy
        if can_relax_public
        else PathPolicy(
            raw_path_policy.private_paths, raw_path_policy.sensitive_paths, ()
        )
    )

    if has_target_paths:
        if isinstance(target_paths, (str, bytes, bytearray)):
            path_result = classify_paths(repo_class, PathPolicy(), target_paths)
        elif named_unlisted:
            path_result = PathClassification(
                "sensitive",
                "unbound-path-policy",
                False,
                "named repository is not listed in dlp policy",
            )
        elif (
            active_repo is None
            and not policy.paths.configured
            and any(entry.paths.configured for entry in policy.repos)
        ):
            path_result = PathClassification(
                "sensitive",
                "unbound-path-policy",
                False,
                "target_paths requires a bound or named repository when repo path overrides exist",
            )
        else:
            path_result = classify_paths(
                repo_class,
                effective_path_policy,
                target_paths,
                repo_root=repo_root,
                repo_root_fd=repo_root_fd,
            )
        path_class = path_result.data_class
    elif named_unlisted:
        path_result = PathClassification(
            "sensitive",
            "unbound-path-policy",
            False,
            "named repository is not listed in dlp policy",
        )
        path_class = "sensitive"
    elif effective_path_policy.sensitive_paths:
        path_result = PathClassification(
            "sensitive",
            "unverified-sensitive_paths",
            False,
            "repository configures sensitive_paths but target_paths were not provided",
        )
        path_class = "sensitive"
    elif effective_path_policy.private_paths:
        downgraded = stricter_class(repo_class, "private")
        path_result = PathClassification(
            downgraded,
            "unverified-private_paths",
            False,
            "repository configures private_paths but target_paths were not provided",
        )
        path_class = downgraded
    else:
        path_class = repo_class

    # Axis 3: content DLP (deterministic Tier-0 scan + one-way prompt header downgrade).
    if scan_content:
        content_categories, prompt_downgrade = scan_content_dlp(
            text,
            privacy_terms=privacy_terms,
            custom_terms=policy.custom_terms,
        )
    else:
        content_categories = ()
        prompt_downgrade = prompt_downgrade_class(text)

    effective_class = (
        stricter_class(path_class, prompt_downgrade)
        if prompt_downgrade is not None
        else path_class
    )

    classifier_status = evaluate_classifier(policy.classifier, classifier_probes)
    classifier_blocked = classifier_status.action in ("deny", "prompt_owner")

    findings: list[tuple[str, str]] = []

    if path_result is not None and not path_result.confined:
        findings.append(
            (
                "path-unconfined",
                path_result.reason or "target path failed confinement verification",
            )
        )

    if classifier_blocked:
        findings.append(
            (
                "classifier-unavailable",
                classifier_status.audit_note
                or f"dlp classifier state={classifier_status.state} blocked dispatch",
            )
        )

    if content_categories:
        for cat in content_categories:
            rule_id = (
                "private-term"
                if cat in ("deny-entry", "custom-term")
                else "secret-shape"
            )
            findings.append((rule_id, f"dlp content scan blocked ({cat})"))

    if unclassified:
        if not policy.provider_allowed(effective_class, provider, unclassified=True):
            findings.append(
                (
                    "unclassified",
                    f"unclassified repository stays local-only (default data_class={policy.default_data_class})",
                )
            )
    elif not policy.provider_allowed(effective_class, provider, unclassified=False):
        if policy.allowed_providers(effective_class) == policy.local_providers:
            findings.append(
                (
                    "local-only",
                    f"data_class={effective_class} restricts dispatch to local providers",
                )
            )
        else:
            findings.append(
                (
                    "provider-disallowed",
                    f"provider is not allowed by dlp.providers for data_class={effective_class}",
                )
            )

    dedup_findings = tuple(dict.fromkeys(findings))
    dedup_rules = tuple(dict.fromkeys(rule_id for rule_id, _ in dedup_findings))
    dedup_reasons = tuple(dict.fromkeys(reason for _, reason in dedup_findings))
    return DlpDecision(
        allowed=len(dedup_findings) == 0,
        repo_class=repo_class,
        path_class=path_class,
        effective_class=effective_class,
        unclassified=unclassified,
        path_result=path_result,
        content_categories=content_categories,
        classifier_status=classifier_status,
        rules=dedup_rules,
        reasons=dedup_reasons,
        findings=dedup_findings,
    )


def check_data_class_drift(
    policy: DlpPolicy,
    *,
    tracker_repo: str | None = None,
    expected_classes: Mapping[str, str] | None = None,
) -> tuple[DriftFinding, ...]:
    """Read-only, offline check for missing or mismatched `data_class` declarations.

    Flags:
    1. Repositories in `policy.tracked_repos` missing from `policy.repos` (and not the
       explicitly classified project `tracker_repo`).
    2. Repositories in `policy.repos` omitting an explicit `data_class`, or the project
       `tracker_repo` omitting an explicit `data_class`.
    3. Repositories in `expected_classes` (`owner/repo -> data_class`) that are missing
       or disagree with the configured `data_class`.
    """
    by_lower: dict[str, RepoPolicy] = {
        entry.repo.lower(): entry for entry in policy.repos
    }
    tracker_lower = (
        tracker_repo.lower()
        if type(tracker_repo) is str and _REPO_SLUG.fullmatch(tracker_repo)
        else None
    )

    expected_map: dict[str, tuple[str, str]] = {}
    if expected_classes is not None:
        if len(expected_classes) > MAX_EXPECTED_CLASSES:
            raise rejected("dlp: expected_classes exceeds maximum size")
        for raw_repo, raw_cls in expected_classes.items():
            if type(raw_repo) is not str or not _REPO_SLUG.fullmatch(raw_repo):
                raise rejected("dlp: invalid repository slug in expected_classes")
            if type(raw_cls) is not str or raw_cls not in CLASS_RANK:
                raise rejected("dlp: invalid data_class in expected_classes")
            key = raw_repo.lower()
            if key in expected_map:
                raise rejected("dlp: duplicate repository in expected_classes")
            expected_map[key] = (raw_repo, raw_cls)

    findings: list[DriftFinding] = []
    seen: set[tuple[str, str]] = set()

    def _add(finding: DriftFinding) -> None:
        key = (finding.repo.lower(), finding.kind)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    # Check the primary project repository from [tracker] when not overridden in [dlp.repos].
    if tracker_lower is not None and tracker_lower not in by_lower:
        assert tracker_repo is not None
        exp = expected_map[tracker_lower][1] if tracker_lower in expected_map else None
        if not policy.data_class_explicit:
            hint = (
                f"expected {exp}" if exp else f"defaults to {policy.default_data_class}"
            )
            _add(
                DriftFinding(
                    tracker_repo,
                    "missing-data-class",
                    policy.default_data_class,
                    exp,
                    False,
                    f"omits explicit data_class ({hint}; set data_class explicitly)",
                )
            )
        elif exp is not None and policy.data_class != exp:
            _add(
                DriftFinding(
                    tracker_repo,
                    "classification-mismatch",
                    policy.data_class,
                    exp,
                    True,
                    f"configured as data_class={policy.data_class} but expected {exp}",
                )
            )

    for tracked in policy.tracked_repos:
        key = tracked.lower()
        if key not in by_lower and not (
            key == tracker_lower and policy.data_class_explicit
        ):
            exp = expected_map[key][1] if key in expected_map else None
            suffix = (
                f" (expected data_class: {exp})"
                if exp
                else f" (fails closed as {policy.default_data_class}/local-only)"
            )
            _add(
                DriftFinding(
                    tracked,
                    "unlisted-tracking-repo",
                    None,
                    exp,
                    False,
                    f"tracked in dlp.tracked_repos but missing explicit entry{suffix}",
                )
            )

    for entry in policy.repos:
        key = entry.repo.lower()
        exp = expected_map[key][1] if key in expected_map else None
        if not entry.data_class_explicit:
            hint = f"expected {exp}" if exp else f"defaults to {entry.data_class}"
            _add(
                DriftFinding(
                    entry.repo,
                    "missing-data-class",
                    entry.data_class,
                    exp,
                    False,
                    f"omits explicit data_class ({hint}; set data_class explicitly)",
                )
            )
        elif exp is not None and entry.data_class != exp:
            _add(
                DriftFinding(
                    entry.repo,
                    "classification-mismatch",
                    entry.data_class,
                    exp,
                    True,
                    f"configured as data_class={entry.data_class} but expected {exp}",
                )
            )

    for key, (repo_name, exp) in sorted(expected_map.items()):
        if (
            key not in by_lower
            and key != tracker_lower
            and (key, "unlisted-tracking-repo") not in seen
        ):
            _add(
                DriftFinding(
                    repo_name,
                    "missing-repo",
                    None,
                    exp,
                    False,
                    f"missing from dlp.repos (expected data_class: {exp})",
                )
            )

    findings.sort(key=lambda item: (item.repo.lower(), item.kind))
    return tuple(findings)


def format_drift_findings(findings: Sequence[DriftFinding]) -> list[str]:
    """Render drift findings as concise single-line warnings for `shit doctor`."""
    return [f"WARN: data_class drift: {item.repo}: {item.message}" for item in findings]
