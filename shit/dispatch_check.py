"""Pure-Python fail-closed dispatch brief checker for worker launchers (issue #345).

Worker launchers call `shit dispatch-check` (or `check_brief_file` / `check_brief`) before starting
any worker client. Every error (unreadable/symlink/non-regular/oversize brief or config, symlink
working directory, unknown client or worker kind, missing or disallowed model, missing or unverified
issue reference, role/class mismatch, missing required adapter capability, detected secret, or any
unexpected exception) fails closed as a deny.

Nothing here starts a process or opens a network connection. Reasons are fixed or sanitized
single-line strings and never contain brief content, secrets, raw paths, lookup text, or raw
exception messages.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import adapters, backend, brief, config, dlp_policy, privacy, records, routing
from ._text import check_text, decode, strip_html_comments
from .errors import PRECONDITION, ContractError, ShitError

ALLOW_EXIT = 0
DENY_EXIT = 2

MAX_MODEL_CHARS = 200
MAX_LINE_CHARS = 4096
MAX_ISSUE_FILE_BYTES = 65536
MAX_ISSUE_FILE_ENTRIES = 10000
MAX_REASON_CHARS = 240

_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC

_BAD_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")

_ASCII_LOWER_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_ASCII_UPPER = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ASCII_UPPER_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_ASCII_ALNUM = _ASCII_LOWER_ALNUM | _ASCII_UPPER
_ASCII_DIGITS = frozenset("0123456789")
_ASCII_NONZERO_DIGITS = frozenset("123456789")
_ASCII_SLUG_CHARS = _ASCII_LOWER_ALNUM | frozenset("-")
_GITHUB_NAME_CHARS = _ASCII_ALNUM | frozenset("._-")
_TOKEN_STRIP_LEFT = "([\"'<"
_TOKEN_STRIP_RIGHT = ")]\"'>,.;:"


@dataclass(frozen=True)
class Result:
    """Immutable allow/deny verdict with fixed, sanitized single-line reasons."""

    allowed: bool
    reasons: tuple[str, ...]
    brief_sha256: str = ""
    warnings: tuple[str, ...] = ()
    effective_data_class: str = ""
    target_path_sha256: tuple[tuple[str, str], ...] = ()


class FileCheckError(Exception):
    """Typed safe file-open/read failure carrying a fixed, sanitized reason."""

    def __init__(self, reason: str, *, missing: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.missing = missing


def sanitize_reason(message: object) -> str:
    """Return a single-line, control-character-free, bounded reason string."""
    if type(message) is not str:
        return "dispatch check failed closed"
    chars = []
    for ch in message:
        if ch in ("\r", "\n", "\t"):
            chars.append(" ")
        elif unicodedata.category(ch) not in _BAD_TEXT_CATEGORIES:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    if not cleaned:
        return "dispatch check failed closed"
    return cleaned[:MAX_REASON_CHARS]


def default_policy() -> dict:
    """Return a fresh copy of the default `[dispatch_check]` policy."""
    out = {}
    for key, value in config.DEFAULTS["dispatch_check"].items():
        if isinstance(value, list):
            out[key] = list(value)
        elif isinstance(value, dict):
            out[key] = {
                k: list(v) if isinstance(v, list) else v for k, v in value.items()
            }
        else:
            out[key] = value
    return out


def default_settings() -> dict:
    """Return minimal default settings when no project config.toml is present."""
    return {"dispatch_check": default_policy(), "routing": {}}


def _validate_policy(raw: object) -> dict:
    """Validate a `[dispatch_check]` policy mapping with strict key and type checks."""
    if raw is None:
        return default_policy()
    if type(raw) is not dict:
        raise ContractError(3, "dispatch_check: must be a table")
    schema = config.SCHEMA["dispatch_check"]
    for key in raw:
        if type(key) is not str or key not in schema:
            raise ContractError(3, "dispatch_check: unknown key")
    policy = default_policy()
    for key, kind in schema.items():
        if key in raw:
            policy[key] = config._check_value(kind, raw[key])
    if policy["issue_lookup"] == "file" and "issue_file" not in policy:
        raise ContractError(
            3, "dispatch_check: issue_file is required when issue_lookup is file"
        )
    allowed_scopes = {"*", *policy["clients"], *policy["worker_kinds"]}
    if any(scope not in allowed_scopes for scope in policy["allowed_models"]):
        raise ContractError(
            3,
            "dispatch_check: allowed_models key must be *, a client, or a worker kind",
        )
    cap_scopes = {"*", *policy["worker_kinds"]}
    if any(scope not in cap_scopes for scope in policy["require_capabilities"]):
        raise ContractError(
            3, "dispatch_check: require_capabilities key must be * or a worker kind"
        )
    return policy


def _open_dir_nofollow(path: object, *, label: str = "working directory") -> int:
    """Open `path` component-by-component with O_NOFOLLOW; rejects any symlink component."""
    if type(path) is not str or not path or "\x00" in path:
        raise FileCheckError(f"{label} path is invalid")
    raw_parts = path.split(os.sep)
    if ".." in raw_parts:
        raise FileCheckError(f"{label} path is invalid")
    parts = [part for part in raw_parts if part not in ("", ".")]
    dfd = None
    try:
        dfd = os.open(os.sep if os.path.isabs(path) else ".", _DIR_FLAGS)
        for comp in parts:
            nfd = os.open(comp, _DIR_FLAGS, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        result, dfd = dfd, None
        return result
    except FileNotFoundError:
        raise FileCheckError(f"{label} not found", missing=True) from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise FileCheckError(f"{label} must not be a symlink") from None
        raise FileCheckError(f"{label} could not be opened") from None
    finally:
        if dfd is not None:
            os.close(dfd)


def verify_dir_nofollow(path: object, *, label: str = "working directory") -> None:
    """Verify `path` is a real directory with no symlink in any component."""
    fd = _open_dir_nofollow(path, label=label)
    os.close(fd)


def read_regular_bounded(
    path: object,
    max_bytes: int,
    *,
    label: str = "brief",
    cwd: str | None = None,
) -> bytes:
    """Read at most `max_bytes` from a regular, single-link file with no symlinks in any component."""
    if type(path) is not str or not path or "\x00" in path:
        raise FileCheckError(f"{label} path is invalid")
    if type(max_bytes) is not int or max_bytes < 1:
        raise FileCheckError(f"{label} size limit is invalid")
    if path.endswith(os.sep):
        raise FileCheckError(f"{label} file must be a regular single-link file")
    raw_parts = path.split(os.sep)
    if ".." in raw_parts:
        raise FileCheckError(f"{label} path is invalid")
    parts = [part for part in raw_parts if part not in ("", ".")]
    if not parts:
        raise FileCheckError(f"{label} path is invalid")

    is_abs = os.path.isabs(path)
    dfd = None
    fd = None
    try:
        if is_abs:
            dfd = os.open(os.sep, _DIR_FLAGS)
        elif cwd is not None:
            dfd = _open_dir_nofollow(cwd, label=f"{label} working directory")
        else:
            dfd = os.open(".", _DIR_FLAGS)
        for comp in parts[:-1]:
            nfd = os.open(comp, _DIR_FLAGS, dir_fd=dfd)
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], _FILE_FLAGS, dir_fd=dfd)
    except FileCheckError:
        raise
    except FileNotFoundError:
        raise FileCheckError(f"{label} file not found", missing=True) from None
    except IsADirectoryError:
        raise FileCheckError(
            f"{label} file must be a regular single-link file"
        ) from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise FileCheckError(f"{label} file must not be a symlink") from None
        if exc.errno == errno.EISDIR:
            raise FileCheckError(
                f"{label} file must be a regular single-link file"
            ) from None
        raise FileCheckError(f"{label} file could not be read") from None
    finally:
        if dfd is not None:
            os.close(dfd)

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise FileCheckError(f"{label} file must be a regular single-link file")
        if st.st_size > max_bytes:
            raise FileCheckError(f"{label} file exceeds size limit")
        chunks = []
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
            raise FileCheckError(f"{label} file exceeds size limit")
        return data
    except FileCheckError:
        raise
    except OSError:
        raise FileCheckError(f"{label} file could not be read") from None
    finally:
        os.close(fd)


def _check_brief_characters(text: str) -> str | None:
    """Validate brief characters; returns normalized text or None if forbidden chars exist."""
    if "\x00" in text:
        return None
    normalized = text.replace("\r\n", "\n")
    for ch in normalized:
        if ch not in ("\n", "\t") and unicodedata.category(ch) in _BAD_TEXT_CATEGORIES:
            return None
    return normalized


def _visible_lines(text: str) -> list[str] | None:
    """Return all lines outside HTML comments and fenced code blocks, or None on unterminated comment."""
    stripped_comments = strip_html_comments(text)
    if stripped_comments is None:
        return None
    lines = []
    fence_char = None
    fence_len = 0
    for line in stripped_comments.split("\n"):
        fence_match = _FENCE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                fence_char = None
                fence_len = 0
                continue
        if fence_char is not None:
            continue
        lines.append(line)
    return lines


def _is_positive_number(text: str) -> bool:
    return (
        1 <= len(text) <= 9
        and text[0] in _ASCII_NONZERO_DIGITS
        and all(ch in _ASCII_DIGITS for ch in text)
    )


def _is_digits(text: str) -> bool:
    return 1 <= len(text) <= 9 and all(ch in _ASCII_DIGITS for ch in text)


def _is_slug(text: str) -> bool:
    return (
        1 <= len(text) <= 64
        and text[0] in _ASCII_LOWER_ALNUM
        and all(ch in _ASCII_SLUG_CHARS for ch in text)
    )


def _match_github(token: str) -> str | None:
    owner, sep1, rest = token.partition("/")
    if not sep1:
        return None
    repo, sep2, num = rest.partition("#")
    if not sep2:
        return None
    if (
        not 1 <= len(owner) <= 100
        or owner[0] not in _ASCII_ALNUM
        or not all(ch in _GITHUB_NAME_CHARS for ch in owner)
    ):
        return None
    if (
        not 1 <= len(repo) <= 100
        or repo in (".", "..")
        or not all(ch in _GITHUB_NAME_CHARS for ch in repo)
    ):
        return None
    if not _is_positive_number(num):
        return None
    return f"{owner}/{repo}#{num}"


def _match_hash(token: str) -> str | None:
    if token.startswith("#") and _is_positive_number(token[1:]):
        return token
    return None


def _match_jira(token: str) -> str | None:
    key, sep, num = token.partition("-")
    if not sep:
        return None
    if (
        not 2 <= len(key) <= 16
        or key[0] not in _ASCII_UPPER
        or not all(ch in _ASCII_UPPER_ALNUM for ch in key)
    ):
        return None
    if not _is_positive_number(num):
        return None
    return token


def _match_task_id_line(line: str) -> str | None:
    key, sep, val = line.strip().partition(":")
    if not sep or key.strip().lower() not in ("issue", "task"):
        return None
    slug = val.strip()
    return slug if _is_slug(slug) else None


def _match_prefix(token: str, prefix: str) -> str | None:
    if token.startswith(prefix) and _is_digits(token[len(prefix) :]):
        return token
    return None


def _extract_issue_refs(
    visible_lines: list[str], patterns: list[str], header_lines: int
) -> list[str]:
    """Extract issue references in strictly linear time (zero regex backtracking)."""
    non_blank = [line for line in visible_lines if line.strip()]
    candidates = non_blank[:header_lines] if header_lines > 0 else non_blank
    refs = []
    seen = set()

    def record(ref: str | None) -> None:
        if ref and ref not in seen:
            seen.add(ref)
            refs.append(ref)

    for line in candidates:
        bounded = line[:MAX_LINE_CHARS]
        tokens = [
            raw.lstrip(_TOKEN_STRIP_LEFT).rstrip(_TOKEN_STRIP_RIGHT)
            for raw in bounded.split()
        ]
        for pattern in patterns:
            if pattern == "task_id":
                record(_match_task_id_line(bounded))
            elif pattern == "github":
                for tok in tokens:
                    record(_match_github(tok))
            elif pattern == "hash":
                for tok in tokens:
                    record(_match_hash(tok))
            elif pattern == "jira":
                for tok in tokens:
                    record(_match_jira(tok))
            elif pattern.startswith("prefix:"):
                prefix = pattern[len("prefix:") :]
                for tok in tokens:
                    record(_match_prefix(tok, prefix))
    return refs


def _extract_brief_headers(
    visible_lines: list[str],
) -> tuple[str | None, str | None, str | None]:
    """Extract declared `role:` and `class:`/`task_class:` headers from visible brief lines."""
    roles: list[str] = []
    classes: list[str] = []
    for line in visible_lines:
        stripped = line.lstrip(" ")
        key, sep, value = stripped.partition(":")
        if not sep or any(ch.isspace() for ch in key):
            continue
        lower_key = key.lower()
        if lower_key == "role":
            val = value.strip()
            if not val:
                return None, None, "brief header role is empty"
            roles.append(val)
        elif lower_key in ("class", "task_class"):
            val = value.strip()
            if not val:
                return None, None, "brief header class is empty"
            classes.append(val)
    if len(roles) > 1:
        return None, None, "brief declares duplicate role header"
    if len(classes) > 1:
        return None, None, "brief declares duplicate class header"
    return (roles[0] if roles else None), (classes[0] if classes else None), None


def _check_brief_headers(
    declared_role: str | None,
    declared_class: str | None,
    valid_kind: str | None,
    model: object,
    policy: dict,
    cyber_model: str | None,
    reasons: list[str],
) -> None:
    """Enforce agreement between brief `role:`/`class:` headers, `--kind`, and security/cyber tier."""
    if declared_role is not None:
        if valid_kind is None:
            reasons.append("brief declares role but worker kind was not provided")
        elif declared_role != valid_kind:
            reasons.append("brief role does not match worker kind")

    if declared_class is not None:
        if valid_kind is None:
            reasons.append("brief declares class but worker kind was not provided")
        elif declared_class != valid_kind and not (
            declared_class in routing.SECURITY_CLASSES
            and valid_kind in policy["security_kinds"]
        ):
            reasons.append("brief class does not match worker kind")

    is_cyber_request = (
        cyber_model is not None
        and type(model) is str
        and routing.same_model(model, cyber_model)
    )
    is_security_kind = valid_kind is not None and valid_kind in policy["security_kinds"]
    if is_cyber_request or is_security_kind:
        if declared_role is None and declared_class is None:
            reasons.append(
                "security dispatch requires explicit security role or class in brief"
            )
        if declared_role is not None and declared_role not in policy["security_kinds"]:
            reasons.append("security dispatch requires a security role in brief")
        if (
            declared_class is not None
            and declared_class not in policy["security_kinds"]
            and declared_class not in routing.SECURITY_CLASSES
        ):
            reasons.append("security dispatch requires a security class in brief")


def _verify_issue_refs_callable(refs: list[str], lookup) -> str | None:
    """Verify at least one ref using an in-process lookup callable. Discards free-text lookup reasons."""
    for ref in refs:
        try:
            verdict = lookup(ref)
        except Exception:  # noqa: BLE001 - fail closed without leaking lookup internals
            return "issue tracker lookup failed"
        if type(verdict) is bool:
            if verdict:
                return None
            continue
        if (
            type(verdict) is tuple
            and len(verdict) == 2
            and type(verdict[0]) is bool
            and type(verdict[1]) is str
        ):
            if verdict[0]:
                return None
            continue
        return "issue tracker lookup returned an invalid result"
    return "issue tracker lookup rejected reference"


def _verify_issue_refs_store(refs: list[str], proj) -> str | None:
    """Verify at least one ref resolves to a non-closed task in the project store."""
    if proj is None:
        return "issue lookup mode store requires an initialized project store"
    try:
        selected = backend.resolve(proj)
    except (ShitError, ContractError, OSError, ValueError):
        return "project store could not be resolved for issue lookup"
    for ref in refs:
        if not _is_slug(ref):
            continue
        try:
            task = selected.tasks.get_task(
                proj, ref, busy_timeout_ms=selected.busy_timeout_ms
            )
        except ShitError as exc:
            if exc.code == PRECONDITION:
                continue
            return "issue tracker lookup failed"
        except Exception:  # noqa: BLE001 - fail closed on unexpected store failure
            return "issue tracker lookup failed"
        if type(task) is dict and task.get("state") != "closed":
            return None
    return "issue reference not found or closed in project store"


def _verify_issue_refs_file(refs: list[str], proj, issue_file: str) -> str | None:
    """Verify at least one ref is listed in a confined `.shit/` open-issues JSON file."""
    if proj is None:
        return "issue lookup mode file requires an initialized project store"
    if not issue_file.startswith(".shit/"):
        return "issue lookup file must stay under .shit"
    rel = issue_file[len(".shit/") :]
    try:
        raw = proj.read(rel, limit=MAX_ISSUE_FILE_BYTES)
        doc = records.parse_value(raw, MAX_ISSUE_FILE_BYTES, 4)
    except (ShitError, ContractError, OSError, ValueError):
        return "issue lookup file could not be verified"
    if (
        type(doc) is not dict
        or set(doc) != {"open"}
        or type(doc["open"]) is not list
        or len(doc["open"]) > MAX_ISSUE_FILE_ENTRIES
        or any(type(item) is not str for item in doc["open"])
    ):
        return "issue lookup file is malformed"
    open_set = set(doc["open"])
    if any(ref in open_set for ref in refs):
        return None
    return "issue reference is not open in issue lookup file"


def _check_model(
    model: object,
    client: str | None,
    kind: str | None,
    policy: dict,
    cyber_model: str | None,
    reasons: list[str],
) -> None:
    """Validate the requested model against required, allowed, denied, and cyber-tier rules."""
    model_missing = model is None or (type(model) is str and not model.strip())
    applies_allowlist = any(
        scope is not None and scope in policy["allowed_models"]
        for scope in ("*", client, kind)
    )
    if model_missing:
        if policy["require_model"]:
            reasons.append("model is required")
        elif applies_allowlist:
            reasons.append("model is required by allowed_models policy")
        elif cyber_model is not None:
            reasons.append("model is required when cyber_model is configured")
        return

    if type(model) is not str or len(model) > MAX_MODEL_CHARS:
        reasons.append("model name is invalid")
        return
    try:
        check_text(model)
    except ContractError:
        reasons.append("model name contains forbidden characters")
        return
    if "\n" in model or model != model.strip() or model in routing.SENTINELS:
        reasons.append("model name is invalid")
        return

    if any(routing.same_model(model, bad) for bad in policy["denied_models"]):
        reasons.append("model is denied by policy")

    for scope in ("*", client, kind):
        if (
            scope is not None
            and scope in policy["allowed_models"]
            and model not in policy["allowed_models"][scope]
        ):
            reasons.append("model is not allowed by policy")
            break

    if (
        cyber_model is not None
        and routing.same_model(model, cyber_model)
        and (
            kind is None
            or kind not in policy["security_kinds"]
            or not routing.is_cyber_model(model, cyber_model)
        )
    ):
        reasons.append(
            "cyber model requires an allowed security worker kind and exact model id"
        )


def _check_capabilities(
    client: str,
    kind: str | None,
    policy: dict,
    capability_overrides: dict | None,
    reasons: list[str],
) -> None:
    """Check required adapter controls against adapters.capabilities()."""
    required = []
    for scope in ("*", kind):
        if scope is not None and scope in policy["require_capabilities"]:
            for control in policy["require_capabilities"][scope]:
                if control not in required:
                    required.append(control)
    if not required:
        return
    try:
        table = adapters.capabilities(overrides=capability_overrides)
    except (ContractError, ValueError, TypeError):
        reasons.append("adapter capability table could not be verified")
        return
    client_caps = table.get(client)
    if client_caps is None:
        reasons.append("client has no declared control capabilities")
        return
    for control in required:
        if client_caps.get(control) != "prevention":
            reasons.append(f"client lacks required capability: {control}")


def check_brief(
    client: object,
    model: object,
    text: object,
    *,
    kind: object = None,
    settings: dict | None = None,
    project=None,
    issue_lookup=None,
    privacy_terms: tuple[str, ...] = (),
    capability_overrides: dict | None = None,
    data_class: str | None = None,
    target_paths: Sequence[object] = (),
    repo_root: Path | None = None,
    repo_root_fd: int | None = None,
    repo: str | None = None,
    classifier_probes: Mapping[str, Any] | None = None,
) -> Result:
    """Run dispatch policy checks over `text`. Never raises: any error fails closed as deny."""
    try:
        if settings is None:
            resolved_settings = default_settings()
        elif type(settings) is dict:
            resolved_settings = settings
        else:
            return Result(False, ("dispatch check settings are invalid",))

        try:
            policy = _validate_policy(resolved_settings.get("dispatch_check"))
        except ContractError as exc:
            return Result(False, (sanitize_reason(str(exc)),))

        has_target_paths = isinstance(target_paths, (str, bytes, bytearray)) or bool(
            target_paths
        )
        dlp_active = (
            "dlp" in resolved_settings
            or data_class is not None
            or repo is not None
            or has_target_paths
        )
        dlp_cfg: dlp_policy.DlpPolicy | None = None
        if dlp_active:
            try:
                dlp_cfg = dlp_policy.policy_from_dict(resolved_settings.get("dlp"))
            except ContractError as exc:
                return Result(False, (sanitize_reason(str(exc)),))

        routing_cfg = resolved_settings.get("routing")
        cyber_model = None
        if type(routing_cfg) is dict and type(routing_cfg.get("cyber_model")) is str:
            cyber_model = routing_cfg["cyber_model"]

        rule_ids: list[str] = []
        rule_reasons: list[str] = []

        def _add(rule_id: str, reason: str) -> None:
            rule_ids.append(rule_id)
            rule_reasons.append(reason)

        valid_client: str | None = None
        if (
            type(client) is not str
            or not client
            or client != client.strip()
            or client not in policy["clients"]
        ):
            _add("unknown-client", "unknown or disallowed client")
        else:
            valid_client = client

        valid_kind: str | None = None
        if kind is None or (type(kind) is str and not kind):
            if policy["require_kind"]:
                _add("missing-kind", "worker kind is required")
        elif (
            type(kind) is not str
            or kind != kind.strip()
            or kind not in policy["worker_kinds"]
        ):
            _add("unknown-kind", "unknown or disallowed worker kind")
        else:
            valid_kind = kind

        model_reasons: list[str] = []
        _check_model(
            model, valid_client, valid_kind, policy, cyber_model, model_reasons
        )
        for mr in model_reasons:
            if "cyber" in mr:
                _add("cyber-model", mr)
            elif "denied" in mr:
                _add("denied-model", mr)
            elif "required" in mr:
                _add("no-model", mr)
            else:
                _add("unknown-model", mr)

        if valid_client is not None:
            cap_reasons: list[str] = []
            _check_capabilities(
                valid_client, valid_kind, policy, capability_overrides, cap_reasons
            )
            for cr in cap_reasons:
                _add("missing-capability", cr)

        brief_sha256 = ""
        normalized_brief: str | None = None
        if type(text) is not str:
            _add("brief-invalid", "brief must be text")
        else:
            raw_bytes = text.encode("utf-8", "surrogatepass")
            if len(raw_bytes) > policy["max_brief_bytes"]:
                _add("brief-invalid", "brief file exceeds size limit")
            else:
                normalized = _check_brief_characters(text)
                if normalized is None:
                    _add("brief-invalid", "brief contains forbidden characters")
                elif not normalized.strip():
                    _add("brief-invalid", "brief is empty")
                else:
                    normalized_brief = normalized
                    try:
                        brief_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
                    except UnicodeEncodeError:
                        _add("brief-invalid", "brief file is not valid UTF-8")
                    if policy["strict_brief_format"]:
                        try:
                            brief.parse(text)
                        except ContractError:
                            _add(
                                "strict-brief-format",
                                "brief failed structured brief validation",
                            )

                    if policy["privacy_scan"] and not dlp_active:
                        hits = privacy.scan_text(normalized, terms=privacy_terms)
                        if hits:
                            categories = list(
                                dict.fromkeys(
                                    label.split(" ", 1)[0] for _, label in hits
                                )
                            )
                            for cat in categories:
                                _add(
                                    "privacy-scan",
                                    f"brief contains sensitive content ({cat})",
                                )

                    visible = _visible_lines(normalized)
                    if visible is None:
                        _add(
                            "brief-invalid",
                            "brief contains an unterminated HTML comment",
                        )
                    else:
                        declared_role, declared_class, header_err = (
                            _extract_brief_headers(visible)
                        )
                        if header_err is not None:
                            _add("role-mismatch", header_err)
                        else:
                            hdr_reasons: list[str] = []
                            _check_brief_headers(
                                declared_role,
                                declared_class,
                                valid_kind,
                                model,
                                policy,
                                cyber_model,
                                hdr_reasons,
                            )
                            for hr in hdr_reasons:
                                _add("role-mismatch", hr)

                        if policy["require_issue_ref"]:
                            refs = _extract_issue_refs(
                                visible,
                                policy["issue_patterns"],
                                policy["issue_ref_header_lines"],
                            )
                            if not refs:
                                _add(
                                    "missing-issue-ref",
                                    "brief is missing a required issue reference",
                                )
                            elif issue_lookup is not None:
                                err = _verify_issue_refs_callable(refs, issue_lookup)
                                if err is not None:
                                    _add("unverified-issue-ref", err)
                            elif policy["issue_lookup"] == "store":
                                err = _verify_issue_refs_store(refs, project)
                                if err is not None:
                                    _add("unverified-issue-ref", err)
                            elif policy["issue_lookup"] == "file":
                                err = _verify_issue_refs_file(
                                    refs, project, policy["issue_file"]
                                )
                                if err is not None:
                                    _add("unverified-issue-ref", err)
                            elif policy["issue_lookup"] != "pattern_only":
                                _add(
                                    "unverified-issue-ref",
                                    "unsupported issue lookup mode",
                                )

        effective_data_class = ""
        warnings: tuple[str, ...] = ()
        target_path_sha256: tuple[tuple[str, str], ...] = ()
        if dlp_cfg is not None:
            tracker_cfg = resolved_settings.get("tracker")
            tracker_repo = (
                tracker_cfg.get("repository")
                if type(tracker_cfg) is dict
                and type(tracker_cfg.get("repository")) is str
                else None
            )
            dlp_decision = dlp_policy.evaluate_dlp(
                dlp_cfg,
                valid_client if valid_client is not None else client,
                normalized_brief if normalized_brief is not None else "",
                repo=repo,
                tracker_repo=tracker_repo,
                data_class=data_class,
                target_paths=target_paths,
                repo_root=repo_root,
                repo_root_fd=repo_root_fd,
                privacy_terms=privacy_terms,
                classifier_probes=classifier_probes,
                scan_content=normalized_brief is not None,
            )
            effective_data_class = dlp_decision.effective_class
            if dlp_decision.path_result is not None:
                target_path_sha256 = dlp_decision.path_result.path_digests
            for dlp_rule, dlp_reason in dlp_decision.findings:
                _add(dlp_rule, dlp_reason)

            kept_rules, kept_reasons, _, warn_rules = dlp_policy.apply_rule_strictness(
                dlp_cfg, effective_data_class, rule_ids, rule_reasons
            )
            warn_set = set(warn_rules) - dlp_policy.IMMUTABLE_BLOCK_RULES
            final_reasons: list[str] = []
            final_warnings: list[str] = []
            for r_id, r_msg in zip(kept_rules, kept_reasons, strict=True):
                if r_id in warn_set:
                    final_warnings.append(r_msg)
                else:
                    final_reasons.append(r_msg)
            clean_reasons = tuple(
                dict.fromkeys(sanitize_reason(r) for r in final_reasons)
            )
            warnings = tuple(dict.fromkeys(sanitize_reason(w) for w in final_warnings))
        else:
            clean_reasons = tuple(
                dict.fromkeys(sanitize_reason(r) for r in rule_reasons)
            )

        return Result(
            len(clean_reasons) == 0,
            clean_reasons,
            brief_sha256=brief_sha256,
            warnings=warnings,
            effective_data_class=effective_data_class,
            target_path_sha256=target_path_sha256,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected failure
        return Result(
            False,
            (sanitize_reason(f"dispatch check failed closed ({type(exc).__name__})"),),
        )


def check_brief_file(
    client: object,
    model: object,
    brief_path: object,
    *,
    kind: object = None,
    settings: dict | None = None,
    project=None,
    issue_lookup=None,
    privacy_terms: tuple[str, ...] = (),
    capability_overrides: dict | None = None,
    cwd: str | None = None,
    data_class: str | None = None,
    target_paths: Sequence[object] = (),
    repo_root: Path | None = None,
    repo_root_fd: int | None = None,
    repo: str | None = None,
    classifier_probes: Mapping[str, Any] | None = None,
) -> Result:
    """Safely read `brief_path` (bounded, no symlinks/FIFOs/hardlinks) and run `check_brief`."""
    try:
        if settings is None:
            resolved_settings = default_settings()
        elif type(settings) is dict:
            resolved_settings = settings
        else:
            return Result(False, ("dispatch check settings are invalid",))

        try:
            policy = _validate_policy(resolved_settings.get("dispatch_check"))
        except ContractError as exc:
            return Result(False, (sanitize_reason(str(exc)),))

        if cwd is not None:
            try:
                verify_dir_nofollow(cwd, label="brief working directory")
            except FileCheckError as exc:
                return Result(False, (sanitize_reason(exc.reason),))

        try:
            raw = read_regular_bounded(
                brief_path, policy["max_brief_bytes"], label="brief", cwd=cwd
            )
        except FileCheckError as exc:
            return Result(False, (sanitize_reason(exc.reason),))

        if b"\x00" in raw:
            return Result(False, ("brief contains forbidden characters",))
        try:
            text = decode(raw)
        except ContractError:
            return Result(False, ("brief file is not valid UTF-8",))

        return check_brief(
            client,
            model,
            text,
            kind=kind,
            settings=resolved_settings,
            project=project,
            issue_lookup=issue_lookup,
            privacy_terms=privacy_terms,
            capability_overrides=capability_overrides,
            data_class=data_class,
            target_paths=target_paths,
            repo_root=repo_root,
            repo_root_fd=repo_root_fd,
            repo=repo,
            classifier_probes=classifier_probes,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected failure
        return Result(
            False,
            (sanitize_reason(f"dispatch check failed closed ({type(exc).__name__})"),),
        )
