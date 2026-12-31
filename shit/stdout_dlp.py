"""Streaming real-time worker stdout and artifact DLP redactor (issue #434).

Deterministic Tier-0 redactor (100% offline, Python stdlib only, zero GPU assumption)
sharing secret and custom-term rules with `shit/privacy.py` and `shit/dlp_policy.py` (#425)
to mask or block sensitive spans before logs, reports, or forge comments are emitted.

Key guarantees:
- Split-boundary safety: `StreamRedactor` maintains a bounded sliding overlap window measured over
  visible (non-invisible) characters and holds open partial secret/PEM/JWT/URL-credential anchors
  up to `MAX_ANCHOR_LOOKBACK` visible characters so secrets split across arbitrary chunk boundaries
  (even 1 byte at a time, or padded with zero-width characters) are caught and replaced with
  deterministic `[REDACTED:<class>]` placeholders (or raise `DlpBlockedError` in `mode="block"`).
- Multi-line PEM private keys: once a PEM opening marker appears, all
  subsequent bytes until the matching PEM closing marker (or EOF) collapse into one
  `[REDACTED:private-key]` with bounded memory.
- Obfuscation resistance: consecutive invisible/zero-width runs are collapsed to bounded length and
  detection runs on both raw text and an NFKD + invisible-stripped projection mapped back to raw
  offsets in linear O(n) time.
- Shared `[dlp]` rules: accepts an optional `dlp_policy.DlpPolicy` (incorporating `custom_terms`),
  shares `privacy.CONTENT_RULES`, and supports configurable deny files (`SHIT_DENY_FILE` /
  `SHIT_DENY_TERMS` by default, fail-closed on untrusted paths or invalid term lengths).
- Zero secret echo: `RedactionSummary` and errors report only redaction classes and counts, never
  matched secret text.
- Safe artifact I/O: `redact_file` opens sources with `O_NOFOLLOW | O_NONBLOCK`, verifies regular
  single-link files, enforces byte limits, and writes atomically with mode `0600`.
"""

from __future__ import annotations

import contextlib
import errno
import ipaddress
import math
import os
import re
import secrets
import stat
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from . import dlp_policy, privacy
from .errors import CONFINEMENT, FAILED_CLOSED, INPUT_LIMIT, ShitError, rejected

DEFAULT_OVERLAP_CHARS = 256
MIN_OVERLAP_CHARS = 64
MAX_OVERLAP_CHARS = 4096
MAX_WINDOW_STEP = 16_384
MAX_TOKEN_HOLD = 1024
_MAX_ANSI_RUN = 256
MAX_ANCHOR_LOOKBACK = 4096
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_DENY_BYTES = 65_536
MAX_DENY_TERMS = 500
MIN_DENY_TERM_LEN = 3
MAX_DENY_TERM_LEN = 200
PEM_END_OVERLAP = 96

MODES: tuple[str, ...] = ("mask", "block")
DEFAULT_ENV_DENY_FILE = privacy.ENV_DENY
DEFAULT_ENV_DENY_INLINE = "SHIT_DENY_TERMS"

# Approved synthetic placeholders that are never treated as real personal identifiers.
BUILTIN_ALLOW_TERMS: frozenset[str] = frozenset({"N0CALL", "N0TST", "FN31pr", "W3C"})
_PLACEHOLDER_USERS: frozenset[str] = frozenset({"user", "someone", "runner", "ci"})
_INVISIBLE_CATS: frozenset[str] = frozenset({"Cc", "Cf", "Mn", "Me"})
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

# ---- Shared secret patterns (reusing shit.privacy.CONTENT_RULES + structured streaming rules) ----

_B = r"(?<![A-Za-z0-9])"
_PRIVACY_TOKEN_RULES: tuple[re.Pattern[str], ...] = tuple(
    pattern
    for label, pattern in privacy.CONTENT_RULES
    if label == "token" and "eyJ" not in pattern.pattern
)
_PRIVACY_SESSION_RULES: tuple[re.Pattern[str], ...] = tuple(
    pattern for label, pattern in privacy.CONTENT_RULES if label == "session-url"
)
_EXTRA_SECRET_SHAPES: tuple[re.Pattern[str], ...] = (
    re.compile(rf"{_B}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{20,}}"),
    re.compile(rf"{_B}github_pat_[A-Za-z0-9_]{{20,}}"),
    re.compile(rf"{_B}glpat-[A-Za-z0-9_-]{{16,}}"),
    re.compile(rf"{_B}npm_[A-Za-z0-9]{{30,}}"),
    re.compile(rf"{_B}[sr]k_(?:live|test)_[A-Za-z0-9]{{16,}}"),
    re.compile(rf"{_B}sk-[A-Za-z0-9_-]{{20,}}"),
    re.compile(rf"{_B}xox[abprs]-[A-Za-z0-9-]{{10,}}"),
    re.compile(rf"{_B}dp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{{20,}}"),
    re.compile(
        rf"{_B}(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{{16}}(?![A-Z0-9])"
    ),
)
_NON_PEM_SECRET_SHAPES: tuple[re.Pattern[str], ...] = (
    _PRIVACY_TOKEN_RULES + _EXTRA_SECRET_SHAPES
)

_PEM_BEGIN = re.compile(
    r"(?<!-)-{3,10}[ \t]{0,5}BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?[ \t]{0,5}-{3,10}",
    re.IGNORECASE,
)
_PEM_END = re.compile(
    r"(?<!-)-{3,10}[ \t]{0,5}END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?[ \t]{0,5}-{3,10}",
    re.IGNORECASE,
)
_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
)
_AUTH_HEADER = re.compile(
    r"(?i)\bauthorization[ \t]{0,3}[:=][ \t]{0,3}(?:bearer|basic|token|digest)[ \t]{1,3}[^\s'\"`]{6,}"
)
_BEARER = re.compile(r"(?i)\bbearer[ \t]{1,3}[A-Za-z0-9._~+/=-]{16,}")
_BASIC = re.compile(r"(?i)\bbasic[ \t]{1,3}[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_URL_CRED = re.compile(
    r"(?i)\b(?:https?|ftp|ssh|postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://([^\s/@:]{1,64}:[^\s/@]{4,128})@"
)
_SECRET_KEY = r"password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential"
# A quoted JSON key is enough context even for a one-digit PIN. Match fields
# inside log lines without requiring the surrounding text to parse as JSON.
_JSON_KEY = rf'(?i)"(?:{_SECRET_KEY}|pin)"[ \t\r\n]*'
_JSON_ASSIGN = re.compile(
    _JSON_KEY + r":[ \t\r\n]*"
    r'(?:"((?:[^"\\\r\n]|\\[^\r\n])+)(?=")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))'
)
_REDACTED_PLACEHOLDER = re.compile(r"\[REDACTED(?::[A-Za-z0-9_-]+)?\]")
_ASSIGN = re.compile(
    rf"(?i)(?:{_SECRET_KEY})[\w-]{{0,20}}"
    r"['\"`]?[ \t]{0,3}[:=][ \t]{0,3}['\"`]?([A-Za-z0-9+/_.=~!@#$%^&*-]{12,})"
)

_CONT_ALNUM: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
_CONT_ALNUM_UNDER: frozenset[str] = _CONT_ALNUM | frozenset("_")
_CONT_ALNUM_DASH: frozenset[str] = _CONT_ALNUM | frozenset("-")
_CONT_ALNUM_UNDER_DASH: frozenset[str] = _CONT_ALNUM | frozenset("_-")
_CONT_BASE64: frozenset[str] = _CONT_ALNUM | frozenset("+/=")
_CONT_JWT: frozenset[str] = _CONT_ALNUM | frozenset("_.-")
_CONT_OPAQUE: frozenset[str] = _CONT_ALNUM | frozenset("._~+/=-")
_CONT_ASSIGN: frozenset[str] = _CONT_ALNUM | frozenset("+/_.=~!@#$%^&*-")

_JWT_TAIL_RUN = re.compile(r"[A-Za-z0-9_.-]+$")

_PARTIAL_TAIL_ANCHORS: tuple[re.Pattern[str], ...] = (
    # Preserve the opening key quote across indentation and incomplete strings.
    re.compile(_JSON_KEY + r'(?::[ \t\r\n]*(?:"(?:[^"\\\r\n]|\\[^\r\n])*\\?|-?)?)?\Z'),
    # Partial PEM header (opening dashes + optional BEGIN ... up to 110 chars without newline)
    re.compile(r"(?i)(?<!-)-{3,10}[ \t]{0,5}(?:[A-Z0-9 -]{0,100})?$"),
    # Partial URL with credentials before '@'
    re.compile(
        r"(?i)\b(?:https?|ftp|ssh|postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://[^\s/@]{0,220}$"
    ),
    # Partial known token prefixes
    re.compile(
        rf"{_B}(?:gh[pousr]_|github_pat_|glpat-|npm_|AIza|xox[abprs]-|dp\.(?:pt|st|sa|ct)\.|sk-|[sr]k_(?:live|test)_)"
        r"[A-Za-z0-9_.-]{0,240}$"
    ),
    # Partial auth header / bearer / basic / secret assignment on the current line
    re.compile(
        r"(?i)\b(?:authorization|bearer|basic|password|passwd|passphrase|secret|token|"
        r"api[_-]?key|private[_-]?key|access[_-]?key|credential)[^\n]{0,260}$"
    ),
    # Partial Unix/Windows home-directory paths
    re.compile(r"(?i)/(?:home|Users)/[A-Za-z][A-Za-z0-9._-]{0,63}$"),
    re.compile(r"(?i)[A-Za-z]:\\Users\\[A-Za-z][A-Za-z0-9._-]{0,63}$"),
    # Partial machine-id / serial labels
    re.compile(
        r"(?i)\b(?:serial(?:[ \t]+(?:number|no\.?|num))?|service[ \t]+tag|asset[ \t]+tag|s/n)[^\n]{0,64}$"
    ),
    # Partial dotted hostname (private internal host up to 8 labels)
    re.compile(
        r"(?i)(?<![A-Za-z0-9.-])[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{0,63}){1,8}$"
    ),
    # Partial private IPv6 with optional %zone suffix
    re.compile(
        r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]{0,32})?$"
    ),
)

# ---- Private network / host / identifier patterns ------------------------------------------------

_UUID = re.compile(
    r"(?<![0-9A-Fa-f-])[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}(?![0-9A-Fa-f-])",
    re.IGNORECASE,
)
_PRIVATE_IPV4 = re.compile(
    r"(?<![0-9.])(?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"|192\.168"
    r"|172\.(?:1[6-9]|2\d|3[01])"
    r"|169\.254"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))"
    r"\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"
)
_IPV6_CANDIDATE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]{1,32})?(?![0-9A-Fa-f:])"
)
_PRIVATE_HOST = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9][a-z0-9-]{0,62}){0,5}"
    r"\.(?:lan|local|internal|home|corp|intranet|ts\.net|tailscale\.net|home\.arpa)(?![A-Za-z0-9.-])"
)
_MACHINE_ID = re.compile(
    r"(?i)\b(?:serial(?:[ \t]+(?:number|no\.?|num))?|service[ \t]+tag|asset[ \t]+tag|s/n)[ \t]*[:#=][ \t]*"
    r"(?=[A-Z0-9-]*\d)[A-Z0-9-]{6,40}"
)
_HOME_PATH = re.compile(
    r"(?i)(?:/(?:home|Users)/([A-Za-z][A-Za-z0-9._-]{0,63})/|[A-Za-z]:\\Users\\([A-Za-z][A-Za-z0-9._-]{0,63})\\)"
)
_CALLSIGN_CTX = re.compile(
    r"(?i)\b(?:call[ \t]*sign|de)[ \t:=]+([A-Z]{1,2}[0-9][A-Z]{1,3})(?![A-Za-z0-9])"
)
_CALLSIGN_STRICT = re.compile(r"\b(?:[AKNW][A-Z]?)[0-9][A-Z]{2,3}\b")
_GRID_CTX = re.compile(
    r"(?i)\b(?:grid(?:[ \t]*square)?|locator|maidenhead)[ \t:=]+([A-R]{2}[0-9]{2}(?:[A-X]{2})?)(?![A-Za-z0-9])"
)
_GRID6 = re.compile(r"(?<![A-Za-z0-9])[A-R]{2}[0-9]{2}[a-x]{2}(?![A-Za-z0-9])")

_CLASS_PRIORITY: Mapping[str, int] = {
    "private-key": 0,
    "secret": 1,
    "jwt": 2,
    "bearer": 3,
    "url-credential": 4,
    "assignment": 5,
    "session-url": 6,
    "private-term": 7,
    "machine-id": 8,
    "private-ip": 9,
    "private-host": 10,
    "callsign": 11,
    "grid-square": 12,
    "home-path": 13,
}


class DlpRedactionError(ShitError):
    """Fail-closed error in stdout/artifact DLP configuration or file I/O."""

    def __init__(self, message: str, *, code: int = CONFINEMENT) -> None:
        super().__init__(code, message)


class DlpBlockedError(DlpRedactionError):
    """Raised in `mode='block'` when a secret or private-term shape is detected. Never echoes raw text."""

    def __init__(self, classes: tuple[str, ...]) -> None:
        self.classes = tuple(sorted(set(classes)))
        label = ", ".join(self.classes) if self.classes else "secret"
        super().__init__(f"stdout DLP blocked output ({label})", code=FAILED_CLOSED)


@dataclass(frozen=True)
class RedactionSummary:
    """Counts-only redaction summary. Never holds raw secret or private text."""

    counts: tuple[tuple[str, int], ...] = ()
    total: int = 0
    chars_in: int = 0
    chars_out: int = 0
    chunks: int = 0
    blocked: bool = False

    @property
    def redacted(self) -> bool:
        return self.total > 0

    @property
    def classes(self) -> tuple[str, ...]:
        return tuple(cls for cls, count in self.counts if count > 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted": self.redacted,
            "blocked": self.blocked,
            "total": self.total,
            "counts": dict(self.counts),
            "classes": list(self.classes),
            "chars_in": self.chars_in,
            "chars_out": self.chars_out,
            "chunks": self.chunks,
        }


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    cls: str
    hold_start: int = -1
    constituents: tuple[tuple[int, int, str], ...] = ()
    json_number: bool = False

    @property
    def anchor_start(self) -> int:
        return self.start if self.hold_start < 0 else min(self.start, self.hold_start)

    @property
    def members(self) -> tuple[tuple[int, int, str], ...]:
        return (
            self.constituents
            if self.constituents
            else ((self.start, self.end, self.cls),)
        )


def placeholder_for(cls: str) -> str:
    """Return the deterministic placeholder for a redaction class."""
    return f"[REDACTED:{cls}]"


def _is_invisible(ch: str) -> bool:
    return ch not in ("\n", "\r") and unicodedata.category(ch) in _INVISIBLE_CATS


_ANSI_START = re.compile(r"[\x1b\x90\x98\x9b\x9d-\x9f]")


def _ansi_step(state: str, ch: str) -> str | None:
    """Return the next state, empty on completion, or None for ordinary text."""
    if state in ("osc", "string", "osc-esc", "string-esc"):
        osc = state.startswith("osc")
        if (
            ch == "\x9c"
            or (osc and ch == "\x07")
            or (state.endswith("-esc") and ch == "\\")
        ):
            return ""
        if ch == "\x1b":
            return "osc-esc" if osc else "string-esc"
        return "osc" if osc else "string"
    if ch == "\x1b":
        return "esc"
    if ch == "\x9b" or (state == "esc" and ch == "["):
        return "csi"
    if ch == "\x9d" or (state == "esc" and ch == "]"):
        return "osc"
    if ch in "\x90\x98\x9e\x9f" or (state == "esc" and ch in "PX^_"):
        return "string"
    # Only the first byte after ESC can introduce CSI or a control string.
    # Other ESC sequences allow intermediates and a wider final range than CSI.
    if state in ("esc", "esc-intermediate"):
        if " " <= ch <= "/":
            return "esc-intermediate"
        if "0" <= ch <= "~":
            return ""
    if state == "csi" and "0" <= ch <= "?":
        return state
    if state in ("csi", "intermediate"):
        if " " <= ch <= "/":
            return "intermediate"
        if "@" <= ch <= "~":
            return ""
    return None


def _outside_ansi(text: str) -> Iterator[tuple[int, str]]:
    """Yield original character offsets outside terminal controls."""
    if not _ANSI_START.search(text):
        yield from enumerate(text)
        return
    state = ""
    for idx, ch in enumerate(text):
        following = _ansi_step(state, ch)
        if following is None:
            yield idx, ch
        state = following or ""


def _matches_charset(ch: str, charset: frozenset[str]) -> bool:
    if ch in charset or _is_invisible(ch):
        return True
    norm = unicodedata.normalize("NFKD", ch)
    return bool(norm) and all(c in charset or _is_invisible(c) for c in norm)


def _matches_auth_continuation(ch: str) -> bool:
    if _is_invisible(ch):
        return True
    norm = unicodedata.normalize("NFKD", ch)
    return bool(norm) and all(
        (not c.isspace() and c not in "'\"`") or _is_invisible(c) for c in norm
    )


def _continuation_predicate(matched_text: str, cls: str) -> Callable[[str], bool]:
    if cls == "assignment":
        return lambda ch: _matches_charset(ch, _CONT_ASSIGN)
    if cls == "jwt":
        return lambda ch: _matches_charset(ch, _CONT_JWT)
    norm, _ = _normalize_with_map(matched_text)
    lower = norm.lower()
    if cls == "bearer":
        if lower.startswith("authorization"):
            return _matches_auth_continuation
        charset = _CONT_BASE64 if lower.startswith("basic") else _CONT_OPAQUE
        return lambda ch: _matches_charset(ch, charset)
    if cls == "secret":
        if norm.startswith(
            (
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "npm_",
                "dp.",
                "sk_live_",
                "sk_test_",
                "rk_live_",
                "rk_test_",
            )
        ):
            charset = _CONT_ALNUM
        elif norm.startswith("github_pat_"):
            charset = _CONT_ALNUM_UNDER
        elif norm.startswith(("glpat-", "sk-", "AIza")):
            charset = _CONT_ALNUM_UNDER_DASH
        elif norm.startswith(("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-")):
            charset = _CONT_ALNUM_DASH
        else:
            charset = _CONT_ASSIGN
        return lambda ch: _matches_charset(ch, charset)
    return lambda ch: _matches_charset(ch, _CONT_OPAQUE)


def _reaches_span_end(buf: str, ce: int, sp_end: int) -> bool:
    return ce == sp_end or (
        0 <= ce < sp_end
        and all(_is_invisible(c) for _, c in _outside_ansi(buf[ce:sp_end]))
    )


def _span_continuation_predicate(buf: str, sp: _Span) -> Callable[[str], bool]:
    preds: list[Callable[[str], bool]] = []
    seen: set[tuple[int, int, str]] = set()
    for cs, ce, ccls in sp.members:
        if _reaches_span_end(buf, ce, sp.end) and (cs, ce, ccls) not in seen:
            seen.add((cs, ce, ccls))
            preds.append(_continuation_predicate(buf[cs:ce], ccls))
    if not preds:
        return _continuation_predicate(buf[sp.start : sp.end], sp.cls)
    if len(preds) == 1:
        return preds[0]
    pred_tuple = tuple(preds)
    return lambda ch: any(pred(ch) for pred in pred_tuple)


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_secret_value(raw: str) -> bool:
    value = raw.rstrip(".,;:!)")
    if len(value) < 12:
        return False
    low = value.lower()
    if low.startswith("[redacted:") or low in (
        "changeme1234",
        "placeholder123",
        "example_value_1",
    ):
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    return (
        has_digit and has_alpha and len(set(value)) >= 6 and _entropy(value) >= 2.8
    ) or (len(value) >= 20 and _entropy(value) >= 3.8)


def _normalize_with_map(text: str) -> tuple[str, list[int]]:
    chars: list[str] = []
    idx_map: list[int] = []
    for orig_idx, ch in _outside_ansi(text):
        if _is_invisible(ch):
            continue
        expanded = unicodedata.normalize("NFKD", ch)
        for out_ch in expanded:
            if _is_invisible(out_ch):
                continue
            chars.append(out_ch)
            idx_map.append(orig_idx)
    return "".join(chars), idx_map


def _skip_in_custom_term(ch: str) -> bool:
    # A tab is a word separator in configured multi-word terms.
    return ch != "\t" and _is_invisible(ch)


def _normalize_casefold_with_map(text: str) -> tuple[str, list[int]]:
    """Return (NFKD + invisible-stripped + casefolded text, map from folded index -> raw index)."""
    chars: list[str] = []
    idx_map: list[int] = []
    for orig_idx, ch in _outside_ansi(text):
        if _skip_in_custom_term(ch):
            continue
        expanded = unicodedata.normalize("NFKD", ch).casefold()
        for out_ch in expanded:
            if _skip_in_custom_term(out_ch):
                continue
            chars.append(out_ch)
            idx_map.append(orig_idx)
    return "".join(chars), idx_map


def _fold_deny_term(raw: str) -> str:
    """Fold one deny term via NFKD + invisible/combining-mark stripping + casefold (parity with DlpPolicy)."""
    norm = unicodedata.normalize("NFKD", raw.strip())
    cleaned = "".join(ch for ch in norm if not _skip_in_custom_term(ch))
    return " ".join(cleaned.casefold().split())


def _visible_cut_index(text: str, keep_visible: int) -> int:
    if _ANSI_START.search(text):
        offsets = [i for i, ch in _outside_ansi(text) if not _is_invisible(ch)]
        return offsets[-keep_visible] if len(offsets) >= keep_visible else 0
    visible = 0
    for idx in range(len(text) - 1, -1, -1):
        if not _is_invisible(text[idx]):
            visible += 1
            if visible == keep_visible:
                return idx
    return 0


def _find_open_jwt_tail(buf: str) -> tuple[int, int] | None:
    """Linear-time open partial `eyJ` JWT tail detector returning `(raw_start, norm_len)`."""
    if not buf:
        return None
    last = buf[-1]
    if ord(last) < 128 and last not in _CONT_JWT and not _ANSI_START.search(buf):
        return None
    norm_buf, idx_map = _normalize_with_map(buf)
    if not norm_buf or not idx_map:
        return None
    m = _JWT_TAIL_RUN.search(norm_buf)
    if m is None:
        return None
    run = m.group(0)
    if run.startswith("eyJ"):
        rel = 0
    else:
        dot_pos = run.find(".eyJ")
        if dot_pos < 0:
            return None
        rel = dot_pos + 1
    norm_start = m.start() + rel
    if norm_start >= len(idx_map):
        return None
    return idx_map[norm_start], len(norm_buf) - norm_start


def _is_private_ipv6(token: str) -> bool:
    addr_part = token.split("%", 1)[0]
    if ":" not in addr_part or addr_part.count(":") < 2:
        return False
    try:
        ip = ipaddress.IPv6Address(addr_part)
    except ValueError:
        return False
    return (
        bool(ip.is_private or ip.is_link_local or ip.is_site_local)
        and not ip.is_loopback
        and not ip.is_unspecified
    )


def _merge_policy_terms(
    deny_terms: Sequence[str], policy: dlp_policy.DlpPolicy | None
) -> list[str]:
    merged: list[str] = list(deny_terms)
    if policy is not None:
        if not isinstance(policy, dlp_policy.DlpPolicy):
            raise rejected("stdout_dlp: policy must be a DlpPolicy instance")
        merged.extend(policy.custom_terms)
    return merged


def _compile_deny_patterns(deny_terms: Sequence[str]) -> tuple[re.Pattern[str], ...]:
    if len(deny_terms) > MAX_DENY_TERMS:
        raise rejected(
            f"stdout_dlp: at most {MAX_DENY_TERMS} private deny terms are allowed"
        )
    patterns: list[re.Pattern[str]] = []
    seen: set[str] = set()
    for raw in deny_terms:
        if type(raw) is not str:
            raise rejected("stdout_dlp: private deny terms must be strings")
        term = _fold_deny_term(raw)
        if not term:
            continue
        if len(term) < MIN_DENY_TERM_LEN or len(term) > MAX_DENY_TERM_LEN:
            raise rejected(
                f"stdout_dlp: deny term length must be between {MIN_DENY_TERM_LEN} and {MAX_DENY_TERM_LEN}"
            )
        key = term
        if key in seen:
            continue
        seen.add(key)
        expr = r"[ \t\r\n]+".join(re.escape(part) for part in term.split(" "))
        patterns.append(re.compile(expr))
    return tuple(patterns)


def _open_parent_dir_nofollow(directory: Path | str) -> int:
    """Walk `directory` with O_NOFOLLOW; reject `..` before resolution and verify ancestor trust."""
    raw_str = os.fspath(directory)
    if (
        type(raw_str) is not str
        or not raw_str
        or "\x00" in raw_str
        or ".." in Path(raw_str).parts
    ):
        raise DlpRedactionError("directory path must not contain '..' or NUL bytes")
    abs_dir = Path(raw_str).absolute()
    parts = abs_dir.parts
    if not abs_dir.is_absolute() or not parts or ".." in parts:
        raise DlpRedactionError("invalid directory path")
    uid = os.geteuid()
    try:
        fd = os.open(parts[0], _DIR_FLAGS)
    except OSError:
        raise DlpRedactionError("cannot open filesystem root") from None
    try:
        for part in parts[1:]:
            try:
                nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise DlpRedactionError(
                        "directory path contains a symbolic link or non-directory"
                    ) from None
                raise DlpRedactionError(
                    "cannot open directory without following symlinks"
                ) from None
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise DlpRedactionError("directory path contains a non-directory")
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, uid):
                raise DlpRedactionError("directory ancestor is owned by another user")
            if (info.st_mode & _GROUP_OR_OTHER_WRITE) and not sticky_root:
                raise DlpRedactionError(
                    "directory ancestor is writable by group or others"
                )
        return fd
    except BaseException:
        os.close(fd)
        raise


def load_private_terms_from_env(
    env: Mapping[str, str] | None = None,
    *,
    file_env_var: str = DEFAULT_ENV_DENY_FILE,
    inline_env_var: str = DEFAULT_ENV_DENY_INLINE,
) -> tuple[str, ...]:
    """Load operator-configured deny terms from configured env vars (default SHIT_DENY_FILE / SHIT_DENY_TERMS).

    Fails closed without echoing raw paths or term values if an explicitly configured file is
    missing, symlinked, hardlinked, group/other-writable, oversize, or invalid UTF-8, or if any
    non-empty term length is outside 3..200 NFKC characters.
    """
    source = os.environ if env is None else env
    terms: list[str] = []
    raw_inline = source.get(inline_env_var, "").strip()
    if raw_inline:
        for part in raw_inline.split(","):
            cleaned = _fold_deny_term(part)
            if not cleaned:
                continue
            if len(cleaned) < MIN_DENY_TERM_LEN or len(cleaned) > MAX_DENY_TERM_LEN:
                raise rejected(
                    f"stdout_dlp: inline deny term length must be {MIN_DENY_TERM_LEN}..{MAX_DENY_TERM_LEN}"
                )
            terms.append(cleaned)
    deny_file = source.get(file_env_var, "").strip()
    if deny_file:
        if "\x00" in deny_file or ".." in Path(deny_file).parts:
            raise rejected("stdout_dlp: deny file path must not contain '..' or NUL")
        path = Path(deny_file)
        try:
            parent_fd = _open_parent_dir_nofollow(path.parent)
        except DlpRedactionError:
            raise rejected("stdout_dlp: deny file parent check failed") from None
        try:
            try:
                fd = os.open(path.name, _FILE_READ_FLAGS, dir_fd=parent_fd)
            except FileNotFoundError:
                raise rejected("stdout_dlp: deny file does not exist") from None
            except OSError:
                raise rejected("stdout_dlp: cannot open deny file") from None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise rejected("stdout_dlp: deny file must be a regular file")
                if info.st_uid != os.geteuid():
                    raise rejected("stdout_dlp: deny file must be owned by this user")
                if info.st_nlink != 1:
                    raise rejected("stdout_dlp: deny file must not be hardlinked")
                if stat.S_IMODE(info.st_mode) != 0o600:
                    raise rejected(
                        "stdout_dlp: deny file must have exact 0600 permissions"
                    )
                if info.st_size > MAX_DENY_BYTES:
                    raise rejected("stdout_dlp: deny file exceeds size limit")
                raw_bytes = os.read(fd, MAX_DENY_BYTES + 1)
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        if len(raw_bytes) > MAX_DENY_BYTES:
            raise rejected("stdout_dlp: deny file exceeds size limit")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise rejected("stdout_dlp: deny file must be valid UTF-8") from None
        for line in text.splitlines():
            stripped = line.split(" #", 1)[0].strip()
            if not stripped or stripped.startswith("#"):
                continue
            cleaned = _fold_deny_term(stripped)
            if not cleaned:
                continue
            if len(cleaned) < MIN_DENY_TERM_LEN or len(cleaned) > MAX_DENY_TERM_LEN:
                raise rejected(
                    f"stdout_dlp: deny file term length must be {MIN_DENY_TERM_LEN}..{MAX_DENY_TERM_LEN}"
                )
            terms.append(cleaned)
    if len(terms) > MAX_DENY_TERMS:
        raise rejected(
            f"stdout_dlp: configured deny terms exceed maximum ({MAX_DENY_TERMS})"
        )
    return tuple(terms)


def _find_spans_in_view(
    view: str,
    *,
    deny_patterns: Sequence[re.Pattern[str]],
    redact_private: bool,
    allow_upper: frozenset[str],
    allow_exact: frozenset[str],
) -> list[_Span]:
    spans: list[_Span] = []

    for pattern in _NON_PEM_SECRET_SHAPES:
        for m in pattern.finditer(view):
            spans.append(_Span(m.start(), m.end(), "secret"))
    for m in _JWT.finditer(view):
        spans.append(_Span(m.start(), m.end(), "jwt"))
    for pattern in (_AUTH_HEADER, _BEARER, _BASIC):
        for m in pattern.finditer(view):
            spans.append(_Span(m.start(), m.end(), "bearer"))
    for m in _URL_CRED.finditer(view):
        spans.append(
            _Span(m.start(1), m.end(1), "url-credential", hold_start=m.start())
        )
    for m in _JSON_ASSIGN.finditer(view):
        number = m.group(2) is not None
        if not number:
            stripped = m.group(1).strip()
            if not stripped or _REDACTED_PLACEHOLDER.fullmatch(stripped):
                continue
        start, end = m.span(2 if number else 1)
        spans.append(
            _Span(start, end, "assignment", hold_start=m.start(), json_number=number)
        )
    for m in _ASSIGN.finditer(view):
        val = m.group(1)
        if _looks_secret_value(val):
            spans.append(
                _Span(m.start(1), m.end(1), "assignment", hold_start=m.start())
            )
    for pattern in _PRIVACY_SESSION_RULES:
        for m in pattern.finditer(view):
            spans.append(_Span(m.start(), m.end(), "session-url"))

    for pattern in deny_patterns:
        for m in pattern.finditer(view):
            spans.append(_Span(m.start(), m.end(), "private-term"))

    if not redact_private:
        return spans

    uuid_ranges = [(m.start(), m.end()) for m in _UUID.finditer(view)]

    def _inside_uuid(start: int, end: int) -> bool:
        return any(us <= start and end <= ue for us, ue in uuid_ranges)

    for m in _PRIVATE_IPV4.finditer(view):
        spans.append(_Span(m.start(), m.end(), "private-ip"))
    for m in _IPV6_CANDIDATE.finditer(view):
        if _is_private_ipv6(m.group(0)):
            spans.append(_Span(m.start(), m.end(), "private-ip"))
    for m in _PRIVATE_HOST.finditer(view):
        spans.append(_Span(m.start(), m.end(), "private-host"))
    for m in _MACHINE_ID.finditer(view):
        spans.append(_Span(m.start(), m.end(), "machine-id"))
    for m in _HOME_PATH.finditer(view):
        username = (m.group(1) or m.group(2) or "").lower()
        if username and username not in _PLACEHOLDER_USERS:
            spans.append(_Span(m.start(), m.end(), "home-path"))
    for m in _CALLSIGN_CTX.finditer(view):
        token = m.group(1)
        if token.upper() not in allow_upper and not _inside_uuid(m.start(1), m.end(1)):
            spans.append(_Span(m.start(1), m.end(1), "callsign", hold_start=m.start()))
    for m in _CALLSIGN_STRICT.finditer(view):
        token = m.group(0)
        if token.upper() not in allow_upper and not _inside_uuid(m.start(), m.end()):
            spans.append(_Span(m.start(), m.end(), "callsign"))
    for m in _GRID_CTX.finditer(view):
        token = m.group(1)
        if (
            token not in allow_exact
            and token.upper() not in allow_upper
            and not _inside_uuid(m.start(1), m.end(1))
        ):
            spans.append(
                _Span(m.start(1), m.end(1), "grid-square", hold_start=m.start())
            )
    for m in _GRID6.finditer(view):
        token = m.group(0)
        if (
            token not in allow_exact
            and token.upper() not in allow_upper
            and not _inside_uuid(m.start(), m.end())
        ):
            spans.append(_Span(m.start(), m.end(), "grid-square"))

    return spans


def _merge_spans(spans: list[_Span]) -> list[_Span]:
    if not spans:
        return []
    ordered = sorted(
        spans, key=lambda s: (s.start, -s.end, _CLASS_PRIORITY.get(s.cls, 99))
    )
    merged: list[_Span] = [ordered[0]]
    for span in ordered[1:]:
        prev = merged[-1]
        if span.start < prev.end:
            best_cls = (
                prev.cls
                if _CLASS_PRIORITY.get(prev.cls, 99)
                <= _CLASS_PRIORITY.get(span.cls, 99)
                else span.cls
            )
            combined_members = tuple(dict.fromkeys(prev.members + span.members))
            merged[-1] = _Span(
                prev.start,
                max(prev.end, span.end),
                best_cls,
                hold_start=min(prev.anchor_start, span.anchor_start),
                constituents=combined_members,
                json_number=prev.json_number or span.json_number,
            )
        else:
            merged.append(span)
    return merged


@dataclass
class StreamRedactor:
    """Stateful chunked DLP stream redactor with sliding overlap window and bounded memory."""

    deny_terms: Sequence[str] = ()
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS
    redact_private: bool = True
    overlap_chars: int = DEFAULT_OVERLAP_CHARS
    mode: str = "mask"
    policy: dlp_policy.DlpPolicy | None = None

    _deny_patterns: tuple[re.Pattern[str], ...] = field(init=False, repr=False)
    _allow_exact: frozenset[str] = field(init=False, repr=False)
    _allow_upper: frozenset[str] = field(init=False, repr=False)
    _buf: str = field(init=False, default="", repr=False)
    _in_pem: bool = field(init=False, default=False, repr=False)
    _draining_token_pred: Callable[[str], bool] | None = field(
        init=False, default=None, repr=False
    )
    _invisible_run: int = field(init=False, default=0, repr=False)
    _ansi_state: str = field(init=False, default="", repr=False)
    _ansi_pending: str = field(init=False, default="", repr=False)
    _ansi_run: int = field(init=False, default=0, repr=False)
    _counts: dict[str, int] = field(init=False, default_factory=dict, repr=False)
    _chars_in: int = field(init=False, default=0, repr=False)
    _chars_out: int = field(init=False, default=0, repr=False)
    _chunks: int = field(init=False, default=0, repr=False)
    _blocked: bool = field(init=False, default=False, repr=False)

    def __post_init__(self) -> None:
        if type(self.mode) is not str or self.mode not in MODES:
            raise rejected("stdout_dlp: mode must be mask or block")
        if type(self.overlap_chars) is not int or not (
            MIN_OVERLAP_CHARS <= self.overlap_chars <= MAX_OVERLAP_CHARS
        ):
            raise rejected(
                f"stdout_dlp: overlap_chars must be an integer from {MIN_OVERLAP_CHARS} to {MAX_OVERLAP_CHARS}"
            )
        merged_terms = _merge_policy_terms(self.deny_terms, self.policy)
        self._deny_patterns = _compile_deny_patterns(merged_terms)
        if self._deny_patterns:
            longest_term = max(
                len(_fold_deny_term(t))
                for t in merged_terms
                if type(t) is str and _fold_deny_term(t)
            )
            if longest_term * 2 > self.overlap_chars:
                self.overlap_chars = min(MAX_OVERLAP_CHARS, longest_term * 2)
        allowed = set(BUILTIN_ALLOW_TERMS)
        for item in self.allow_terms:
            if type(item) is str and item.strip():
                allowed.add(item.strip())
        self._allow_exact = frozenset(allowed)
        self._allow_upper = frozenset(x.upper() for x in allowed)

    def _bump(self, cls: str) -> None:
        self._counts[cls] = self._counts.get(cls, 0) + 1
        if self.mode == "block":
            self._blocked = True
            self._buf = ""
            raise DlpBlockedError(tuple(self._counts.keys()))

    def _collapse_invisibles(self, piece: str) -> str:
        out: list[str] = []
        # Tabs carry indentation but do not count toward the visible overlap.
        # Bound each mixed run even when it spans many feed calls.
        run = self._invisible_run
        for ch in piece:
            # Keep short formatting intact. Count neither its bytes nor string
            # payloads toward the visible overlap. Discard oversized controls
            # through their terminator without buffering the remaining bytes.
            following = _ansi_step(self._ansi_state, ch)
            self._ansi_state = following or ""
            if following is not None:
                if self._ansi_run < _MAX_ANSI_RUN:
                    self._ansi_pending += ch
                    self._ansi_run += 1
                    if not following:
                        out.append(self._ansi_pending)
                        self._ansi_pending = ""
                else:
                    self._ansi_pending = ""
                continue
            self._ansi_pending = ""
            if _is_invisible(ch):
                if run == 0 or (ch == "\t" and run < 32):
                    out.append(ch)
                    run += 1
            else:
                out.append(ch)
                run = 0
                self._ansi_run = 0
        self._invisible_run = run
        return "".join(out)

    def _detect_spans(self, text: str) -> list[_Span]:
        raw_spans = _find_spans_in_view(
            text,
            deny_patterns=(),
            redact_private=self.redact_private,
            allow_upper=self._allow_upper,
            allow_exact=self._allow_exact,
        )
        norm_text, idx_map = _normalize_with_map(text)
        if norm_text != text and idx_map:
            norm_spans = _find_spans_in_view(
                norm_text,
                deny_patterns=(),
                redact_private=self.redact_private,
                allow_upper=self._allow_upper,
                allow_exact=self._allow_exact,
            )
            for sp in norm_spans:
                if 0 <= sp.start < len(idx_map) and 0 < sp.end <= len(idx_map):
                    raw_start = idx_map[sp.start]
                    raw_end = idx_map[sp.end - 1] + 1
                    raw_hold = (
                        idx_map[sp.anchor_start]
                        if 0 <= sp.anchor_start < len(idx_map)
                        else raw_start
                    )
                    raw_spans.append(
                        _Span(
                            raw_start,
                            raw_end,
                            sp.cls,
                            hold_start=raw_hold,
                            json_number=sp.json_number,
                        )
                    )
        if self._deny_patterns:
            folded_text, folded_map = _normalize_casefold_with_map(text)
            if folded_text and folded_map:
                for pattern in self._deny_patterns:
                    for m in pattern.finditer(folded_text):
                        if 0 <= m.start() < len(folded_map) and 0 < m.end() <= len(
                            folded_map
                        ):
                            raw_start = folded_map[m.start()]
                            raw_end = folded_map[m.end() - 1] + 1
                            raw_spans.append(_Span(raw_start, raw_end, "private-term"))
        return _merge_spans(raw_spans)

    def _apply_spans(self, text: str, spans: Sequence[_Span]) -> str:
        if not spans:
            return text
        parts: list[str] = []
        cursor = 0
        for sp in spans:
            if sp.start > cursor:
                parts.append(text[cursor : sp.start])
            self._bump(sp.cls)
            marker = placeholder_for(sp.cls)
            parts.append(f'"{marker}"' if sp.json_number else marker)
            cursor = sp.end
        if cursor < len(text):
            parts.append(text[cursor:])
        return "".join(parts)

    def _search_pem(self, pattern: re.Pattern[str]) -> tuple[int, int] | None:
        raw_match = pattern.search(self._buf)
        if raw_match is not None:
            return raw_match.start(), raw_match.end()
        norm_text, idx_map = _normalize_with_map(self._buf)
        if norm_text != self._buf and idx_map:
            norm_match = pattern.search(norm_text)
            if (
                norm_match is not None
                and 0 <= norm_match.start() < len(idx_map)
                and 0 < norm_match.end() <= len(idx_map)
            ):
                return idx_map[norm_match.start()], idx_map[norm_match.end() - 1] + 1
        return None

    def _open_anchor_hold_start(
        self, cut: int, jwt_tail: tuple[int, int] | None = None
    ) -> int:
        earliest = cut
        if (
            jwt_tail is not None
            and jwt_tail[1] <= MAX_ANCHOR_LOOKBACK
            and jwt_tail[0] < earliest
        ):
            earliest = jwt_tail[0]
        lookback_raw = _visible_cut_index(
            self._buf, max(self.overlap_chars, MAX_ANCHOR_LOOKBACK)
        )
        tail = self._buf[lookback_raw:]
        norm_tail, idx_map = _normalize_with_map(tail)
        if not norm_tail or not idx_map:
            return earliest
        if self._deny_patterns:
            # A run of whitespace represents one separator in a folded term.
            # Retain the equivalent overlap, bounded by the anchor lookback.
            remaining = self.overlap_chars
            in_space = False
            for i in range(len(norm_tail) - 1, -1, -1):
                space = norm_tail[i] in " \r\n"
                if not (space and in_space):
                    remaining -= 1
                in_space = space
                if not remaining:
                    break
            earliest = min(earliest, lookback_raw + idx_map[i])
        for pattern in _PARTIAL_TAIL_ANCHORS:
            m = pattern.search(norm_tail)
            if m is not None and 0 <= m.start() < len(idx_map):
                raw_anchor_start = lookback_raw + idx_map[m.start()]
                earliest = min(earliest, raw_anchor_start)
        return earliest

    def _drain_pem_and_emit(self, *, final: bool) -> str:
        out_parts: list[str] = []
        while True:
            if self._draining_token_pred is not None:
                pred = self._draining_token_pred
                buf_len = len(self._buf)
                idx = next(
                    (i for i, ch in _outside_ansi(self._buf) if not pred(ch)), buf_len
                )
                if idx == buf_len:
                    self._buf = ""
                    if final:
                        self._draining_token_pred = None
                    break
                self._buf = self._buf[idx:]
                self._draining_token_pred = None
                continue

            if self._in_pem:
                end_span = self._search_pem(_PEM_END)
                if end_span is not None:
                    self._buf = self._buf[end_span[1] :]
                    self._in_pem = False
                    continue
                if final:
                    self._buf = ""
                    self._in_pem = False
                    break
                keep_start = _visible_cut_index(self._buf, PEM_END_OVERLAP)
                if keep_start > 0:
                    self._buf = self._buf[keep_start:]
                break

            begin_span = self._search_pem(_PEM_BEGIN)
            if begin_span is not None:
                before = self._buf[: begin_span[0]]
                if before:
                    before_spans = self._detect_spans(before)
                    out_parts.append(self._apply_spans(before, before_spans))
                self._bump("private-key")
                out_parts.append(placeholder_for("private-key"))
                self._buf = self._buf[begin_span[1] :]
                self._in_pem = True
                continue

            if final:
                if self._buf:
                    spans = self._detect_spans(self._buf)
                    out_parts.append(self._apply_spans(self._buf, spans))
                    self._buf = ""
                break

            jwt_tail = _find_open_jwt_tail(self._buf)
            precomputed_spans: list[_Span] | None = None
            if jwt_tail is not None and jwt_tail[1] > MAX_ANCHOR_LOOKBACK:
                raw_jwt_start = jwt_tail[0]
                precomputed_spans = self._detect_spans(self._buf)
                covered = any(
                    sp.start <= raw_jwt_start
                    and _reaches_span_end(self._buf, sp.end, len(self._buf))
                    for sp in precomputed_spans
                )
                if not covered:
                    before = self._buf[:raw_jwt_start]
                    if before:
                        before_spans = self._detect_spans(before)
                        out_parts.append(self._apply_spans(before, before_spans))
                    self._bump("jwt")
                    out_parts.append(placeholder_for("jwt"))
                    self._buf = ""
                    self._draining_token_pred = _continuation_predicate("eyJ", "jwt")
                    break

            cut = _visible_cut_index(self._buf, self.overlap_chars)
            if cut <= 0:
                break

            cut = self._open_anchor_hold_start(cut, jwt_tail=jwt_tail)
            if cut <= 0:
                break

            spans = (
                precomputed_spans
                if precomputed_spans is not None
                else self._detect_spans(self._buf)
            )
            emit_spans: list[_Span] = []
            enter_drain: Callable[[str], bool] | None = None
            for sp in spans:
                if sp.end <= cut:
                    emit_spans.append(sp)
                elif sp.anchor_start < cut:
                    if not _reaches_span_end(self._buf, sp.end, len(self._buf)):
                        emit_spans.append(sp)
                        cut = max(cut, sp.end)
                    elif (len(self._buf) - sp.start) >= MAX_TOKEN_HOLD:
                        emit_spans.append(
                            _Span(
                                sp.start,
                                len(self._buf),
                                sp.cls,
                                sp.hold_start,
                                sp.constituents,
                                sp.json_number,
                            )
                        )
                        cut = len(self._buf)
                        enter_drain = _span_continuation_predicate(self._buf, sp)
                    else:
                        cut = sp.anchor_start
                    break

            if cut <= 0:
                break
            prefix = self._buf[:cut]
            out_parts.append(self._apply_spans(prefix, emit_spans))
            self._buf = self._buf[cut:]
            if enter_drain is not None:
                self._draining_token_pred = enter_drain
            break

        emitted = "".join(out_parts)
        self._chars_out += len(emitted)
        return emitted

    def feed(self, chunk: str) -> str:
        """Feed one text chunk and return the safely redacted prefix ready for emission."""
        if not isinstance(chunk, str):
            raise TypeError("chunk must be a str")
        if self._blocked:
            raise DlpBlockedError(tuple(self._counts.keys()))
        self._chunks += 1
        self._chars_in += len(chunk)
        if not chunk:
            return ""
        pieces: list[str] = []
        for offset in range(0, len(chunk), MAX_WINDOW_STEP):
            collapsed = self._collapse_invisibles(
                chunk[offset : offset + MAX_WINDOW_STEP]
            )
            if not collapsed:
                continue
            self._buf += collapsed
            emitted = self._drain_pem_and_emit(final=False)
            if emitted:
                pieces.append(emitted)
        return "".join(pieces)

    def flush(self) -> str:
        """Flush any buffered tail at end-of-stream and return the remaining redacted text."""
        if self._blocked:
            raise DlpBlockedError(tuple(self._counts.keys()))
        self._invisible_run = 0
        self._ansi_state = self._ansi_pending = ""
        self._ansi_run = 0
        return self._drain_pem_and_emit(final=True)

    def summary(self) -> RedactionSummary:
        """Return counts-only summary (never includes raw matched values)."""
        items = tuple(sorted(self._counts.items()))
        return RedactionSummary(
            counts=items,
            total=sum(self._counts.values()),
            chars_in=self._chars_in,
            chars_out=self._chars_out,
            chunks=self._chunks,
            blocked=self._blocked,
        )


def redact_text(
    text: str,
    *,
    deny_terms: Sequence[str] = (),
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS,
    redact_private: bool = True,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
    mode: str = "mask",
    policy: dlp_policy.DlpPolicy | None = None,
) -> tuple[str, RedactionSummary]:
    """One-shot redaction wrapper using `StreamRedactor` (supports `mode='mask'` or `'block'`)."""
    redactor = StreamRedactor(
        deny_terms=deny_terms,
        allow_terms=allow_terms,
        redact_private=redact_private,
        overlap_chars=overlap_chars,
        mode=mode,
        policy=policy,
    )
    out = redactor.feed(text) + redactor.flush()
    return out, redactor.summary()


def scan_for_secrets(
    text: str,
    *,
    deny_terms: Sequence[str] = (),
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS,
    redact_private: bool = True,
    policy: dlp_policy.DlpPolicy | None = None,
) -> RedactionSummary:
    """Return counts-only DLP summary for `text` without exposing matched values."""
    _, summary = redact_text(
        text,
        deny_terms=deny_terms,
        allow_terms=allow_terms,
        redact_private=redact_private,
        policy=policy,
    )
    return summary


def redact_stream(
    src: TextIO,
    dst: TextIO,
    *,
    chunk_size: int = 4096,
    deny_terms: Sequence[str] = (),
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS,
    redact_private: bool = True,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
    mode: str = "mask",
    policy: dlp_policy.DlpPolicy | None = None,
) -> RedactionSummary:
    """Stream text from `src` to `dst`, redacting or blocking in real time with bounded memory."""
    if type(chunk_size) is not int or not (1 <= chunk_size <= MAX_WINDOW_STEP):
        raise rejected(
            f"stdout_dlp: chunk_size must be an integer from 1 to {MAX_WINDOW_STEP}"
        )
    redactor = StreamRedactor(
        deny_terms=deny_terms,
        allow_terms=allow_terms,
        redact_private=redact_private,
        overlap_chars=overlap_chars,
        mode=mode,
        policy=policy,
    )
    while True:
        chunk = src.read(chunk_size)
        if not chunk:
            break
        emitted = redactor.feed(chunk)
        if emitted:
            dst.write(emitted)
    tail = redactor.flush()
    if tail:
        dst.write(tail)
    return redactor.summary()


def redact_file(
    src_path: Path | str,
    dst_path: Path | str,
    *,
    max_bytes: int = MAX_FILE_BYTES,
    deny_terms: Sequence[str] = (),
    allow_terms: Iterable[str] = BUILTIN_ALLOW_TERMS,
    redact_private: bool = True,
    overlap_chars: int = DEFAULT_OVERLAP_CHARS,
    mode: str = "mask",
    policy: dlp_policy.DlpPolicy | None = None,
) -> RedactionSummary:
    """Redact a regular UTF-8 file (`O_NOFOLLOW`, bounded read) and write atomically to `dst_path` (mode 0600)."""
    if type(max_bytes) is not int or not (1 <= max_bytes <= MAX_FILE_BYTES):
        raise rejected(
            f"stdout_dlp: max_bytes must be an integer from 1 to {MAX_FILE_BYTES}"
        )
    src = Path(os.fspath(src_path))
    dst = Path(os.fspath(dst_path))
    if (
        ".." in src.parts
        or ".." in dst.parts
        or "\x00" in str(src)
        or "\x00" in str(dst)
    ):
        raise DlpRedactionError("file paths must not contain '..' or NUL bytes")

    src_dir_fd = _open_parent_dir_nofollow(src.parent)
    try:
        try:
            in_fd = os.open(src.name, _FILE_READ_FLAGS, dir_fd=src_dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise DlpRedactionError(
                    "source file must not be a symbolic link"
                ) from None
            raise DlpRedactionError("cannot open source file") from None
        try:
            info = os.fstat(in_fd)
            if not stat.S_ISREG(info.st_mode):
                raise DlpRedactionError("source path must be a regular file")
            if info.st_nlink != 1:
                raise DlpRedactionError("source file must not have multiple hardlinks")
            if info.st_size > max_bytes:
                raise DlpRedactionError(
                    "source file exceeds byte limit", code=INPUT_LIMIT
                )
            chunks: list[bytes] = []
            total = 0
            while total <= max_bytes:
                piece = os.read(in_fd, min(65_536, max_bytes + 1 - total))
                if not piece:
                    break
                chunks.append(piece)
                total += len(piece)
            if total > max_bytes:
                raise DlpRedactionError(
                    "source file exceeds byte limit", code=INPUT_LIMIT
                )
        finally:
            os.close(in_fd)
    finally:
        os.close(src_dir_fd)

    try:
        raw_text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise DlpRedactionError("source file is not valid UTF-8") from None

    redacted_text, summary = redact_text(
        raw_text,
        deny_terms=deny_terms,
        allow_terms=allow_terms,
        redact_private=redact_private,
        overlap_chars=overlap_chars,
        mode=mode,
        policy=policy,
    )

    dst_dir_fd = _open_parent_dir_nofollow(dst.parent)
    tmp_name = f".{dst.name}.{secrets.token_hex(8)}.tmp"
    out_fd: int | None = None
    try:
        dst_dir_info = os.fstat(dst_dir_fd)
        if dst_dir_info.st_uid != os.geteuid() or (
            dst_dir_info.st_mode & _GROUP_OR_OTHER_WRITE
        ):
            raise DlpRedactionError(
                "destination directory must be owned by this user and not group/other writable"
            )
        out_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dst_dir_fd,
        )
        os.fchmod(out_fd, 0o600)
        encoded = redacted_text.encode("utf-8")
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(out_fd, view[written:])
        os.fsync(out_fd)
        os.close(out_fd)
        out_fd = None
        os.rename(tmp_name, dst.name, src_dir_fd=dst_dir_fd, dst_dir_fd=dst_dir_fd)
        os.fsync(dst_dir_fd)
    except BaseException:
        if out_fd is not None:
            os.close(out_fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=dst_dir_fd)
        raise
    finally:
        os.close(dst_dir_fd)

    return summary


__all__ = [
    "BUILTIN_ALLOW_TERMS",
    "DEFAULT_ENV_DENY_FILE",
    "DEFAULT_ENV_DENY_INLINE",
    "DEFAULT_OVERLAP_CHARS",
    "MAX_ANCHOR_LOOKBACK",
    "MAX_DENY_TERMS",
    "MAX_DENY_TERM_LEN",
    "MAX_FILE_BYTES",
    "MAX_OVERLAP_CHARS",
    "MIN_DENY_TERM_LEN",
    "MIN_OVERLAP_CHARS",
    "MODES",
    "DlpBlockedError",
    "DlpRedactionError",
    "RedactionSummary",
    "StreamRedactor",
    "load_private_terms_from_env",
    "placeholder_for",
    "redact_file",
    "redact_stream",
    "redact_text",
    "scan_for_secrets",
]
