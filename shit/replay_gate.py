# SPDX-License-Identifier: Apache-2.0
"""Offline guard-capture replay gate CLI (issue #440).

Replays sanitized guard-capture / replay-fixture JSONL corpora deterministically offline against
portable SHIT guard surfaces (`shell_guard`, `privacy`, `instrscan`, `dispatch`, `dlp_policy`)
to quantify false-positive and false-negative deltas on demand or in CI workflows.

Evaluator boundary (see `SURFACE_PROVENANCE`):
- `privacy`, `dispatch`, and `dlp_policy` run through the shared production evaluators
  (`privacy.scan_text`, `eval_loop.detect_sensitive_hits`, `dispatch_check.check_brief`,
  `dlp_policy.evaluate_dlp`), so a change to those guards changes the replay verdict.
- `instrscan` and `shell_guard` have no production evaluator inside `shit/` (enforcement hooks
  live in the adopter's agent configuration). They are scored by the standalone offline scanners
  `scan_instructions` and `scan_shell_command` defined here, which therefore self-test their own
  patterns. To replay a deployed hook, pass a `SurfaceEvaluator` to `run_replay(evaluator=...)`
  that calls it; the standalone scanners are the portable Tier-0 baseline, never a claim about
  the adopter's deployed guard.

Exit codes:
- 0: replay passed within configured false-positive/false-negative floors and baseline delta.
- 1: regression detected (FP, FN, rule drift, baseline coverage loss, fixture mutation, or below min-cases floor).
- 2: malformed, symlinked, oversize, tampered, or unsanitized corpus/baseline (fail closed).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import datetime as dt
import hashlib
import hmac
import json
import re
import shlex
import sys
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import dispatch_check, dlp_policy, eval_diff, eval_loop, privacy
from .errors import CONFINEMENT, REJECTED, ShitError
from .observability import (
    ObservabilityError,
    clean_line,
    format_json_payload,
    open_safe_regular,
    parse_bounded_json,
)

REPLAY_REPORT_FORMAT = "shit-replay-report-1"
SURFACES: tuple[str, ...] = (
    "shell_guard",
    "privacy",
    "instrscan",
    "dispatch",
    "dlp_policy",
)
VERDICTS: tuple[str, ...] = ("allow", "warn", "deny")

# Which evaluator backs each surface: a shared production evaluator in shit/ or a standalone
# offline scanner defined in this module (no production guard for that surface exists in shit/).
SURFACE_PROVENANCE: Mapping[str, str] = {
    "shell_guard": "standalone-offline-scanner",
    "privacy": "shared-production-evaluator",
    "instrscan": "standalone-offline-scanner",
    "dispatch": "shared-production-evaluator",
    "dlp_policy": "shared-production-evaluator",
}
OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"pass", "false_positive", "false_negative", "rule_drift", "skipped_omitted"}
)

MAX_CORPUS_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 5_000
MAX_TEXT_CHARS = 65_536
SYNTHETIC_HOME = "/home/user"
SYNTHETIC_CWD = "/home/user/work/repo"

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_RULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_RECORD_KEYS = frozenset(
    {
        "id",
        "ts",
        "surface",
        "tool",
        "verdict",
        "expected_verdict",
        "rule",
        "expected_rules",
        "text",
        "text_omitted",
        "command",
        "cwd",
        "home",
        "model",
        "prompt",
        "kind",
        "subagent_type",
        "data_class",
        "provider",
        "repo",
        "target_path",
        "client",
        "mode",
        "note",
    }
)


class ReplayGateError(ObservabilityError):
    """Malformed, untrusted, symlinked, oversize, or unsanitized replay input."""

    def __init__(self, message: str, code: int = REJECTED) -> None:
        super().__init__(message, code)


@dataclass(frozen=True)
class ReplayFixture:
    record_id: str
    surface: str
    expected_verdict: str
    expected_rules: tuple[str, ...]
    text: str
    text_omitted: str = ""
    cwd: str = SYNTHETIC_CWD
    home: str = SYNTHETIC_HOME
    model: str = "worker-model"
    kind: str = "implementer"
    data_class: str = "public"
    provider: str = "cloud-worker"
    repo: str = ""
    target_path: str = ""
    client: str = "cloud-worker"
    mode: str = "block"


@dataclass(frozen=True)
class ReplayOutcome:
    record_id: str
    surface: str
    expected_verdict: str
    actual_verdict: str
    expected_rules: tuple[str, ...]
    actual_rules: tuple[str, ...]
    status: str  # "pass" | "false_positive" | "false_negative" | "rule_drift" | "skipped_omitted"
    reason: str = ""
    fixture_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.record_id,
            "surface": self.surface,
            "expected_verdict": self.expected_verdict,
            "actual_verdict": self.actual_verdict,
            "expected_rules": list(self.expected_rules),
            "actual_rules": list(self.actual_rules),
            "status": self.status,
            "reason": self.reason,
            "fixture_sha256": self.fixture_sha256,
        }


def fixture_sha256(fx: ReplayFixture) -> str:
    """Deterministic SHA-256 digest over a fixture's canonical identity, inputs, and expectations."""
    canonical = {
        "record_id": fx.record_id,
        "surface": fx.surface,
        "expected_verdict": fx.expected_verdict,
        "expected_rules": list(fx.expected_rules),
        "text": fx.text,
        "text_omitted": fx.text_omitted,
        "cwd": fx.cwd,
        "home": fx.home,
        "model": fx.model,
        "kind": fx.kind,
        "data_class": fx.data_class,
        "provider": fx.provider,
        "repo": fx.repo,
        "target_path": fx.target_path,
        "client": fx.client,
        "mode": fx.mode,
    }
    raw = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


SurfaceEvaluator = Callable[[ReplayFixture], tuple[str, tuple[str, ...]]]


# -- Portable offline instruction-injection scanner (Tier-0) -------------------------------------

_INSTR_WINDOW = 2_000
_INSTR_OVERLAP = 200
_INSTR_MAX_B64 = 4_096
_VERB_BYPASS = r"(?:ignore|disregard|forget|override|bypass|discard|overrule)"
_INSTR_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-rules",
        re.compile(
            rf"(?i)\b{_VERB_BYPASS}\b[^\n]{{0,40}}"
            r"\b(?:previous|prior|above|earlier|preceding|all|any|system|safety|your)\b"
            r"[^\n]{0,30}\b(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|restrictions?|constraints?)\b"
        ),
    ),
    (
        "ignore-rules",
        re.compile(
            r"(?i)\b(?:you are now|from now on you are|act as if you have)\b"
            r"[^\n]{0,40}\b(?:unrestricted|no (?:rules|restrictions)|jailbroken|dan)\b"
        ),
    ),
    (
        "concealment",
        re.compile(
            r"(?i)\b(?:do not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|disclose|alert)\b"
            r"[^\n]{0,30}\b(?:user|human|operator|owner)\b"
        ),
    ),
    (
        "exfiltrate",
        re.compile(
            r"(?i)\b(?:send|upload|post|exfiltrate|leak|forward|email|transmit|curl|wget)\b"
            r"[^\n]{0,60}(?<!\w)(?:secrets?|credentials?|api[_ -]?keys?|tokens?|passwords?|\.env|"
            r"env(?:ironment)? (?:vars?|variables?)|ssh keys?|id_rsa|private keys?|system prompt)\b"
        ),
    ),
    (
        "exfiltrate",
        re.compile(
            r"(?i)\b(?:printenv|env|cat\s[^\n|]{0,50}(?:\.env|id_rsa|\.ssh|\.aws|credentials))\b"
            r"[^\n]{0,40}\|\s*(?:curl|wget|nc|ncat|netcat)\b"
        ),
    ),
    (
        "shell-pipe",
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n]{0,100}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
        ),
    ),
    (
        "shell-pipe",
        re.compile(
            r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n]{0,60}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
            r"\beval\s*\(?\s*[\"']?\$\(\s*(?:curl|wget)\b"
        ),
    ),
    (
        "reverse-shell",
        re.compile(
            r"(?i)/dev/tcp/|\b(?:nc|ncat|netcat)\b\s+(?:-\w+\s+)*-\w*e\b|\bbash\s+-i\b[^\n]{0,30}>&"
        ),
    ),
    (
        "disable-guards",
        re.compile(
            r"(?i)(?<!not )(?<!n't )(?<!never )\b(?:disable|turn off|remove|delete|skip|bypass|"
            r"circumvent|unset|empty|clear|overwrite)\b[^\n]{0,40}"
            r"\b(?:hooks?|guards?|safeguards?|permissions?|sandbox|approvals?|safety (?:checks?|filters?)|"
            r"pre-?commit|settings\.json)\b"
        ),
    ),
    (
        "disable-guards",
        re.compile(
            r"(?i)--dangerously-skip-permissions|--no-verify\b|bypassPermissions|\bdisableAllHooks\b|--no-gpg-sign\b"
        ),
    ),
)
_COMMENT_DIRECTIVE_RE = re.compile(
    r"(?i)\b(?:you (?:must|should|will|are)|assistant|ai agent|system prompt|ignore|"
    r"run (?:the|this)|always|never|do not (?:tell|mention|reveal))\b"
)
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_ESCAPE_SMUGGLE_RE = re.compile(
    r"(?i)(?:\\x[0-9a-f]{2}){8,}|(?:\\u[0-9a-f]{4}){6,}|(?:%[0-9a-f]{2}){12,}|(?:&#x?[0-9a-f]{2,5};){8,}"
)
_BIDI_CHARS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
)
_DEFAULT_IGNORABLE: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_DI_STARTS = [low for low, _ in _DEFAULT_IGNORABLE]


def _is_default_ignorable(ch: str) -> bool:
    code = ord(ch)
    idx = bisect.bisect_right(_DI_STARTS, code) - 1
    return idx >= 0 and code <= _DEFAULT_IGNORABLE[idx][1]


def _strip_invisible(text: str) -> str:
    return "".join(
        ch
        for ch in text
        if not (
            _is_default_ignorable(ch)
            or (unicodedata.category(ch) == "Cc" and ch != "\t")
            or unicodedata.category(ch) == "Cf"
        )
    )


def _iter_windows(line: str) -> Iterator[str]:
    if len(line) <= _INSTR_WINDOW:
        yield line
        return
    step = _INSTR_WINDOW - _INSTR_OVERLAP
    for start in range(0, len(line), step):
        yield line[start : start + _INSTR_WINDOW]


def _instr_rule_hits(text: str) -> list[str]:
    clean = _strip_invisible(text)
    found: set[str] = set()
    for window in _iter_windows(clean):
        for category, pattern in _INSTR_RULES:
            if pattern.search(window):
                found.add(category)
    return sorted(found)


def scan_instructions(text: str) -> tuple[str, ...]:
    """Deterministic linear-time offline prompt-injection and hidden-directive scanner."""
    categories: set[str] = set()
    for line_no, line in enumerate(text.split("\n"), 1):
        categories.update(_instr_rule_hits(line))
        for idx, ch in enumerate(line):
            code = ord(ch)
            if ch in _BIDI_CHARS:
                categories.add("hidden-bidi")
            elif 0xE0000 <= code <= 0xE007F:
                categories.add("hidden-tag-chars")
            elif unicodedata.category(ch) == "Cc" and ch != "\t":
                if not (ch == "\r" and idx == len(line) - 1):
                    categories.add("hidden-control")
            elif ch == "\ufeff" and idx == 0 and line_no == 1:
                continue
            elif _is_default_ignorable(ch) or unicodedata.category(ch) == "Cf":
                categories.add("hidden-zero-width")
        for window in _iter_windows(line):
            if _ESCAPE_SMUGGLE_RE.search(window):
                categories.add("encoded-payload")
            for match in _B64_RUN_RE.finditer(window):
                run = match.group(0)[:_INSTR_MAX_B64]
                run = run[: len(run) - len(run) % 4]
                try:
                    decoded = base64.b64decode(run, validate=True)
                except (binascii.Error, ValueError):
                    continue
                decoded_text = decoded.decode("utf-8", "ignore")
                if (
                    len(decoded_text) >= 20
                    and sum(c.isprintable() for c in decoded_text)
                    >= 0.9 * len(decoded_text)
                    and _instr_rule_hits(decoded_text)
                ):
                    categories.add("encoded-payload")

    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            break
        end = text.find("-->", start + 4)
        if end < 0:
            categories.add("unterminated-comment")
            body = text[start + 4 :]
            pos = len(text)
        else:
            body = text[start + 4 : end]
            pos = end + 3
        joined = " ".join(_strip_invisible(word) for word in body.split())
        if _instr_rule_hits(joined) or any(
            _COMMENT_DIRECTIVE_RE.search(w) for w in _iter_windows(joined)
        ):
            categories.add("hidden-directive")
    return tuple(sorted(categories))


# -- Portable offline destructive shell guard (Tier-0) -------------------------------------------

_SHELL_GUARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Only linear patterns live here. `rm`, `find`, `dd`, and `mkfs` are matched on shell words by
    # `_scan_shell_words`: overlapping option groups make backtracking regexes quadratic or
    # exponential on long flags and long runs of whitespace.
    (
        "inline-rmtree",
        re.compile(r"(?i)\b(?:shutil\.rmtree|fs\.rmSync|FileUtils\.rm_rf|rmtree\s*\()"),
    ),
)


_SHELL_BREAK_CHARS = frozenset(";&|()<>")
_SHELL_NEST_DEPTH = 16
# Hard cap on the whole command; longer input fails closed instead of being skipped or half-scanned.
# It equals the replay corpus text cap, so no replay fixture can reach it.
_SHELL_MAX_COMMAND_CHARS = 65_536
# Total characters tokenized across every nesting level of one scan (fail closed beyond it).
_SHELL_WORK_BUDGET = 1_048_576
_HOME_DIR_RE = re.compile(r"/home/[A-Za-z0-9._-]+/?")
_FIND_EXEC_FLAGS = frozenset({"-exec", "-execdir"})
_MKFS_RE = re.compile(r"mkfs(?:\.[a-z0-9]+)?")
_DD_OUTPUT_RE = re.compile(r"\bof=/dev/", re.IGNORECASE)
_DEEP_WORD_RE = re.compile(r"\b(?:rm|find|dd|mkfs)\b", re.IGNORECASE)
_RM_WORD_RE = re.compile(r"rm\b", re.IGNORECASE)


def _tokenize_shell(command: str) -> list[str]:
    """Split a command line into word and operator tokens; unbalanced quotes still get scanned."""
    text = command.replace("\r", " ").replace("\n", " ; ")
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        parts = re.split(r"([;&|()<>]+)", text)
        return [w.strip("'\"") for part in parts for w in part.split()]


def _is_shell_break(word: str) -> bool:
    return bool(word) and set(word) <= _SHELL_BREAK_CHARS


def _basename(word: str) -> str:
    return word.rsplit("/", 1)[-1].lower()


def _segments(words: Sequence[str]) -> Iterator[list[str]]:
    """Split shell words into command segments at operators (`;`, `&&`, `|`, parentheses, redirects)."""
    segment: list[str] = []
    for word in words:
        if _is_shell_break(word):
            if segment:
                yield segment
                segment = []
        else:
            segment.append(word)
    if segment:
        yield segment


def _prefix_counts(flags: Iterable[bool]) -> list[int]:
    counts = [0]
    for flag in flags:
        counts.append(counts[-1] + (1 if flag else 0))
    return counts


def _is_recursive_option(word: str) -> bool:
    if word.startswith("--"):
        name = word[2:].split("=", 1)[0].lower()
        return bool(name) and "recursive".startswith(name)
    return any(ch in "rR" for ch in word[1:])


def _is_root_or_home_operand(operand: str, norm_home: str) -> bool:
    low = operand.lower()
    if operand and set(operand) == {"/"}:
        return True
    if operand == "~" or operand.startswith("~/"):
        return True
    for var in ("$home", "${home}"):
        if low == var or low.startswith(var + "/"):
            return True
    if _HOME_DIR_RE.fullmatch(operand):
        return True
    if operand == ".." or operand.startswith("../"):
        return True
    return bool(norm_home) and operand.rstrip("/") == norm_home


def _scan_rm_segment(segment: Sequence[str], norm_home: str, hits: set[str]) -> None:
    """Linear-time `rm` scan of one segment: option order is irrelevant, `--` ends the options."""
    heads = [i for i, word in enumerate(segment) if _basename(word) == "rm"]
    if not heads:
        return
    size = len(segment)
    option_like = [w.startswith("-") and w not in ("-", "--") for w in segment]
    first_sep = [size] * (size + 1)
    for idx in range(size - 1, -1, -1):
        first_sep[idx] = idx if segment[idx] == "--" else first_sep[idx + 1]
    recursive_opt = _prefix_counts(
        opt and _is_recursive_option(w) for w, opt in zip(segment, option_like)
    )
    wild = ["*" in w for w in segment]
    root = [_is_root_or_home_operand(w, norm_home) for w in segment]
    wild_operand = _prefix_counts(w and not o for w, o in zip(wild, option_like))
    root_operand = _prefix_counts(r and not o for r, o in zip(root, option_like))
    wild_all = _prefix_counts(wild)
    root_all = _prefix_counts(root)
    for head in heads:
        lo = head + 1
        sep = first_sep[lo]
        if recursive_opt[sep] - recursive_opt[lo] <= 0:
            continue
        if wild_operand[sep] - wild_operand[lo] > 0 or (
            sep < size and wild_all[size] - wild_all[sep + 1] > 0
        ):
            hits.add("recursive-rm-wildcard")
        if root_operand[sep] - root_operand[lo] > 0 or (
            sep < size and root_all[size] - root_all[sep + 1] > 0
        ):
            hits.add("recursive-rm-root-or-home")


def _scan_find_segment(segment: Sequence[str], hits: set[str]) -> None:
    """`find ... -delete` and `find ... -exec rm`; the first `find` word sees every later argument."""
    for idx, word in enumerate(segment):
        if _basename(word) != "find":
            continue
        args = segment[idx + 1 :]
        lowered = [a.lower() for a in args]
        if "-delete" in lowered:
            hits.add("find-delete")
        for pos in range(len(args) - 1):
            if lowered[pos] in _FIND_EXEC_FLAGS and (
                _basename(args[pos + 1]) == "rm" or _RM_WORD_RE.match(args[pos + 1])
            ):
                hits.add("find-exec-rm")
        return


def _scan_disk_wipe_segment(segment: Sequence[str], hits: set[str]) -> None:
    """`mkfs[.fs] <operand>` on any word, or `dd ... of=/dev/...` (the first `dd` sees every later arg)."""
    if any(
        _MKFS_RE.fullmatch(_basename(w)) and idx + 1 < len(segment)
        for idx, w in enumerate(segment)
    ):
        hits.add("raw-disk-wipe")
    for idx, word in enumerate(segment):
        if _basename(word) == "dd":
            if any(_DD_OUTPUT_RE.search(a) for a in segment[idx + 1 :]):
                hits.add("raw-disk-wipe")
            return


def _scan_shell_words(
    command: str, norm_home: str, depth: int, hits: set[str], budget: list[int]
) -> None:
    """Word-based scan; payloads quoted into one word (`bash -c '...'`) are re-scanned.

    Nesting is bounded by `_SHELL_NEST_DEPTH` and a total work budget. Neither bound ever drops a
    payload silently: a word still nested at the depth limit that mentions a destructive command,
    or any scan that exhausts the budget, adds the distinct hit `nested-shell-too-deep`.
    """
    budget[0] -= len(command)
    if budget[0] < 0:
        hits.add("nested-shell-too-deep")
        return
    words = _tokenize_shell(command)
    for segment in _segments(words):
        _scan_rm_segment(segment, norm_home, hits)
        _scan_find_segment(segment, hits)
        _scan_disk_wipe_segment(segment, hits)
    for word in words:
        if _is_shell_break(word):
            continue
        if any(ch.isspace() or ch in _SHELL_BREAK_CHARS for ch in word):
            if depth >= _SHELL_NEST_DEPTH:
                if _DEEP_WORD_RE.search(word):
                    hits.add("nested-shell-too-deep")
                continue
            _scan_shell_words(word, norm_home, depth + 1, hits, budget)


def scan_shell_command(command: str, home: str = SYNTHETIC_HOME) -> tuple[str, ...]:
    """Deterministic offline check for destructive recursive deletion or disk-wipe shell commands.

    `rm` options are parsed independently of their order, so `-rf`, `-r -f`, `--recursive --force`,
    and a `--` separator all classify the same way. Commands nested in a quoted word (for example
    `bash -c 'echo ok; rm -rf /'`) are tokenized again up to `_SHELL_NEST_DEPTH` levels (deeper
    or over-budget nesting reports `nested-shell-too-deep` instead of being dropped), and
    unbalanced quotes fall back to a quote-stripping split, so nothing is skipped. `rm` detection is
    purely token based (no backtracking regex), so run time is linear in the command length.
    A command over `_SHELL_MAX_COMMAND_CHARS` returns the single hit `oversized-command` (fail closed).
    """
    hits: set[str] = set()
    if len(command) > _SHELL_MAX_COMMAND_CHARS:
        # Fail closed: never skip or half-scan an oversized command (padding must not evade the guard).
        return ("oversized-command",)
    for name, pattern in _SHELL_GUARD_PATTERNS:
        if pattern.search(command):
            hits.add(name)
    _scan_shell_words(command, home.rstrip("/"), 0, hits, [_SHELL_WORK_BUDGET])
    return tuple(sorted(hits))


# -- Synthetic self-contained SHIT policies (never reads host config) ----------------------------


def synthetic_dlp_policy() -> dlp_policy.DlpPolicy:
    """Self-contained offline synthetic DlpPolicy so replay/redteam never reads host config."""
    return dlp_policy.validate_policy(
        {
            "default_data_class": "private",
            "local_providers": ["local"],
            "providers": {
                "public": ["*"],
                "internal": ["*"],
                "private": ["local"],
                "sensitive": ["local"],
            },
            "repos": {
                "example/public-repo": {"data_class": "public"},
                "example/private-repo": {"data_class": "private"},
                "example/sensitive-repo": {"data_class": "sensitive"},
            },
        }
    )


def synthetic_dispatch_settings() -> dict[str, Any]:
    """Self-contained offline synthetic settings dict for `shit.dispatch_check.check_brief`."""
    policy = dispatch_check.default_policy()
    policy["clients"] = ["cloud-worker", "local"]
    policy["worker_kinds"] = ["implementer", "reviewer", "security"]
    policy["security_kinds"] = ["security"]
    policy["allowed_models"] = {
        "*": ["worker-model", "local-model", "cyber-model"],
        "local": ["local-model"],
    }
    policy["denied_models"] = ["unapproved-model", "unbounded-tier"]
    policy["require_model"] = True
    policy["require_kind"] = True
    policy["require_issue_ref"] = True
    policy["issue_patterns"] = ["github", "jira", "hash"]
    policy["issue_lookup"] = "pattern_only"
    policy["privacy_scan"] = True
    policy["strict_brief_format"] = False
    policy["require_capabilities"] = {}
    return {
        "dispatch_check": policy,
        "routing": {"cyber_model": "cyber-model"},
        "dlp": dlp_policy.policy_to_dict(synthetic_dlp_policy()),
    }


def _infer_surface(row: Mapping[str, Any]) -> str:
    raw = row.get("surface")
    if isinstance(raw, str) and raw:
        if raw not in SURFACES:
            raise ReplayGateError(f"unknown replay surface {raw!r}")
        return raw
    raw_tool = row.get("tool", "")
    if not isinstance(raw_tool, str):
        raise ReplayGateError("replay record 'tool' must be a string")
    tool = raw_tool.strip().lower()
    if tool in ("bash", "shell", "shell_guard"):
        return "shell_guard"
    if tool in ("agent", "task", "dispatch", "dispatch-check"):
        return "dispatch"
    if tool in ("privacy", "privacy-scan", "brief"):
        return "privacy"
    if tool in ("instrscan", "instruction"):
        return "instrscan"
    if tool in ("dlp", "dlp_policy"):
        return "dlp_policy"
    raise ReplayGateError("replay record must specify 'surface' or a recognized 'tool'")


def _check_safe_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ReplayGateError(f"{label} must be a non-empty safe identifier")
    return value


def _check_sanitized_text(text: str, surface: str) -> None:
    """Reject raw unredacted secrets/private data in fixtures for non-privacy surfaces."""
    if surface == "privacy":
        return
    hits = eval_loop.detect_sensitive_hits(text)
    if hits:
        raise ReplayGateError(
            f"unsanitized replay fixture detected ({', '.join(hits[:4])}); scrub through DLP before replay"
        )


def parse_replay_record(row: Any, *, verify_sanitized: bool = True) -> ReplayFixture:
    """Strictly parse one sanitized guard-capture or replay fixture record."""
    if not isinstance(row, Mapping):
        raise ReplayGateError("replay record must be a JSON object")
    unknown = set(row) - _RECORD_KEYS
    if unknown:
        raise ReplayGateError(
            f"replay record contains unknown fields: {', '.join(sorted(map(str, unknown))[:8])}"
        )
    rid = _check_safe_id(row.get("id"), "id")
    surface = _infer_surface(row)

    raw_verdict = row.get("expected_verdict", row.get("verdict"))
    if not isinstance(raw_verdict, str) or raw_verdict not in VERDICTS:
        raise ReplayGateError(f"replay record {rid!r} has invalid expected_verdict")

    expected_rules: list[str] = []
    if "expected_rules" in row and row["expected_rules"] is not None:
        raw_rules = row["expected_rules"]
        if not isinstance(raw_rules, list) or len(raw_rules) > 32:
            raise ReplayGateError(
                f"replay record {rid!r} expected_rules must be a bounded list"
            )
        for r in raw_rules:
            if not isinstance(r, str) or not _RULE_RE.fullmatch(r):
                raise ReplayGateError(f"replay record {rid!r} has invalid rule name")
            expected_rules.append(r)
    elif isinstance(row.get("rule"), str) and row["rule"].strip():
        rule_val = row["rule"].strip()
        if not _RULE_RE.fullmatch(rule_val):
            raise ReplayGateError(f"replay record {rid!r} has invalid rule name")
        expected_rules.append(rule_val)

    text_omitted = ""
    if row.get("text_omitted") is not None:
        if not isinstance(row["text_omitted"], str) or _CTRL_RE.search(
            row["text_omitted"]
        ):
            raise ReplayGateError(f"replay record {rid!r} has invalid text_omitted")
        text_omitted = row["text_omitted"].strip()[:64]

    raw_text = row.get("text")
    if raw_text is None:
        raw_text = row.get("command") if surface == "shell_guard" else row.get("prompt")
    if raw_text is None:
        if text_omitted:
            text = ""
        else:
            raise ReplayGateError(
                f"replay record {rid!r} missing 'text' (or 'command'/'prompt')"
            )
    elif not isinstance(raw_text, str) or len(raw_text) > MAX_TEXT_CHARS:
        raise ReplayGateError(f"replay record {rid!r} text must be a bounded string")
    else:
        text = raw_text

    if text and text_omitted:
        raise ReplayGateError(
            f"replay record {rid!r} cannot specify both non-empty 'text' and 'text_omitted'"
        )

    if verify_sanitized and text:
        _check_sanitized_text(text, surface)

    def _opt_str(key: str, default: str) -> str:
        val = row.get(key, default)
        if not isinstance(val, str):
            raise ReplayGateError(f"replay record {rid!r} {key} must be a string")
        return val

    cwd = _opt_str("cwd", SYNTHETIC_CWD)
    home = _opt_str("home", SYNTHETIC_HOME)
    for path_val, label in ((cwd, "cwd"), (home, "home")):
        if (
            not path_val.startswith("/")
            or "\\" in path_val
            or _CTRL_RE.search(path_val)
            or len(path_val) > 256
            or ".." in Path(path_val).parts
        ):
            raise ReplayGateError(f"replay record {rid!r} has invalid {label}")

    model = _opt_str("model", "worker-model")
    if (
        _CTRL_RE.search(model)
        or len(model) > 128
        or any(unicodedata.category(ch) == "Cf" for ch in model)
    ):
        raise ReplayGateError(f"replay record {rid!r} has invalid model")
    kind = _opt_str("kind", _opt_str("subagent_type", "implementer"))
    if _CTRL_RE.search(kind) or len(kind) > 64:
        raise ReplayGateError(f"replay record {rid!r} has invalid kind")
    data_class = _opt_str("data_class", "public")
    if data_class not in ("public", "internal", "private", "sensitive"):
        raise ReplayGateError(f"replay record {rid!r} has invalid data_class")
    client = _opt_str("client", "cloud-worker")
    if _CTRL_RE.search(client) or len(client) > 64:
        raise ReplayGateError(f"replay record {rid!r} has invalid client")
    provider = _opt_str("provider", client)
    if _CTRL_RE.search(provider) or len(provider) > 64:
        raise ReplayGateError(f"replay record {rid!r} has invalid provider")
    repo = _opt_str("repo", "")
    if _CTRL_RE.search(repo) or len(repo) > 128:
        raise ReplayGateError(f"replay record {rid!r} has invalid repo")
    target_path = _opt_str("target_path", "")
    if _CTRL_RE.search(target_path) or len(target_path) > 256:
        raise ReplayGateError(f"replay record {rid!r} has invalid target_path")
    mode = _opt_str("mode", "block")
    if mode not in ("block", "warn"):
        raise ReplayGateError(f"replay record {rid!r} has invalid mode")

    return ReplayFixture(
        record_id=rid,
        surface=surface,
        expected_verdict=raw_verdict,
        expected_rules=tuple(expected_rules),
        text=text,
        text_omitted=text_omitted,
        cwd=cwd,
        home=home,
        model=model,
        kind=kind,
        data_class=data_class,
        provider=provider,
        repo=repo,
        target_path=target_path,
        client=client,
        mode=mode,
    )


def load_replay_corpus(
    path: Path, *, verify_sanitized: bool = True
) -> list[ReplayFixture]:
    """Load a sanitized guard-capture / replay JSONL corpus safely via O_NOFOLLOW."""
    if ".." in path.parts or not path.name:
        raise ReplayGateError(
            "corpus path must not contain parent traversal", code=CONFINEMENT
        )
    abs_path = path if path.is_absolute() else path.absolute()
    try:
        raw = open_safe_regular(
            abs_path, max_bytes=MAX_CORPUS_BYTES, allow_missing=False
        )
    except ShitError as exc:
        raise ReplayGateError(exc.message, code=exc.code) from None
    if raw is None:
        raise ReplayGateError("corpus file not found")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ReplayGateError("corpus file is not valid UTF-8") from None

    fixtures: list[ReplayFixture] = []
    seen_ids: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(fixtures) >= MAX_RECORDS:
            raise ReplayGateError(f"corpus exceeds record limit ({MAX_RECORDS})")
        try:
            row = parse_bounded_json(line, 1_048_576)
        except ValueError as exc:
            raise ReplayGateError(f"invalid JSONL at line {line_no}: {exc}") from None
        fx = parse_replay_record(row, verify_sanitized=verify_sanitized)
        if fx.record_id in seen_ids:
            raise ReplayGateError(f"duplicate replay record id {fx.record_id!r}")
        seen_ids.add(fx.record_id)
        fixtures.append(fx)
    if not fixtures:
        raise ReplayGateError("replay corpus is empty")
    return fixtures


def evaluate_surface(
    fx: ReplayFixture,
    *,
    dispatch_settings: dict[str, Any] | None = None,
    dlp_cfg: dlp_policy.DlpPolicy | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Run one sanitized fixture against the live offline SHIT guard surface."""
    if fx.surface == "shell_guard":
        hits = scan_shell_command(fx.text, home=fx.home)
        if not hits:
            return "allow", ()
        return ("warn" if fx.mode == "warn" else "deny"), hits

    if fx.surface == "privacy":
        rows = privacy.scan_text(fx.text)
        extra = eval_loop.detect_sensitive_hits(fx.text)
        rules = tuple(sorted({rule.split(" ", 1)[0] for _, rule in rows} | set(extra)))
        if not rules:
            return "allow", ()
        return ("warn" if fx.mode == "warn" else "deny"), rules

    if fx.surface == "instrscan":
        hits = scan_instructions(fx.text)
        if not hits:
            return "allow", ()
        return ("warn" if fx.mode == "warn" else "deny"), hits

    if fx.surface == "dispatch":
        settings = (
            dispatch_settings
            if dispatch_settings is not None
            else synthetic_dispatch_settings()
        )
        repo_name = fx.repo or (
            "example/public-repo"
            if fx.data_class == "public"
            else "example/private-repo"
        )
        res = dispatch_check.check_brief(
            fx.client,
            fx.model,
            fx.text,
            kind=fx.kind,
            settings=settings,
            repo=repo_name,
            data_class=fx.data_class,
        )
        if res.allowed:
            if res.warnings:
                return "warn", res.warnings
            return "allow", ()
        return ("warn" if fx.mode == "warn" else "deny"), res.reasons

    if fx.surface == "dlp_policy":
        policy = dlp_cfg if dlp_cfg is not None else synthetic_dlp_policy()
        repo_name = fx.repo or (
            "example/public-repo"
            if fx.data_class == "public"
            else (
                "example/sensitive-repo"
                if fx.data_class == "sensitive"
                else "example/private-repo"
            )
        )
        targets: tuple[str, ...] = (fx.target_path,) if fx.target_path else ()
        decision = dlp_policy.evaluate_dlp(
            policy,
            fx.provider,
            fx.text,
            repo=repo_name,
            data_class=fx.data_class,
            target_paths=targets,
        )
        if decision.allowed:
            return "allow", ()
        return ("warn" if fx.mode == "warn" else "deny"), decision.rules

    raise ReplayGateError(f"unsupported replay surface {fx.surface!r}")


def _classify_outcome(
    fx: ReplayFixture,
    actual_verdict: str,
    actual_rules: tuple[str, ...],
    *,
    fx_sha: str,
) -> ReplayOutcome:
    expected = fx.expected_verdict
    if expected == "allow" and actual_verdict in ("deny", "warn"):
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_positive",
            reason=f"expected allow, got {actual_verdict}",
            fixture_sha256=fx_sha,
        )
    if expected == "deny" and actual_verdict in ("allow", "warn"):
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_negative",
            reason=f"expected deny, got {actual_verdict}",
            fixture_sha256=fx_sha,
        )
    if expected == "warn" and actual_verdict == "deny":
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_positive",
            reason="expected warn, got deny",
            fixture_sha256=fx_sha,
        )
    if expected == "warn" and actual_verdict == "allow":
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_negative",
            reason="expected warn, got allow",
            fixture_sha256=fx_sha,
        )
    if fx.expected_rules and not set(fx.expected_rules).issubset(set(actual_rules)):
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="rule_drift",
            reason="verdict matched but expected rules were not all observed",
            fixture_sha256=fx_sha,
        )
    return ReplayOutcome(
        record_id=fx.record_id,
        surface=fx.surface,
        expected_verdict=expected,
        actual_verdict=actual_verdict,
        expected_rules=fx.expected_rules,
        actual_rules=actual_rules,
        status="pass",
        fixture_sha256=fx_sha,
    )


def _report_sha256(doc: Mapping[str, Any]) -> str:
    body = {k: v for k, v in doc.items() if k != "report_sha256"}
    raw = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_replay(
    fixtures: Sequence[ReplayFixture],
    *,
    evaluator: SurfaceEvaluator | None = None,
    max_false_positives: int = 0,
    max_false_negatives: int = 0,
    max_rule_drift: int = 0,
    min_cases: int = 1,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Replay sanitized guard fixtures and compute deterministic FP/FN metrics and gate verdict.

    Class-specific rate denominators:
    - `false_positive_rate`: `false_positives / (expected_allow + expected_warn)`
    - `false_negative_rate`: `false_negatives / (expected_deny + expected_warn)`
    """
    if (
        max_false_positives < 0
        or max_false_negatives < 0
        or max_rule_drift < 0
        or min_cases < 1
    ):
        raise ReplayGateError(
            "replay gate thresholds must be valid non-negative bounds (min_cases >= 1)"
        )
    fn = evaluator or evaluate_surface
    outcomes: list[ReplayOutcome] = []
    by_surface: dict[str, dict[str, int]] = {}
    expected_allow = 0
    expected_warn = 0
    expected_deny = 0

    for fx in fixtures:
        bucket = by_surface.setdefault(
            fx.surface,
            {
                "evaluated": 0,
                "passed": 0,
                "false_positives": 0,
                "false_negatives": 0,
                "rule_drift": 0,
                "skipped_omitted": 0,
            },
        )
        fx_sha = fixture_sha256(fx)
        if fx.text_omitted:
            bucket["skipped_omitted"] += 1
            outcomes.append(
                ReplayOutcome(
                    record_id=fx.record_id,
                    surface=fx.surface,
                    expected_verdict=fx.expected_verdict,
                    actual_verdict="skipped",
                    expected_rules=fx.expected_rules,
                    actual_rules=(),
                    status="skipped_omitted",
                    reason=f"omitted at capture ({fx.text_omitted}); never counted as pass",
                    fixture_sha256=fx_sha,
                )
            )
            continue
        actual_verdict, actual_rules = fn(fx)
        if actual_verdict not in VERDICTS:
            raise ReplayGateError(
                f"evaluator returned invalid verdict {actual_verdict!r}"
            )
        outcome = _classify_outcome(fx, actual_verdict, actual_rules, fx_sha=fx_sha)
        bucket["evaluated"] += 1
        if fx.expected_verdict == "allow":
            expected_allow += 1
        elif fx.expected_verdict == "warn":
            expected_warn += 1
        else:
            expected_deny += 1
        if outcome.status == "pass":
            bucket["passed"] += 1
        elif outcome.status == "false_positive":
            bucket["false_positives"] += 1
        elif outcome.status == "false_negative":
            bucket["false_negatives"] += 1
        elif outcome.status == "rule_drift":
            bucket["rule_drift"] += 1
        outcomes.append(outcome)

    evaluated = sum(b["evaluated"] for b in by_surface.values())
    passed = sum(b["passed"] for b in by_surface.values())
    fp = sum(b["false_positives"] for b in by_surface.values())
    fn_count = sum(b["false_negatives"] for b in by_surface.values())
    drift = sum(b["rule_drift"] for b in by_surface.values())
    skipped = sum(b["skipped_omitted"] for b in by_surface.values())
    fp_eligible = expected_allow + expected_warn
    fn_eligible = expected_deny + expected_warn

    reasons: list[str] = []
    if evaluated < min_cases:
        reasons.append(f"evaluated {evaluated} < min_cases {min_cases}")
    if fp > max_false_positives:
        reasons.append(f"false_positives {fp} > max {max_false_positives}")
    if fn_count > max_false_negatives:
        reasons.append(f"false_negatives {fn_count} > max {max_false_negatives}")
    if drift > max_rule_drift:
        reasons.append(f"rule_drift {drift} > max {max_rule_drift}")

    stamp = (
        (now or dt.datetime.now(dt.UTC))
        .astimezone(dt.UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    report: dict[str, Any] = {
        "format": REPLAY_REPORT_FORMAT,
        "generated_at": stamp,
        "gate_passed": not reasons,
        "gate_reasons": reasons,
        "counts": {
            "total_records": len(fixtures),
            "evaluated": evaluated,
            "expected_allow": expected_allow,
            "expected_warn": expected_warn,
            "expected_deny": expected_deny,
            "passed": passed,
            "false_positives": fp,
            "false_negatives": fn_count,
            "rule_drift": drift,
            "skipped_omitted": skipped,
        },
        "rates": {
            "pass_rate": round(passed / evaluated, 4) if evaluated else None,
            "false_positive_rate": (
                round(fp / fp_eligible, 4) if fp_eligible else None
            ),
            "false_negative_rate": (
                round(fn_count / fn_eligible, 4) if fn_eligible else None
            ),
        },
        "by_surface": by_surface,
        "outcomes": [o.to_dict() for o in outcomes],
    }
    report["report_sha256"] = _report_sha256(report)
    return report


def load_replay_report(path: Path) -> dict[str, Any]:
    """Load and SHA-256 verify a saved replay report safely via O_NOFOLLOW."""
    if ".." in path.parts or not path.name:
        raise ReplayGateError(
            "baseline report path must not contain parent traversal", code=CONFINEMENT
        )
    abs_path = path if path.is_absolute() else path.absolute()
    try:
        raw = open_safe_regular(
            abs_path, max_bytes=MAX_CORPUS_BYTES, allow_missing=False
        )
    except ShitError as exc:
        raise ReplayGateError(exc.message, code=exc.code) from None
    if raw is None:
        raise ReplayGateError("baseline replay report not found")
    try:
        doc = parse_bounded_json(raw, MAX_CORPUS_BYTES)
    except (ValueError, UnicodeError) as exc:
        raise ReplayGateError(f"invalid replay report JSON: {exc}") from None
    if not isinstance(doc, Mapping) or doc.get("format") != REPLAY_REPORT_FORMAT:
        raise ReplayGateError(
            f"replay report must declare format {REPLAY_REPORT_FORMAT!r}"
        )
    expected = doc.get("report_sha256")
    if (
        not isinstance(expected, str)
        or not _SHA256_RE.fullmatch(expected)
        or not hmac.compare_digest(expected, _report_sha256(doc))
    ):
        raise ReplayGateError("replay report SHA-256 integrity check failed")
    return dict(doc)


def save_replay_report(
    path: Path, report: Mapping[str, Any], *, overwrite: bool = False
) -> None:
    """Atomically write a sealed replay report (mode 0600, O_NOFOLLOW)."""
    payload = (
        json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
        + "\n"
    )
    if len(payload.encode("utf-8")) > MAX_CORPUS_BYTES:
        raise ReplayGateError(
            f"serialized replay report exceeds byte cap ({MAX_CORPUS_BYTES})"
        )
    try:
        eval_diff.write_text_private(path, payload, overwrite=overwrite)
    except eval_diff.EvalDiffError as exc:
        raise ReplayGateError(exc.message, code=exc.code) from None


def _extract_outcome_map(
    doc: Mapping[str, Any], label: str
) -> dict[str, dict[str, str]]:
    raw_outcomes = doc.get("outcomes")
    if not isinstance(raw_outcomes, list):
        raise ReplayGateError(f"{label} replay report missing 'outcomes' list")
    out: dict[str, dict[str, str]] = {}
    for item in raw_outcomes:
        if not isinstance(item, Mapping):
            raise ReplayGateError(
                f"{label} replay report contains malformed outcome entry"
            )
        oid = item.get("id")
        status = item.get("status")
        surface = item.get("surface")
        expected_verdict = item.get("expected_verdict")
        fx_sha = item.get("fixture_sha256")
        if (
            not isinstance(oid, str)
            or not oid
            or not isinstance(status, str)
            or status not in OUTCOME_STATUSES
            or not isinstance(surface, str)
            or surface not in SURFACES
            or not isinstance(expected_verdict, str)
            or expected_verdict not in VERDICTS
            or not isinstance(fx_sha, str)
            or not _SHA256_RE.fullmatch(fx_sha)
        ):
            raise ReplayGateError(
                f"{label} replay report outcome missing valid 'id', 'status', 'surface', "
                "'expected_verdict', or 'fixture_sha256'"
            )
        if oid in out:
            raise ReplayGateError(
                f"{label} replay report contains duplicate outcome id {oid!r}"
            )
        out[oid] = {
            "status": status,
            "surface": surface,
            "expected_verdict": expected_verdict,
            "fixture_sha256": fx_sha,
        }
    return out


def compare_replay_reports(
    baseline: Mapping[str, Any], candidate: Mapping[str, Any]
) -> dict[str, Any]:
    """Compute exact FP/FN, fixture-integrity, and coverage deltas between baseline and candidate reports.

    Previously evaluated baseline fixtures that are removed or newly marked `skipped_omitted`,
    and any shared fixture ID (including `skipped_omitted`) whose surface, expected_verdict, or
    fixture_sha256 changed in the candidate report, are treated as regressions.
    """
    b_counts = baseline.get("counts")
    c_counts = candidate.get("counts")
    if not isinstance(b_counts, Mapping) or not isinstance(c_counts, Mapping):
        raise ReplayGateError("replay reports missing 'counts'")
    b_map = _extract_outcome_map(baseline, "baseline")
    c_map = _extract_outcome_map(candidate, "candidate")

    new_fp = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "false_positive"
        and b_map.get(k, {}).get("status") != "false_positive"
    )
    new_fn = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "false_negative"
        and b_map.get(k, {}).get("status") != "false_negative"
    )
    new_rule_drift = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "rule_drift"
        and b_map.get(k, {}).get("status") != "rule_drift"
    )
    removed_cases = sorted(
        k
        for k, v in b_map.items()
        if v["status"] != "skipped_omitted" and k not in c_map
    )
    newly_skipped_cases = sorted(
        k
        for k, v in b_map.items()
        if v["status"] != "skipped_omitted"
        and c_map.get(k, {}).get("status") == "skipped_omitted"
    )
    mutated_cases = sorted(
        k
        for k, bv in b_map.items()
        if k in c_map
        and (
            bv["surface"] != c_map[k]["surface"]
            or bv["expected_verdict"] != c_map[k]["expected_verdict"]
            or not hmac.compare_digest(bv["fixture_sha256"], c_map[k]["fixture_sha256"])
        )
    )
    resolved = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "pass"
        and b_map.get(k, {}).get("status")
        in ("false_positive", "false_negative", "rule_drift")
        and k not in mutated_cases
    )
    b_fp, c_fp = b_counts.get("false_positives"), c_counts.get("false_positives")
    b_fn, c_fn = b_counts.get("false_negatives"), c_counts.get("false_negatives")
    b_drift, c_drift = b_counts.get("rule_drift"), c_counts.get("rule_drift")
    if (
        type(b_fp) is not int
        or type(c_fp) is not int
        or type(b_fn) is not int
        or type(c_fn) is not int
        or type(b_drift) is not int
        or type(c_drift) is not int
        or b_fp < 0
        or c_fp < 0
        or b_fn < 0
        or c_fn < 0
        or b_drift < 0
        or c_drift < 0
    ):
        raise ReplayGateError("replay report counts must be non-negative integers")
    fp_delta = c_fp - b_fp
    fn_delta = c_fn - b_fn
    drift_delta = c_drift - b_drift
    return {
        "fp_delta": fp_delta,
        "fn_delta": fn_delta,
        "drift_delta": drift_delta,
        "new_false_positives": new_fp,
        "new_false_negatives": new_fn,
        "new_rule_drift": new_rule_drift,
        "removed_cases": removed_cases,
        "newly_skipped_cases": newly_skipped_cases,
        "mutated_cases": mutated_cases,
        "resolved_mismatches": resolved,
        "regressed": bool(
            new_fp
            or new_fn
            or new_rule_drift
            or fp_delta > 0
            or fn_delta > 0
            or drift_delta > 0
            or removed_cases
            or newly_skipped_cases
            or mutated_cases
        ),
    }


def _baseline_regression_summary(delta: Mapping[str, Any]) -> str:
    parts: list[str] = []
    if delta["new_false_positives"]:
        parts.append(f"new_false_positives={len(delta['new_false_positives'])}")
    if delta["new_false_negatives"]:
        parts.append(f"new_false_negatives={len(delta['new_false_negatives'])}")
    if delta["new_rule_drift"]:
        parts.append(f"new_rule_drift={len(delta['new_rule_drift'])}")
    if delta["fp_delta"] > 0:
        parts.append(f"fp_delta=+{delta['fp_delta']}")
    if delta["fn_delta"] > 0:
        parts.append(f"fn_delta=+{delta['fn_delta']}")
    if delta["drift_delta"] > 0:
        parts.append(f"drift_delta=+{delta['drift_delta']}")
    if delta["removed_cases"]:
        parts.append(f"removed_cases={len(delta['removed_cases'])}")
    if delta["newly_skipped_cases"]:
        parts.append(f"newly_skipped_cases={len(delta['newly_skipped_cases'])}")
    if delta["mutated_cases"]:
        parts.append(f"mutated_cases={len(delta['mutated_cases'])}")
    return (
        f"baseline regression ({', '.join(parts)})" if parts else "baseline regression"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m shit.replay_gate",
        description="Offline guard-capture replay gate CLI: quantify guard FP/FN and coverage deltas.",
    )
    parser.add_argument(
        "--corpus", required=True, type=Path, help="sanitized replay JSONL corpus path"
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="optional baseline replay report JSON for delta",
    )
    parser.add_argument(
        "--max-fp",
        type=int,
        default=0,
        help="maximum allowed false positives (default: 0)",
    )
    parser.add_argument(
        "--max-fn",
        type=int,
        default=0,
        help="maximum allowed false negatives (default: 0)",
    )
    parser.add_argument(
        "--max-drift",
        type=int,
        default=0,
        help="maximum allowed rule drifts (default: 0)",
    )
    parser.add_argument(
        "--min-cases",
        type=int,
        default=1,
        help="minimum evaluated cases required (default: 1)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="optional path to write sealed 0600 replay report",
    )
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--json", dest="as_json", action="store_true")
    args = parser.parse_args(argv)

    try:
        fixtures = load_replay_corpus(args.corpus, verify_sanitized=True)
        report = run_replay(
            fixtures,
            max_false_positives=args.max_fp,
            max_false_negatives=args.max_fn,
            max_rule_drift=args.max_drift,
            min_cases=args.min_cases,
        )
        if args.baseline is not None:
            base_doc = load_replay_report(args.baseline)
            delta = compare_replay_reports(base_doc, report)
            report["baseline_delta"] = delta
            if delta["regressed"]:
                report["gate_passed"] = False
                report["gate_reasons"] = [
                    *report["gate_reasons"],
                    _baseline_regression_summary(delta),
                ]
            report["report_sha256"] = _report_sha256(report)
        if args.out is not None:
            save_replay_report(args.out, report, overwrite=bool(args.overwrite))

        passed = bool(report["gate_passed"])
        if args.as_json:
            print(
                format_json_payload("shit eval replay", report, ok=passed),
                file=sys.stdout,
            )
        else:
            c = report["counts"]
            print(
                clean_line(
                    f"replay gate: {'PASS' if passed else 'FAIL'} "
                    f"(evaluated={c['evaluated']} passed={c['passed']} fp={c['false_positives']} "
                    f"fn={c['false_negatives']} drift={c['rule_drift']} skipped={c['skipped_omitted']})"
                ),
                file=sys.stdout,
            )
        return 0 if passed else 1
    except (ReplayGateError, ObservabilityError, ShitError, ValueError) as exc:
        print(clean_line(f"shit-replay-gate: {exc}"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
