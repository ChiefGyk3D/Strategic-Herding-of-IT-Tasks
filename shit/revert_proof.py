# SPDX-License-Identifier: Apache-2.0
"""Pure planning, validation, and receipt judgment for `shit revert-proof` (issue #433).

This module never starts a process, opens a socket, or reads the environment
(docs/hostile-fixtures.md, H-29d). It validates inputs, classifies production vs
test paths, builds and verifies strict revert-proof plans, judges reverted test
outcomes, and formats structured JSON receipts.

The isolated runner that executes git worktree operations and bounded test
subprocesses lives outside the package in `scripts/revert_proof_run.py`.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from . import records
from .errors import REJECTED, ShitError

EXIT_VERIFIED = 0
EXIT_STILL_PASSED = 1
EXIT_ERROR = 2
EXIT_BASELINE_FAILED = 11
EXIT_TIMEOUT = 12
EXIT_REVERT_ERROR = 13
EXIT_CLEANUP_FAILED = 14

DEFAULT_TIMEOUT = 120
MIN_TIMEOUT = 5
MAX_TIMEOUT = 1800
MAX_TARGETS = 50
MAX_TEST_GLOBS = 32
MAX_PATH_LEN = 500
MAX_OUTPUT_BYTES = 256 * 1024
EXCERPT_CHARS = 2000
PLAN_LIMIT = 262_144
PLAN_DEPTH = 6

PLAN_SCHEMA = "revert-proof-plan"
PLAN_SCHEMA_VERSION = 1
RECEIPT_SCHEMA = "revert-proof-receipt"
RECEIPT_SCHEMA_VERSION = 1

SHA40_RE = re.compile(r"[0-9a-f]{40}")
GIT_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/~^@-]{0,200}")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
SAFE_LC_RE = re.compile(r"LC_[A-Z_]{1,30}")
TEST_RUNNERS = ("pytest", "unittest")
ALLOWED_CHILD_ENV = frozenset(
    {
        "PATH",
        "TMPDIR",
        "LANG",
        "TERM",
        "TZ",
        "USER",
        "LOGNAME",
        "VIRTUAL_ENV",
    }
)

DEFAULT_TEST_DIRS = frozenset({"tests", "test", "__tests__"})
DEFAULT_TEST_PREFIXES = ("test_", "test-")
DEFAULT_TEST_SUFFIXES = (
    "_test.py",
    ".test.py",
    "_spec.py",
    ".spec.py",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
    "_test.go",
    "_test.sh",
    ".bats",
)


class RevertProofError(ValueError):
    """Fail-closed validation or operational error for revert-proof."""

    def __init__(self, message: str, *, code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CommandRun:
    rc: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float
    capped: bool = False


@dataclass(frozen=True)
class RevertProofReport:
    code: int
    result: str  # "verified" | "failed" | "error"
    reason: str
    detail: str
    repo: str
    base_ref: str
    base_sha: str
    head_ref: str
    head_sha: str
    commit_sha: str
    reverted_files: tuple[str, ...]
    kept_test_files: tuple[str, ...]
    test_targets: tuple[str, ...]
    runner: str
    baseline_skipped: bool
    baseline_exit: int | None
    baseline_timed_out: bool
    baseline_duration_s: float
    baseline_excerpt: str
    reverted_exit: int | None
    reverted_timed_out: bool
    reverted_duration_s: float
    reverted_excerpt: str
    cleaned_up: bool
    timestamp: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": RECEIPT_SCHEMA,
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "result": self.result,
            "reason": self.reason,
            "detail": self.detail,
            "exit": self.code,
            "repo": self.repo,
            "base_ref": self.base_ref,
            "base_sha": self.base_sha,
            "head_ref": self.head_ref,
            "head_sha": self.head_sha,
            "commit_sha": self.commit_sha,
            "reverted_files": list(self.reverted_files),
            "kept_test_files": list(self.kept_test_files),
            "test_targets": list(self.test_targets),
            "runner": self.runner,
            "baseline": {
                "skipped": self.baseline_skipped,
                "exit": self.baseline_exit,
                "timed_out": self.baseline_timed_out,
                "duration_s": round(self.baseline_duration_s, 3),
                "excerpt": self.baseline_excerpt,
            },
            "reverted": {
                "exit": self.reverted_exit,
                "timed_out": self.reverted_timed_out,
                "duration_s": round(self.reverted_duration_s, 3),
                "excerpt": self.reverted_excerpt,
            },
            "cleaned_up": self.cleaned_up,
            "timestamp": self.timestamp,
        }

    def lines(self) -> list[str]:
        status = self.result.upper()
        head_tag = self.head_sha[:12] if self.head_sha else "?"
        base_tag = self.base_sha[:12] if self.base_sha else "?"
        detail = sanitize_line(self.detail)
        out = [f"REVERT-PROOF {status} ({self.reason or 'ok'}): {detail}"]
        out.append(
            f"  head={head_tag} base={base_tag} reverted={len(self.reverted_files)} cleaned={self.cleaned_up}"
        )
        if self.reverted_files:
            out.append(
                f"  reverted_files: {', '.join(sanitize_line(p) for p in self.reverted_files)}"
            )
        if self.kept_test_files:
            out.append(
                f"  kept_test_files: {', '.join(sanitize_line(p) for p in self.kept_test_files)}"
            )
        base_txt = "skipped" if self.baseline_skipped else f"exit={self.baseline_exit}"
        out.append(f"  baseline: {base_txt} ({self.baseline_duration_s:.2f}s)")
        out.append(
            f"  reverted: exit={self.reverted_exit} ({self.reverted_duration_s:.2f}s)"
        )
        return out


def sanitize_line(text: str, limit: int = EXCERPT_CHARS) -> str:
    """Strip control characters and collapse newlines to spaces for safe single-line logging."""
    cleaned = CONTROL_RE.sub(" ", text).strip()
    if len(cleaned) > limit:
        return cleaned[:limit]
    return cleaned


def format_json_line(payload: Mapping[str, Any]) -> str:
    """Render JSON safely with `::` escaped so CI workflow commands cannot be forged."""
    return json.dumps(payload, ensure_ascii=True, sort_keys=True).replace(
        "::", ":\\u003a"
    )


def validate_sha40(value: str, label: str = "sha") -> str:
    if not isinstance(value, str) or not SHA40_RE.fullmatch(value):
        raise RevertProofError(f"{label} must be a 40-char lowercase hex commit SHA")
    return value


def validate_git_ref(ref: str, label: str) -> str:
    """Validate a git revision/ref strictly: no leading dash, traversal, reflog syntax, or controls."""
    if not isinstance(ref, str) or not ref or CONTROL_RE.search(ref):
        raise RevertProofError(f"{label} must be a non-empty printable git ref")
    if not GIT_REF_RE.fullmatch(ref):
        raise RevertProofError(f"{label} has an invalid git ref format")
    if ".." in ref or "//" in ref or "@{" in ref or ref.endswith(("/", ".")):
        raise RevertProofError(f"{label} contains forbidden ref syntax")
    if any(part.startswith(".") or part.endswith(".lock") for part in ref.split("/")):
        raise RevertProofError(f"{label} contains a forbidden ref path segment")
    return ref


def validate_repo_relpath(path: str, label: str = "--target") -> str:
    """Validate a relative POSIX repository file path: no traversal, .git, leading dash, or controls."""
    if (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_PATH_LEN
        or CONTROL_RE.search(path)
    ):
        raise RevertProofError(f"{label} must be a non-empty relative repository path")
    if path.startswith(("/", "-")) or "\\" in path:
        raise RevertProofError(
            f"{label} must be a relative POSIX path without leading '-' or '/'"
        )
    parts = path.split("/")
    if any(part in ("", ".", "..", ".git") for part in parts):
        raise RevertProofError(f"{label} contains forbidden path segment")
    return path


def validate_test_target(target: str) -> str:
    """Validate a pytest/unittest target (relative path or nodeid): no leading dash, traversal, or controls."""
    if (
        not isinstance(target, str)
        or not target
        or len(target) > MAX_PATH_LEN
        or CONTROL_RE.search(target)
    ):
        raise RevertProofError("test target must be a non-empty printable string")
    if target.startswith("-") or "\\" in target:
        raise RevertProofError(
            "test target must not start with '-' or contain backslashes"
        )
    file_part = target.split("::", 1)[0]
    if not file_part or file_part.startswith("/"):
        raise RevertProofError("test target path must be relative to repository root")
    if any(part in ("", ".", "..", ".git") for part in file_part.split("/")):
        raise RevertProofError("test target path contains forbidden segment")
    return target


def validate_test_glob(pattern: str) -> str:
    """Validate an optional user-configured test-path glob."""
    if (
        not isinstance(pattern, str)
        or not pattern
        or len(pattern) > MAX_PATH_LEN
        or CONTROL_RE.search(pattern)
    ):
        raise RevertProofError("test glob must be a non-empty printable pattern")
    if pattern.startswith(("/", "-")) or "\\" in pattern:
        raise RevertProofError("test glob must be a relative POSIX pattern")
    if any(part in ("", ".", "..", ".git") for part in pattern.split("/")):
        raise RevertProofError("test glob contains forbidden path segment")
    return pattern


def validate_timeout(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        raise RevertProofError(
            f"timeout must be an integer between {MIN_TIMEOUT} and {MAX_TIMEOUT}"
        )
    if not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
        raise RevertProofError(
            f"timeout must be between {MIN_TIMEOUT} and {MAX_TIMEOUT} seconds"
        )
    return timeout


def validate_runner(runner: str) -> str:
    if not isinstance(runner, str) or runner not in TEST_RUNNERS:
        raise RevertProofError(f"runner must be one of {', '.join(TEST_RUNNERS)}")
    return runner


def is_test_path(path: str, extra_test_globs: Sequence[str] = ()) -> bool:
    """Classify whether a repository-relative path is a test file (kept intact while production files revert)."""
    parts = path.split("/")
    if not parts:
        return False
    if any(part in DEFAULT_TEST_DIRS for part in parts[:-1]):
        return True
    name = parts[-1]
    if (
        name == "conftest.py"
        or name.startswith(DEFAULT_TEST_PREFIXES)
        or name.endswith(DEFAULT_TEST_SUFFIXES)
    ):
        return True
    return any(fnmatchcase(path, pattern) for pattern in extra_test_globs)


def parse_diff_name_status(raw: bytes) -> dict[str, str]:
    """Parse `git diff --name-status --no-renames -z` output strictly into {relpath: status_code}."""
    if not raw:
        return {}
    tokens = raw.split(b"\0")
    if tokens[-1] != b"":
        raise RevertProofError("malformed git diff output")
    tokens.pop()
    if len(tokens) % 2 != 0:
        raise RevertProofError("malformed git diff name-status output")
    changes: dict[str, str] = {}
    for status_b, path_b in zip(tokens[0::2], tokens[1::2], strict=True):
        try:
            status = status_b.decode("ascii").strip()
            path = path_b.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise RevertProofError("non-UTF-8 path in git diff output") from None
        if not status or not path:
            raise RevertProofError("empty entry in git diff output")
        validate_repo_relpath(path, label="diff path")
        changes[path] = status[0]
    return changes


def select_revert_files(
    changes: Mapping[str, str],
    *,
    targets: Sequence[str] = (),
    extra_test_globs: Sequence[str] = (),
) -> tuple[dict[str, str], tuple[str, ...]]:
    """Select production files to revert and test files to keep intact; fails closed when empty."""
    if not changes:
        raise RevertProofError("no changed files found in the selected diff range")
    clean_targets = tuple(dict.fromkeys(validate_repo_relpath(p) for p in targets))
    if len(clean_targets) > MAX_TARGETS:
        raise RevertProofError(f"at most {MAX_TARGETS} --target paths are supported")
    clean_globs = tuple(validate_test_glob(g) for g in extra_test_globs)
    if len(clean_globs) > MAX_TEST_GLOBS:
        raise RevertProofError(f"at most {MAX_TEST_GLOBS} test globs are supported")
    for target_path in clean_targets:
        if is_test_path(target_path, clean_globs):
            raise RevertProofError(
                f"--target must name a production file, not a test file: {target_path}"
            )
    if clean_targets:
        missing = [p for p in clean_targets if p not in changes]
        if missing:
            raise RevertProofError(
                f"target path(s) have no diff in the selected range: {', '.join(missing[:5])}"
            )
        selected = {p: changes[p] for p in clean_targets}
        kept_tests = tuple(
            sorted(
                p for p in changes if p not in selected and is_test_path(p, clean_globs)
            )
        )
        return selected, kept_tests
    selected = {p: s for p, s in changes.items() if not is_test_path(p, clean_globs)}
    kept_tests = tuple(sorted(p for p in changes if is_test_path(p, clean_globs)))
    if not selected:
        raise RevertProofError(
            "no non-test production files changed in range; pass --target explicitly"
        )
    return selected, kept_tests


def build_test_argv(
    python_exe: str,
    runner: str,
    targets: Sequence[str],
    worktree: str | Path,
) -> list[str]:
    """Build a strict, shell-free argv list for running pytest or unittest inside `worktree`."""
    validate_runner(runner)
    if not targets or len(targets) > MAX_TARGETS:
        raise RevertProofError(f"provide 1 to {MAX_TARGETS} test target(s)")
    clean_targets = [validate_test_target(t) for t in targets]
    wt = str(worktree)
    if not wt.startswith("/") or CONTROL_RE.search(wt):
        raise RevertProofError("worktree path must be an absolute printable path")
    if not isinstance(python_exe, str) or not python_exe.startswith("/"):
        raise RevertProofError("python executable must be an absolute path")
    if runner == "pytest":
        cache_dir = f"{wt.rstrip('/')}/.pytest_revert_proof_cache"
        return [
            python_exe,
            "-m",
            "pytest",
            "--rootdir",
            wt,
            "-o",
            f"cache_dir={cache_dir}",
            "-q",
            "--",
            *clean_targets,
        ]
    return [python_exe, "-m", "unittest", "--", *clean_targets]


def clean_excerpt(stdout: str, stderr: str) -> str:
    combined = (stdout + ("\n" + stderr if stderr else "")).strip()
    if not combined:
        return ""
    lines = []
    for raw in combined.splitlines():
        cleaned = CONTROL_RE.sub(" ", raw).strip()
        if cleaned:
            lines.append(cleaned)
    joined = " | ".join(lines)
    if len(joined) > EXCERPT_CHARS:
        return joined[-EXCERPT_CHARS:]
    return joined


def judge_reverted_exit(
    reverted_run: CommandRun,
    *,
    runner: str,
    baseline_passed: bool,
) -> tuple[bool, str]:
    """Judge whether `reverted_run` is a genuine test failure (never exit 0, 3, 4, 5, or timeout)."""
    validate_runner(runner)
    if reverted_run.timed_out:
        return False, "timeout"
    rc = reverted_run.rc
    if rc is None:
        return False, "invalid-reverted-exit"
    if rc == 0:
        return False, "still-passed"
    if runner == "pytest":
        if rc == 1:
            return True, "tests-failed"
        if rc == 2 and baseline_passed:
            combined = (reverted_run.stdout + "\n" + reverted_run.stderr).lower()
            if "keyboardinterrupt" not in combined and (
                "error collecting" in combined
                or "importerror" in combined
                or "modulenotfounderror" in combined
                or "attributeerror" in combined
                or "syntaxerror" in combined
            ):
                return True, "collection-error-after-green-baseline"
        return False, "invalid-reverted-exit"
    if rc == 1:
        return True, "tests-failed"
    return False, "invalid-reverted-exit"


def build_plan(
    *,
    base_ref: str = "origin/main",
    head_ref: str = "HEAD",
    commit_ref: str = "",
    targets: Sequence[str] = (),
    test_targets: Sequence[str],
    runner: str = "pytest",
    skip_baseline: bool = False,
    timeout: int = DEFAULT_TIMEOUT,
    test_globs: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate inputs and construct a portable, deterministic revert-proof plan document."""
    validate_git_ref(base_ref, "--base")
    validate_git_ref(head_ref, "--head")
    if commit_ref:
        validate_git_ref(commit_ref, "--commit")
    validate_runner(runner)
    validate_timeout(timeout)
    if not isinstance(skip_baseline, bool):
        raise RevertProofError("skip_baseline must be a boolean")
    if not test_targets or len(test_targets) > MAX_TARGETS:
        raise RevertProofError(f"provide 1 to {MAX_TARGETS} test target(s)")
    clean_test_targets = list(
        dict.fromkeys(validate_test_target(t) for t in test_targets)
    )
    clean_globs = list(dict.fromkeys(validate_test_glob(g) for g in test_globs))
    if len(clean_globs) > MAX_TEST_GLOBS:
        raise RevertProofError(f"at most {MAX_TEST_GLOBS} test globs are supported")
    clean_targets = list(dict.fromkeys(validate_repo_relpath(p) for p in targets))
    if len(clean_targets) > MAX_TARGETS:
        raise RevertProofError(f"at most {MAX_TARGETS} --target paths are supported")
    for target_path in clean_targets:
        if is_test_path(target_path, clean_globs):
            raise RevertProofError(
                f"--target must name a production file, not a test file: {target_path}"
            )
    return {
        "schema": PLAN_SCHEMA,
        "schema_version": PLAN_SCHEMA_VERSION,
        "base_ref": base_ref,
        "head_ref": head_ref,
        "commit_ref": commit_ref,
        "targets": clean_targets,
        "test_targets": clean_test_targets,
        "runner": runner,
        "skip_baseline": skip_baseline,
        "timeout": timeout,
        "test_globs": clean_globs,
    }


def render_plan(plan: Mapping[str, Any]) -> str:
    return json.dumps(plan, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def parse_plan(data: bytes) -> dict[str, Any]:
    """Strictly parse and re-verify a revert-proof plan JSON payload key-for-key."""
    try:
        raw = records.parse_value(data, PLAN_LIMIT, PLAN_DEPTH)
    except ShitError as exc:
        raise RevertProofError("invalid revert-proof plan", code=exc.code) from None
    if not isinstance(raw, dict):
        raise RevertProofError("plan must be a JSON object", code=REJECTED)
    expected_keys = {
        "schema",
        "schema_version",
        "base_ref",
        "head_ref",
        "commit_ref",
        "targets",
        "test_targets",
        "runner",
        "skip_baseline",
        "timeout",
        "test_globs",
    }
    if set(raw) != expected_keys:
        raise RevertProofError("plan has missing or unknown keys", code=REJECTED)
    if raw["schema"] != PLAN_SCHEMA or type(raw["schema_version"]) is not int:
        raise RevertProofError("unsupported plan schema", code=REJECTED)
    if raw["schema_version"] != PLAN_SCHEMA_VERSION:
        raise RevertProofError("unsupported plan schema version", code=REJECTED)
    for list_key in ("targets", "test_targets", "test_globs"):
        if not isinstance(raw[list_key], list) or not all(
            isinstance(x, str) for x in raw[list_key]
        ):
            raise RevertProofError(
                f"plan {list_key} must be a list of strings", code=REJECTED
            )
    if not all(
        isinstance(raw[k], str)
        for k in ("base_ref", "head_ref", "commit_ref", "runner")
    ):
        raise RevertProofError("plan ref fields must be strings", code=REJECTED)
    try:
        rebuilt = build_plan(
            base_ref=raw["base_ref"],
            head_ref=raw["head_ref"],
            commit_ref=raw["commit_ref"],
            targets=raw["targets"],
            test_targets=raw["test_targets"],
            runner=raw["runner"],
            skip_baseline=raw["skip_baseline"],
            timeout=raw["timeout"],
            test_globs=raw["test_globs"],
        )
    except RevertProofError as exc:
        raise RevertProofError(str(exc), code=REJECTED) from None
    if rebuilt != raw:
        raise RevertProofError("plan did not match canonical form", code=REJECTED)
    return rebuilt


def utc_now_iso(now: dt.datetime | None = None) -> str:
    return (now or dt.datetime.now(dt.UTC)).isoformat()
