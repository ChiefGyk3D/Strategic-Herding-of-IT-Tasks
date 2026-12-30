# SPDX-License-Identifier: Apache-2.0
"""Pure planning, validation, and gate judgment for `shit merge-queue` (issue #433).

This module never starts a process, opens a socket, or reads the environment
(docs/hostile-fixtures.md, H-29d). It validates queue configuration and inputs,
parses strict GitHub API answers, judges all five sequential merge-queue gates,
enforces the explicit non-auto-merge guard for public and production repos, and
formats exact head-pinned merge handoff commands (never `--admin` or `--auto`).

The isolated runner that invokes `gh` lives outside the package in
`scripts/merge_queue_run.py`.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from . import config, records, review_gate
from ._text import read_bounded
from .errors import REJECTED, ContractError, ShitError

MAX_QUEUE_PRS = 50
DEFAULT_DISCOVER_LIMIT = 20
MAX_WAIT_SECONDS = 3600
POLL_INTERVAL = 15
EVAL_GRACE = 60
UPDATE_WAIT_POLLS = 10
DOCS_FILE_CAP = 100
COMPARE_COMMIT_CAP = DOCS_FILE_CAP
MAX_REQUIRED_CHECKS = 32
MAX_CHECK_NAME_LEN = 200
MAX_DOCS_GLOBS = 32
PLAN_LIMIT = 262_144
PLAN_DEPTH = 6
CONFIG_LIMIT = 65_536
ANSWER_LIMIT = 4_194_304
ANSWER_DEPTH = 14

PLAN_SCHEMA = "merge-queue-plan"
PLAN_SCHEMA_VERSION = 1
REPORT_SCHEMA = "merge-queue-report"
REPORT_SCHEMA_VERSION = 1

MERGE_METHODS = ("squash", "merge", "rebase")
STAGES = ("production", "development")
DATA_CLASSES = ("public", "internal", "private", "sensitive")
DEFAULT_HOST = "github.com"

SHA40_RE = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}/(?!-{1}|\.{1,2}$)[A-Za-z0-9._-]{1,100}"
)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
SAFE_NAME_RE = re.compile(r"[\w./+@=-]{1,100}")

EXIT: dict[str, int] = {
    "ok": 0,
    "usage": 2,
    "production": 10,
    "pr-closed": 11,
    "fork-head": 12,
    "draft": 13,
    "base-branch": 14,
    "conflicting": 15,
    "head-moved": 16,
    "threads": 17,
    "behind": 18,
    "gate-failed": 19,
    "gate-missing": 20,
    "pending": 21,
    "blocked": 22,
    "unstable": 22,
    "merge-state": 22,
    "deadline": 23,
    "policy-override": 24,
    "cannot-tell": 25,
    "review-gate": 31,
    "public-repo": 32,
    "update-failed": 33,
    "empty-queue": 34,
    "merge-unverified": 35,
}


class MergeQueueError(ValueError):
    """Fail-closed validation or API-parsing error for merge-queue."""

    def __init__(self, message: str, *, code: int = EXIT["usage"]) -> None:
        super().__init__(message)
        self.code = code


class UnreadableAnswer(MergeQueueError):
    """Malformed or unexpected response from the forge API."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=EXIT["cannot-tell"])


@dataclass(frozen=True)
class QueuePolicy:
    repo: str
    host: str = DEFAULT_HOST
    stage: str = "production"
    data_class: str = "public"
    required_checks: tuple[str, ...] = ("CI green",)
    gate_app_id: int | None = None
    merge_method: str = "squash"
    docs_globs: tuple[str, ...] = review_gate.DOCS
    review_class: str = "security"
    required_review_classes: tuple[str, ...] = ("security",)
    review_max_age_s: int = 86400
    require_review_gate: bool = False


@dataclass(frozen=True)
class QueuePullRequest:
    number: int
    state: str
    merged: bool
    draft: bool
    head: str
    base_sha: str
    base_ref: str
    default_branch: str
    base_repo: str
    head_repo: str | None
    private: bool
    mergeable: bool | None
    mergeable_state: str
    merge_commit: str
    title: str
    head_ref: str
    changed_files: int | None = None


@dataclass(frozen=True)
class CheckRun:
    name: str
    status: str
    conclusion: str
    head: str
    app_id: int | None = None


@dataclass(frozen=True)
class GateVerdict:
    code: int
    reason: str
    detail: str


@dataclass(frozen=True)
class QueueItemResult:
    number: int
    status: str  # "ready" | "merged" | "already-merged" | "refused" | "queued"
    reason: str
    detail: str
    head: str = ""
    tree_hash: str = ""
    merge_commit: str = ""
    updated_branch: bool = False
    unresolved_threads: int = 0
    review_gate: str = (
        ""  # "verified" | "docs-only" | "skipped" | "missing" | "invalid" | ""
    )
    merge_command: str = ""
    exit_code: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "pr": self.number,
            "status": self.status,
            "reason": self.reason,
            "detail": self.detail,
            "head": self.head,
            "tree_hash": self.tree_hash,
            "merge_commit": self.merge_commit,
            "updated_branch": self.updated_branch,
            "unresolved_threads": self.unresolved_threads,
            "review_gate": self.review_gate,
            "merge_command": self.merge_command,
            "exit": self.exit_code,
        }


@dataclass(frozen=True)
class QueueReport:
    code: int
    result: str  # "ready" | "completed" | "refused" | "empty"
    reason: str
    detail: str
    repo: str
    host: str
    stage: str
    data_class: str
    required_checks: tuple[str, ...]
    gate_app_id: int | None
    merge_dev: bool
    dry_run: bool
    items: tuple[QueueItemResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "schema_version": REPORT_SCHEMA_VERSION,
            "result": self.result,
            "reason": self.reason,
            "detail": self.detail,
            "repo": self.repo,
            "host": self.host,
            "stage": self.stage,
            "data_class": self.data_class,
            "required_checks": list(self.required_checks),
            "gate_app_id": self.gate_app_id,
            "merge_dev": self.merge_dev,
            "dry_run": self.dry_run,
            "exit": self.code,
            "items": [item.to_dict() for item in self.items],
        }

    def lines(self) -> list[str]:
        out = [
            f"MERGE-QUEUE {self.result.upper()} {self.repo}: {sanitize_line(self.detail)}"
        ]
        for item in self.items:
            head_tag = item.head[:12] if item.head else "-"
            reason_part = f" ({item.reason})" if item.reason else ""
            out.append(
                f"  PR #{item.number} [{item.status}{reason_part}] head={head_tag}: "
                f"{sanitize_line(item.detail)}"
            )
            if item.merge_command:
                out.append(f"    handoff: {sanitize_line(item.merge_command)}")
        return out


def sanitize_line(text: str, limit: int = 500) -> str:
    cleaned = CONTROL_RE.sub(" ", text).strip()
    return cleaned[:limit] if len(cleaned) > limit else cleaned


def format_json_line(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=True, sort_keys=True).replace(
        "::", ":\\u003a"
    )


def validate_repo(repo: str) -> str:
    if (
        not isinstance(repo, str)
        or not REPO_RE.fullmatch(repo)
        or ".." in repo
        or repo.startswith(".")
        or CONTROL_RE.search(repo)
    ):
        raise MergeQueueError("--repo must be owner/name")
    return repo


def validate_host(host: str | None) -> str:
    if host is None or host == "":
        return DEFAULT_HOST
    if not isinstance(host, str):
        raise MergeQueueError("host must be a string")
    try:
        config.check_host(host)
    except ContractError:
        raise MergeQueueError("invalid code host name") from None
    return host.lower()


def validate_pr_number(value: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= 999_999_999
    ):
        raise MergeQueueError("pull request number must be a positive integer")
    return value


def validate_sha40(sha: str, label: str = "head") -> str:
    if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
        raise MergeQueueError(f"{label} must be a 40-char lowercase hex commit SHA")
    return sha


def validate_wait(wait: int) -> int:
    if (
        isinstance(wait, bool)
        or not isinstance(wait, int)
        or not 0 <= wait <= MAX_WAIT_SECONDS
    ):
        raise MergeQueueError(
            f"--wait must be between 0 and {MAX_WAIT_SECONDS} seconds"
        )
    return wait


def validate_limit(limit: int) -> int:
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_QUEUE_PRS
    ):
        raise MergeQueueError(f"--limit must be between 1 and {MAX_QUEUE_PRS}")
    return limit


def validate_required_checks(checks: Sequence[str]) -> tuple[str, ...]:
    if (
        isinstance(checks, (str, bytes, bytearray))
        or not isinstance(checks, (list, tuple))
        or not checks
        or len(checks) > MAX_REQUIRED_CHECKS
    ):
        raise MergeQueueError(
            f"provide a list of 1 to {MAX_REQUIRED_CHECKS} required check name(s)"
        )
    cleaned: list[str] = []
    for name in checks:
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > MAX_CHECK_NAME_LEN
            or CONTROL_RE.search(name)
        ):
            raise MergeQueueError(
                "required check name must be non-empty printable text"
            )
        if name not in cleaned:
            cleaned.append(name)
    return tuple(cleaned)


def validate_policy(
    *,
    repo: str,
    host: str | None = None,
    stage: str = "production",
    data_class: str = "public",
    required_checks: Sequence[str] = ("CI green",),
    gate_app_id: int | None = None,
    merge_method: str = "squash",
    docs_globs: Sequence[str] = review_gate.DOCS,
    review_class: str = "security",
    required_review_classes: Sequence[str] = ("security",),
    review_max_age_s: int = 86400,
    require_review_gate: bool = False,
) -> QueuePolicy:
    clean_repo = validate_repo(repo)
    clean_host = validate_host(host)
    if stage not in STAGES:
        raise MergeQueueError(f"stage must be one of {', '.join(STAGES)}")
    if data_class not in DATA_CLASSES:
        raise MergeQueueError(f"data_class must be one of {', '.join(DATA_CLASSES)}")
    clean_checks = validate_required_checks(required_checks)
    if gate_app_id is not None and (
        isinstance(gate_app_id, bool)
        or not isinstance(gate_app_id, int)
        or gate_app_id < 1
    ):
        raise MergeQueueError("gate_app_id must be a positive integer")
    if merge_method not in MERGE_METHODS:
        raise MergeQueueError(f"merge_method must be one of {', '.join(MERGE_METHODS)}")
    if (
        isinstance(docs_globs, (str, bytes, bytearray))
        or not isinstance(docs_globs, (list, tuple))
        or not docs_globs
        or len(docs_globs) > MAX_DOCS_GLOBS
    ):
        raise MergeQueueError("invalid docs_globs list")
    clean_docs = []
    for glob in docs_globs:
        if (
            not isinstance(glob, str)
            or not glob
            or len(glob) > 200
            or glob.startswith(("/", "-"))
            or ".." in glob.split("/")
            or "\\" in glob
            or CONTROL_RE.search(glob)
        ):
            raise MergeQueueError("invalid docs glob")
        if glob not in clean_docs:
            clean_docs.append(glob)
    if (
        not isinstance(review_class, str)
        or not review_class.strip()
        or len(review_class) > 64
        or CONTROL_RE.search(review_class)
    ):
        raise MergeQueueError("invalid review_class")
    if (
        isinstance(required_review_classes, (str, bytes, bytearray))
        or not isinstance(required_review_classes, (list, tuple))
        or not required_review_classes
        or not all(
            isinstance(c, str)
            and c.strip()
            and len(c) <= 64
            and not CONTROL_RE.search(c)
            for c in required_review_classes
        )
    ):
        raise MergeQueueError("invalid required_review_classes")
    if (
        isinstance(review_max_age_s, bool)
        or not isinstance(review_max_age_s, int)
        or not 60 <= review_max_age_s <= 604800
    ):
        raise MergeQueueError("review_max_age_s must be between 60 and 604800")
    if not isinstance(require_review_gate, bool):
        raise MergeQueueError("require_review_gate must be a boolean")
    return QueuePolicy(
        repo=clean_repo,
        host=clean_host,
        stage=stage,
        data_class=data_class,
        required_checks=clean_checks,
        gate_app_id=gate_app_id,
        merge_method=merge_method,
        docs_globs=tuple(clean_docs),
        review_class=review_class,
        required_review_classes=tuple(dict.fromkeys(required_review_classes)),
        review_max_age_s=review_max_age_s,
        require_review_gate=require_review_gate,
    )


def can_merge_dev(
    policy: QueuePolicy,
    qpr: QueuePullRequest | None = None,
    *,
    dry_run: bool = False,
) -> tuple[bool, str, str]:
    """Enforce the strict non-auto-merge guard for public, production, and dry-run runs."""
    if dry_run:
        return False, "policy-override", "--merge-dev cannot be combined with --dry-run"
    if policy.stage != "development":
        return (
            False,
            "production",
            f"{policy.repo} has stage={policy.stage}; --merge-dev is only allowed on private development repos",
        )
    if policy.data_class == "public":
        return (
            False,
            "public-repo",
            f"{policy.repo} has data_class=public; public repositories require explicit human merge",
        )
    if qpr is not None and not qpr.private:
        return (
            False,
            "public-repo",
            f"GitHub reports {policy.repo} is public; never auto-merging a public repository",
        )
    return True, "", ""


def format_owner_merge_command(
    repo: str,
    number: int,
    head_sha: str,
    *,
    method: str = "squash",
    host: str = DEFAULT_HOST,
) -> str:
    """Format the exact head-pinned human merge command (never `--admin` or `--auto`)."""
    validate_repo(repo)
    validate_pr_number(number)
    validate_sha40(head_sha)
    if method not in MERGE_METHODS:
        raise MergeQueueError("invalid merge method")
    clean_host = validate_host(host)
    target = repo if clean_host == DEFAULT_HOST else f"{clean_host}/{repo}"
    return f"gh pr merge {number} -R {target} --{method} --match-head-commit {head_sha}"


def parse_json_answer(raw: bytes) -> Any:
    """Strictly parse a forge JSON answer (rejecting duplicate keys, NaN/Inf, depth/size bombs)."""
    try:
        return records.parse_value(raw, ANSWER_LIMIT, ANSWER_DEPTH)
    except ShitError:
        raise UnreadableAnswer(
            "GitHub API answer was unreadable or exceeded bounds"
        ) from None


def _name(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or not value.isprintable()
    ):
        raise UnreadableAnswer("pull request answer has missing or invalid name field")
    return value


def _show(text: str) -> str:
    return (
        f"`{text}`" if text.isascii() and SAFE_NAME_RE.fullmatch(text) else "(odd name)"
    )


def parse_pr_response(
    data: Any,
    *,
    expected_repo: str,
    expected_number: int,
) -> QueuePullRequest:
    """Parse a GitHub REST pull request response strictly (fail closed on missing/wrong types)."""
    if not isinstance(data, dict):
        raise UnreadableAnswer("the pull request answer was not an object")
    num = data.get("number")
    if isinstance(num, bool) or not isinstance(num, int) or num != expected_number:
        raise UnreadableAnswer(
            "the pull request answer has a missing or mismatched PR number"
        )
    head, base = data.get("head"), data.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        raise UnreadableAnswer("the pull request answer is missing head or base")
    state, merged, draft = data.get("state"), data.get("merged"), data.get("draft")
    mergeable = data.get("mergeable")
    mstate = data.get("mergeable_state")
    mcommit = data.get("merge_commit_sha")
    sha = head.get("sha")
    base_sha = base.get("sha")
    head_ref = head.get("ref")
    title = data.get("title", "")
    if not (
        isinstance(state, str)
        and isinstance(sha, str)
        and SHA40_RE.fullmatch(sha)
        and isinstance(base_sha, str)
        and SHA40_RE.fullmatch(base_sha)
        and isinstance(mstate, str)
        and isinstance(head_ref, str)
    ):
        raise UnreadableAnswer(
            "the pull request answer is missing a field or has an invalid SHA/state"
        )
    if not (isinstance(merged, bool) and isinstance(draft, bool)):
        raise UnreadableAnswer("the pull request answer is missing a boolean field")
    if not (mergeable is None or isinstance(mergeable, bool)) or not (
        mcommit is None or isinstance(mcommit, str)
    ):
        raise UnreadableAnswer(
            "the pull request answer has an invalid mergeability field"
        )
    if not isinstance(title, str):
        raise UnreadableAnswer("the pull request answer has a non-string title")
    base_repo_obj, head_repo_obj = base.get("repo"), head.get("repo")
    if not isinstance(base_repo_obj, dict):
        raise UnreadableAnswer("the pull request answer has no base repository")
    private = base_repo_obj.get("private")
    if not isinstance(private, bool):
        raise UnreadableAnswer(
            "the pull request answer is missing repository visibility"
        )
    base_repo = _name(base_repo_obj.get("full_name")).lower()
    if base_repo != expected_repo.lower():
        raise UnreadableAnswer("the pull request answer is for a different repository")
    head_repo = None
    if head_repo_obj is not None:
        if not isinstance(head_repo_obj, dict):
            raise UnreadableAnswer(
                "the pull request answer has an invalid head repository"
            )
        head_repo = _name(head_repo_obj.get("full_name")).lower()
    raw_changed = data.get("changed_files")
    changed_files = (
        raw_changed
        if isinstance(raw_changed, int)
        and not isinstance(raw_changed, bool)
        and raw_changed >= 0
        else None
    )
    return QueuePullRequest(
        number=expected_number,
        state=state,
        merged=merged,
        draft=draft,
        head=sha,
        base_sha=base_sha,
        base_ref=_name(base.get("ref")),
        default_branch=_name(base_repo_obj.get("default_branch")),
        base_repo=base_repo,
        head_repo=head_repo,
        private=private,
        mergeable=mergeable,
        mergeable_state=mstate,
        merge_commit=mcommit or "",
        title=title,
        head_ref=head_ref,
        changed_files=changed_files,
    )


def parse_open_prs_page(
    data: Any,
    *,
    expected_repo: str,
) -> tuple[int, list[tuple[str, int]]]:
    """Parse one page of open PRs, returning `(raw_entry_count, [(created_at, number), ...])`."""
    if not isinstance(data, list):
        raise UnreadableAnswer("the pull request list answer was not a list")
    found: list[tuple[str, int]] = []
    for item in data:
        if not isinstance(item, dict):
            raise UnreadableAnswer("a pull request list entry was not an object")
        number = item.get("number")
        draft = item.get("draft")
        created_at = item.get("created_at")
        base = item.get("base")
        if (
            isinstance(number, bool)
            or not isinstance(number, int)
            or number < 1
            or not isinstance(draft, bool)
            or not isinstance(created_at, str)
            or not isinstance(base, dict)
        ):
            raise UnreadableAnswer("a pull request list entry is malformed")
        if draft:
            continue
        base_repo = base.get("repo")
        if not isinstance(base_repo, dict):
            raise UnreadableAnswer("a pull request list entry has no base repository")
        full_name = _name(base_repo.get("full_name")).lower()
        if full_name != expected_repo.lower():
            raise UnreadableAnswer(
                "a pull request list entry belongs to another repository"
            )
        if base.get("ref") != base_repo.get("default_branch"):
            continue
        found.append((created_at, number))
    return len(data), found


def parse_open_prs_response(
    data: Any,
    *,
    expected_repo: str,
    limit: int = DEFAULT_DISCOVER_LIMIT,
) -> list[int]:
    """Parse open PR list and return oldest-first non-draft PR numbers targeting default branch."""
    validate_limit(limit)
    _, found = parse_open_prs_page(data, expected_repo=expected_repo)
    found.sort(key=lambda pair: (pair[0], pair[1]))
    return [num for _, num in found[:limit]]


def parse_check_runs_page(data: Any) -> list[CheckRun]:
    """Parse one page of GitHub commit check-runs strictly."""
    if not isinstance(data, dict):
        raise UnreadableAnswer("the check-run answer was not an object")
    items = data.get("check_runs")
    if not isinstance(items, list):
        raise UnreadableAnswer("the check-run answer has no list")
    runs: list[CheckRun] = []
    for item in items:
        if not isinstance(item, dict):
            raise UnreadableAnswer("a check run is not an object")
        name = item.get("name")
        status = item.get("status")
        conclusion = item.get("conclusion")
        head = item.get("head_sha")
        if not (
            isinstance(name, str) and isinstance(status, str) and isinstance(head, str)
        ):
            raise UnreadableAnswer("a check run is missing required string fields")
        if conclusion is not None and not isinstance(conclusion, str):
            raise UnreadableAnswer("a check run has an invalid conclusion")
        app = item.get("app")
        if app is not None and not isinstance(app, dict):
            raise UnreadableAnswer("a check run has an invalid app field")
        app_id = None if app is None else app.get("id")
        if app_id is not None and (
            isinstance(app_id, bool) or not isinstance(app_id, int)
        ):
            raise UnreadableAnswer("a check run has an invalid app id")
        runs.append(
            CheckRun(
                name=name,
                status=status,
                conclusion=conclusion or "",
                head=head,
                app_id=app_id,
            )
        )
    return runs


def parse_commit_tree_sha(data: Any) -> str:
    if not isinstance(data, dict):
        raise UnreadableAnswer("the commit answer was not an object")
    commit = data.get("commit")
    tree = commit.get("tree") if isinstance(commit, dict) else None
    tree_sha = tree.get("sha") if isinstance(tree, dict) else None
    if not isinstance(tree_sha, str) or not SHA40_RE.fullmatch(tree_sha):
        raise UnreadableAnswer("the commit answer has no valid 40-char tree SHA")
    return tree_sha


def tree_modes_are_100644(tree_data: Any, paths: Sequence[str]) -> bool:
    """True only when the git tree is not truncated and every path in `paths` is a 100644 blob."""
    if not paths:
        return True
    if not isinstance(tree_data, dict) or tree_data.get("truncated") is not False:
        return False
    entries = tree_data.get("tree")
    if not isinstance(entries, list):
        return False
    modes: dict[str, tuple[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        epath, emode, etype = entry.get("path"), entry.get("mode"), entry.get("type")
        if not (
            isinstance(epath, str) and isinstance(emode, str) and isinstance(etype, str)
        ):
            return False
        if epath in modes:
            return False
        modes[epath] = (emode, etype)
    return all(modes.get(path) == ("100644", "blob") for path in paths)


def is_docs_path(path: str, docs_globs: Sequence[str] = review_gate.DOCS) -> bool:
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        return False
    if any(part in ("", ".", "..", ".git") for part in path.split("/")):
        return False
    return any(fnmatchcase(path, pattern) for pattern in docs_globs)


def judge_docs_only_compare(
    compare_data: Any,
    *,
    expected_changed_files: int | None,
    docs_globs: Sequence[str] = review_gate.DOCS,
) -> tuple[bool, list[str], list[str], str]:
    """Check whether a pinned commit compare is strictly docs-only (fail closed).

    Returns `(ok, live_paths, base_checked_paths, merge_base_sha)`.
    """
    if (
        expected_changed_files is None
        or not 1 <= expected_changed_files < DOCS_FILE_CAP
    ):
        return False, [], [], ""
    if not isinstance(compare_data, dict):
        return False, [], [], ""
    total_commits = compare_data.get("total_commits")
    if (
        isinstance(total_commits, bool)
        or not isinstance(total_commits, int)
        or not 1 <= total_commits < COMPARE_COMMIT_CAP
    ):
        return False, [], [], ""
    files = compare_data.get("files")
    if (
        not isinstance(files, list)
        or not files
        or len(files) >= DOCS_FILE_CAP
        or len(files) != expected_changed_files
    ):
        return False, [], [], ""
    live_paths: list[str] = []
    base_checked_paths: list[str] = []
    for item in files:
        if not isinstance(item, dict):
            return False, [], [], ""
        filename = item.get("filename")
        status = item.get("status")
        previous = item.get("previous_filename")
        if not isinstance(filename, str) or not filename or not isinstance(status, str):
            return False, [], [], ""
        if status not in ("added", "modified", "removed"):
            return False, [], [], ""
        if previous is not None and (
            not isinstance(previous, str) or not is_docs_path(previous, docs_globs)
        ):
            return False, [], [], ""
        if not is_docs_path(filename, docs_globs):
            return False, [], [], ""
        if status != "removed":
            live_paths.append(filename)
        if status in ("modified", "removed"):
            base_checked_paths.append(filename)
    merge_base_sha = ""
    if base_checked_paths:
        mb_obj = compare_data.get("merge_base_commit")
        mb_sha = mb_obj.get("sha") if isinstance(mb_obj, dict) else None
        if not isinstance(mb_sha, str) or not SHA40_RE.fullmatch(mb_sha):
            return False, [], [], ""
        merge_base_sha = mb_sha
    return True, live_paths, base_checked_paths, merge_base_sha


def receipt_path_for(
    receipts_dir: Path,
    *,
    commit_sha: str,
    tree_sha: str,
    base_ref: str,
    base_sha: str,
) -> Path:
    """Compute SHIT's canonical review-gate receipt filename for `(commit, tree, base, base_sha)`."""
    validate_sha40(commit_sha, "commit_sha")
    validate_sha40(tree_sha, "tree_sha")
    validate_sha40(base_sha, "base_sha")
    key = hashlib.sha256(review_gate.checked_base(base_ref).encode("utf-8")).hexdigest()
    return receipts_dir / f"{commit_sha}-{tree_sha}-{base_sha}-{key}.json"


def refuse(reason: str, detail: str) -> GateVerdict:
    return GateVerdict(code=EXIT[reason], reason=reason, detail=detail)


def judge_pr(qpr: QueuePullRequest, pinned_head: str) -> GateVerdict | None:
    """Evaluate PR-level gates in strict order; None means PR state is eligible."""
    if qpr.state != "open" or qpr.merged:
        return refuse("pr-closed", "the pull request is not open")
    if qpr.head != pinned_head:
        return refuse(
            "head-moved",
            f"pinned {pinned_head[:12]}, head is now {qpr.head[:12]}",
        )
    if qpr.base_ref != qpr.default_branch:
        return refuse(
            "base-branch",
            f"the base is {_show(qpr.base_ref)}, not the default branch {_show(qpr.default_branch)}",
        )
    if qpr.head_repo != qpr.base_repo:
        return refuse(
            "fork-head",
            "the head is in another repository (a fork, or a deleted repository)",
        )
    if qpr.draft or qpr.mergeable_state == "draft":
        return refuse("draft", "a draft pull request cannot be merged")
    if qpr.mergeable is False or qpr.mergeable_state == "dirty":
        return refuse("conflicting", "the branch conflicts with its base")
    if qpr.mergeable_state == "behind":
        return refuse("behind", "the branch is behind its base")
    return None


def judge_single_gate(
    runs: Sequence[CheckRun],
    gate: str,
    pinned_head: str,
    app_id: int | None = None,
) -> GateVerdict | None:
    """Evaluate one required check on the exact 40-char head SHA (optionally app-pinned)."""
    named = [r for r in runs if r.name == gate]
    here = [r for r in named if r.head == pinned_head]
    if not here:
        return refuse("gate-missing", f"no `{gate}` check run on {pinned_head[:12]}")
    if app_id is not None:
        foreign = sorted(
            {
                r.conclusion or "none"
                for r in here
                if r.app_id != app_id
                and r.status == "completed"
                and r.conclusion != "success"
            }
        )
        if foreign:
            return refuse(
                "gate-failed",
                f"`{gate}` concluded {', '.join(foreign)} on {pinned_head[:12]} (from another app)",
            )
        here = [r for r in here if r.app_id == app_id]
        if not here:
            return refuse(
                "gate-missing",
                f"no `{gate}` check run from app {app_id} on {pinned_head[:12]}",
            )
    if any(r.status != "completed" for r in here):
        return refuse("pending", f"`{gate}` has not finished on {pinned_head[:12]}")
    bad = sorted({r.conclusion or "none" for r in here if r.conclusion != "success"})
    if bad:
        return refuse(
            "gate-failed",
            f"`{gate}` concluded {', '.join(bad)} on {pinned_head[:12]}",
        )
    return None


def judge_required_checks(
    runs: Sequence[CheckRun],
    required_checks: Sequence[str],
    pinned_head: str,
    app_id: int | None = None,
) -> GateVerdict | None:
    """Evaluate all required checks; prioritizes gate-failed > pending > gate-missing."""
    first_pending: GateVerdict | None = None
    first_missing: GateVerdict | None = None
    for gate in required_checks:
        verdict = judge_single_gate(runs, gate, pinned_head, app_id)
        if verdict is None:
            continue
        if verdict.reason == "gate-failed":
            return verdict
        if verdict.reason == "pending" and first_pending is None:
            first_pending = verdict
        elif verdict.reason == "gate-missing" and first_missing is None:
            first_missing = verdict
    return first_pending or first_missing


def judge_mergeable_state(qpr: QueuePullRequest) -> GateVerdict | None:
    """Judge GitHub mergeability after CI checks: only mergeable=True and mergeable_state=='clean' pass."""
    if qpr.mergeable is None or qpr.mergeable_state == "unknown":
        return refuse("pending", "GitHub has not computed mergeability yet")
    if qpr.mergeable is True and qpr.mergeable_state == "clean":
        return None
    if qpr.mergeable_state == "behind":
        return refuse("behind", "the branch is behind its base")
    if qpr.mergeable is False or qpr.mergeable_state == "dirty":
        return refuse("conflicting", "the branch conflicts with its base")
    if qpr.mergeable_state == "blocked":
        return refuse(
            "blocked",
            "GitHub reports the merge as blocked (a required review or rule is not met)",
        )
    if qpr.mergeable_state == "unstable":
        return refuse(
            "unstable",
            "GitHub reports the merge as unstable (another check failed)",
        )
    return refuse("merge-state", "GitHub reports a merge state other than clean")


def load_queue_config(path: Path, base: Path) -> dict[str, Any]:
    """Read optional `[merge_queue]` and `[tracker]` settings from a confined TOML file."""
    raw = read_bounded(path, CONFIG_LIMIT, base)
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise MergeQueueError(
            "configuration file is not valid TOML", code=REJECTED
        ) from None
    if not isinstance(doc, dict):
        raise MergeQueueError("configuration root must be a table", code=REJECTED)
    result: dict[str, Any] = {}
    tracker = doc.get("tracker")
    if tracker is not None:
        if not isinstance(tracker, dict):
            raise MergeQueueError("[tracker] must be a table", code=REJECTED)
        if "host" in tracker and tracker["host"] is not None:
            result["host"] = validate_host(tracker["host"])
        if "repository" in tracker and tracker["repository"] is not None:
            result["repo"] = validate_repo(tracker["repository"])
    section = doc.get("merge_queue")
    if section is not None:
        if not isinstance(section, dict):
            raise MergeQueueError("[merge_queue] must be a table", code=REJECTED)
        allowed = {
            "repo",
            "host",
            "stage",
            "data_class",
            "required_checks",
            "gate",
            "gate_app_id",
            "merge_method",
            "docs_globs",
            "review_class",
            "required_review_classes",
            "review_max_age_s",
            "require_review_gate",
        }
        unknown = set(section) - allowed
        if unknown:
            raise MergeQueueError("unknown key in [merge_queue]", code=REJECTED)
        if "gate" in section and "required_checks" in section:
            raise MergeQueueError(
                "specify either gate or required_checks in [merge_queue], not both",
                code=REJECTED,
            )
        if "gate" in section:
            if not isinstance(section["gate"], str):
                raise MergeQueueError("gate must be a string", code=REJECTED)
            result["required_checks"] = [section["gate"]]
        for key in (
            "repo",
            "host",
            "stage",
            "data_class",
            "required_checks",
            "gate_app_id",
            "merge_method",
            "docs_globs",
            "review_class",
            "required_review_classes",
            "review_max_age_s",
            "require_review_gate",
        ):
            if key in section:
                result[key] = section[key]
    return result


def build_plan(
    policy: QueuePolicy,
    prs: Sequence[int] = (),
    *,
    discover: bool = False,
    limit: int = DEFAULT_DISCOVER_LIMIT,
    update_behind: bool = False,
    wait: int = 0,
    merge_dev: bool = False,
    delete_branch: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Validate arguments and build a strict, portable merge-queue plan document."""
    if not isinstance(discover, bool):
        raise MergeQueueError("discover must be a boolean")
    if not isinstance(update_behind, bool):
        raise MergeQueueError("update_behind must be a boolean")
    if not isinstance(merge_dev, bool):
        raise MergeQueueError("merge_dev must be a boolean")
    if not isinstance(delete_branch, bool):
        raise MergeQueueError("delete_branch must be a boolean")
    if not isinstance(dry_run, bool):
        raise MergeQueueError("dry_run must be a boolean")
    validate_limit(limit)
    validate_wait(wait)
    if discover and prs:
        raise MergeQueueError("pass either explicit PR numbers or --discover, not both")
    if not discover and not prs:
        raise MergeQueueError("pass one or more PR numbers or --discover")
    clean_prs = list(dict.fromkeys(validate_pr_number(n) for n in prs))
    if len(clean_prs) > MAX_QUEUE_PRS:
        raise MergeQueueError(f"at most {MAX_QUEUE_PRS} pull requests may be queued")
    if delete_branch and not merge_dev:
        raise MergeQueueError("--delete-branch requires --merge-dev")
    if merge_dev:
        allowed, reason, detail = can_merge_dev(policy, dry_run=dry_run)
        if not allowed:
            raise MergeQueueError(detail, code=EXIT[reason])
    return {
        "schema": PLAN_SCHEMA,
        "schema_version": PLAN_SCHEMA_VERSION,
        "repo": policy.repo,
        "host": policy.host,
        "stage": policy.stage,
        "data_class": policy.data_class,
        "required_checks": list(policy.required_checks),
        "gate_app_id": policy.gate_app_id,
        "merge_method": policy.merge_method,
        "docs_globs": list(policy.docs_globs),
        "review_class": policy.review_class,
        "required_review_classes": list(policy.required_review_classes),
        "review_max_age_s": policy.review_max_age_s,
        "require_review_gate": policy.require_review_gate,
        "prs": clean_prs,
        "discover": discover,
        "limit": limit,
        "update_behind": update_behind,
        "wait": wait,
        "merge_dev": merge_dev,
        "delete_branch": delete_branch,
        "dry_run": dry_run,
    }


def render_plan(plan: Mapping[str, Any]) -> str:
    return json.dumps(plan, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def parse_plan(
    data: bytes,
    *,
    trusted_host: str | None = None,
) -> tuple[QueuePolicy, dict[str, Any]]:
    """Strictly parse and re-verify a merge-queue plan key-for-key.

    When `trusted_host` is supplied, the plan's host must equal it (case aside)
    so an edited plan can never redirect credentials to another host.
    """
    try:
        raw = records.parse_value(data, PLAN_LIMIT, PLAN_DEPTH)
    except ShitError as exc:
        raise MergeQueueError("invalid merge-queue plan", code=exc.code) from None
    if not isinstance(raw, dict):
        raise MergeQueueError("plan must be a JSON object", code=REJECTED)
    expected_keys = {
        "schema",
        "schema_version",
        "repo",
        "host",
        "stage",
        "data_class",
        "required_checks",
        "gate_app_id",
        "merge_method",
        "docs_globs",
        "review_class",
        "required_review_classes",
        "review_max_age_s",
        "require_review_gate",
        "prs",
        "discover",
        "limit",
        "update_behind",
        "wait",
        "merge_dev",
        "delete_branch",
        "dry_run",
    }
    if set(raw) != expected_keys:
        raise MergeQueueError("plan has missing or unknown keys", code=REJECTED)
    if raw["schema"] != PLAN_SCHEMA or type(raw["schema_version"]) is not int:
        raise MergeQueueError("unsupported plan schema", code=REJECTED)
    if raw["schema_version"] != PLAN_SCHEMA_VERSION:
        raise MergeQueueError("unsupported plan schema version", code=REJECTED)
    if not isinstance(raw["prs"], list):
        raise MergeQueueError("plan prs must be a list", code=REJECTED)
    for key in ("required_checks", "docs_globs", "required_review_classes"):
        if not isinstance(raw[key], list):
            raise MergeQueueError(f"plan {key} must be a list", code=REJECTED)
    try:
        plan_host = validate_host(raw["host"])
        if trusted_host is not None and plan_host != validate_host(trusted_host):
            raise MergeQueueError(
                "plan host does not match trusted host", code=REJECTED
            )
        policy = validate_policy(
            repo=raw["repo"],
            host=plan_host,
            stage=raw["stage"],
            data_class=raw["data_class"],
            required_checks=raw["required_checks"],
            gate_app_id=raw["gate_app_id"],
            merge_method=raw["merge_method"],
            docs_globs=raw["docs_globs"],
            review_class=raw["review_class"],
            required_review_classes=raw["required_review_classes"],
            review_max_age_s=raw["review_max_age_s"],
            require_review_gate=raw["require_review_gate"],
        )
        rebuilt = build_plan(
            policy,
            raw["prs"],
            discover=raw["discover"],
            limit=raw["limit"],
            update_behind=raw["update_behind"],
            wait=raw["wait"],
            merge_dev=raw["merge_dev"],
            delete_branch=raw["delete_branch"],
            dry_run=raw["dry_run"],
        )
    except MergeQueueError as exc:
        code = (
            exc.code
            if exc.code
            in (EXIT["production"], EXIT["public-repo"], EXIT["policy-override"])
            else REJECTED
        )
        raise MergeQueueError(str(exc), code=code) from None
    if rebuilt != raw:
        raise MergeQueueError("plan did not match canonical form", code=REJECTED)
    return policy, rebuilt
