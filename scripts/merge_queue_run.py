#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated runner for `shit merge-queue` (issue #433).

Executes a sequential, approval-preserving multi-PR merge queue against GitHub
through the GitHub CLI (`gh`), outside the pure `shit` package boundary
(docs/hostile-fixtures.md, H-29d).

Default mode (and `--dry-run`) NEVER merges any pull request: it skips already-
merged PRs, checks the active head PR through all five gates (PR state, branch
freshness with optional one-shot `--update-behind`, required CI check(s) +
`CLEAN` mergeability, 0 unresolved review threads including outdated threads,
and optional `shit.review_gate` receipt verification), and prints the exact
head-pinned `gh pr merge` command for human approval.

`--merge-dev` is opt-in and merges sequentially ONLY when ALL hold:
  1. Not `--dry-run`.
  2. Configured `stage == "development"`.
  3. Configured `data_class != "public"`.
  4. Live GitHub PR API reports `base.repo.private == true`.
  5. Fresh pre-merge API re-read confirms still private, open, exact pinned
     40-char head SHA, and unchanged base branch.
  6. Review-gate receipt verified when review-gate is enabled (no docs-only
     bypass for `--merge-dev`).
  7. Never passes `--admin` or `--auto`; merges with `--match-head-commit`
     and verifies post-merge read-back before advancing to the next PR.

Usage:
    python3 scripts/merge_queue_run.py --plan PLAN.json [--receipts-dir DIR --ledger FILE]
        [--gh PATH] [--gh-config-dir PATH] [--allow-env NAME ...] [--json]
    python3 scripts/merge_queue_run.py --repo OWNER/NAME [PR [PR ...]] [--discover] [--limit N]
        [--update-behind] [--wait SECONDS] [--gate NAME ...] [--gate-app-id ID]
        [--method squash|merge|rebase] [--stage production|development]
        [--data-class public|internal|private|sensitive] [--merge-dev] [--delete-branch]
        [--require-review-gate] [--receipts-dir DIR] [--ledger FILE] [--config PATH]
        [--dry-run] [--gh PATH] [--gh-config-dir PATH] [--allow-env NAME ...] [--json]
"""

from __future__ import annotations

import os
import sys


def _sanitize_sys_path(
    repo_root: str,
    raw_sys_path: list[str] | None = None,
    raw_pythonpath: str | None = None,
) -> list[str]:
    """Keep repo_root first plus stdlib-only prefixes (excluding site/dist-packages, cwd, script-dir, PYTHONPATH)."""
    trusted_prefixes: list[str] = []
    for raw in (sys.base_prefix, sys.base_exec_prefix):
        if raw:
            real = os.path.realpath(raw)
            if real not in trusted_prefixes:
                trusted_prefixes.append(real)
    pypath_str = (
        os.environ.get("PYTHONPATH", "") if raw_pythonpath is None else raw_pythonpath
    )
    pypath_entries = {
        os.path.realpath(item) for item in pypath_str.split(os.pathsep) if item
    }
    script_dir = os.path.dirname(os.path.realpath(__file__))
    source_paths = sys.path if raw_sys_path is None else raw_sys_path
    real_root = os.path.realpath(repo_root)
    excluded_parts = frozenset(
        {"site-packages", "dist-packages", "vendor-packages", "local-packages"}
    )
    cleaned: list[str] = [real_root]
    for entry in source_paths:
        if not entry or not os.path.isabs(entry):
            continue
        real_entry = os.path.realpath(entry)
        if real_entry == script_dir or real_entry in pypath_entries:
            continue
        if any(part in excluded_parts for part in real_entry.split(os.sep)):
            continue
        for prefix in trusted_prefixes:
            try:
                if os.path.commonpath([real_entry, prefix]) == prefix:
                    if real_entry not in cleaned:
                        cleaned.append(real_entry)
                    break
            except ValueError:
                continue
    return cleaned


_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
if __name__ == "__main__":
    sys.path[:] = _sanitize_sys_path(_REPO_ROOT)
elif _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import argparse
import contextlib
import re
import selectors
import shutil
import stat
import subprocess
import tempfile
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts._process_group import (
    kill_and_reap,
    manage,
    prepare_sigchld,
    wait_unreaped,
)
from shit import merge_queue as mq
from shit import review_gate
from shit._text import read_bounded
from shit.errors import CONFINEMENT, PRECONDITION, REJECTED, ShitError

CALL_TIMEOUT_S = 60.0
DISCOVER_PAGE_SIZE = 100
MAX_DISCOVER_PAGES = 10
RUN_PAGE_SIZE = 100
MAX_RUN_PAGES = 10
THREAD_PAGE_SIZE = 50
MAX_THREAD_PAGES = 20

THREADS_QUERY = (
    "query($owner:String!,$name:String!,$number:Int!,$cursor:String){"
    "repository(owner:$owner,name:$name){pullRequest(number:$number){"
    "reviewThreads(first:50,after:$cursor){pageInfo{hasNextPage endCursor}"
    "nodes{id isResolved isOutdated}}}}}"
)
_CURSOR_RE = re.compile(r"[A-Za-z0-9_=+/-]{1,500}")
_THREAD_ID_RE = re.compile(r"[A-Za-z0-9_=-]{1,200}")

TRUSTED_CHILD_PATH = "/usr/local/bin:/usr/bin:/bin"
ENV_ALLOW = ("LANG", "LC_ALL", "TERM", "TZ", "USER")
ENV_FORCE = {
    "PATH": TRUSTED_CHILD_PATH,
    "GH_PROMPT_DISABLED": "1",
    "NO_COLOR": "1",
    "GH_NO_UPDATE_NOTIFIER": "1",
    "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
}
RISKY_ENV = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "NODE_EXTRA_CA_CERTS",
)
TOKENS_DOTCOM = ("GH_TOKEN", "GITHUB_TOKEN")
TOKENS_OTHER = ("GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")


def _clean_env_value(value: str | None) -> bool:
    return isinstance(value, str) and not any(
        unicodedata.category(c) in ("Cc", "Cs") for c in value
    )


def risky_env_set(environ: Mapping[str, str], allow: Sequence[str] = ()) -> list[str]:
    allowed = set(allow)
    return [name for name in RISKY_ENV if name in environ and name not in allowed]


def _allow_env_name(text: str) -> str:
    if text not in RISKY_ENV:
        raise argparse.ArgumentTypeError(
            "not an allowed proxy/CA environment variable name"
        )
    return text


def _has_proc_fd() -> bool:
    return os.path.isdir("/proc/self/fd")


def _safe_ancestors(path: Path) -> bool:
    uid = os.geteuid()
    for anc in path.parents:
        try:
            info = anc.lstat()
        except OSError:
            return False
        if not stat.S_ISDIR(info.st_mode):
            return False
        sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
        if info.st_uid not in (0, uid):
            return False
        if (info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) and not sticky_root:
            return False
    return True


def _pick_private_base() -> Path:
    uid = os.geteuid()
    run_user = Path(f"/run/user/{uid}")
    try:
        info = run_user.lstat()
        if (
            stat.S_ISDIR(info.st_mode)
            and not stat.S_ISLNK(info.st_mode)
            and info.st_uid == uid
            and stat.S_IMODE(info.st_mode) == 0o700
            and _safe_ancestors(run_user)
        ):
            return run_user
    except OSError:
        pass
    for candidate in (Path("/tmp"), Path("/var/tmp")):
        try:
            info = candidate.lstat()
            if (
                stat.S_ISDIR(info.st_mode)
                and not stat.S_ISLNK(info.st_mode)
                and info.st_uid == 0
                and bool(info.st_mode & stat.S_ISVTX)
                and _safe_ancestors(candidate)
            ):
                return candidate
        except OSError:
            continue
    raise mq.MergeQueueError(
        "no safe private temp base directory available", code=PRECONDITION
    )


def _owner_ok(path: Path, uid: int, owners: set[int]) -> bool:
    if uid in owners:
        return True
    if uid == 65534 and bool(os.statvfs(path).f_flag & os.ST_RDONLY):
        return True
    return path == Path("/") and (path.lstat().st_mode & 0o222) == 0


def _verify_path_ancestors(path: Path, uid: int) -> bool:
    """Verify every ancestor directory of `path` (via lstat) is safe."""
    owners = {0, uid}
    for anc in path.parents:
        try:
            info = anc.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode):
            if not _owner_ok(anc, info.st_uid, owners):
                return False
            continue
        if not stat.S_ISDIR(info.st_mode):
            return False
        sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
        if not _owner_ok(anc, info.st_uid, owners):
            return False
        if (info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) and not sticky_root:
            return False
    return True


def _open_trusted_gh(
    gh_arg: str | None,
    *,
    path_env: str | None = None,
) -> tuple[str, int | None]:
    """Validate explicit --gh or PATH-discovered gh with safe ownership, permissions, and ancestors."""
    from_path = not gh_arg
    if from_path:
        found = shutil.which("gh", path=path_env)
        if not found:
            raise mq.MergeQueueError(
                "gh executable not found on PATH", code=mq.EXIT["cannot-tell"]
            )
        candidate = found
    else:
        assert gh_arg is not None
        candidate = gh_arg

    if (
        not os.path.isabs(candidate)
        or "\x00" in candidate
        or ".." in Path(candidate).parts
    ):
        raise mq.MergeQueueError("--gh must be an absolute path without '..'")
    path = Path(candidate)
    if not path.exists():
        raise mq.MergeQueueError("--gh executable not found", code=PRECONDITION)
    uid = os.geteuid()
    owners = {0, uid}

    if from_path:
        # For PATH-discovered gh, allow trusted root/user-owned symlinks by checking both
        # the link path's ancestors + link ownership and then strictly opening the real target.
        try:
            linfo = path.lstat()
        except OSError:
            raise mq.MergeQueueError(
                "gh path violated confinement", code=CONFINEMENT
            ) from None
        if not _owner_ok(path, linfo.st_uid, owners) or not _verify_path_ancestors(
            path, uid
        ):
            raise mq.MergeQueueError(
                "gh on PATH has an unsafe owner or ancestor directory",
                code=CONFINEMENT,
            )
        target_path = Path(os.path.realpath(path))
        if not target_path.is_absolute() or ".." in target_path.parts:
            raise mq.MergeQueueError("gh resolved path is invalid", code=CONFINEMENT)
    else:
        target_path = path

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parts = target_path.parts
    cur = os.open(parts[0], dir_flags)
    cur_path = Path(parts[0])
    fd: int | None = None
    try:
        for part in parts[1:-1]:
            nxt = os.open(part, dir_flags, dir_fd=cur)
            os.close(cur)
            cur = nxt
            cur_path = cur_path / part
            dinfo = os.fstat(cur)
            sticky_root = bool(dinfo.st_mode & stat.S_ISVTX) and dinfo.st_uid == 0
            if not _owner_ok(cur_path, dinfo.st_uid, owners) or (
                (dinfo.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) and not sticky_root
            ):
                raise mq.MergeQueueError(
                    "--gh has an unsafe ancestor directory", code=CONFINEMENT
                )
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or not _owner_ok(target_path, info.st_uid, owners)
            or (info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
            or not (info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            or not os.access(str(target_path), os.X_OK)
        ):
            raise mq.MergeQueueError("--gh path failed trust checks", code=CONFINEMENT)
    except OSError:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise mq.MergeQueueError(
            "--gh path violated confinement", code=CONFINEMENT
        ) from None
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    finally:
        with contextlib.suppress(OSError):
            os.close(cur)
    assert fd is not None
    if not _has_proc_fd():
        os.close(fd)
        raise mq.MergeQueueError(
            "/proc/self/fd is required for descriptor-pinned gh execution",
            code=CONFINEMENT,
        )
    os.set_inheritable(fd, True)
    return f"/proc/self/fd/{fd}", fd


def _open_gh_config_dir(dir_arg: str | None) -> tuple[str | None, int | None]:
    if not dir_arg:
        return None, None
    if not os.path.isabs(dir_arg) or "\x00" in dir_arg or ".." in Path(dir_arg).parts:
        raise mq.MergeQueueError(
            "--gh-config-dir must be an absolute path without '..'"
        )
    path = Path(dir_arg)
    parts = path.parts
    if len(parts) < 2:
        raise mq.MergeQueueError(
            "--gh-config-dir must not be the filesystem root '/'",
            code=CONFINEMENT,
        )
    if not path.exists():
        raise mq.MergeQueueError("--gh-config-dir not found", code=PRECONDITION)
    uid = os.geteuid()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    # Walk from root without following symlinks.
    cur = os.open(parts[0], flags)
    try:
        for idx, part in enumerate(parts[1:], start=1):
            nxt = os.open(part, flags, dir_fd=cur)
            os.close(cur)
            cur = nxt
            info = os.fstat(cur)
            is_last = idx == len(parts) - 1
            sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if is_last:
                if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
                    raise mq.MergeQueueError(
                        "--gh-config-dir must be owned by you with mode 0700",
                        code=CONFINEMENT,
                    )
            else:
                if info.st_uid not in (0, uid) or (
                    (info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) and not sticky_root
                ):
                    raise mq.MergeQueueError(
                        "--gh-config-dir has an unsafe ancestor directory",
                        code=CONFINEMENT,
                    )
    except OSError:
        with contextlib.suppress(OSError):
            os.close(cur)
        raise mq.MergeQueueError(
            "--gh-config-dir failed confinement check", code=CONFINEMENT
        ) from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(cur)
        raise
    if not _has_proc_fd():
        os.close(cur)
        raise mq.MergeQueueError(
            "/proc/self/fd is required for descriptor-pinned --gh-config-dir",
            code=CONFINEMENT,
        )
    os.set_inheritable(cur, True)
    return f"/proc/self/fd/{cur}", cur


def build_gh_env(
    environ: Mapping[str, str],
    *,
    host: str,
    private_root: Path,
    allow_env: Sequence[str] = (),
    gh_config_dir: str | None = None,
) -> dict[str, str]:
    """Build a minimal, host-scoped child environment for `gh`."""
    env: dict[str, str] = {}
    tokens = TOKENS_DOTCOM if host.lower() == mq.DEFAULT_HOST else TOKENS_OTHER
    allowed = [n for n in allow_env if n in RISKY_ENV]
    for name in (*ENV_ALLOW, *tokens, *allowed):
        value = environ.get(name)
        if _clean_env_value(value):
            assert value is not None
            env[name] = value
    env.update(ENV_FORCE)
    for var, sub in (
        ("HOME", "home"),
        ("XDG_CONFIG_HOME", "xdg-config"),
        ("XDG_CACHE_HOME", "xdg-cache"),
        ("XDG_DATA_HOME", "xdg-data"),
        ("XDG_STATE_HOME", "xdg-state"),
        ("TMPDIR", "tmp"),
        ("GH_CONFIG_DIR", "gh"),
    ):
        sub_path = private_root / sub
        sub_path.mkdir(mode=0o700, exist_ok=True)
        env[var] = str(sub_path)
    if gh_config_dir is not None:
        env["GH_CONFIG_DIR"] = gh_config_dir
    return env


class GhClient:
    """Bounded, shell-free `gh` CLI client with process-group cleanup."""

    def __init__(
        self,
        gh_exe: str,
        env: Mapping[str, str],
        *,
        host: str = mq.DEFAULT_HOST,
        pass_fds: Sequence[int] = (),
        timeout_for: Callable[[], float] | None = None,
    ) -> None:
        self.gh_exe = gh_exe
        self.env = dict(env)
        self.host = host
        self.pass_fds = tuple(pass_fds)
        self.timeout_for = timeout_for

    def _effective_timeout(self) -> float:
        if self.timeout_for is None:
            return CALL_TIMEOUT_S
        return max(0.1, min(CALL_TIMEOUT_S, float(self.timeout_for())))

    def call(self, *args: str) -> tuple[int, bytes]:
        """Run `gh *args` and return `(returncode, stdout_bytes)`."""
        prepare_sigchld()
        timeout = self._effective_timeout()
        deadline = time.monotonic() + timeout
        try:
            proc = subprocess.Popen(
                [self.gh_exe, *args],
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                pass_fds=self.pass_fds,
            )
        except OSError:
            raise mq.UnreadableAnswer("could not start gh executable") from None
        manage(proc)
        sel = selectors.DefaultSelector()
        out_buf = bytearray()
        err_buf = bytearray()
        timed_out = False
        overflow = False
        rc: int | None = None
        try:
            if proc.stdout is not None:
                os.set_blocking(proc.stdout.fileno(), False)
                sel.register(proc.stdout, selectors.EVENT_READ, "out")
            if proc.stderr is not None:
                os.set_blocking(proc.stderr.fileno(), False)
                sel.register(proc.stderr, selectors.EVENT_READ, "err")
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    timed_out = True
                    break
                for key, _ in sel.select(left):
                    tag = str(key.data)
                    stream = proc.stdout if tag == "out" else proc.stderr
                    if stream is None:
                        continue
                    try:
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(stream)
                        continue
                    target = out_buf if tag == "out" else err_buf
                    target.extend(chunk)
                    if len(target) > mq.ANSWER_LIMIT:
                        overflow = True
                        break
                if overflow:
                    break
            if not timed_out and not overflow:
                left = max(0.0, deadline - time.monotonic())
                try:
                    wait_unreaped(proc, left)
                except TimeoutError:
                    timed_out = True
        finally:
            sel.close()
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
            kill_and_reap(proc)
            rc = proc.returncode
        if timed_out:
            raise mq.UnreadableAnswer("gh command timed out")
        if overflow:
            raise mq.UnreadableAnswer("gh output exceeded size limit")
        assert rc is not None
        return rc, bytes(out_buf)

    def api_json(self, *api_args: str) -> Any:
        args = ["api", "--hostname", self.host, *api_args]
        rc, raw = self.call(*args)
        if rc != 0:
            raise mq.UnreadableAnswer("GitHub API call failed")
        return mq.parse_json_answer(raw)


def _repo_flag_target(policy: mq.QueuePolicy) -> str:
    return (
        policy.repo
        if policy.host == mq.DEFAULT_HOST
        else f"{policy.host}/{policy.repo}"
    )


def _read_pr(gh: Any, policy: mq.QueuePolicy, number: int) -> mq.QueuePullRequest:
    data = gh.api_json(f"repos/{policy.repo}/pulls/{number}")
    return mq.parse_pr_response(data, expected_repo=policy.repo, expected_number=number)


def _discover_open_prs(gh: Any, policy: mq.QueuePolicy, limit: int) -> list[int]:
    """Paginate open PRs up to MAX_DISCOVER_PAGES, collecting eligible non-draft default-branch PRs."""
    mq.validate_limit(limit)
    collected: list[tuple[str, int]] = []
    seen: set[int] = set()
    for page in range(1, MAX_DISCOVER_PAGES + 1):
        data = gh.api_json(
            f"repos/{policy.repo}/pulls?state=open&sort=created&direction=asc"
            f"&per_page={DISCOVER_PAGE_SIZE}&page={page}"
        )
        raw_count, page_eligible = mq.parse_open_prs_page(
            data, expected_repo=policy.repo
        )
        for pair in page_eligible:
            if pair[1] not in seen:
                seen.add(pair[1])
                collected.append(pair)
        if len(collected) >= limit or raw_count < DISCOVER_PAGE_SIZE:
            collected.sort(key=lambda pair: (pair[0], pair[1]))
            return [num for _, num in collected[:limit]]
    raise mq.UnreadableAnswer(
        f"open pull requests exceeded discovery pagination cap ({MAX_DISCOVER_PAGES} pages)"
    )


def _read_check_runs(
    gh: Any, policy: mq.QueuePolicy, head_sha: str
) -> list[mq.CheckRun]:
    runs: list[mq.CheckRun] = []
    for page in range(1, MAX_RUN_PAGES + 1):
        data = gh.api_json(
            f"repos/{policy.repo}/commits/{head_sha}/check-runs"
            f"?per_page={RUN_PAGE_SIZE}&filter=latest&page={page}"
        )
        page_runs = mq.parse_check_runs_page(data)
        runs.extend(page_runs)
        if len(page_runs) < RUN_PAGE_SIZE:
            return runs
    raise mq.UnreadableAnswer(
        f"more than {RUN_PAGE_SIZE * MAX_RUN_PAGES} check runs: not read in full"
    )


def _count_unresolved_threads(gh: Any, policy: mq.QueuePolicy, number: int) -> int:
    """Count ALL unresolved review threads (including outdated ones), paginated and fail-closed."""
    owner, name = policy.repo.split("/", 1)
    cursor: str | None = None
    seen_cursors: set[str] = set()
    seen_ids: set[str] = set()
    unresolved = 0
    for _ in range(MAX_THREAD_PAGES):
        args = [
            "graphql",
            "-f",
            f"query={THREADS_QUERY}",
            "-f",
            f"owner={owner}",
            "-f",
            f"name={name}",
            "-F",
            f"number={number}",
        ]
        if cursor is not None:
            args += ["-f", f"cursor={cursor}"]
        data = gh.api_json(*args)
        if not isinstance(data, dict) or data.get("errors"):
            raise mq.UnreadableAnswer("review-thread GraphQL read failed")
        try:
            block = data["data"]["repository"]["pullRequest"]["reviewThreads"]
            info = block["pageInfo"]
            nodes = block["nodes"]
        except (KeyError, TypeError):
            raise mq.UnreadableAnswer(
                "malformed review-thread GraphQL answer"
            ) from None
        if not isinstance(info, dict) or not isinstance(nodes, list):
            raise mq.UnreadableAnswer("malformed review-thread pagination block")
        more = info.get("hasNextPage")
        end_cursor = info.get("endCursor")
        if not isinstance(more, bool):
            raise mq.UnreadableAnswer("invalid hasNextPage in review threads")
        if end_cursor is not None and not isinstance(end_cursor, str):
            raise mq.UnreadableAnswer("invalid endCursor in review threads")
        for node in nodes:
            if not isinstance(node, dict):
                raise mq.UnreadableAnswer("malformed review-thread node")
            tid = node.get("id")
            resolved = node.get("isResolved")
            outdated = node.get("isOutdated")
            if (
                not isinstance(tid, str)
                or not _THREAD_ID_RE.fullmatch(tid)
                or not isinstance(resolved, bool)
                or not isinstance(outdated, bool)
            ):
                raise mq.UnreadableAnswer("malformed review-thread node fields")
            if tid in seen_ids:
                raise mq.UnreadableAnswer(
                    "duplicate review-thread id in GraphQL answer"
                )
            seen_ids.add(tid)
            if not resolved:
                unresolved += 1
        if not more:
            return unresolved
        if (
            not end_cursor
            or not _CURSOR_RE.fullmatch(end_cursor)
            or end_cursor in seen_cursors
        ):
            raise mq.UnreadableAnswer(
                "invalid or repeated pagination cursor in review threads"
            )
        seen_cursors.add(end_cursor)
        cursor = end_cursor
    raise mq.UnreadableAnswer("review threads exceeded pagination cap")


def _verify_review_gate(
    gh: Any,
    policy: mq.QueuePolicy,
    qpr: mq.QueuePullRequest,
    pinned_head: str,
    *,
    receipts_dir: Path | None,
    ledger_path: Path | None,
    allow_docs_only: bool,
    broker: bool | None = None,
) -> tuple[bool, str, str, str]:
    """Verify Gate 5 using SHIT's `shit.review_gate.verify_review_receipt`.

    Returns `(cleared, status_label, tree_sha, detail)`.
    When neither `receipts_dir` nor `ledger_path` is provided and `policy.require_review_gate`
    is False, returns `(True, "skipped", "", "review gate not configured")`.
    """
    configured = receipts_dir is not None or ledger_path is not None
    if not configured and not policy.require_review_gate:
        return True, "skipped", "", "review gate not configured"
    if receipts_dir is None or ledger_path is None:
        return (
            False,
            "missing",
            "",
            "review gate required, but --receipts-dir and --ledger were not both supplied",
        )

    commit_data = gh.api_json(f"repos/{policy.repo}/commits/{pinned_head}")
    tree_sha = mq.parse_commit_tree_sha(commit_data)

    if allow_docs_only:
        compare_data = gh.api_json(
            f"repos/{policy.repo}/compare/{qpr.base_sha}...{pinned_head}"
            f"?per_page={mq.DOCS_FILE_CAP}&page=1"
        )
        ok_cmp, live_paths, base_checked_paths, merge_base_sha = (
            mq.judge_docs_only_compare(
                compare_data,
                expected_changed_files=qpr.changed_files,
                docs_globs=policy.docs_globs,
            )
        )
        if ok_cmp:
            head_tree = gh.api_json(
                f"repos/{policy.repo}/git/trees/{tree_sha}?recursive=1"
            )
            if mq.tree_modes_are_100644(head_tree, live_paths):
                base_ok = True
                if base_checked_paths:
                    base_commit = gh.api_json(
                        f"repos/{policy.repo}/commits/{merge_base_sha}"
                    )
                    base_tree_sha = mq.parse_commit_tree_sha(base_commit)
                    base_tree = gh.api_json(
                        f"repos/{policy.repo}/git/trees/{base_tree_sha}?recursive=1"
                    )
                    base_ok = mq.tree_modes_are_100644(base_tree, base_checked_paths)
                if base_ok:
                    return (
                        True,
                        "docs-only",
                        tree_sha,
                        "documentation-only PR cleared without review receipt",
                    )

    try:
        rpath = mq.receipt_path_for(
            receipts_dir,
            commit_sha=pinned_head,
            tree_sha=tree_sha,
            base_ref=qpr.base_ref,
            base_sha=qpr.base_sha,
        )
    except (ValueError, mq.MergeQueueError) as exc:
        return False, "invalid", tree_sha, str(exc)

    verdict = review_gate.verify_review_receipt(
        rpath,
        ledger_path,
        pinned_head,
        tree_sha,
        qpr.base_ref,
        qpr.base_sha,
        required_classes=policy.required_review_classes,
        max_age_s=policy.review_max_age_s,
        review_class=policy.review_class,
        broker=broker,
    )
    if verdict.ok:
        return True, "verified", tree_sha, verdict.reason
    return (
        False,
        "missing" if not rpath.exists() else "invalid",
        tree_sha,
        verdict.reason,
    )


def _update_branch_and_wait(
    gh: Any,
    policy: mq.QueuePolicy,
    number: int,
    old_head: str,
    *,
    deadline: float,
    hard_deadline: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> tuple[mq.QueuePullRequest | None, mq.GateVerdict | None]:
    """Run non-force `gh pr update-branch` once and poll boundedly for the new 40-char head SHA."""
    rc, _ = gh.call("pr", "update-branch", str(number), "-R", _repo_flag_target(policy))
    if rc != 0:
        return None, mq.refuse(
            "update-failed", f"gh pr update-branch failed (exit {rc})"
        )
    for poll in range(mq.UPDATE_WAIT_POLLS):
        if clock() >= hard_deadline:
            return None, mq.refuse(
                "deadline", "timed out waiting for head SHA after update-branch"
            )
        qpr = _read_pr(gh, policy, number)
        if qpr.head != old_head and mq.SHA40_RE.fullmatch(qpr.head):
            return qpr, None
        if poll + 1 >= mq.UPDATE_WAIT_POLLS or clock() + mq.POLL_INTERVAL > deadline:
            break
        sleep(mq.POLL_INTERVAL)
    return None, mq.refuse(
        "pending",
        f"branch update accepted, but head SHA is still {old_head[:12]}",
    )


def _evaluate_head_pr(
    gh: Any,
    policy: mq.QueuePolicy,
    number: int,
    *,
    update_behind: bool,
    wait: int,
    dry_run: bool,
    receipts_dir: Path | None,
    ledger_path: Path | None,
    allow_docs_only: bool,
    broker: bool | None,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> tuple[mq.QueuePullRequest | None, mq.QueueItemResult]:
    start = clock()
    deadline = start + wait
    hard = deadline + mq.EVAL_GRACE
    if hasattr(gh, "timeout_for"):
        gh.timeout_for = lambda: hard - clock()
    updated = False
    try:
        qpr = _read_pr(gh, policy, number)
        if qpr.merged:
            return qpr, mq.QueueItemResult(
                number=number,
                status="already-merged",
                reason="",
                detail=f"already merged ({qpr.merge_commit[:12] or 'merged'})",
                head=qpr.head,
                merge_commit=qpr.merge_commit,
                exit_code=0,
            )
        if qpr.state != "open":
            return qpr, mq.QueueItemResult(
                number=number,
                status="refused",
                reason="pr-closed",
                detail="the pull request is closed without merge",
                head=qpr.head,
                exit_code=mq.EXIT["pr-closed"],
            )

        pinned_head = qpr.head
        reads = 0
        need_reread = False
        while True:
            reads += 1
            if need_reread:
                qpr = _read_pr(gh, policy, number)
            need_reread = True
            verdict = mq.judge_pr(qpr, pinned_head)
            if (
                verdict is not None
                and verdict.reason == "behind"
                and update_behind
                and not dry_run
                and not updated
            ):
                new_qpr, update_err = _update_branch_and_wait(
                    gh,
                    policy,
                    number,
                    pinned_head,
                    deadline=deadline,
                    hard_deadline=hard,
                    clock=clock,
                    sleep=sleep,
                )
                if update_err is not None or new_qpr is None:
                    err = update_err or mq.refuse(
                        "cannot-tell", "branch update returned no PR state"
                    )
                    return qpr, mq.QueueItemResult(
                        number=number,
                        status="refused",
                        reason=err.reason,
                        detail=err.detail,
                        head=pinned_head,
                        updated_branch=True,
                        exit_code=err.code,
                    )
                qpr = new_qpr
                pinned_head = qpr.head
                updated = True
                need_reread = False
                continue
            if verdict is None:
                runs = _read_check_runs(gh, policy, pinned_head)
                verdict = mq.judge_required_checks(
                    runs, policy.required_checks, pinned_head, policy.gate_app_id
                )
            if verdict is None:
                verdict = mq.judge_mergeable_state(qpr)
            if verdict is None:
                break
            if clock() >= hard and verdict.reason == "cannot-tell":
                verdict = mq.refuse(
                    "deadline",
                    f"the reads did not finish within {wait + mq.EVAL_GRACE}s",
                )
            can_change = verdict.reason in ("pending", "gate-missing")
            out_of_budget = (
                not (wait and can_change)
                or reads > wait // mq.POLL_INTERVAL
                or clock() + mq.POLL_INTERVAL > deadline
            )
            if out_of_budget:
                detail = verdict.detail
                if verdict.reason == "behind" and (not update_behind or dry_run):
                    detail = (
                        f"{detail} (re-run with --update-behind without --dry-run "
                        "to update via gh pr update-branch)"
                    )
                return qpr, mq.QueueItemResult(
                    number=number,
                    status="refused",
                    reason=verdict.reason,
                    detail=detail,
                    head=pinned_head,
                    updated_branch=updated,
                    exit_code=verdict.code,
                )
            sleep(mq.POLL_INTERVAL)

        unresolved = _count_unresolved_threads(gh, policy, number)
        if unresolved > 0:
            return qpr, mq.QueueItemResult(
                number=number,
                status="refused",
                reason="threads",
                detail=f"{unresolved} unresolved review thread(s)",
                head=pinned_head,
                updated_branch=updated,
                unresolved_threads=unresolved,
                exit_code=mq.EXIT["threads"],
            )

        cleared, rg_status, tree_sha, rg_detail = _verify_review_gate(
            gh,
            policy,
            qpr,
            pinned_head,
            receipts_dir=receipts_dir,
            ledger_path=ledger_path,
            allow_docs_only=allow_docs_only,
            broker=broker,
        )
        if not cleared:
            return qpr, mq.QueueItemResult(
                number=number,
                status="refused",
                reason="review-gate",
                detail=rg_detail,
                head=pinned_head,
                tree_hash=tree_sha,
                updated_branch=updated,
                unresolved_threads=0,
                review_gate=rg_status,
                exit_code=mq.EXIT["review-gate"],
            )

        handoff = mq.format_owner_merge_command(
            policy.repo,
            number,
            pinned_head,
            method=policy.merge_method,
            host=policy.host,
        )
        return qpr, mq.QueueItemResult(
            number=number,
            status="ready",
            reason="",
            detail=f"all gates green ({rg_detail})",
            head=pinned_head,
            tree_hash=tree_sha,
            updated_branch=updated,
            unresolved_threads=0,
            review_gate=rg_status,
            merge_command=handoff,
            exit_code=0,
        )
    except mq.UnreadableAnswer as exc:
        if clock() >= hard:
            return None, mq.QueueItemResult(
                number=number,
                status="refused",
                reason="deadline",
                detail=f"the reads did not finish within {wait + mq.EVAL_GRACE}s",
                updated_branch=updated,
                exit_code=mq.EXIT["deadline"],
            )
        return None, mq.QueueItemResult(
            number=number,
            status="refused",
            reason="cannot-tell",
            detail=str(exc),
            updated_branch=updated,
            exit_code=mq.EXIT["cannot-tell"],
        )
    finally:
        if hasattr(gh, "timeout_for"):
            gh.timeout_for = None


def _execute_head_pinned_merge(
    gh: Any,
    policy: mq.QueuePolicy,
    number: int,
    pinned_head: str,
    *,
    delete_branch: bool,
) -> tuple[bool, str, str]:
    """Execute one head-pinned `gh pr merge` (never --admin or --auto) and read back verification."""
    args = [
        "pr",
        "merge",
        str(number),
        "-R",
        _repo_flag_target(policy),
        f"--{policy.merge_method}",
        "--match-head-commit",
        pinned_head,
    ]
    if delete_branch:
        args.append("--delete-branch")
    rc, _ = gh.call(*args)
    if rc != 0:
        return (
            False,
            "",
            f"gh pr merge failed (exit {rc}); check the forge before retrying",
        )
    try:
        after = _read_pr(gh, policy, number)
    except mq.UnreadableAnswer:
        return (
            False,
            "",
            "merge call returned 0, but post-merge read-back failed; check the forge",
        )
    if not after.merged or after.head != pinned_head:
        return (
            False,
            "",
            "post-merge read-back did not confirm merged state at pinned head",
        )
    return (
        True,
        after.merge_commit,
        f"merged head={pinned_head[:12]} merge={after.merge_commit[:12]}",
    )


def run_queue(
    gh: Any,
    policy: mq.QueuePolicy,
    prs: Sequence[int] = (),
    *,
    discover: bool = False,
    limit: int = mq.DEFAULT_DISCOVER_LIMIT,
    update_behind: bool = False,
    wait: int = 0,
    merge_dev: bool = False,
    delete_branch: bool = False,
    dry_run: bool = False,
    receipts_dir: Path | None = None,
    ledger_path: Path | None = None,
    broker: bool | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> mq.QueueReport:
    """Run the sequential multi-PR merge queue. Never auto-merges public or production repos."""
    if merge_dev:
        allowed, reason, detail = mq.can_merge_dev(policy, dry_run=dry_run)
        if not allowed:
            return mq.QueueReport(
                code=mq.EXIT[reason],
                result="refused",
                reason=reason,
                detail=detail,
                repo=policy.repo,
                host=policy.host,
                stage=policy.stage,
                data_class=policy.data_class,
                required_checks=policy.required_checks,
                gate_app_id=policy.gate_app_id,
                merge_dev=merge_dev,
                dry_run=dry_run,
                items=(),
            )

    try:
        queue = (
            _discover_open_prs(gh, policy, limit)
            if discover
            else list(dict.fromkeys(mq.validate_pr_number(n) for n in prs))
        )
    except mq.UnreadableAnswer as exc:
        return mq.QueueReport(
            code=mq.EXIT["cannot-tell"],
            result="refused",
            reason="cannot-tell",
            detail=str(exc),
            repo=policy.repo,
            host=policy.host,
            stage=policy.stage,
            data_class=policy.data_class,
            required_checks=policy.required_checks,
            gate_app_id=policy.gate_app_id,
            merge_dev=merge_dev,
            dry_run=dry_run,
            items=(),
        )

    if not queue:
        return mq.QueueReport(
            code=mq.EXIT["empty-queue"],
            result="empty",
            reason="empty-queue",
            detail="no open non-draft pull requests found for the default branch",
            repo=policy.repo,
            host=policy.host,
            stage=policy.stage,
            data_class=policy.data_class,
            required_checks=policy.required_checks,
            gate_app_id=policy.gate_app_id,
            merge_dev=merge_dev,
            dry_run=dry_run,
            items=(),
        )

    results: list[mq.QueueItemResult] = []
    for idx, number in enumerate(queue):
        qpr, item = _evaluate_head_pr(
            gh,
            policy,
            number,
            update_behind=update_behind,
            wait=wait,
            dry_run=dry_run,
            receipts_dir=receipts_dir,
            ledger_path=ledger_path,
            allow_docs_only=not merge_dev,
            broker=broker,
            clock=clock,
            sleep=sleep,
        )
        if item.status == "already-merged":
            results.append(item)
            continue
        if item.status != "ready":
            results.append(item)
            for rest in queue[idx + 1 :]:
                results.append(
                    mq.QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting behind PR #{number}",
                    )
                )
            return mq.QueueReport(
                code=item.exit_code,
                result="refused",
                reason=item.reason,
                detail=f"queue stopped at PR #{number} ({item.reason}): {item.detail}",
                repo=policy.repo,
                host=policy.host,
                stage=policy.stage,
                data_class=policy.data_class,
                required_checks=policy.required_checks,
                gate_app_id=policy.gate_app_id,
                merge_dev=merge_dev,
                dry_run=dry_run,
                items=tuple(results),
            )

        if not merge_dev:
            results.append(item)
            for rest in queue[idx + 1 :]:
                results.append(
                    mq.QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting for human merge of PR #{number}",
                    )
                )
            return mq.QueueReport(
                code=0,
                result="ready",
                reason="",
                detail=(
                    f"PR #{number} is verified and ready for head-pinned human merge "
                    f"({item.head[:12]})"
                ),
                repo=policy.repo,
                host=policy.host,
                stage=policy.stage,
                data_class=policy.data_class,
                required_checks=policy.required_checks,
                gate_app_id=policy.gate_app_id,
                merge_dev=merge_dev,
                dry_run=dry_run,
                items=tuple(results),
            )

        # --merge-dev: full fresh live re-check immediately before merge (guards against TOCTOU).
        fresh_reason = ""
        fresh_detail = ""
        allowed_now, why_now, detail_now = mq.can_merge_dev(
            policy, qpr, dry_run=dry_run
        )
        if not allowed_now:
            fresh_reason, fresh_detail = why_now, detail_now
        else:
            try:
                fresh_qpr = _read_pr(gh, policy, number)
                if not fresh_qpr.private:
                    fresh_reason = "public-repo"
                    fresh_detail = "GitHub reports this repository became public; refusing --merge-dev"
                else:
                    pr_verdict = mq.judge_pr(fresh_qpr, item.head)
                    if pr_verdict is not None:
                        fresh_reason, fresh_detail = (
                            pr_verdict.reason,
                            pr_verdict.detail,
                        )
                    elif qpr is not None and fresh_qpr.base_ref != qpr.base_ref:
                        fresh_reason = "base-branch"
                        fresh_detail = f"base branch changed from {qpr.base_ref} to {fresh_qpr.base_ref} before merge"
                    elif qpr is not None and fresh_qpr.base_sha != qpr.base_sha:
                        fresh_reason = "base-branch"
                        fresh_detail = f"base SHA changed from {qpr.base_sha[:12]} to {fresh_qpr.base_sha[:12]} before merge"
                    else:
                        fresh_runs = _read_check_runs(gh, policy, item.head)
                        check_verdict = mq.judge_required_checks(
                            fresh_runs,
                            policy.required_checks,
                            item.head,
                            policy.gate_app_id,
                        )
                        if check_verdict is not None:
                            fresh_reason, fresh_detail = (
                                check_verdict.reason,
                                check_verdict.detail,
                            )
                        else:
                            state_verdict = mq.judge_mergeable_state(fresh_qpr)
                            if state_verdict is not None:
                                fresh_reason, fresh_detail = (
                                    state_verdict.reason,
                                    state_verdict.detail,
                                )
                            else:
                                fresh_unresolved = _count_unresolved_threads(
                                    gh, policy, number
                                )
                                if fresh_unresolved > 0:
                                    fresh_reason = "threads"
                                    fresh_detail = f"{fresh_unresolved} unresolved review thread(s) appeared before merge"
                                else:
                                    rg_ok, _rg_st, _rg_tree, rg_det = (
                                        _verify_review_gate(
                                            gh,
                                            policy,
                                            fresh_qpr,
                                            item.head,
                                            receipts_dir=receipts_dir,
                                            ledger_path=ledger_path,
                                            allow_docs_only=False,
                                            broker=broker,
                                        )
                                    )
                                    if not rg_ok:
                                        fresh_reason = "review-gate"
                                        fresh_detail = rg_det
                                    else:
                                        # Final live PR re-check immediately before merge.
                                        final_qpr = _read_pr(gh, policy, number)
                                        if not final_qpr.private:
                                            fresh_reason = "public-repo"
                                            fresh_detail = "GitHub reports this repository became public; refusing --merge-dev"
                                        else:
                                            final_pr_verdict = mq.judge_pr(
                                                final_qpr, item.head
                                            )
                                            if final_pr_verdict is not None:
                                                fresh_reason = final_pr_verdict.reason
                                                fresh_detail = final_pr_verdict.detail
                                            elif (
                                                qpr is not None
                                                and final_qpr.base_ref != qpr.base_ref
                                            ):
                                                fresh_reason = "base-branch"
                                                fresh_detail = f"base branch changed from {qpr.base_ref} to {final_qpr.base_ref} before merge"
                                            elif (
                                                qpr is not None
                                                and final_qpr.base_sha != qpr.base_sha
                                            ):
                                                fresh_reason = "base-branch"
                                                fresh_detail = f"base SHA changed from {qpr.base_sha[:12]} to {final_qpr.base_sha[:12]} before merge"
                                            else:
                                                final_state = mq.judge_mergeable_state(
                                                    final_qpr
                                                )
                                                if final_state is not None:
                                                    fresh_reason = final_state.reason
                                                    fresh_detail = final_state.detail
            except mq.UnreadableAnswer as exc:
                fresh_reason, fresh_detail = "cannot-tell", str(exc)
        if fresh_reason:
            refused_code = mq.EXIT[fresh_reason]
            results.append(
                mq.QueueItemResult(
                    number=number,
                    status="refused",
                    reason=fresh_reason,
                    detail=fresh_detail,
                    head=item.head,
                    tree_hash=item.tree_hash,
                    updated_branch=item.updated_branch,
                    review_gate=item.review_gate,
                    merge_command=item.merge_command
                    if fresh_reason == "public-repo"
                    else "",
                    exit_code=refused_code,
                )
            )
            for rest in queue[idx + 1 :]:
                results.append(
                    mq.QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting behind PR #{number}",
                    )
                )
            return mq.QueueReport(
                code=refused_code,
                result="refused",
                reason=fresh_reason,
                detail=fresh_detail,
                repo=policy.repo,
                host=policy.host,
                stage=policy.stage,
                data_class=policy.data_class,
                required_checks=policy.required_checks,
                gate_app_id=policy.gate_app_id,
                merge_dev=merge_dev,
                dry_run=dry_run,
                items=tuple(results),
            )

        ok_merge, merge_commit, merge_detail = _execute_head_pinned_merge(
            gh,
            policy,
            number,
            item.head,
            delete_branch=delete_branch,
        )
        if not ok_merge:
            results.append(
                mq.QueueItemResult(
                    number=number,
                    status="refused",
                    reason="merge-unverified",
                    detail=merge_detail,
                    head=item.head,
                    tree_hash=item.tree_hash,
                    updated_branch=item.updated_branch,
                    review_gate=item.review_gate,
                    exit_code=mq.EXIT["merge-unverified"],
                )
            )
            for rest in queue[idx + 1 :]:
                results.append(
                    mq.QueueItemResult(
                        number=rest,
                        status="queued",
                        reason="",
                        detail=f"waiting behind PR #{number}",
                    )
                )
            return mq.QueueReport(
                code=mq.EXIT["merge-unverified"],
                result="refused",
                reason="merge-unverified",
                detail=f"merge failed on PR #{number}: {merge_detail}",
                repo=policy.repo,
                host=policy.host,
                stage=policy.stage,
                data_class=policy.data_class,
                required_checks=policy.required_checks,
                gate_app_id=policy.gate_app_id,
                merge_dev=merge_dev,
                dry_run=dry_run,
                items=tuple(results),
            )

        results.append(
            mq.QueueItemResult(
                number=number,
                status="merged",
                reason="",
                detail=merge_detail,
                head=item.head,
                tree_hash=item.tree_hash,
                merge_commit=merge_commit,
                updated_branch=item.updated_branch,
                review_gate=item.review_gate,
                exit_code=0,
            )
        )

    merged_count = sum(1 for item in results if item.status == "merged")
    already_count = sum(1 for item in results if item.status == "already-merged")
    return mq.QueueReport(
        code=0,
        result="completed",
        reason="",
        detail=f"queue complete ({merged_count} merged, {already_count} already merged)",
        repo=policy.repo,
        host=policy.host,
        stage=policy.stage,
        data_class=policy.data_class,
        required_checks=policy.required_checks,
        gate_app_id=policy.gate_app_id,
        merge_dev=merge_dev,
        dry_run=dry_run,
        items=tuple(results),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="merge_queue_run.py",
        allow_abbrev=False,
        description=(
            "Run sequential multi-PR merge-queue verification via gh. "
            "Public and production repos never auto-merge. See docs/merge-queue.md."
        ),
    )
    parser.add_argument(
        "--plan", default="", help="path to JSON plan from `shit merge-queue`"
    )
    parser.add_argument(
        "--config", default=None, help="optional TOML config file below cwd"
    )
    parser.add_argument("--repo", default=None, help="OWNER/NAME")
    parser.add_argument("--host", default=None, help="code host (default: github.com)")
    parser.add_argument("prs", nargs="*", type=int, help="ordered PR numbers")
    parser.add_argument(
        "--discover", action="store_true", help="discover open non-draft PRs"
    )
    parser.add_argument("--limit", type=int, default=mq.DEFAULT_DISCOVER_LIMIT)
    parser.add_argument("--update-behind", action="store_true")
    parser.add_argument("--wait", type=int, default=0)
    parser.add_argument(
        "--gate",
        "--required-check",
        dest="required_checks",
        action="append",
        default=None,
    )
    parser.add_argument("--gate-app-id", type=int, default=None)
    parser.add_argument("--method", choices=mq.MERGE_METHODS, default=None)
    parser.add_argument("--stage", choices=mq.STAGES, default=None)
    parser.add_argument("--data-class", choices=mq.DATA_CLASSES, default=None)
    parser.add_argument("--merge-dev", action="store_true")
    parser.add_argument("--delete-branch", action="store_true")
    parser.add_argument("--require-review-gate", action="store_true")
    parser.add_argument(
        "--receipts-dir", default="", help="review-gate receipts directory"
    )
    parser.add_argument("--ledger", default="", help="review-gate JSONL ledger path")
    parser.add_argument(
        "--broker", action="store_true", help="enforce broker mode for receipts"
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--gh", default="", help="absolute path to trusted gh executable"
    )
    parser.add_argument(
        "--gh-config-dir", default="", help="trusted 0700 gh config dir"
    )
    parser.add_argument(
        "--allow-env",
        action="append",
        type=_allow_env_name,
        default=[],
        help="opt in one proxy/CA environment variable",
    )
    parser.add_argument("--json", action="store_true")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    gh_client: Any = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    out=None,
    err=None,
) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else mq.EXIT["usage"]

    run_env = os.environ if env is None else env
    base_dir = Path.cwd() if cwd is None else cwd
    risky = risky_env_set(run_env, args.allow_env)
    if risky:
        print(
            f"merge-queue: refused risky environment variable without --allow-env: {risky[0]}",
            file=err,
        )
        return REJECTED

    cfg: dict[str, Any] = {}
    try:
        if args.config is not None:
            cfg = mq.load_queue_config(base_dir / args.config, base_dir)
        trusted_host = mq.validate_host(
            args.host if args.host is not None else cfg.get("host")
        )
        if args.plan:
            if (
                args.repo is not None
                or args.prs
                or args.discover
                or args.update_behind
                or args.wait
                or args.required_checks is not None
                or args.gate_app_id is not None
                or args.method is not None
                or args.stage is not None
                or args.data_class is not None
                or args.merge_dev
                or args.delete_branch
                or args.require_review_gate
                or args.dry_run
            ):
                raise mq.MergeQueueError(
                    "pass either --plan or direct queue options, not both"
                )
            plan_bytes = read_bounded(base_dir / args.plan, mq.PLAN_LIMIT, base_dir)
            policy, plan = mq.parse_plan(plan_bytes, trusted_host=trusted_host)
        else:
            repo = args.repo if args.repo is not None else cfg.get("repo")
            if not isinstance(repo, str):
                raise mq.MergeQueueError("--repo is required")
            raw_docs = cfg.get("docs_globs", review_gate.DOCS)
            raw_req_classes = cfg.get("required_review_classes", ("security",))
            raw_checks = (
                args.required_checks
                if args.required_checks is not None
                else cfg.get("required_checks", ("CI green",))
            )
            policy = mq.validate_policy(
                repo=repo,
                host=trusted_host,
                stage=args.stage
                if args.stage is not None
                else cfg.get("stage", "production"),
                data_class=(
                    args.data_class
                    if args.data_class is not None
                    else cfg.get("data_class", "public")
                ),
                required_checks=raw_checks,
                gate_app_id=(
                    args.gate_app_id
                    if args.gate_app_id is not None
                    else cfg.get("gate_app_id")
                ),
                merge_method=(
                    args.method
                    if args.method is not None
                    else cfg.get("merge_method", "squash")
                ),
                docs_globs=raw_docs,
                review_class=cfg.get("review_class", "security"),
                required_review_classes=raw_req_classes,
                review_max_age_s=cfg.get("review_max_age_s", 86400),
                require_review_gate=bool(
                    args.require_review_gate or cfg.get("require_review_gate", False)
                ),
            )
            plan = mq.build_plan(
                policy,
                args.prs,
                discover=bool(args.discover),
                limit=args.limit,
                update_behind=bool(args.update_behind),
                wait=args.wait,
                merge_dev=bool(args.merge_dev),
                delete_branch=bool(args.delete_branch),
                dry_run=bool(args.dry_run),
            )
    except ShitError as exc:
        print(f"merge-queue: {exc.message} (exit {exc.code})", file=err)
        return exc.code
    except mq.MergeQueueError as exc:
        print(f"merge-queue: {mq.sanitize_line(str(exc))}", file=err)
        return exc.code

    receipts_dir = Path(args.receipts_dir) if args.receipts_dir else None
    ledger_path = Path(args.ledger) if args.ledger else None
    broker = True if args.broker else None

    if gh_client is not None:
        report = run_queue(
            gh_client,
            policy,
            plan["prs"],
            discover=plan["discover"],
            limit=plan["limit"],
            update_behind=plan["update_behind"],
            wait=plan["wait"],
            merge_dev=plan["merge_dev"],
            delete_branch=plan["delete_branch"],
            dry_run=plan["dry_run"],
            receipts_dir=receipts_dir,
            ledger_path=ledger_path,
            broker=broker,
            clock=clock,
            sleep=sleep,
        )
    else:
        open_fds: list[int] = []
        priv_root: Path | None = None
        cleanup_failed = False
        error_code: int | None = None
        report: mq.QueueReport | None = None
        try:
            gh_exe, gh_fd = _open_trusted_gh(
                args.gh or None, path_env=run_env.get("PATH")
            )
            if gh_fd is not None:
                open_fds.append(gh_fd)
            gh_cfg_dir, cfg_fd = _open_gh_config_dir(args.gh_config_dir or None)
            if cfg_fd is not None:
                open_fds.append(cfg_fd)
            base_tmp = _pick_private_base()
            priv_root = Path(tempfile.mkdtemp(prefix="shit-mq-", dir=str(base_tmp)))
            priv_fd = os.open(
                str(priv_root),
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )
            try:
                pinfo = os.fstat(priv_fd)
                if pinfo.st_uid != os.geteuid() or stat.S_IMODE(pinfo.st_mode) != 0o700:
                    raise mq.MergeQueueError(
                        "private runtime directory failed permission check",
                        code=CONFINEMENT,
                    )
            finally:
                os.close(priv_fd)
            gh_env = build_gh_env(
                run_env,
                host=policy.host,
                private_root=priv_root,
                allow_env=args.allow_env,
                gh_config_dir=gh_cfg_dir,
            )
            client = GhClient(gh_exe, gh_env, host=policy.host, pass_fds=open_fds)
            report = run_queue(
                client,
                policy,
                plan["prs"],
                discover=plan["discover"],
                limit=plan["limit"],
                update_behind=plan["update_behind"],
                wait=plan["wait"],
                merge_dev=plan["merge_dev"],
                delete_branch=plan["delete_branch"],
                dry_run=plan["dry_run"],
                receipts_dir=receipts_dir,
                ledger_path=ledger_path,
                broker=broker,
                clock=clock,
                sleep=sleep,
            )
        except mq.MergeQueueError as exc:
            print(f"merge-queue: {mq.sanitize_line(str(exc))}", file=err)
            error_code = exc.code
        finally:
            for fd in open_fds:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if priv_root is not None:
                try:
                    shutil.rmtree(priv_root)
                except OSError:
                    cleanup_failed = True
                else:
                    if priv_root.exists() or priv_root.is_symlink():
                        cleanup_failed = True
        if cleanup_failed:
            print(
                "merge-queue: failed to clean up private runtime directory",
                file=err,
            )
            return CONFINEMENT
        if error_code is not None:
            return error_code
        assert report is not None

    if args.json:
        print(mq.format_json_line(report.to_dict()), file=out)
    else:
        for line in report.lines():
            print(line, file=out)
    return report.code


if __name__ == "__main__":
    raise SystemExit(main())
