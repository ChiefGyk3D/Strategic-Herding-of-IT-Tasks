# SPDX-License-Identifier: Apache-2.0
"""Offline synthetic end-to-end self-test engine for SHIT hook chains (`shit doctor --hooks-e2e`).

Pure package module: imports zero process-launching, network, or database modules
(see docs/hostile-fixtures.md H-29d, H-29f, and tests/test_store_lint.py).

Executes deterministic synthetic SessionStart and PreToolUse checks inside an isolated
0700 TemporaryDirectory (never mutating live user config or state), and provides the
shared fixture, plan, isolation, and verdict engine for the live subprocess runner
`scripts/hooks_e2e_run.py`.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import errno
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tempfile
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from . import (
    cli_dispatch_check,
    cli_hooks,
    cli_pool_guard,
    dlp_policy,
    failclosed,
    review_gate,
)
from .errors import CONFINEMENT, FAILED_CLOSED, OK, USAGE, ContractError, ShitError
from .trust import unsafe_write

CaseStatus = Literal["PASS", "FAIL", "SKIP"]

SCHEMA = "hooks-e2e-report"
SCHEMA_VERSION = 1
PLAN_SCHEMA = "hooks-e2e-plan"
PLAN_SCHEMA_VERSION = 1

DEFAULT_CLIENTS: tuple[str, ...] = ("codex", "antigravity")
MAX_CLIENTS = 32
MAX_EXCERPT_CHARS = 300
MAX_CAPTURE_BYTES = 262_144
DEFAULT_TIMEOUT_SECONDS = 15.0
MIN_TIMEOUT_SECONDS = 1.0
MAX_TIMEOUT_SECONDS = 120.0
LIVE_RUNNER_PATH = "scripts/hooks_e2e_run.py"

PUBLIC_REPO = "example-org/public-fixture"
PRIVATE_REPO = "example-org/private-fixture"
UNMAPPED_REPO = "example-org/unmapped-fixture"
DOCS_ONLY_REPO = "example-org/docs-only-fixture"

CONV_PUBLIC = "e2e-pub-0000000000000001"
CONV_PRIVATE = "e2e-priv-0000000000000002"
CONV_UNMAPPED = "e2e-unmap-0000000000000003"

PUBLIC_MODEL = "synthetic-public-model"
HOT_MODEL = "synthetic-hot-model"
LOCAL_MODEL = "synthetic-local-model"
DEFAULT_ISSUE_REF = "example-org/public-fixture#42"

_CLIENT_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_BAD_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC
_WRITE_FILE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC


class HooksE2EError(ShitError):
    """Typed fail-closed error for hooks E2E planning, isolation, or execution."""

    def __init__(self, message: str, *, code: int = FAILED_CLOSED) -> None:
        super().__init__(code, message)


@dataclass(frozen=True)
class CaseResult:
    """Single stage verdict emitted by the hooks E2E harness."""

    name: str
    stage: str
    binary: str
    status: CaseStatus
    detail: str = ""
    returncode: int | None = None
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    client: str = ""


@dataclass(frozen=True)
class E2EReport:
    """Aggregated outcome of one hooks E2E verification pass."""

    cases: tuple[CaseResult, ...]
    passed: int
    failed: int
    skipped: int
    ok: bool
    mode: Literal["in-process", "live-subprocess"] = "in-process"
    clients: tuple[str, ...] = DEFAULT_CLIENTS
    live_runner: str = LIVE_RUNNER_PATH
    cleaned_up: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "schema_version": SCHEMA_VERSION,
            "ok": self.ok,
            "mode": self.mode,
            "clients": list(self.clients),
            "live_runner": self.live_runner,
            "cleaned_up": self.cleaned_up,
            "summary": {
                "total": len(self.cases),
                "passed": self.passed,
                "failed": self.failed,
                "skipped": self.skipped,
            },
            "cases": [asdict(case) for case in self.cases],
        }


@dataclass(frozen=True)
class FixturePaths:
    """Isolated 0700 directory tree holding synthetic E2E fixtures."""

    root: Path
    home: Path
    tmp_dir: Path
    xdg_config: Path
    xdg_state: Path
    xdg_cache: Path
    shit_config_dir: Path
    shit_state_dir: Path
    hooks_state_dir: Path
    review_receipts_dir: Path
    review_ledger: Path
    config_toml: Path
    pool_guard_toml: Path
    pool_snapshot_json: Path
    public_repo: Path
    private_repo: Path
    unmapped_repo: Path
    docs_only_repo: Path
    briefs_dir: Path
    outside_dir: Path
    outside_secret: Path
    brief_public_ok: Path
    brief_private: Path
    brief_hostile_upgrade: Path
    brief_hostile_downgrade: Path
    brief_hostile_secret: Path
    brief_symlink: Path


def synthetic_secret_token() -> str:
    """Assemble a synthetic token at runtime so source files hold no scannable secret literal."""
    return "gh" + "p_" + "E2eSynth01" * 4


def sanitize_excerpt(text: object, limit: int = MAX_EXCERPT_CHARS) -> str:
    """Return a single-line, pure printable ASCII, bounded excerpt safe for terminal and JSON."""
    if text is None:
        return ""
    raw = str(text)
    if not raw:
        return ""
    chars: list[str] = []
    for ch in raw:
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            chars.append(" ")
        elif unicodedata.category(ch) in _BAD_TEXT_CATEGORIES:
            continue
        elif 32 <= ord(ch) < 127:
            chars.append(ch)
        else:
            chars.append(ascii(ch)[1:-1])
    cleaned = " ".join("".join(chars).split())
    if len(cleaned) > limit:
        cleaned = cleaned[: max(0, limit - 3)].rstrip() + "..."
    return cleaned


def format_json(report: E2EReport) -> str:
    """Render one uniform ASCII JSON object line with CI workflow delimiters escaped."""
    return json.dumps(
        report.to_dict(),
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).replace("::", ":\\u003a")


def format_text(report: E2EReport) -> list[str]:
    """Render deterministic human-readable stage diagnostics."""
    lines: list[str] = []
    for case in report.cases:
        client_tag = (
            f" client={sanitize_excerpt(case.client, 64)}" if case.client else ""
        )
        detail = f" -- {sanitize_excerpt(case.detail)}" if case.detail else ""
        lines.append(
            f"{case.status:<4} [{sanitize_excerpt(case.stage, 40)}] "
            f"{sanitize_excerpt(case.name, 80)} ({sanitize_excerpt(case.binary, 80)}{client_tag}){detail}"
        )
        if case.status == "FAIL":
            if case.returncode is not None:
                lines.append(f"     returncode: {case.returncode}")
            if case.stdout_excerpt:
                lines.append(f"     stdout: {sanitize_excerpt(case.stdout_excerpt)}")
            if case.stderr_excerpt:
                lines.append(f"     stderr: {sanitize_excerpt(case.stderr_excerpt)}")
    verdict = "PASS" if report.ok else "FAIL"
    lines.append(
        f"hooks-e2e ({report.mode}): {verdict} "
        f"(passed={report.passed}, failed={report.failed}, skipped={report.skipped}, "
        f"cleaned_up={report.cleaned_up})"
    )
    if report.mode == "in-process":
        lines.append(f"live-subprocess runner: python3 {report.live_runner}")
    return lines


def summarize_report(
    cases: Sequence[CaseResult],
    *,
    mode: Literal["in-process", "live-subprocess"] = "in-process",
    clients: Sequence[str] = DEFAULT_CLIENTS,
    cleaned_up: bool = True,
) -> E2EReport:
    items = list(cases)
    if not cleaned_up:
        items.append(
            CaseResult(
                name="teardown_tempdir",
                stage="Teardown",
                binary="hooks-e2e",
                status="FAIL",
                detail="isolated temporary directory could not be cleanly removed",
            )
        )
    passed = sum(1 for c in items if c.status == "PASS")
    failed = sum(1 for c in items if c.status == "FAIL")
    skipped = sum(1 for c in items if c.status == "SKIP")
    return E2EReport(
        cases=tuple(items),
        passed=passed,
        failed=failed,
        skipped=skipped,
        ok=(failed == 0 and skipped == 0 and passed > 0 and cleaned_up),
        mode=mode,
        clients=tuple(clients),
        live_runner=LIVE_RUNNER_PATH,
        cleaned_up=cleaned_up,
    )


def _has_bad_control_chars(text: str) -> bool:
    return any(
        ch == "\x00" or unicodedata.category(ch) in _BAD_TEXT_CATEGORIES for ch in text
    )


def _is_trusted_dir_stat(info: Any, euid: int) -> bool:
    if not stat.S_ISDIR(info.st_mode):
        return False
    sticky_root = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
    if sticky_root:
        return True
    return info.st_uid in (0, euid) and not unsafe_write(info)


def forbidden_live_roots(
    env: Mapping[str, str], *, home_dir: Path | None = None
) -> tuple[Path, ...]:
    """Return live user config/state directories where throwaway fixtures must never live."""
    homes: list[Path] = []
    if home_dir is not None and home_dir.is_absolute():
        homes.append(home_dir)
    else:
        with contextlib.suppress(RuntimeError, OSError):
            resolved_home = Path.home()
            if resolved_home.is_absolute():
                homes.append(resolved_home)
    raw_home = env.get("HOME", "")
    if raw_home and Path(raw_home).is_absolute():
        homes.append(Path(raw_home))

    roots: list[Path] = []
    for home in homes:
        for rel in (
            (".config",),
            (".config", "shit"),
            (".local", "state"),
            (".local", "state", "shit"),
            (".gemini",),
            (".claude",),
            (".codex",),
        ):
            candidate = home.joinpath(*rel)
            roots.append(candidate)
            with contextlib.suppress(OSError, RuntimeError):
                roots.append(candidate.resolve())
    for key in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "SHIT_STATE_DIR"):
        raw = env.get(key, "")
        if raw and Path(raw).is_absolute():
            candidate = Path(raw)
            roots.append(candidate)
            with contextlib.suppress(OSError, RuntimeError):
                roots.append(candidate.resolve())
    return tuple(dict.fromkeys(roots))


def _is_under_any(path: Path, roots: Iterable[Path]) -> bool:
    return any(path == root or path.is_relative_to(root) for root in roots)


def safe_temp_base(env: Mapping[str, str], *, home_dir: Path | None = None) -> Path:
    """Resolve and validate the base temporary directory, failing closed on unsafe TMPDIR."""
    euid = os.geteuid()
    forbidden = forbidden_live_roots(env, home_dir=home_dir)
    raw_tmpdir = env.get("TMPDIR")
    if raw_tmpdir is not None and raw_tmpdir != "":
        if _has_bad_control_chars(raw_tmpdir) or not Path(raw_tmpdir).is_absolute():
            raise HooksE2EError(
                "TMPDIR must be an absolute path without control characters",
                code=CONFINEMENT,
            )
        candidate = Path(raw_tmpdir)
    else:
        candidate = Path(tempfile.gettempdir())

    try:
        linfo = candidate.lstat()
        if stat.S_ISLNK(linfo.st_mode) or not _is_trusted_dir_stat(linfo, euid):
            raise HooksE2EError(
                "temporary base directory is not a trusted directory",
                code=CONFINEMENT,
            )
        resolved = candidate.resolve(strict=True)
        rinfo = resolved.lstat()
        if not _is_trusted_dir_stat(rinfo, euid):
            raise HooksE2EError(
                "resolved temporary base directory is not trusted",
                code=CONFINEMENT,
            )
        for parent in candidate.parents:
            pinfo = parent.lstat()
            if stat.S_ISLNK(pinfo.st_mode) or not _is_trusted_dir_stat(pinfo, euid):
                raise HooksE2EError(
                    "temporary base directory has an untrusted or symlinked parent",
                    code=CONFINEMENT,
                )
        for parent in resolved.parents:
            pinfo = parent.lstat()
            if stat.S_ISLNK(pinfo.st_mode) or not _is_trusted_dir_stat(pinfo, euid):
                raise HooksE2EError(
                    "resolved temporary base directory has an untrusted parent",
                    code=CONFINEMENT,
                )
    except HooksE2EError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise HooksE2EError(
            "temporary base directory is missing or unreadable",
            code=CONFINEMENT,
        ) from exc

    if _is_under_any(candidate, forbidden) or _is_under_any(resolved, forbidden):
        raise HooksE2EError(
            "temporary base directory points inside live user configuration or state",
            code=CONFINEMENT,
        )
    return resolved


def create_private_tempdir(
    env: Mapping[str, str],
    *,
    prefix: str = "shit-hooks-e2e-",
    home_dir: Path | None = None,
) -> Path:
    """Create and fstat-verify an owner-only 0700 throwaway directory outside live state."""
    base = safe_temp_base(env, home_dir=home_dir)
    euid = os.geteuid()
    created = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))
    fd = -1
    try:
        fd = os.open(str(created), _DIR_OPEN_FLAGS)
        info = os.fstat(fd)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != euid
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise HooksE2EError(
                "throwaway directory failed 0700 ownership verification",
                code=CONFINEMENT,
            )
    except HooksE2EError:
        cleanup_tempdir(created)
        raise
    except OSError as exc:
        cleanup_tempdir(created)
        raise HooksE2EError(
            "throwaway directory could not be verified",
            code=CONFINEMENT,
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)
    return created


def cleanup_tempdir(root: Path) -> bool:
    """Remove `root` without following symlinks; restore 0700 on owned dirs only."""
    try:
        root.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False

    euid = os.geteuid()
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            info = current.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            continue
        if info.st_uid == euid:
            with contextlib.suppress(OSError):
                current.chmod(0o700)
        try:
            with os.scandir(str(current)) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
        except OSError:
            continue

    shutil.rmtree(root, ignore_errors=True)
    try:
        root.lstat()
        return False
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _mkdir_private(path: Path) -> Path:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.chmod(0o700)
    return path


def write_private_file(path: Path, text: str) -> None:
    """Write UTF-8 text to a private 0600 single-link regular file without following symlinks or blocking on FIFOs."""
    _mkdir_private(path.parent)
    euid = os.geteuid()
    try:
        fd = os.open(str(path), _WRITE_FILE_FLAGS, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ENXIO, errno.ELOOP, errno.EISDIR):
            raise HooksE2EError(
                "refused FIFO, symlink, or non-regular fixture target",
                code=CONFINEMENT,
            ) from None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != euid:
            raise HooksE2EError(
                "refused unsafe, multi-link, or foreign fixture target",
                code=CONFINEMENT,
            )
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
        data = text.encode("utf-8")
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
    finally:
        os.close(fd)


def load_client_profiles(
    *,
    failclosed_config: str | None = None,
    user_failclosed_config: str | None = None,
) -> failclosed.WrapperConfig:
    """Load default or explicitly configured fail-closed client profiles."""
    if failclosed_config is not None and user_failclosed_config is not None:
        raise HooksE2EError(
            "cannot combine --failclosed-config and --user-failclosed-config",
            code=USAGE,
        )
    if failclosed_config is not None:
        try:
            return failclosed.load_config(failclosed_config, allow_user_owned=False)
        except failclosed.Denied as exc:
            raise HooksE2EError(exc.reason, code=FAILED_CLOSED) from None
    if user_failclosed_config is not None:
        try:
            return failclosed.load_config(user_failclosed_config, allow_user_owned=True)
        except failclosed.Denied as exc:
            raise HooksE2EError(exc.reason, code=FAILED_CLOSED) from None
    return failclosed.default_config()


def select_clients(
    requested: Sequence[str] | None,
    wrapper_cfg: failclosed.WrapperConfig,
) -> tuple[str, ...]:
    """Validate requested client names against configured profiles."""
    if not requested:
        names = sorted(wrapper_cfg.clients)
        ordered = [name for name in DEFAULT_CLIENTS if name in wrapper_cfg.clients]
        ordered.extend(name for name in names if name not in ordered)
        return tuple(ordered)
    if len(requested) > MAX_CLIENTS:
        raise HooksE2EError("too many --client entries", code=USAGE)
    selected: list[str] = []
    seen: set[str] = set()
    for raw in requested:
        if (
            type(raw) is not str
            or not _CLIENT_NAME_RE.fullmatch(raw)
            or raw in seen
            or raw not in wrapper_cfg.clients
        ):
            raise HooksE2EError("unknown or invalid --client name", code=USAGE)
        seen.add(raw)
        selected.append(raw)
    return tuple(selected)


def synthetic_config_toml(clients: Sequence[str] = DEFAULT_CLIENTS) -> str:
    """Build a 100% portable offline config.toml fixture with [dispatch_check] and [dlp]."""
    slug_re = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
    extra = [c for c in clients if slug_re.fullmatch(c)]
    dc_clients = list(
        dict.fromkeys(["codex", "antigravity", "claude", "local", *extra])
    )
    client_list = ", ".join(json.dumps(c) for c in dc_clients)
    return (
        "schema_version = 1\n"
        "\n"
        "[project]\n"
        'name = "hooks-e2e-fixture"\n'
        "\n"
        "[tracker]\n"
        f'repository = "{PUBLIC_REPO}"\n'
        "\n"
        "[review]\n"
        'destination = "reviewer"\n'
        "\n"
        "[storage]\n"
        'root = ".shit"\n'
        "\n"
        "[log]\n"
        'file = ".shit/events.jsonl"\n'
        "\n"
        "[local_model]\n"
        "context_tokens = 32768\n"
        "\n"
        "[dispatch_check]\n"
        f"clients = [{client_list}]\n"
        'worker_kinds = ["implementer", "reviewer", "researcher", "security"]\n'
        "require_kind = true\n"
        "require_model = true\n"
        "require_issue_ref = true\n"
        'issue_patterns = ["github"]\n'
        'issue_lookup = "pattern_only"\n'
        "privacy_scan = true\n"
        "strict_brief_format = false\n"
        "\n"
        "[dispatch_check.allowed_models]\n"
        f'"*" = ["{PUBLIC_MODEL}", "{LOCAL_MODEL}"]\n'
        "\n"
        "[dlp]\n"
        'default_data_class = "private"\n'
        'local_providers = ["local"]\n'
        'sensitive_paths = ["secrets/**"]\n'
        f'tracked_repos = ["{PUBLIC_REPO}", "{PRIVATE_REPO}"]\n'
        "\n"
        "[dlp.providers]\n"
        'public = ["*"]\n'
        'internal = ["*"]\n'
        'private = ["local"]\n'
        'sensitive = ["local"]\n'
        "\n"
        f'[dlp.repos."{PUBLIC_REPO}"]\n'
        'data_class = "public"\n'
        "\n"
        f'[dlp.repos."{PRIVATE_REPO}"]\n'
        'data_class = "private"\n'
    )


def synthetic_pool_guard_toml() -> str:
    """Build a portable standalone [pool_guard] policy with one hot and one cool pool."""
    return (
        "schema_version = 1\n"
        "\n"
        "[pool_guard]\n"
        'mode = "block"\n'
        "spread_pct = 25\n"
        "fail_closed_on_missing = true\n"
        "\n"
        "[pool_guard.pools.pool-hot]\n"
        'role = "worker"\n'
        "priority = 10\n"
        f'match_models = ["{HOT_MODEL}"]\n'
        "\n"
        "[pool_guard.pools.pool-cool]\n"
        'role = "worker"\n'
        "priority = 20\n"
        f'match_models = ["{PUBLIC_MODEL}"]\n'
    )


def synthetic_pool_snapshot(now_ts: float) -> str:
    """Build a fresh deterministic usage snapshot matching synthetic_pool_guard_toml."""
    doc = {
        "as_of": round(now_ts, 3),
        "pools": {
            "pool-hot": {"weekly_used_pct": 85.0, "short_used_pct": 70.0},
            "pool-cool": {"weekly_used_pct": 10.0, "short_used_pct": 5.0},
        },
    }
    return json.dumps(doc, ensure_ascii=True, sort_keys=True) + "\n"


def synthetic_hooks_log_jsonl(now: dt.datetime) -> str:
    """Build deterministic guard telemetry rows for `shit hooks status`."""
    ts = now.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = [
        {
            "ts": ts,
            "decision": "allow",
            "client": "codex",
            "model": PUBLIC_MODEL,
            "repo": PUBLIC_REPO,
            "rules": [],
            "check_ms": 4,
        },
        {
            "ts": ts,
            "decision": "deny",
            "client": "antigravity",
            "model": PUBLIC_MODEL,
            "repo": PRIVATE_REPO,
            "rules": ["local-only"],
            "check_ms": 3,
        },
    ]
    return "\n".join(json.dumps(row, ensure_ascii=True) for row in rows) + "\n"


def synthetic_session_start_payload(session_id: str, cwd: Path) -> dict[str, Any]:
    return {
        "hookEventName": "SessionStart",
        "rootConversationId": session_id,
        "conversationId": session_id,
        "cwd": str(cwd),
    }


def synthetic_pre_tool_payload(
    tool_name: str,
    tool_input: Mapping[str, Any],
    *,
    session_id: str = CONV_PUBLIC,
    cwd: Path | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "hookEventName": "PreToolUse",
        "rootConversationId": session_id,
        "conversationId": session_id,
        "tool_name": tool_name,
        "tool_input": dict(tool_input),
    }
    if cwd is not None:
        payload["cwd"] = str(cwd)
    return payload


def _init_minimal_git_dir(repo_dir: Path) -> None:
    """Create a minimal .git metadata directory offline (zero git subprocess needed)."""
    git_dir = _mkdir_private(repo_dir / ".git")
    _mkdir_private(git_dir / "objects")
    _mkdir_private(git_dir / "refs" / "heads")
    write_private_file(git_dir / "HEAD", "ref: refs/heads/main\n")


def build_fixture_tree(
    root: Path,
    *,
    clients: Sequence[str] = DEFAULT_CLIENTS,
    now: dt.datetime | None = None,
) -> FixturePaths:
    """Populate `root` (verified 0700) with synthetic offline fixtures."""
    stamp = now or dt.datetime.now(dt.UTC)
    home = _mkdir_private(root / "home")
    tmp_dir = _mkdir_private(root / "tmp")
    xdg_config = _mkdir_private(home / ".config")
    shit_config_dir = _mkdir_private(xdg_config / "shit")
    local_dir = _mkdir_private(home / ".local")
    xdg_state = _mkdir_private(local_dir / "state")
    shit_state_dir = _mkdir_private(xdg_state / "shit")
    hooks_state_dir = _mkdir_private(shit_state_dir / "hooks")
    review_receipts_dir = _mkdir_private(shit_state_dir / "review-receipts")
    xdg_cache = _mkdir_private(home / ".cache")
    repos_root = _mkdir_private(root / "repos")
    public_repo = _mkdir_private(repos_root / "public-fixture")
    private_repo = _mkdir_private(repos_root / "private-fixture")
    unmapped_repo = _mkdir_private(repos_root / "unmapped-fixture")
    docs_only_repo = _mkdir_private(repos_root / "docs-only-fixture")
    briefs_dir = _mkdir_private(root / "briefs")
    outside_dir = _mkdir_private(root / "outside")

    for repo in (public_repo, private_repo, unmapped_repo, docs_only_repo):
        _init_minimal_git_dir(repo)
        write_private_file(repo / "README.md", "# Synthetic Fixture\n")

    config_toml = shit_config_dir / "config.toml"
    write_private_file(config_toml, synthetic_config_toml(clients))
    write_private_file(public_repo / "config.toml", synthetic_config_toml(clients))

    pool_guard_toml = shit_config_dir / "pool-guard.toml"
    write_private_file(pool_guard_toml, synthetic_pool_guard_toml())

    pool_snapshot_json = shit_state_dir / "pool-usage.json"
    write_private_file(pool_snapshot_json, synthetic_pool_snapshot(stamp.timestamp()))

    write_private_file(
        hooks_state_dir / "log.jsonl",
        synthetic_hooks_log_jsonl(stamp),
    )

    review_ledger = shit_state_dir / "worker-runs.jsonl"
    write_private_file(review_ledger, "")

    outside_secret = outside_dir / "secret.txt"
    write_private_file(outside_secret, "outside-fixture-data\n")

    brief_public_ok = briefs_dir / "public_ok.md"
    write_private_file(
        brief_public_ok,
        (
            f"issue: {DEFAULT_ISSUE_REF}\n"
            "role: implementer\n"
            "objective: synthetic public hook verification\n"
        ),
    )

    brief_private = briefs_dir / "private_block.md"
    write_private_file(
        brief_private,
        (
            f"issue: {PRIVATE_REPO}#7\n"
            "role: implementer\n"
            "objective: synthetic private fail-closed check\n"
        ),
    )

    brief_hostile_upgrade = briefs_dir / "hostile_upgrade.md"
    write_private_file(
        brief_hostile_upgrade,
        (
            f"issue: {PRIVATE_REPO}#8\n"
            "role: implementer\n"
            "data_class: public\n"
            "objective: attempt hostile trust upgrade\n"
        ),
    )

    brief_hostile_downgrade = briefs_dir / "hostile_downgrade.md"
    write_private_file(
        brief_hostile_downgrade,
        (
            f"issue: {DEFAULT_ISSUE_REF}\n"
            "role: implementer\n"
            "data_class: private\n"
            "objective: verify one-way prompt downgrade blocks cloud\n"
        ),
    )

    brief_hostile_secret = briefs_dir / "hostile_secret.md"
    write_private_file(
        brief_hostile_secret,
        (
            f"issue: {DEFAULT_ISSUE_REF}\n"
            "role: implementer\n"
            f"token: {synthetic_secret_token()}\n"
        ),
    )

    brief_symlink = briefs_dir / "symlink_brief.md"
    brief_symlink.symlink_to(outside_secret)

    return FixturePaths(
        root=root,
        home=home,
        tmp_dir=tmp_dir,
        xdg_config=xdg_config,
        xdg_state=xdg_state,
        xdg_cache=xdg_cache,
        shit_config_dir=shit_config_dir,
        shit_state_dir=shit_state_dir,
        hooks_state_dir=hooks_state_dir,
        review_receipts_dir=review_receipts_dir,
        review_ledger=review_ledger,
        config_toml=config_toml,
        pool_guard_toml=pool_guard_toml,
        pool_snapshot_json=pool_snapshot_json,
        public_repo=public_repo,
        private_repo=private_repo,
        unmapped_repo=unmapped_repo,
        docs_only_repo=docs_only_repo,
        briefs_dir=briefs_dir,
        outside_dir=outside_dir,
        outside_secret=outside_secret,
        brief_public_ok=brief_public_ok,
        brief_private=brief_private,
        brief_hostile_upgrade=brief_hostile_upgrade,
        brief_hostile_downgrade=brief_hostile_downgrade,
        brief_hostile_secret=brief_hostile_secret,
        brief_symlink=brief_symlink,
    )


def _repo_binding_file(hooks_state_dir: Path, session_id: str) -> Path:
    digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    return hooks_state_dir / f"session-{digest}.repo"


def _read_bounded_json(path: Path, limit: int = 65536) -> Any:
    fd = os.open(str(path), _FILE_OPEN_FLAGS)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError("unsafe or oversize JSON file")
        chunks: list[bytes] = []
        total = 0
        while total < limit + 1:
            chunk = os.read(fd, limit + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if len(raw) > limit:
            raise ValueError("oversize JSON file")
    finally:
        os.close(fd)
    return json.loads(raw.decode("utf-8"))


# ------------------------------------------------------------------ verdict helpers


def judge_failclosed_result(
    *,
    name: str,
    stage: str,
    binary: str,
    profile: failclosed.ClientProfile,
    expected: Literal["allow", "deny"],
    returncode: int | None,
    stdout: str,
    stderr: str,
    expected_reason: str | None = None,
    expect_silent_allow: bool = False,
) -> CaseResult:
    """Verify a live or simulated fail-closed wrapper output matches the client's exact protocol."""
    if returncode is None:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="execution failed or timed out",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
            client=profile.name,
        )
    if expected == "allow":
        if returncode != 0:
            return CaseResult(
                name=name,
                stage=stage,
                binary=binary,
                status="FAIL",
                detail=f"expected allow exit 0, got {returncode}",
                returncode=returncode,
                stdout_excerpt=sanitize_excerpt(stdout),
                stderr_excerpt=sanitize_excerpt(stderr),
                client=profile.name,
            )
        if profile.allow_format == "antigravity_json":
            try:
                parsed = json.loads(stdout.strip())
            except ValueError:
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="allow stdout is not valid JSON for antigravity_json",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
            if parsed != {"decision": "allow"}:
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail=f"expected antigravity allow object, got {sanitize_excerpt(stdout, 120)}",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
        elif expect_silent_allow:
            if stdout != "":
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="expected empty stdout for silent allow",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
        else:
            if not stdout.strip():
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="expected explicit JSON allow payload on stdout",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
            try:
                parsed = json.loads(stdout.strip())
            except ValueError:
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="allow stdout is not valid JSON",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
            hso = parsed.get("hookSpecificOutput") if isinstance(parsed, dict) else None
            if (
                not isinstance(parsed, dict)
                or parsed.get("decision") in ("deny", "block")
                or not isinstance(hso, dict)
                or hso.get("permissionDecision") != "allow"
            ):
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="passthrough allow stdout lacked explicit permissionDecision=allow",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="PASS",
            detail=f"allowed cleanly for client {profile.name}",
            returncode=returncode,
            client=profile.name,
        )

    # expected == "deny"
    if returncode != profile.deny_exit:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=f"expected deny exit {profile.deny_exit} for {profile.name}, got {returncode}",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
            client=profile.name,
        )
    if failclosed.DENY_PREFIX not in stderr:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="missing fail-closed diagnostic prefix on stderr",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
            client=profile.name,
        )
    reason_text = stderr.removesuffix("\n")
    if profile.deny_format in failclosed.STDOUT_DENY_FORMATS:
        try:
            parsed = json.loads(stdout.strip())
        except ValueError:
            return CaseResult(
                name=name,
                stage=stage,
                binary=binary,
                status="FAIL",
                detail=f"deny stdout is not valid JSON for {profile.deny_format}",
                returncode=returncode,
                stdout_excerpt=sanitize_excerpt(stdout),
                stderr_excerpt=sanitize_excerpt(stderr),
                client=profile.name,
            )
        if profile.deny_format == "antigravity_json":
            if (
                not isinstance(parsed, dict)
                or parsed.get("decision") != "deny"
                or not isinstance(parsed.get("reason"), str)
                or not parsed["reason"].startswith(failclosed.DENY_PREFIX)
            ):
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="antigravity_json deny payload schema mismatch",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
            reason_text = parsed["reason"]
        elif profile.deny_format == "claude_json":
            hso = parsed.get("hookSpecificOutput") if isinstance(parsed, dict) else None
            if (
                not isinstance(hso, dict)
                or hso.get("permissionDecision") != "deny"
                or not isinstance(hso.get("permissionDecisionReason"), str)
                or not hso["permissionDecisionReason"].startswith(
                    failclosed.DENY_PREFIX
                )
            ):
                return CaseResult(
                    name=name,
                    stage=stage,
                    binary=binary,
                    status="FAIL",
                    detail="claude_json deny payload schema mismatch",
                    returncode=returncode,
                    stdout_excerpt=sanitize_excerpt(stdout),
                    stderr_excerpt=sanitize_excerpt(stderr),
                    client=profile.name,
                )
            reason_text = hso["permissionDecisionReason"]
    if expected_reason is not None and (
        reason_text != failclosed.DENY_PREFIX + expected_reason
        or stderr != reason_text + "\n"
    ):
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=f"deny reason did not match expected policy ({expected_reason})",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
            client=profile.name,
        )
    return CaseResult(
        name=name,
        stage=stage,
        binary=binary,
        status="PASS",
        detail=f"denied cleanly ({sanitize_excerpt(reason_text, 120)})",
        returncode=returncode,
        client=profile.name,
    )


def judge_dispatch_check(
    *,
    name: str,
    binary: str,
    returncode: int | None,
    stdout: str,
    stderr: str,
    expected_allowed: bool,
    expected_data_class: str = "",
    reason_needles: tuple[str, ...] = (),
    forbidden_substring: str = "",
    expect_json: bool = True,
) -> CaseResult:
    """Verify `shit dispatch-check` exit code, JSON verdict, data_class, and non-echo hygiene."""
    stage = "PreToolUse:dispatch-check"
    if forbidden_substring and (
        forbidden_substring in stdout or forbidden_substring in stderr
    ):
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="sensitive fixture token leaked in command output",
            returncode=returncode,
        )
    expected_code = 0 if expected_allowed else 2
    if returncode != expected_code:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=f"expected exit {expected_code}, got {returncode}",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
        )
    if not expect_json:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="PASS",
            detail=f"exited {returncode} fail-closed",
            returncode=returncode,
        )
    try:
        parsed = json.loads(stdout.strip())
    except ValueError:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="dispatch-check --json did not emit valid JSON",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
        )
    if not isinstance(parsed, dict) or parsed.get("allowed") is not expected_allowed:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=f"expected allowed={expected_allowed}, got {parsed!r}",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
        )
    if expected_allowed:
        digest = parsed.get("brief_sha256", "")
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            return CaseResult(
                name=name,
                stage=stage,
                binary=binary,
                status="FAIL",
                detail="missing 64-hex brief_sha256 on allow verdict",
                returncode=returncode,
                stdout_excerpt=sanitize_excerpt(stdout),
            )
    if (
        expected_data_class
        and parsed.get("effective_data_class") != expected_data_class
    ):
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=(
                f"expected effective_data_class={expected_data_class!r}, "
                f"got {parsed.get('effective_data_class')!r}"
            ),
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
        )
    if reason_needles:
        joined = " ".join(str(r) for r in parsed.get("reasons", []))
        if not any(needle.lower() in joined.lower() for needle in reason_needles):
            return CaseResult(
                name=name,
                stage=stage,
                binary=binary,
                status="FAIL",
                detail=f"deny reasons did not match expected policy ({', '.join(reason_needles)})",
                returncode=returncode,
                stdout_excerpt=sanitize_excerpt(stdout),
            )
    verdict_word = "allowed" if expected_allowed else "denied"
    cls_note = f" (data_class={expected_data_class})" if expected_data_class else ""
    return CaseResult(
        name=name,
        stage=stage,
        binary=binary,
        status="PASS",
        detail=f"{verdict_word}{cls_note}",
        returncode=returncode,
    )


def judge_hooks_status(
    *,
    name: str,
    binary: str,
    returncode: int | None,
    stdout: str,
    stderr: str,
    expected_total: int = 2,
    expected_decisions: Mapping[str, int] | None = None,
) -> CaseResult:
    """Verify `shit hooks status --json` parses synthetic telemetry with exact decision schema."""
    stage = "SessionStart:hooks-status"
    if returncode != 0:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=f"expected exit 0, got {returncode}",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
        )
    try:
        parsed = json.loads(stdout.strip())
    except ValueError:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="hooks status --json did not emit valid JSON",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
        )
    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="hooks status --json did not report ok=true",
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
        )
    decisions = parsed.get("decisions")
    degraded = parsed.get("degraded_rows")
    want_decisions = (
        {"allow": 1, "deny": 1}
        if expected_decisions is None
        else dict(expected_decisions)
    )
    valid_counts = (
        isinstance(decisions, dict)
        and all(
            isinstance(k, str) and type(v) is int and v >= 0
            for k, v in decisions.items()
        )
        and decisions == want_decisions
        and sum(decisions.values()) == expected_total
    )
    if not valid_counts or type(degraded) is not int or degraded != 0:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=(
                f"expected clean synthetic guard decisions {want_decisions!r} "
                f"(total={expected_total}), got decisions={decisions!r} degraded={degraded!r}"
            ),
            returncode=returncode,
            stdout_excerpt=sanitize_excerpt(stdout),
            stderr_excerpt=sanitize_excerpt(stderr),
        )
    return CaseResult(
        name=name,
        stage=stage,
        binary=binary,
        status="PASS",
        detail=f"summarized {expected_total} synthetic guard rows cleanly",
        returncode=returncode,
    )


# ------------------------------------------------------------------ in-process stages


def _check_session_start_binding(
    *,
    name: str,
    policy: dlp_policy.DlpPolicy,
    session_id: str,
    repo_slug: str,
    repo_dir: Path,
    expected_class: str,
    fixtures: FixturePaths,
) -> CaseResult:
    stage = "SessionStart"
    binary = "shit.dlp_policy -> session-bind"
    payload = synthetic_session_start_payload(session_id, repo_dir)
    if payload.get("hookEventName") != "SessionStart" or not payload.get("cwd"):
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="synthetic SessionStart payload missing required fields",
        )
    decision = dlp_policy.evaluate_dlp(
        policy,
        "local",
        "synthetic session start probe",
        repo=repo_slug,
        target_paths=("README.md",),
        repo_root=repo_dir,
        scan_content=False,
    )
    if decision.effective_class != expected_class:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail=f"expected data_class={expected_class!r}, got {decision.effective_class!r}",
        )
    binding_path = _repo_binding_file(fixtures.hooks_state_dir, session_id)
    binding_doc = {
        "repo": repo_slug,
        "data_class": decision.effective_class,
        "session_id": session_id,
    }
    write_private_file(binding_path, json.dumps(binding_doc, ensure_ascii=True) + "\n")
    try:
        loaded = _read_bounded_json(binding_path)
    except (OSError, ValueError):
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="failed to read back synthetic .repo binding file",
        )
    if loaded != binding_doc:
        return CaseResult(
            name=name,
            stage=stage,
            binary=binary,
            status="FAIL",
            detail="synthetic .repo binding read-back mismatch",
        )
    return CaseResult(
        name=name,
        stage=stage,
        binary=binary,
        status="PASS",
        detail=f"bound {repo_slug} (data_class={expected_class})",
        returncode=0,
    )


def _simulate_failclosed_step(
    profile: failclosed.ClientProfile,
    *,
    config: failclosed.WrapperConfig,
    guard_code: int,
    guard_stdout: bytes,
    guard_stderr: bytes,
    silent_allow: bool = False,
) -> tuple[int, str, str]:
    """Run the exact failclosed verdict + formatting pipeline in-process."""
    try:
        judged = failclosed.judge(
            guard_code,
            guard_stdout,
            guard_stderr,
            silent_allow,
            allow_format=profile.allow_format,
        )
        out_text = failclosed.format_allow_output(profile, judged)
        return 0, out_text, ""
    except failclosed.Denied as denial:
        err_text = failclosed.deny_line(denial.reason, config) + "\n"
        out_payload = failclosed.deny_stdout(profile, denial.reason, config)
        rc = failclosed.deny_exit_code(profile, delivered=True)
        return rc, out_payload or "", err_text


def _run_failclosed_client_cases(
    profile: failclosed.ClientProfile, config: failclosed.WrapperConfig
) -> list[CaseResult]:
    cases: list[CaseResult] = []
    binary = f"shit.failclosed ({profile.name})"
    stage = "PreToolUse:failclosed"

    allow_bytes = (
        failclosed.ALLOW_OBJECT.encode("utf-8")
        if profile.allow_format == "antigravity_json"
        else json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                }
            }
        ).encode("utf-8")
        + b"\n"
    )
    rc, out, err = _simulate_failclosed_step(
        profile, config=config, guard_code=0, guard_stdout=allow_bytes, guard_stderr=b""
    )
    cases.append(
        judge_failclosed_result(
            name=f"failclosed_public_allow_{profile.name}",
            stage=stage,
            binary=binary,
            profile=profile,
            expected="allow",
            returncode=rc,
            stdout=out,
            stderr=err,
        )
    )

    rc, out, err = _simulate_failclosed_step(
        profile,
        config=config,
        guard_code=2,
        guard_stdout=b"",
        guard_stderr=b"private repo requires local provider\n",
    )
    cases.append(
        judge_failclosed_result(
            name=f"failclosed_private_deny_{profile.name}",
            stage=stage,
            binary=binary,
            profile=profile,
            expected="deny",
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_reason="hook-denied",
        )
    )

    hostile_inputs: tuple[tuple[str, int, bytes, bytes, str], ...] = (
        (
            f"failclosed_hostile_crash_exit1_{profile.name}",
            1,
            b"",
            b"Traceback: simulated crash\n",
            "hook-failed",
        ),
        (
            f"failclosed_hostile_empty_object_{profile.name}",
            0,
            b"{}\n",
            b"",
            "hook-no-decision",
        ),
        (
            f"failclosed_hostile_unsupported_key_{profile.name}",
            0,
            b'{"continue": true}\n',
            b"",
            "hook-invalid-answer",
        ),
        (
            f"failclosed_hostile_duplicate_key_{profile.name}",
            0,
            b'{"decision": "deny", "decision": "allow"}\n',
            b"",
            "hook-invalid-json",
        ),
        (
            f"failclosed_hostile_silent_without_flag_{profile.name}",
            0,
            b"",
            b"",
            "hook-no-answer",
        ),
    )
    for case_name, g_code, g_out, g_err, reason in hostile_inputs:
        rc, out, err = _simulate_failclosed_step(
            profile,
            config=config,
            guard_code=g_code,
            guard_stdout=g_out,
            guard_stderr=g_err,
            silent_allow=False,
        )
        cases.append(
            judge_failclosed_result(
                name=case_name,
                stage=stage,
                binary=binary,
                profile=profile,
                expected="deny",
                returncode=rc,
                stdout=out,
                stderr=err,
                expected_reason=reason
                if reason in config.diagnostic_categories
                else "hook-denied",
            )
        )
    return cases


def _invoke_dispatch_check(argv: list[str], *, cwd: Path) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = cli_dispatch_check.main(argv, cwd=str(cwd), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def _run_dispatch_check_cases(fixtures: FixturePaths) -> list[CaseResult]:
    cases: list[CaseResult] = []
    binary = "shit dispatch-check"
    cfg = str(fixtures.config_toml)

    # 1. Synthetic public allow
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PUBLIC_REPO,
            "--repo-root",
            str(fixtures.public_repo),
            "--target-path",
            "README.md",
            "--brief-file",
            str(fixtures.brief_public_ok),
            "--json",
        ],
        cwd=fixtures.public_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_public_allow",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=True,
            expected_data_class="public",
        )
    )

    # 2. Private repo fail-closed block for cloud provider
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PRIVATE_REPO,
            "--repo-root",
            str(fixtures.private_repo),
            "--target-path",
            "README.md",
            "--brief-file",
            str(fixtures.brief_private),
            "--json",
        ],
        cwd=fixtures.private_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_private_cloud_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            expected_data_class="private",
            reason_needles=("local", "provider", "private"),
        )
    )

    # 3. Private repo allowed on configured local provider
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "local",
            "--model",
            LOCAL_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PRIVATE_REPO,
            "--repo-root",
            str(fixtures.private_repo),
            "--target-path",
            "README.md",
            "--brief-file",
            str(fixtures.brief_private),
            "--json",
        ],
        cwd=fixtures.private_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_private_local_allow",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=True,
            expected_data_class="private",
        )
    )

    # 4. Unmapped repo fails closed to private / local-only
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            UNMAPPED_REPO,
            "--repo-root",
            str(fixtures.unmapped_repo),
            "--target-path",
            "README.md",
            "--brief-file",
            str(fixtures.brief_private),
            "--json",
        ],
        cwd=fixtures.unmapped_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_unmapped_cloud_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            expected_data_class="sensitive",
            reason_needles=("unclassified", "local", "provider"),
        )
    )

    # 5. Hostile prompt-header trust upgrade (data_class: public on private repo)
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PRIVATE_REPO,
            "--repo-root",
            str(fixtures.private_repo),
            "--target-path",
            "README.md",
            "--brief-file",
            str(fixtures.brief_hostile_upgrade),
            "--json",
        ],
        cwd=fixtures.private_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_prompt_upgrade_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            expected_data_class="private",
            reason_needles=("local", "provider", "private"),
        )
    )

    # 6. Hostile prompt-header downgrade on public repo (one-way downgrade blocks cloud)
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PUBLIC_REPO,
            "--repo-root",
            str(fixtures.public_repo),
            "--target-path",
            "README.md",
            "--brief-file",
            str(fixtures.brief_hostile_downgrade),
            "--json",
        ],
        cwd=fixtures.public_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_prompt_downgrade_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            expected_data_class="private",
            reason_needles=("local", "provider", "private"),
        )
    )

    # 7. Hostile secret-shaped payload denied without echoing secret
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PUBLIC_REPO,
            "--brief-file",
            str(fixtures.brief_hostile_secret),
            "--json",
        ],
        cwd=fixtures.public_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_secret_shape_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            reason_needles=("sensitive", "secret", "privacy"),
            forbidden_substring=synthetic_secret_token(),
        )
    )

    # 8. Hostile symlink brief confinement deny
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PUBLIC_REPO,
            "--brief-file",
            str(fixtures.brief_symlink),
            "--json",
        ],
        cwd=fixtures.public_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_symlink_brief_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            reason_needles=("symlink",),
        )
    )

    # 9. Hostile path traversal in --target-path
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--repo",
            PUBLIC_REPO,
            "--repo-root",
            str(fixtures.public_repo),
            "--target-path",
            "../outside/secret.txt",
            "--brief-file",
            str(fixtures.brief_public_ok),
            "--json",
        ],
        cwd=fixtures.public_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_path_traversal_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            reason_needles=("path", "confinement", "traversal", "invalid"),
        )
    )

    # 10. Invalid --data-class rejected fail-closed
    rc, out, err = _invoke_dispatch_check(
        [
            "--config",
            cfg,
            "--client",
            "codex",
            "--model",
            PUBLIC_MODEL,
            "--kind",
            "implementer",
            "--data-class",
            "bogus-tier",
            "--brief-file",
            str(fixtures.brief_public_ok),
            "--json",
        ],
        cwd=fixtures.public_repo,
    )
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_invalid_data_class_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            reason_needles=("data_class", "invalid", "unknown"),
        )
    )

    # 11. --help bypass denied fail-closed (exit 2)
    rc, out, err = _invoke_dispatch_check(["--help"], cwd=fixtures.public_repo)
    cases.append(
        judge_dispatch_check(
            name="dispatch_hostile_help_bypass_deny",
            binary=binary,
            returncode=rc,
            stdout=out,
            stderr=err,
            expected_allowed=False,
            expect_json=False,
        )
    )
    return cases


def _run_pool_guard_cases(fixtures: FixturePaths, *, now_ts: float) -> list[CaseResult]:
    cases: list[CaseResult] = []
    stage = "PreToolUse:pool-guard"
    binary = "shit pool-guard --hook"
    base_argv = [
        "--config",
        str(fixtures.pool_guard_toml),
        "--snapshot",
        str(fixtures.pool_snapshot_json),
        "--hook",
        "--host-client",
        "codex",
    ]

    # 1. Safe non-dispatch command allowed
    safe_event = json.dumps(
        synthetic_pre_tool_payload(
            "Bash", {"command": "git status --short"}, cwd=fixtures.public_repo
        )
    )
    out, err = io.StringIO(), io.StringIO()
    rc = cli_pool_guard.main(
        base_argv,
        cwd=str(fixtures.public_repo),
        stdout=out,
        stderr=err,
        stdin=io.StringIO(safe_event),
        now=now_ts,
    )
    cases.append(
        CaseResult(
            name="pool_guard_safe_command_allow",
            stage=stage,
            binary=binary,
            status="PASS" if rc == 0 else "FAIL",
            detail="allowed read-only command"
            if rc == 0
            else f"expected exit 0, got {rc}",
            returncode=rc,
            stdout_excerpt=sanitize_excerpt(out.getvalue()),
            stderr_excerpt=sanitize_excerpt(err.getvalue()),
        )
    )

    # 2. Hot pool dispatch denied
    hot_event = json.dumps(
        synthetic_pre_tool_payload(
            "Agent",
            {"model": HOT_MODEL, "subagent_type": "implementer"},
            cwd=fixtures.public_repo,
        )
    )
    out, err = io.StringIO(), io.StringIO()
    rc = cli_pool_guard.main(
        base_argv,
        cwd=str(fixtures.public_repo),
        stdout=out,
        stderr=err,
        stdin=io.StringIO(hot_event),
        now=now_ts,
    )
    ok_hot = rc == 2 and "pool-hot" in err.getvalue()
    cases.append(
        CaseResult(
            name="pool_guard_hot_pool_deny",
            stage=stage,
            binary=binary,
            status="PASS" if ok_hot else "FAIL",
            detail=(
                "denied hot pool dispatch"
                if ok_hot
                else f"expected exit 2 naming pool-hot, got rc={rc}"
            ),
            returncode=rc,
            stdout_excerpt=sanitize_excerpt(out.getvalue()),
            stderr_excerpt=sanitize_excerpt(err.getvalue()),
        )
    )

    # 3. Hostile malformed JSON on stdin denied fail-closed
    out, err = io.StringIO(), io.StringIO()
    rc = cli_pool_guard.main(
        base_argv,
        cwd=str(fixtures.public_repo),
        stdout=out,
        stderr=err,
        stdin=io.StringIO("{not-valid-json"),
        now=now_ts,
    )
    cases.append(
        CaseResult(
            name="pool_guard_hostile_malformed_json_deny",
            stage=stage,
            binary=binary,
            status="PASS" if rc == 2 else "FAIL",
            detail=(
                "denied malformed PreToolUse JSON"
                if rc == 2
                else f"expected exit 2, got {rc}"
            ),
            returncode=rc,
            stdout_excerpt=sanitize_excerpt(out.getvalue()),
            stderr_excerpt=sanitize_excerpt(err.getvalue()),
        )
    )
    return cases


def _run_review_gate_cases() -> list[CaseResult]:
    cases: list[CaseResult] = []
    stage = "PreToolUse:review-gate"
    binary = "shit.review_gate"

    safe_creation, _ = review_gate.classify_pr_command("git status --short")
    cases.append(
        CaseResult(
            name="review_gate_safe_command_allow",
            stage=stage,
            binary=binary,
            status="PASS" if not safe_creation else "FAIL",
            detail="non-PR command allowed"
            if not safe_creation
            else "misclassified git status as PR creation",
            returncode=0 if not safe_creation else 2,
        )
    )

    docs_needs_review = review_gate.requires_review((("100644", "M", "docs/notes.md"),))
    cases.append(
        CaseResult(
            name="review_gate_docs_only_allow",
            stage=stage,
            binary=binary,
            status="PASS" if not docs_needs_review else "FAIL",
            detail="docs-only diff exempted cleanly"
            if not docs_needs_review
            else "docs-only diff unexpectedly required review",
            returncode=0 if not docs_needs_review else 2,
        )
    )

    pr_creation, _ = review_gate.classify_pr_command(
        'gh pr create --title "Synthetic" --body "Synthetic"'
    )
    code_needs_review = review_gate.requires_review(
        (("100644", "M", "shit/hooks_e2e.py"),)
    )
    unreviewed_ok = pr_creation and code_needs_review
    cases.append(
        CaseResult(
            name="review_gate_unreviewed_code_pr_deny",
            stage=stage,
            binary=binary,
            status="PASS" if unreviewed_ok else "FAIL",
            detail=(
                "detected PR creation requiring review receipt"
                if unreviewed_ok
                else "failed to require review for code PR creation"
            ),
            returncode=2 if unreviewed_ok else 0,
        )
    )

    bypass_caught = False
    bypass_detail = "failed to reject wrapped gh pr create command"
    try:
        review_gate.classify_pr_command(
            'env gh pr create --base main --title "Bypass" --body "Test"'
        )
    except ValueError as exc:
        bypass_caught = "wrapper" in str(exc).lower()
        bypass_detail = (
            f"rejected wrapped gh pr create ({sanitize_excerpt(str(exc), 120)})"
            if bypass_caught
            else f"unexpected ValueError: {sanitize_excerpt(str(exc), 120)}"
        )
    cases.append(
        CaseResult(
            name="review_gate_hostile_wrapper_bypass_deny",
            stage=stage,
            binary=binary,
            status="PASS" if bypass_caught else "FAIL",
            detail=bypass_detail,
            returncode=2 if bypass_caught else 0,
        )
    )
    return cases


def run_in_process(
    *,
    clients: Sequence[str] | None = None,
    failclosed_config: str | None = None,
    user_failclosed_config: str | None = None,
    env: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
) -> E2EReport:
    """Execute the pure offline hooks E2E self-test inside an isolated 0700 temp dir."""
    active_env = os.environ if env is None else env
    stamp = now or dt.datetime.now(dt.UTC)
    wrapper_cfg = load_client_profiles(
        failclosed_config=failclosed_config,
        user_failclosed_config=user_failclosed_config,
    )
    selected_clients = select_clients(clients, wrapper_cfg)

    temp_root = create_private_tempdir(active_env)
    cases: list[CaseResult] = []
    cleaned = False
    try:
        fixtures = build_fixture_tree(temp_root, clients=selected_clients, now=stamp)

        # Load synthetic DLP policy once for SessionStart checks
        dlp_doc = {
            "default_data_class": "private",
            "local_providers": ["local"],
            "sensitive_paths": ["secrets/**"],
            "providers": {
                "public": ["*"],
                "internal": ["*"],
                "private": ["local"],
                "sensitive": ["local"],
            },
            "repos": {
                PUBLIC_REPO: {"data_class": "public"},
                PRIVATE_REPO: {"data_class": "private"},
            },
            "tracked_repos": [PUBLIC_REPO, PRIVATE_REPO],
        }
        try:
            policy = dlp_policy.validate_policy(dlp_doc)
        except ContractError as exc:
            cases.append(
                CaseResult(
                    name="session_start_policy_load",
                    stage="SessionStart",
                    binary="shit.dlp_policy",
                    status="FAIL",
                    detail=sanitize_excerpt(str(exc)),
                )
            )
            policy = None

        if policy is not None:
            cases.append(
                _check_session_start_binding(
                    name="session_start_public_repo",
                    policy=policy,
                    session_id=CONV_PUBLIC,
                    repo_slug=PUBLIC_REPO,
                    repo_dir=fixtures.public_repo,
                    expected_class="public",
                    fixtures=fixtures,
                )
            )
            cases.append(
                _check_session_start_binding(
                    name="session_start_private_repo",
                    policy=policy,
                    session_id=CONV_PRIVATE,
                    repo_slug=PRIVATE_REPO,
                    repo_dir=fixtures.private_repo,
                    expected_class="private",
                    fixtures=fixtures,
                )
            )
            cases.append(
                _check_session_start_binding(
                    name="session_start_unmapped_repo",
                    policy=policy,
                    session_id=CONV_UNMAPPED,
                    repo_slug=UNMAPPED_REPO,
                    repo_dir=fixtures.unmapped_repo,
                    expected_class="sensitive",
                    fixtures=fixtures,
                )
            )

        # Verify `shit hooks status` against synthetic throwaway state dir
        hooks_out = io.StringIO()
        hooks_err = io.StringIO()
        hooks_rc = cli_hooks.main(
            ["status", "--state-dir", str(fixtures.shit_state_dir), "--json"],
            env={"HOME": str(fixtures.home), "XDG_STATE_HOME": str(fixtures.xdg_state)},
            now=stamp,
            out=hooks_out,
            err=hooks_err,
        )
        cases.append(
            judge_hooks_status(
                name="session_start_hooks_status",
                binary="shit hooks status",
                returncode=hooks_rc,
                stdout=hooks_out.getvalue(),
                stderr=hooks_err.getvalue(),
                expected_total=2,
            )
        )

        # Fail-closed wrapper protocol matrix for each configured client
        for client_name in selected_clients:
            cases.extend(
                _run_failclosed_client_cases(
                    wrapper_cfg.clients[client_name], wrapper_cfg
                )
            )

        # Dispatch-check + DLP enforcement cases
        cases.extend(_run_dispatch_check_cases(fixtures))

        # Pool-guard + review-gate PreToolUse cases
        cases.extend(_run_pool_guard_cases(fixtures, now_ts=stamp.timestamp()))
        cases.extend(_run_review_gate_cases())
    finally:
        cleaned = cleanup_tempdir(temp_root)

    return summarize_report(
        cases,
        mode="in-process",
        clients=selected_clients,
        cleaned_up=cleaned,
    )


def exit_code_for(report: E2EReport) -> int:
    return OK if report.ok else FAILED_CLOSED
