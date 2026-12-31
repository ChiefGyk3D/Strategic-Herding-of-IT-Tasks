#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated live-subprocess runner for `shit doctor --hooks-e2e` (issue #442).

Sits outside the `shit` package (preserving H-29d and H-29f in tests/test_hostile.py)
and pipes synthetic SessionStart and PreToolUse payloads through the actually installed
client hook chain (`scripts/failclosed_run.py`, `shit dispatch-check`,
`shit pool-guard --hook`, `shit hooks status`, and `scripts/review_gate_run.py --hook`)
inside an isolated 0700 TemporaryDirectory with zero mutation to live user state.

Usage:
    python3 scripts/hooks_e2e_run.py [--json] [--client NAME ...]
        [--failclosed-config FILE | --user-failclosed-config FILE]
        [--command-dir DIR] [--scripts-dir DIR] [--require-installed]
        [--timeout SECONDS]
"""

from __future__ import annotations

import os
import sys


def _sanitize_sys_path(
    repo_root: str,
    raw_sys_path: list[str] | None = None,
    raw_pythonpath: str | None = None,
) -> list[str]:
    """Keep repo_root first plus stdlib-only prefixes (drop cwd, script-dir, PYTHONPATH, site-packages)."""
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
import datetime as dt
import json
import math
import pwd
import selectors
import shutil
import stat
import subprocess
import time
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Literal, cast

from scripts._process_group import (
    kill_and_reap,
    manage,
    prepare_sigchld,
    wait_unreaped,
)
from shit import failclosed, hooks_e2e, trust
from shit.errors import CONFINEMENT, FAILED_CLOSED, OK, USAGE

GIT_TIMEOUT_SECONDS = 15.0
DEFAULT_GIT_BIN = "/usr/bin/git"
SYSTEM_PYTHON_BIN = "/usr/bin/python3"
_SAFE_PASSTHROUGH_ENV = ("SYSTEMROOT",)
_BAD_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


@dataclass(frozen=True)
class RunOutput:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    exec_error: str = ""


def _account_home() -> Path | None:
    with contextlib.suppress(KeyError, OSError):
        pw_dir = pwd.getpwuid(os.geteuid()).pw_dir
        if pw_dir and Path(pw_dir).is_absolute():
            return Path(pw_dir)
    return None


def _owner_ok(path: Path, uid: int, owners: set[int]) -> bool:
    if uid in owners:
        return True
    if uid == 65534 and bool(os.statvfs(path).f_flag & os.ST_RDONLY):
        return True
    return path == Path("/") and (path.lstat().st_mode & 0o222) == 0


def _trusted_ancestors(
    paths: Iterable[Path], owners: set[int], *, allow_root_symlinks: bool = False
) -> bool:
    for anc in paths:
        pinfo = anc.lstat()
        if stat.S_ISLNK(pinfo.st_mode):
            if not allow_root_symlinks or pinfo.st_uid != 0:
                return False
            continue
        if not stat.S_ISDIR(pinfo.st_mode):
            return False
        sticky_root = bool(pinfo.st_mode & stat.S_ISVTX) and pinfo.st_uid == 0
        if sticky_root:
            continue
        if not _owner_ok(anc, pinfo.st_uid, owners) or trust.unsafe_write(pinfo):
            return False
    return True


def _trusted_dir_with_ancestors(
    directory: Path, owners: set[int], *, allow_root_symlinks: bool = False
) -> bool:
    try:
        dinfo = directory.lstat()
        if stat.S_ISLNK(dinfo.st_mode):
            if not allow_root_symlinks or dinfo.st_uid != 0:
                return False
        elif (
            not stat.S_ISDIR(dinfo.st_mode)
            or not _owner_ok(directory, dinfo.st_uid, owners)
            or trust.unsafe_write(dinfo)
        ):
            return False
        resolved = directory.resolve(strict=True)
        rinfo = resolved.lstat()
        if (
            not stat.S_ISDIR(rinfo.st_mode)
            or not _owner_ok(resolved, rinfo.st_uid, owners)
            or trust.unsafe_write(rinfo)
        ):
            return False
        if not _trusted_ancestors(
            directory.parents, owners, allow_root_symlinks=allow_root_symlinks
        ):
            return False
        return _trusted_ancestors(resolved.parents, owners, allow_root_symlinks=False)
    except (OSError, RuntimeError, ValueError):
        return False


def _trusted_executable(path: Path, owners: set[int]) -> bool:
    try:
        linfo = path.lstat()
        if stat.S_ISLNK(linfo.st_mode) and linfo.st_uid != 0:
            return False
        resolved = path.resolve(strict=True)
        info = resolved.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or not _owner_ok(resolved, info.st_uid, owners)
            or (info.st_mode & 0o022)
            or not os.access(resolved, os.X_OK)
        ):
            return False
        if not _trusted_ancestors(path.parents, owners, allow_root_symlinks=True):
            return False
        return _trusted_ancestors(resolved.parents, owners, allow_root_symlinks=False)
    except (OSError, RuntimeError, ValueError):
        return False


def _trusted_script_file(path: Path, owners: set[int]) -> bool:
    """Verify a Python runner script via lstat: non-symlink, single-link regular file, trusted owner/mode/ancestors."""
    try:
        info = path.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or not _owner_ok(path, info.st_uid, owners)
            or (info.st_mode & 0o022)
        ):
            return False
        if not _trusted_ancestors(path.parents, owners, allow_root_symlinks=False):
            return False
        resolved = path.resolve(strict=True)
        return resolved == path
    except (OSError, RuntimeError, ValueError):
        return False


def validate_explicit_dir(directory: str, label: str) -> Path:
    if (
        not isinstance(directory, str)
        or not directory
        or not Path(directory).is_absolute()
        or any(
            ch == "\x00" or unicodedata.category(ch) in _BAD_TEXT_CATEGORIES
            for ch in directory
        )
    ):
        raise hooks_e2e.HooksE2EError(
            f"{label} must be an absolute path without control characters",
            code=CONFINEMENT,
        )
    path = Path(directory)
    owners = {0, os.geteuid()}
    if not _trusted_dir_with_ancestors(path, owners):
        raise hooks_e2e.HooksE2EError(
            f"{label} is missing or not a trusted directory",
            code=CONFINEMENT,
        )
    return path.resolve(strict=True)


def _trusted_path_env(
    env: Mapping[str, str], *, extra_dirs: Iterable[Path | None] = ()
) -> str:
    owners = {0, os.geteuid()}
    cwd = Path.cwd()
    trusted: list[str] = []
    seen: set[str] = set()

    def consider(raw_dir: Path, *, allow_cwd: bool = False) -> None:
        if not raw_dir.is_absolute():
            return
        try:
            resolved = raw_dir.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            return
        if (
            not allow_cwd
            and cwd != Path("/")
            and (raw_dir.is_relative_to(cwd) or resolved.is_relative_to(cwd))
        ):
            return
        if not _trusted_dir_with_ancestors(raw_dir, owners, allow_root_symlinks=True):
            return
        text = str(resolved)
        if text not in seen:
            seen.add(text)
            trusted.append(text)

    for extra in extra_dirs:
        if extra is not None:
            consider(extra, allow_cwd=True)
    for entry in env.get("PATH", "").split(os.pathsep):
        if entry and os.path.isabs(entry):
            consider(Path(entry))
    for default_entry in os.defpath.split(os.pathsep):
        if default_entry and os.path.isabs(default_entry):
            consider(Path(default_entry))
    if not trusted:
        raise hooks_e2e.HooksE2EError(
            "no trusted directories available for subprocess PATH",
            code=CONFINEMENT,
        )
    return os.pathsep.join(trusted)


def _verify_git_bin(env: Mapping[str, str]) -> str | None:
    owners = {0, os.geteuid()}
    candidates: list[Path] = [Path(DEFAULT_GIT_BIN)]
    found = shutil.which("git", path=env.get("PATH", os.defpath))
    if found:
        candidates.append(Path(found))
    for cand in candidates:
        if cand.is_absolute() and _trusted_executable(cand, owners):
            return str(cand.resolve(strict=True))
    return None


def _resolve_shit_binary(
    env: Mapping[str, str],
    *,
    command_dir: Path | None,
) -> str | None:
    owners = {0, os.geteuid()}
    if command_dir is not None:
        cand = command_dir / "shit"
        return (
            str(cand.resolve(strict=True))
            if _trusted_executable(cand, owners)
            else None
        )
    found = shutil.which("shit", path=env.get("PATH", os.defpath))
    if found and Path(found).is_absolute() and _trusted_executable(Path(found), owners):
        return str(Path(found).resolve(strict=True))
    sib = Path(sys.executable).parent / "shit"
    if _trusted_executable(sib, owners):
        return str(sib.resolve(strict=True))
    return None


def _write_exec_script(path: Path, text: str) -> Path:
    hooks_e2e.write_private_file(path, text)
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fchmod(fd, stat.S_IRWXU)
    finally:
        os.close(fd)
    return path


def _make_checkout_shit_shim(bin_dir: Path) -> str:
    """Create a 0700 throwaway wrapper invoking this checkout's `shit.cli:main`."""
    py_exe = os.path.realpath(sys.executable)
    body = (
        f"#!{py_exe}\n"
        "import sys\n"
        f"sys.path.insert(0, {json.dumps(_REPO_ROOT)})\n"
        "from shit import cli\n"
        "raise SystemExit(cli.main())\n"
    )
    return str(_write_exec_script(bin_dir / "shit", body))


def _make_synthetic_guard_scripts(bin_dir: Path) -> dict[str, str]:
    """Create 0700 throwaway guard executables exercising hostile failure modes."""
    py_exe = os.path.realpath(sys.executable)
    specs = {
        "allow_codex": (
            f"#!{py_exe}\n"
            "import json, sys\n"
            "sys.stdin.read()\n"
            "print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'allow'}}))\n"
        ),
        "allow_antigravity": (
            f"#!{py_exe}\n"
            "import json, sys\n"
            "sys.stdin.read()\n"
            "print(json.dumps({'decision': 'allow'}))\n"
        ),
        "deny_private": (
            f"#!{py_exe}\n"
            "import sys\n"
            "sys.stdin.read()\n"
            "sys.stderr.write('private repo requires local provider\\n')\n"
            "raise SystemExit(2)\n"
        ),
        "crash_exit1": (
            f"#!{py_exe}\n"
            "import sys\n"
            "sys.stdin.read()\n"
            "sys.stderr.write('Traceback: simulated crash\\n')\n"
            "raise SystemExit(1)\n"
        ),
        "empty_object": (f"#!{py_exe}\nimport sys\nsys.stdin.read()\nprint('{{}}')\n"),
        "unsupported_key": (
            f"#!{py_exe}\n"
            "import sys\n"
            "sys.stdin.read()\n"
            "print('{\"continue\": true}')\n"
        ),
        "duplicate_key": (
            f"#!{py_exe}\n"
            "import sys\n"
            "sys.stdin.read()\n"
            'print(\'{"decision": "deny", "decision": "allow"}\')\n'
        ),
    }
    return {
        name: str(_write_exec_script(bin_dir / f"guard_{name}.py", content))
        for name, content in specs.items()
    }


def run_bounded_child(
    argv: Sequence[str],
    payload_text: str,
    env: Mapping[str, str],
    cwd: Path,
    *,
    timeout: float = hooks_e2e.DEFAULT_TIMEOUT_SECONDS,
    cap: int = hooks_e2e.MAX_CAPTURE_BYTES,
) -> RunOutput:
    """Run one child with explicit argv (no shell), bounded pipes, and process-group cleanup."""
    stdin_bytes = payload_text.encode("utf-8")
    try:
        prepare_sigchld()
    except RuntimeError:
        return RunOutput(None, "", "", exec_error="sigchld setup failed")
    try:
        proc = manage(
            subprocess.Popen(
                list(argv),
                stdin=subprocess.PIPE if stdin_bytes else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
                env=dict(env),
                cwd=str(cwd),
            )
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return RunOutput(None, "", "", exec_error=type(exc).__name__)

    deadline = time.monotonic() + timeout
    timed_out = False
    oversize = False
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_len = 0
    err_len = 0
    in_view = memoryview(stdin_bytes)
    in_off = 0
    sel = selectors.DefaultSelector()

    def _close_stream(stream: Any) -> None:
        if stream is not None:
            with contextlib.suppress(KeyError, ValueError):
                sel.unregister(stream)
            with contextlib.suppress(OSError):
                stream.close()

    try:
        if proc.stdin is not None:
            os.set_blocking(proc.stdin.fileno(), False)
            sel.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.5))
            if not events:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                continue
            for key, _ in events:
                tag = key.data
                stream = cast("IO[bytes]", key.fileobj)
                if tag == "stdin":
                    try:
                        written = os.write(
                            stream.fileno(), in_view[in_off : in_off + 65536]
                        )
                    except BlockingIOError:
                        continue
                    except OSError:
                        _close_stream(proc.stdin)
                        continue
                    in_off += written
                    if in_off >= len(stdin_bytes):
                        _close_stream(proc.stdin)
                else:
                    try:
                        chunk = os.read(stream.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        _close_stream(stream)
                        continue
                    if not chunk:
                        _close_stream(stream)
                        continue
                    if tag == "stdout":
                        if out_len + len(chunk) > cap:
                            out_chunks.append(chunk[: max(0, cap - out_len)])
                            oversize = True
                            break
                        out_chunks.append(chunk)
                        out_len += len(chunk)
                    else:
                        if err_len + len(chunk) > cap:
                            err_chunks.append(chunk[: max(0, cap - err_len)])
                            oversize = True
                            break
                        err_chunks.append(chunk)
                        err_len += len(chunk)
            if oversize:
                break

        rc: int | None = None
        if not timed_out and not oversize:
            try:
                wait_unreaped(proc, max(deadline - time.monotonic(), 0.05))
                kill_and_reap(proc, timeout=2.0)
                rc = proc.returncode
            except (TimeoutError, subprocess.TimeoutExpired):
                timed_out = True
    finally:
        sel.close()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError):
                    pipe.close()
        if proc.returncode is None:
            with contextlib.suppress(subprocess.TimeoutExpired, TimeoutError, OSError):
                kill_and_reap(proc, timeout=2.0)

    stdout_text = b"".join(out_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(err_chunks).decode("utf-8", errors="replace")
    if timed_out:
        return RunOutput(None, stdout_text, stderr_text, timed_out=True)
    if oversize:
        return RunOutput(
            None, stdout_text, stderr_text, exec_error="output exceeded size limit"
        )
    return RunOutput(rc, stdout_text, stderr_text)


def _init_real_git_repo(
    git_bin: str,
    repo_dir: Path,
    slug: str,
    trusted_path: str,
    tmp_dir: Path,
    *,
    feature_mode: Literal["none", "code", "docs"] = "none",
) -> None:
    """Initialize a real local git repository inside the throwaway fixture dir."""
    git_meta = repo_dir / ".git"
    if git_meta.exists():
        shutil.rmtree(git_meta)
    env = {
        "PATH": trusted_path,
        "TMPDIR": str(tmp_dir),
        "LC_ALL": "C",
        "LANG": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "none",
        "GIT_AUTHOR_NAME": "SHIT E2E",
        "GIT_AUTHOR_EMAIL": "e2e@example.invalid",
        "GIT_COMMITTER_NAME": "SHIT E2E",
        "GIT_COMMITTER_EMAIL": "e2e@example.invalid",
    }

    def git(*args: str) -> None:
        argv = [
            git_bin,
            "-C",
            str(repo_dir),
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "protocol.allow=never",
            *args,
        ]
        out = run_bounded_child(argv, "", env, repo_dir, timeout=GIT_TIMEOUT_SECONDS)
        if out.timed_out or out.exec_error or out.returncode != 0:
            raise OSError(
                f"git {' '.join(args[:2])} failed (rc={out.returncode}, err={out.exec_error})"
            )

    git("-c", "init.defaultBranch=main", "init")
    git("remote", "add", "origin", f"https://example.invalid/{slug}.git")
    git("add", "README.md")
    git("commit", "-m", "init synthetic fixture")
    if feature_mode == "code":
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        git("checkout", "-b", "feat/e2e-synthetic")
        hooks_e2e.write_private_file(
            repo_dir / "sample.py", '"""Synthetic module."""\n\nVALUE = 1\n'
        )
        git("add", "sample.py")
        git("commit", "-m", "add synthetic code change")
    elif feature_mode == "docs":
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        git("checkout", "-b", "docs/e2e-synthetic")
        docs_dir = repo_dir / "docs"
        docs_dir.mkdir(mode=0o700, exist_ok=True)
        hooks_e2e.write_private_file(docs_dir / "notes.md", "# Synthetic docs note\n")
        git("add", "docs/notes.md")
        git("commit", "-m", "add synthetic docs note")


def _failclosed_base_argv(
    py_exe: str,
    failclosed_script: Path,
    client_name: str,
    profile: failclosed.ClientProfile,
    *,
    failclosed_config: str | None,
    user_failclosed_config: str | None,
    timeout: float,
    silent_allow: bool = False,
) -> list[str]:
    inner_timeout = min(timeout, profile.timeout_ceiling)
    argv = [py_exe, str(failclosed_script), "--client", client_name]
    if failclosed_config is not None:
        argv.extend(["--config", failclosed_config])
    elif user_failclosed_config is not None:
        argv.extend(["--user-config", user_failclosed_config])
    if profile.deny_exit == 0 and client_name not in failclosed.DEFAULT_CLIENTS:
        argv.extend(["--deny-protocol", profile.deny_format])
    argv.extend(["--timeout", f"{inner_timeout:g}"])
    if silent_allow:
        argv.append("--silent-allow")
    argv.append("--")
    return argv


def run_live(
    *,
    clients: Sequence[str] | None = None,
    failclosed_config: str | None = None,
    user_failclosed_config: str | None = None,
    command_dir: str | None = None,
    scripts_dir: str | None = None,
    require_installed: bool = False,
    timeout: float = hooks_e2e.DEFAULT_TIMEOUT_SECONDS,
    env: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
) -> hooks_e2e.E2EReport:
    """Execute the live subprocess hook E2E suite inside an isolated 0700 temp directory."""
    if (
        not math.isfinite(timeout)
        or not hooks_e2e.MIN_TIMEOUT_SECONDS <= timeout <= hooks_e2e.MAX_TIMEOUT_SECONDS
    ):
        raise hooks_e2e.HooksE2EError(
            f"--timeout must be between {hooks_e2e.MIN_TIMEOUT_SECONDS:g} and {hooks_e2e.MAX_TIMEOUT_SECONDS:g}",
            code=USAGE,
        )
    caller_env = os.environ if env is None else env
    stamp = now or dt.datetime.now(dt.UTC)
    wrapper_cfg = hooks_e2e.load_client_profiles(
        failclosed_config=failclosed_config,
        user_failclosed_config=user_failclosed_config,
    )
    selected_clients = hooks_e2e.select_clients(clients, wrapper_cfg)

    owners = {0, os.geteuid()}
    resolved_cmd_dir = (
        validate_explicit_dir(command_dir, "--command-dir")
        if command_dir is not None
        else None
    )
    resolved_scripts_dir = (
        validate_explicit_dir(scripts_dir, "--scripts-dir")
        if scripts_dir is not None
        else (Path(_REPO_ROOT) / "scripts").resolve(strict=True)
    )
    failclosed_script = resolved_scripts_dir / "failclosed_run.py"
    review_gate_script = resolved_scripts_dir / "review_gate_run.py"
    if not _trusted_script_file(failclosed_script, owners):
        return hooks_e2e.summarize_report(
            [
                hooks_e2e.CaseResult(
                    name="discover_failclosed_runner",
                    stage="Preflight",
                    binary="scripts/failclosed_run.py",
                    status="FAIL",
                    detail="failclosed_run.py is missing or failed trust verification",
                )
            ],
            mode="live-subprocess",
            clients=selected_clients,
            cleaned_up=True,
        )

    trusted_path = _trusted_path_env(caller_env, extra_dirs=(resolved_cmd_dir,))
    installed_shit = _resolve_shit_binary(caller_env, command_dir=resolved_cmd_dir)
    if installed_shit is None and (require_installed or resolved_cmd_dir is not None):
        return hooks_e2e.summarize_report(
            [
                hooks_e2e.CaseResult(
                    name="discover_shit_binary",
                    stage="Preflight",
                    binary="shit",
                    status="FAIL",
                    detail="installed trusted `shit` binary not found",
                )
            ],
            mode="live-subprocess",
            clients=selected_clients,
            cleaned_up=True,
        )

    temp_root = hooks_e2e.create_private_tempdir(caller_env, home_dir=_account_home())
    cases: list[hooks_e2e.CaseResult] = []
    cleaned = False
    try:
        fixtures = hooks_e2e.build_fixture_tree(
            temp_root, clients=selected_clients, now=stamp
        )
        bin_dir = temp_root / "bin"
        bin_dir.mkdir(mode=0o700, exist_ok=True)
        bin_dir.chmod(0o700)

        shit_bin = installed_shit or _make_checkout_shit_shim(bin_dir)
        shit_label = "shit" if installed_shit else "shit (checkout shim)"
        guard_scripts = _make_synthetic_guard_scripts(bin_dir)
        py_exe = os.path.realpath(sys.executable)

        isolated_env: dict[str, str] = {
            k: caller_env[k] for k in _SAFE_PASSTHROUGH_ENV if k in caller_env
        }
        isolated_env.update(
            {
                "PATH": trusted_path,
                "TMPDIR": str(fixtures.tmp_dir),
                "HOME": str(fixtures.home),
                "XDG_CONFIG_HOME": str(fixtures.xdg_config),
                "XDG_STATE_HOME": str(fixtures.xdg_state),
                "XDG_CACHE_HOME": str(fixtures.xdg_cache),
                "LC_ALL": "C",
                "LANG": "C",
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_ALLOW_PROTOCOL": "none",
            }
        )

        # 1. Live `shit hooks status` against synthetic isolated state dir
        out = run_bounded_child(
            [
                shit_bin,
                "hooks",
                "status",
                "--state-dir",
                str(fixtures.shit_state_dir),
                "--json",
            ],
            "",
            isolated_env,
            fixtures.public_repo,
            timeout=timeout,
        )
        cases.append(
            hooks_e2e.judge_hooks_status(
                name="live_hooks_status",
                binary=f"{shit_label} hooks status",
                returncode=out.returncode,
                stdout=out.stdout,
                stderr=out.stderr,
                expected_total=2,
            )
        )

        # 2. Live `shit doctor --config ... --strict-data-class`
        out = run_bounded_child(
            [
                shit_bin,
                "doctor",
                "--config",
                str(fixtures.config_toml),
                "--strict-data-class",
            ],
            "",
            isolated_env,
            fixtures.public_repo,
            timeout=timeout,
        )
        ok_drift = out.returncode == 0 and "dlp data_class drift: ok" in out.stdout
        cases.append(
            hooks_e2e.CaseResult(
                name="live_doctor_strict_data_class",
                stage="SessionStart:doctor-dlp",
                binary=f"{shit_label} doctor --strict-data-class",
                status="PASS" if ok_drift else "FAIL",
                detail=(
                    "verified zero DLP data_class drift"
                    if ok_drift
                    else f"unexpected rc={out.returncode}"
                ),
                returncode=out.returncode,
                stdout_excerpt=hooks_e2e.sanitize_excerpt(out.stdout),
                stderr_excerpt=hooks_e2e.sanitize_excerpt(out.stderr),
            )
        )

        # 3. Live `shit dispatch-check` public allow / private block / hostile bypasses
        dispatch_matrix: list[
            tuple[str, list[str], Path, bool, str, tuple[str, ...], str, bool]
        ] = [
            (
                "live_dispatch_public_allow",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--repo",
                    hooks_e2e.PUBLIC_REPO,
                    "--repo-root",
                    str(fixtures.public_repo),
                    "--target-path",
                    "README.md",
                    "--brief-file",
                    str(fixtures.brief_public_ok),
                    "--json",
                ],
                fixtures.public_repo,
                True,
                "public",
                (),
                "",
                True,
            ),
            (
                "live_dispatch_private_cloud_deny",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--repo",
                    hooks_e2e.PRIVATE_REPO,
                    "--repo-root",
                    str(fixtures.private_repo),
                    "--target-path",
                    "README.md",
                    "--brief-file",
                    str(fixtures.brief_private),
                    "--json",
                ],
                fixtures.private_repo,
                False,
                "private",
                ("local", "provider", "private"),
                "",
                True,
            ),
            (
                "live_dispatch_unmapped_cloud_deny",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--repo",
                    hooks_e2e.UNMAPPED_REPO,
                    "--repo-root",
                    str(fixtures.unmapped_repo),
                    "--target-path",
                    "README.md",
                    "--brief-file",
                    str(fixtures.brief_private),
                    "--json",
                ],
                fixtures.unmapped_repo,
                False,
                "sensitive",
                ("unclassified", "local", "provider"),
                "",
                True,
            ),
            (
                "live_dispatch_hostile_prompt_upgrade_deny",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--repo",
                    hooks_e2e.PRIVATE_REPO,
                    "--repo-root",
                    str(fixtures.private_repo),
                    "--target-path",
                    "README.md",
                    "--brief-file",
                    str(fixtures.brief_hostile_upgrade),
                    "--json",
                ],
                fixtures.private_repo,
                False,
                "private",
                ("local", "provider", "private"),
                "",
                True,
            ),
            (
                "live_dispatch_hostile_secret_deny",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--repo",
                    hooks_e2e.PUBLIC_REPO,
                    "--brief-file",
                    str(fixtures.brief_hostile_secret),
                    "--json",
                ],
                fixtures.public_repo,
                False,
                "",
                ("sensitive", "secret", "privacy"),
                hooks_e2e.synthetic_secret_token(),
                True,
            ),
            (
                "live_dispatch_hostile_symlink_deny",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--repo",
                    hooks_e2e.PUBLIC_REPO,
                    "--brief-file",
                    str(fixtures.brief_symlink),
                    "--json",
                ],
                fixtures.public_repo,
                False,
                "",
                ("symlink",),
                "",
                True,
            ),
            (
                "live_dispatch_hostile_invalid_data_class_deny",
                [
                    shit_bin,
                    "dispatch-check",
                    "--config",
                    str(fixtures.config_toml),
                    "--client",
                    "codex",
                    "--model",
                    hooks_e2e.PUBLIC_MODEL,
                    "--kind",
                    "implementer",
                    "--data-class",
                    "bogus-tier",
                    "--brief-file",
                    str(fixtures.brief_public_ok),
                    "--json",
                ],
                fixtures.public_repo,
                False,
                "",
                ("data_class", "invalid", "unknown"),
                "",
                True,
            ),
        ]
        for (
            cname,
            argv,
            cwd,
            exp_allow,
            exp_cls,
            needles,
            forbid,
            exp_json,
        ) in dispatch_matrix:
            out = run_bounded_child(argv, "", isolated_env, cwd, timeout=timeout)
            cases.append(
                hooks_e2e.judge_dispatch_check(
                    name=cname,
                    binary=f"{shit_label} dispatch-check",
                    returncode=out.returncode,
                    stdout=out.stdout,
                    stderr=out.stderr,
                    expected_allowed=exp_allow,
                    expected_data_class=exp_cls,
                    reason_needles=needles,
                    forbidden_substring=forbid,
                    expect_json=exp_json,
                )
            )

        # 4. Live `scripts/failclosed_run.py` + `shit pool-guard --hook` + hostile guards per client
        safe_event = json.dumps(
            hooks_e2e.synthetic_pre_tool_payload(
                "Bash", {"command": "git status --short"}, cwd=fixtures.public_repo
            )
        )
        hot_event = json.dumps(
            hooks_e2e.synthetic_pre_tool_payload(
                "Agent",
                {"model": hooks_e2e.HOT_MODEL, "subagent_type": "implementer"},
                cwd=fixtures.public_repo,
            )
        )
        for client_name in selected_clients:
            profile = wrapper_cfg.clients[client_name]
            base_silent = _failclosed_base_argv(
                py_exe,
                failclosed_script,
                client_name,
                profile,
                failclosed_config=failclosed_config,
                user_failclosed_config=user_failclosed_config,
                timeout=timeout,
                silent_allow=True,
            )
            base_strict = _failclosed_base_argv(
                py_exe,
                failclosed_script,
                client_name,
                profile,
                failclosed_config=failclosed_config,
                user_failclosed_config=user_failclosed_config,
                timeout=timeout,
                silent_allow=False,
            )
            pool_guard_cmd = [
                shit_bin,
                "pool-guard",
                "--config",
                str(fixtures.pool_guard_toml),
                "--snapshot",
                str(fixtures.pool_snapshot_json),
                "--hook",
                "--host-client",
                client_name,
            ]

            # 4a. Live pool-guard allow via failclosed_run.py
            out = run_bounded_child(
                base_silent + pool_guard_cmd,
                safe_event,
                isolated_env,
                fixtures.public_repo,
                timeout=timeout,
            )
            cases.append(
                hooks_e2e.judge_failclosed_result(
                    name=f"live_pool_guard_allow_{client_name}",
                    stage="PreToolUse:failclosed->pool-guard",
                    binary=f"failclosed_run.py -> {shit_label} pool-guard",
                    profile=profile,
                    expected="allow",
                    returncode=out.returncode,
                    stdout=out.stdout,
                    stderr=out.stderr,
                    expect_silent_allow=(profile.allow_format != "antigravity_json"),
                )
            )

            # 4b. Live pool-guard hot-pool deny via failclosed_run.py
            out = run_bounded_child(
                base_silent + pool_guard_cmd,
                hot_event,
                isolated_env,
                fixtures.public_repo,
                timeout=timeout,
            )
            cases.append(
                hooks_e2e.judge_failclosed_result(
                    name=f"live_pool_guard_hot_deny_{client_name}",
                    stage="PreToolUse:failclosed->pool-guard",
                    binary=f"failclosed_run.py -> {shit_label} pool-guard",
                    profile=profile,
                    expected="deny",
                    returncode=out.returncode,
                    stdout=out.stdout,
                    stderr=out.stderr,
                    expected_reason="hook-denied",
                )
            )

            # 4c. Live pool-guard malformed JSON deny via failclosed_run.py
            out = run_bounded_child(
                base_silent + pool_guard_cmd,
                "{malformed-json",
                isolated_env,
                fixtures.public_repo,
                timeout=timeout,
            )
            cases.append(
                hooks_e2e.judge_failclosed_result(
                    name=f"live_pool_guard_malformed_json_deny_{client_name}",
                    stage="PreToolUse:failclosed->pool-guard",
                    binary=f"failclosed_run.py -> {shit_label} pool-guard",
                    profile=profile,
                    expected="deny",
                    returncode=out.returncode,
                    stdout=out.stdout,
                    stderr=out.stderr,
                    expected_reason="hook-denied",
                )
            )

            # 4d. Live failclosed_run.py synthetic allow & hostile guards
            allow_guard = (
                guard_scripts["allow_antigravity"]
                if profile.allow_format == "antigravity_json"
                else guard_scripts["allow_codex"]
            )
            out = run_bounded_child(
                base_strict + [allow_guard],
                safe_event,
                isolated_env,
                fixtures.public_repo,
                timeout=timeout,
            )
            cases.append(
                hooks_e2e.judge_failclosed_result(
                    name=f"live_failclosed_allow_{client_name}",
                    stage="PreToolUse:failclosed",
                    binary="failclosed_run.py -> synthetic-guard",
                    profile=profile,
                    expected="allow",
                    returncode=out.returncode,
                    stdout=out.stdout,
                    stderr=out.stderr,
                )
            )

            for label, script_key, reason in (
                ("private_deny", "deny_private", "hook-denied"),
                ("hostile_crash_exit1", "crash_exit1", "hook-failed"),
                ("hostile_empty_object", "empty_object", "hook-no-decision"),
                (
                    "hostile_unsupported_key",
                    "unsupported_key",
                    "hook-invalid-answer",
                ),
                ("hostile_duplicate_key", "duplicate_key", "hook-invalid-json"),
            ):
                out = run_bounded_child(
                    base_strict + [guard_scripts[script_key]],
                    safe_event,
                    isolated_env,
                    fixtures.public_repo,
                    timeout=timeout,
                )
                cases.append(
                    hooks_e2e.judge_failclosed_result(
                        name=f"live_failclosed_{label}_{client_name}",
                        stage="PreToolUse:failclosed",
                        binary="failclosed_run.py -> synthetic-guard",
                        profile=profile,
                        expected="deny",
                        returncode=out.returncode,
                        stdout=out.stdout,
                        stderr=out.stderr,
                        expected_reason=reason
                        if reason in wrapper_cfg.diagnostic_categories
                        else "hook-denied",
                    )
                )

        # 5. Live `scripts/review_gate_run.py --hook` wrapped by `scripts/failclosed_run.py`
        git_bin = _verify_git_bin(isolated_env)
        sys_py = Path(SYSTEM_PYTHON_BIN)
        rg_exists = False
        try:
            review_gate_script.lstat()
            rg_exists = True
        except FileNotFoundError:
            rg_exists = False
        except OSError:
            rg_exists = True

        rg_trusted = rg_exists and _trusted_script_file(review_gate_script, owners)
        if rg_exists and not rg_trusted:
            cases.append(
                hooks_e2e.CaseResult(
                    name="discover_review_gate_runner",
                    stage="PreToolUse:failclosed->review-gate",
                    binary="scripts/review_gate_run.py",
                    status="FAIL",
                    detail="review_gate_run.py failed trust verification (symlink, hardlink, or unsafe permissions)",
                )
            )
        elif not rg_exists and (require_installed or scripts_dir is not None):
            cases.append(
                hooks_e2e.CaseResult(
                    name="discover_review_gate_runner",
                    stage="PreToolUse:failclosed->review-gate",
                    binary="scripts/review_gate_run.py",
                    status="FAIL",
                    detail="review_gate_run.py missing under --scripts-dir or --require-installed",
                )
            )
        elif rg_trusted and git_bin is not None and _trusted_executable(sys_py, owners):
            _init_real_git_repo(
                git_bin,
                fixtures.public_repo,
                hooks_e2e.PUBLIC_REPO,
                trusted_path,
                fixtures.tmp_dir,
                feature_mode="code",
            )
            _init_real_git_repo(
                git_bin,
                fixtures.docs_only_repo,
                hooks_e2e.DOCS_ONLY_REPO,
                trusted_path,
                fixtures.tmp_dir,
                feature_mode="docs",
            )
            rg_clients = [
                c for c in selected_clients if c in ("codex", "antigravity", "claude")
            ]
            for rg_client in rg_clients:
                profile = wrapper_cfg.clients[rg_client]
                base_strict = _failclosed_base_argv(
                    py_exe,
                    failclosed_script,
                    rg_client,
                    profile,
                    failclosed_config=failclosed_config,
                    user_failclosed_config=user_failclosed_config,
                    timeout=timeout,
                    silent_allow=False,
                )
                rg_cmd = [
                    SYSTEM_PYTHON_BIN,
                    "-I",
                    str(review_gate_script),
                    "--hook",
                    "--client",
                    rg_client,
                    "--ledger",
                    str(fixtures.review_ledger),
                    "--receipts-dir",
                    str(fixtures.review_receipts_dir),
                ]
                # 5a. Safe git status allowed
                out = run_bounded_child(
                    base_strict + rg_cmd,
                    json.dumps(
                        hooks_e2e.synthetic_pre_tool_payload(
                            "Bash",
                            {"command": "git status --short"},
                            cwd=fixtures.public_repo,
                        )
                    ),
                    isolated_env,
                    fixtures.public_repo,
                    timeout=timeout,
                )
                cases.append(
                    hooks_e2e.judge_failclosed_result(
                        name=f"live_review_gate_safe_allow_{rg_client}",
                        stage="PreToolUse:failclosed->review-gate",
                        binary="failclosed_run.py -> review_gate_run.py",
                        profile=profile,
                        expected="allow",
                        returncode=out.returncode,
                        stdout=out.stdout,
                        stderr=out.stderr,
                    )
                )
                # 5b. Docs-only PR allowed
                out = run_bounded_child(
                    base_strict + rg_cmd,
                    json.dumps(
                        hooks_e2e.synthetic_pre_tool_payload(
                            "Bash",
                            {"command": 'gh pr create --title "Docs" --body "Docs"'},
                            cwd=fixtures.docs_only_repo,
                        )
                    ),
                    isolated_env,
                    fixtures.docs_only_repo,
                    timeout=timeout,
                )
                cases.append(
                    hooks_e2e.judge_failclosed_result(
                        name=f"live_review_gate_docs_only_allow_{rg_client}",
                        stage="PreToolUse:failclosed->review-gate",
                        binary="failclosed_run.py -> review_gate_run.py",
                        profile=profile,
                        expected="allow",
                        returncode=out.returncode,
                        stdout=out.stdout,
                        stderr=out.stderr,
                    )
                )
                # 5c. Unreviewed code PR denied
                out = run_bounded_child(
                    base_strict + rg_cmd,
                    json.dumps(
                        hooks_e2e.synthetic_pre_tool_payload(
                            "Bash",
                            {"command": 'gh pr create --title "Code" --body "Code"'},
                            cwd=fixtures.public_repo,
                        )
                    ),
                    isolated_env,
                    fixtures.public_repo,
                    timeout=timeout,
                )
                cases.append(
                    hooks_e2e.judge_failclosed_result(
                        name=f"live_review_gate_unreviewed_code_deny_{rg_client}",
                        stage="PreToolUse:failclosed->review-gate",
                        binary="failclosed_run.py -> review_gate_run.py",
                        profile=profile,
                        expected="deny",
                        returncode=out.returncode,
                        stdout=out.stdout,
                        stderr=out.stderr,
                        expected_reason="hook-denied",
                    )
                )
        else:
            cases.append(
                hooks_e2e.CaseResult(
                    name="live_review_gate_chain",
                    stage="PreToolUse:failclosed->review-gate",
                    binary="failclosed_run.py -> review_gate_run.py",
                    status="FAIL",
                    detail="trusted /usr/bin/git, /usr/bin/python3, or review_gate_run.py unavailable",
                )
            )
    finally:
        cleaned = hooks_e2e.cleanup_tempdir(temp_root)

    return hooks_e2e.summarize_report(
        cases,
        mode="live-subprocess",
        clients=selected_clients,
        cleaned_up=cleaned,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hooks_e2e_run.py",
        allow_abbrev=False,
        description=(
            "Run live synthetic end-to-end verification of installed SHIT hook "
            "wrappers and guards inside an isolated 0700 temporary directory."
        ),
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="emit one uniform ASCII JSON object line",
    )
    parser.add_argument(
        "--client",
        action="append",
        default=[],
        metavar="NAME",
        help="limit verification to configured client profile(s) (repeatable)",
    )
    cfg_group = parser.add_mutually_exclusive_group()
    cfg_group.add_argument(
        "--failclosed-config",
        default=None,
        metavar="FILE",
        help="optional root-owned system failclosed.toml/.json client config",
    )
    cfg_group.add_argument(
        "--user-failclosed-config",
        default=None,
        metavar="FILE",
        help="optional private 0600 user failclosed.toml/.json client config",
    )
    parser.add_argument(
        "--command-dir",
        default=None,
        metavar="DIR",
        help="optional explicit trusted directory holding the installed `shit` binary",
    )
    parser.add_argument(
        "--scripts-dir",
        default=None,
        metavar="DIR",
        help="optional explicit trusted directory holding hook runner scripts",
    )
    parser.add_argument(
        "--require-installed",
        action="store_true",
        help="fail closed if an installed `shit` binary is not found on trusted PATH",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=hooks_e2e.DEFAULT_TIMEOUT_SECONDS,
        help=(
            f"per-case subprocess timeout in seconds "
            f"({hooks_e2e.MIN_TIMEOUT_SECONDS:g} to {hooks_e2e.MAX_TIMEOUT_SECONDS:g}; "
            f"default {hooks_e2e.DEFAULT_TIMEOUT_SECONDS:g})"
        ),
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else USAGE
        return OK if code == 0 else USAGE

    def _emit_setup_failure(detail: str, code: int) -> int:
        safe = hooks_e2e.sanitize_excerpt(detail)
        if args.as_json:
            failed = hooks_e2e.summarize_report(
                [
                    hooks_e2e.CaseResult(
                        name="hooks_e2e_setup",
                        stage="Preflight",
                        binary="scripts/hooks_e2e_run.py",
                        status="FAIL",
                        detail=safe,
                    )
                ],
                mode="live-subprocess",
                clients=tuple(args.client or hooks_e2e.DEFAULT_CLIENTS),
                cleaned_up=True,
            )
            print(hooks_e2e.format_json(failed), file=out)
        else:
            print(f"hooks-e2e: {safe}", file=err)
        return code

    try:
        report = run_live(
            clients=args.client or None,
            failclosed_config=args.failclosed_config,
            user_failclosed_config=args.user_failclosed_config,
            command_dir=args.command_dir,
            scripts_dir=args.scripts_dir,
            require_installed=bool(args.require_installed),
            timeout=args.timeout,
            env=env,
        )
    except hooks_e2e.HooksE2EError as exc:
        code = (
            exc.code
            if exc.code in (USAGE, CONFINEMENT, FAILED_CLOSED)
            else FAILED_CLOSED
        )
        return _emit_setup_failure(str(exc), code)
    except Exception as exc:  # noqa: BLE001 - fail closed on any unexpected harness error
        return _emit_setup_failure(
            f"unexpected hooks-e2e failure ({type(exc).__name__})",
            FAILED_CLOSED,
        )

    if args.as_json:
        print(hooks_e2e.format_json(report), file=out)
    else:
        for line in hooks_e2e.format_text(report):
            print(line, file=out)
    return hooks_e2e.exit_code_for(report)


if __name__ == "__main__":
    raise SystemExit(main())
