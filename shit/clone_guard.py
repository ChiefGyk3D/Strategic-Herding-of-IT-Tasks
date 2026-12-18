# SPDX-License-Identifier: Apache-2.0
"""Portable, configurable pre-clone repository guard and scanner config (SHIT #373).

Zero hardcoded personal accounts, hosts, or machine paths. Organizations configure trusted
owners/hosts, container runtime (default rootless podman), pinned scanner binary, Git binary,
and opt-in Snyk host manifest scanning.

Scope boundary: this guard enforces literal inbound repository acquisition policy (clone, fetch,
pull, remote add/set-url/update, submodule, ls-remote, archive --remote, gh repo clone/fork) without
executing untrusted input. Opaque scripts or interpreter code whose runtime behavior cannot be proven
statically (e.g. arbitrary script files invoked via sh) are bounded by tier-2 rootless Podman network
and egress confinement rather than blocking all developer shell scripts. Outbound push authorization
and branch protection are enforced by separate push/repository controls.
"""

from __future__ import annotations

import os
import re
import selectors
import shlex
import shutil
import stat
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_RUNTIME = "podman"
DEFAULT_GIT_BIN = "/usr/bin/git"
TRUSTED_SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"

_SAFE_OWNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SAFE_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SAFE_HOST = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_SAFE_SCAN_URL = re.compile(
    r"^(?:(?:https|http|ssh)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+|"
    r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|"
    r"(?:[A-Za-z0-9_.-]+@)?[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+)$"
)
_SCP_RE = re.compile(r"^(?:git@)?([A-Za-z0-9.-]+):([^/].*)$")
_OVERRIDE_ENV = re.compile(
    r"^(?:GIT_(?:CONFIG\w*|SSH\w*|ASKPASS|PROXY\w*|ALLOW_PROTOCOL|PROTOCOL_FROM_USER|"
    r"TEMPLATE_DIR|DIR|WORK_TREE|COMMON_DIR|EXEC_PATH|PAGER|EDITOR|SEQUENCE_EDITOR|"
    r"EXTERNAL_DIFF|DIFF_OPTS|CREDENTIAL_HELPER)|"
    r"LD_(?:PRELOAD|AUDIT|LIBRARY_PATH|DYNAMIC_WEAK|ORIGIN_PATH)|DYLD_\w+|"
    r"BASH_ENV|BASH_FUNC_\S+|ENV|IFS|PROMPT_COMMAND|GCONV_PATH|HOSTALIASES|"
    r"PAGER|EDITOR|VISUAL|SSH_ASKPASS|GH_HOST)$"
)
_INLINE_CONFIG_HOME = re.compile(r"^(?:HOME|XDG_CONFIG_HOME|PATH)$")
_ACQUISITION_TEXT = re.compile(
    r"(?:^|[\s'\"])(?:clone|submodule|fetch|pull|remote|ls-remote|archive)(?:$|[\s'\"])|"
    r"://|git@|\.git\b|--recurse|--bundle-uri|insteadof",
    re.IGNORECASE,
)
_SAFE_GIT_CFG_KEY = re.compile(
    r"^(?:user\.(?:name|email|signingkey)|(?:commit|tag)\.gpgsign|init\.defaultbranch|"
    r"core\.(?:autocrlf|quotepath|filemode|eol|safecrlf|ignorecase)|"
    r"(?:color|advice|status|log|format)\.[a-z0-9._-]+)$",
    re.IGNORECASE,
)
_INDIRECT_LAUNCHERS = frozenset(
    {
        "eval",
        "watch",
        "xargs",
        "source",
        ".",
        "awk",
        "ssh",
        "sudo",
        "su",
        "env",
        "command",
        "builtin",
        "exec",
        "timeout",
        "nice",
        "nohup",
        "stdbuf",
        "setsid",
        "time",
        "strace",
        "ltrace",
        "ionice",
        "chrt",
        "taskset",
    }
)
_INTERPRETER_RE = re.compile(
    r"^(?:python|pypy|ruby|perl|node|nodejs|lua|php|pwsh|sh|bash|zsh|dash|ksh|ash|fish|csh|tcsh)(?:\d+(?:\.\d+)*)?$"
)
_SAFE_CHAIN_PREFIX = frozenset(
    {"git", "gh", "cd", "pushd", "popd", "pwd", "true", "bouncer"}
)
_SAFE_GH_SUBCOMMANDS = frozenset(
    {
        "api",
        "attestation",
        "auth",
        "browse",
        "cache",
        "gist",
        "gpg-key",
        "issue",
        "label",
        "pr",
        "project",
        "release",
        "repo",
        "ruleset",
        "run",
        "search",
        "secret",
        "ssh-key",
        "status",
        "variable",
        "workflow",
    }
)
_SAFE_LOCAL_GIT_VERBS = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "branch",
        "tag",
        "rev-parse",
        "merge-base",
        "add",
        "commit",
        "checkout",
        "switch",
        "restore",
        "reset",
        "rebase",
        "cherry-pick",
        "stash",
        "init",
        "worktree",
        "describe",
        "shortlog",
        "blame",
        "grep",
        "ls-files",
        "check-ignore",
        "symbolic-ref",
        "show-ref",
        "for-each-ref",
        "rev-list",
        "cat-file",
        "hash-object",
        "update-index",
        "clean",
        "mv",
        "rm",
        "push",
    }
)
_DISALLOWED_CLONE_PREFIXES = (
    "--rec",
    "--also",
    "-c",
    "--conf",
    "--bundle-uri",
    "--reference",
    "--upload-pack",
    "-u",
    "--template",
)
_DISALLOWED_GIT_GLOBAL = frozenset(
    {"--exec-path", "--git-dir", "--work-tree", "--namespace", "--super-prefix"}
)
_CLONE_VALUE_OPTS = frozenset(
    {
        "--depth",
        "--branch",
        "-b",
        "--origin",
        "-o",
        "--filter",
        "--jobs",
        "-j",
        "--shallow-since",
        "--shallow-exclude",
        "--separate-git-dir",
        "--ref-format",
        "--revision",
        "--server-option",
    }
)
_CLONE_FLAG_OPTS = frozenset(
    {
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "--progress",
        "--bare",
        "--mirror",
        "--single-branch",
        "--no-single-branch",
        "--no-tags",
        "--no-checkout",
        "-n",
        "--sparse",
        "--dissociate",
        "--local",
        "-l",
        "--no-local",
        "--no-hardlinks",
        "--shared",
        "-s",
        "--no-recurse-submodules",
        "--shallow-submodules",
    }
)
_REMOTE_VALUE_OPTS = frozenset(
    {"-t", "--track", "-m", "--master", "--branch", "-b", "--name"}
)
_REMOTE_FLAG_OPTS = frozenset(
    {"-f", "--fetch", "--tags", "--no-tags", "--push", "--add", "--quiet", "-q"}
)
_FETCH_VALUE_OPTS = frozenset(
    {
        "--depth",
        "--deepen",
        "--shallow-since",
        "--shallow-exclude",
        "--filter",
        "--jobs",
        "-j",
        "--server-option",
        "-o",
        "--negotiation-tip",
        "--refmap",
        "--strategy",
        "-s",
        "--strategy-option",
        "-X",
        "--submodule-prefix",
        "--sort",
    }
)
_FETCH_FLAG_OPTS = frozenset(
    {
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "--progress",
        "-f",
        "--force",
        "-p",
        "--prune",
        "--prune-tags",
        "-t",
        "--tags",
        "-n",
        "--no-tags",
        "--atomic",
        "--dry-run",
        "--unshallow",
        "--update-shallow",
        "--no-recurse-submodules",
        "--no-write-fetch-head",
        "--no-progress",
        "--ff",
        "--ff-only",
        "--no-ff",
        "-r",
        "--rebase",
        "--no-rebase",
        "--autostash",
        "--no-edit",
        "--heads",
        "-h",
        "--branches",
        "--refs",
        "--get-url",
        "--exit-code",
        "--symref",
        "--show-forced-updates",
        "--no-show-forced-updates",
    }
)
_STMT_OPS = frozenset(
    {";", ";;", ";&", ";;&", "&&", "||", "|", "|&", "&", "\n", "{", "}"}
)
_SHELL_PREFIX_KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "do", "while", "until", "!", "time", "coproc"}
)
_SHELL_BLOCK_KEYWORDS = frozenset({"for", "select", "case", "function"})
_REDIR_CHARS = frozenset({">", "<"})


class CloneGuardError(ValueError):
    """Raised when clone guard config or command cannot be verified safe."""


@dataclass(frozen=True)
class CloneGuardConfig:
    trusted_hosts: tuple[str, ...] = ()
    trusted_owners: tuple[str, ...] = ()
    runtime: str = DEFAULT_RUNTIME
    scanner_path: str | None = None
    git_path: str = DEFAULT_GIT_BIN
    gh_default_host: str | None = None
    snyk: bool = False
    allow_local_paths: bool = False
    allow_user_owned_binaries: bool = False
    allowed_credential_helpers: tuple[str, ...] = (
        "!/usr/bin/gh auth git-credential",
        "!/usr/local/bin/gh auth git-credential",
    )


@dataclass(frozen=True)
class CloneDecision:
    allow: bool
    reason: str
    targets: tuple[str, ...] = ()


def validate_config(cfg: CloneGuardConfig) -> CloneGuardConfig:
    if not isinstance(cfg, CloneGuardConfig):
        raise CloneGuardError("expected CloneGuardConfig")
    if cfg.runtime not in ("podman", "docker"):
        raise CloneGuardError("runtime must be 'podman' or 'docker'")
    for host in cfg.trusted_hosts:
        if not isinstance(host, str) or not _SAFE_HOST.fullmatch(host.lower()):
            raise CloneGuardError(f"invalid trusted host: {host!r}")
    if cfg.gh_default_host is not None and (
        not isinstance(cfg.gh_default_host, str)
        or not _SAFE_HOST.fullmatch(cfg.gh_default_host.lower())
    ):
        raise CloneGuardError("invalid gh_default_host")
    for owner in cfg.trusted_owners:
        if not isinstance(owner, str) or not _SAFE_OWNER.fullmatch(owner):
            raise CloneGuardError(f"invalid trusted owner: {owner!r}")
    if not isinstance(cfg.git_path, str) or not os.path.isabs(cfg.git_path):
        raise CloneGuardError("git_path must be an absolute path")
    for helper in cfg.allowed_credential_helpers:
        if (
            not isinstance(helper, str)
            or not helper.startswith("!/")
            or any(c in helper for c in "\x00\r\n")
        ):
            raise CloneGuardError(
                "allowed_credential_helpers entries must be absolute '!<path> ...' commands"
            )
    return cfg


def _owner_ok(path: Path, uid: int, owners: set[int]) -> bool:
    if uid in owners:
        return True
    # Read-only system mounts inside an unprivileged user namespace expose uid 65534 (overflowuid),
    # and bwrap root "/" can be owned by the outer user with mode 0555 (no write bits).
    if uid == 65534 and bool(os.statvfs(path).f_flag & os.ST_RDONLY):
        return True
    return path == Path("/") and (path.lstat().st_mode & 0o222) == 0


def verify_executable(path: str, *, allow_user_owned: bool = False) -> str:
    """Verify an absolute regular executable owned by root (or euid only if explicitly opted in) with safe ancestors."""
    if not isinstance(path, str) or not os.path.isabs(path) or "\x00" in path:
        raise CloneGuardError("executable must be an absolute path")
    binary = Path(path)
    if ".." in binary.parts or binary.anchor != "/" or binary.parts[1:2] == ("tmp",):
        raise CloneGuardError("executable path not allowed")
    owners = {0, os.geteuid()} if allow_user_owned else {0}
    try:
        for component in (*reversed(binary.parents), binary):
            info = component.lstat()
            expected = stat.S_ISREG if component == binary else stat.S_ISDIR
            if (
                not expected(info.st_mode)
                or not _owner_ok(component, info.st_uid, owners)
                or (info.st_mode & 0o022)
            ):
                raise CloneGuardError("untrusted executable ownership or permissions")
        if binary.resolve(strict=True) != binary or not os.access(binary, os.X_OK):
            raise CloneGuardError("executable is symlinked or not executable")
    except OSError as exc:
        raise CloneGuardError("executable unavailable") from exc
    return str(binary)


def _is_trusted_path_dir(entry: str, *, allow_user_owned: bool) -> bool:
    if (
        not entry
        or not entry.startswith("/")
        or entry == "/tmp"
        or entry.startswith("/tmp/")
    ):
        return False
    p = Path(entry)
    if ".." in p.parts:
        return False
    owners = {0, os.geteuid()} if allow_user_owned else {0}
    try:
        for component in (*reversed(p.parents), p):
            info = component.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or not _owner_ok(component, info.st_uid, owners)
                or (info.st_mode & 0o022)
            ):
                return False
        return p.resolve(strict=True) == p
    except OSError:
        return False


def build_scanner_argv(
    cfg: CloneGuardConfig, url: str, *, ref: str | None = None
) -> list[str]:
    """Construct verified scanner invocation (defaults to rootless podman; --snyk only if opted in)."""
    validate_config(cfg)
    if not cfg.scanner_path:
        raise CloneGuardError("scanner_path must be an explicit absolute path")
    if (
        not isinstance(url, str)
        or not url
        or url.startswith("-")
        or any(c in url for c in "\x00\r\n\t ")
        or not _SAFE_SCAN_URL.fullmatch(url)
    ):
        raise CloneGuardError("invalid scanner url")
    binary = verify_executable(
        cfg.scanner_path, allow_user_owned=cfg.allow_user_owned_binaries
    )
    argv = [binary, "scan", "--runtime", cfg.runtime, "--json"]
    if cfg.snyk:
        argv.append("--snyk")
    if ref is not None:
        if not ref or ref.startswith("-") or any(c in ref for c in "\x00\r\n"):
            raise CloneGuardError("invalid ref")
        argv.extend(("--ref", ref))
    argv.append(url)
    return argv


def build_scanner_env(
    cfg: CloneGuardConfig, caller_env: Mapping[str, str]
) -> dict[str, str]:
    """Minimal pinned host environment for scanner; forwards SNYK_TOKEN only when snyk=True."""
    validate_config(cfg)
    env = {"PATH": TRUSTED_SYSTEM_PATH, "LC_ALL": "C"}
    for key in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        val = caller_env.get(key)
        if isinstance(val, str) and val:
            env[key] = val
    if cfg.snyk:
        tok = caller_env.get("SNYK_TOKEN")
        if isinstance(tok, str) and tok:
            env["SNYK_TOKEN"] = tok
    return env


def is_trusted_url(url: str, cfg: CloneGuardConfig) -> bool:
    """True only when url cleanly parses to a configured trusted host + trusted owner without userinfo/queries."""
    validate_config(cfg)
    if not isinstance(url, str) or not url or any(c in url for c in "\x00\r\n\t $`"):
        return False
    low = url.lower()
    if low.startswith(("ext::", "file://", "git://")):
        return False
    host = ""
    path_str = ""
    if "://" in url:
        try:
            sp = urlsplit(url)
            port = sp.port
        except ValueError:
            return False
        if (
            sp.scheme not in ("https", "ssh")
            or sp.query
            or sp.fragment
            or port not in (None, 443, 22)
        ):
            return False
        if sp.scheme == "https" and (
            sp.username is not None or sp.password is not None
        ):
            return False
        if sp.scheme == "ssh" and (
            sp.password is not None or (sp.username not in (None, "git"))
        ):
            return False
        host = (sp.hostname or "").lower()
        path_str = sp.path.lstrip("/")
    else:
        m = _SCP_RE.fullmatch(url)
        if not m:
            return False
        host = m.group(1).lower()
        path_str = m.group(2)
    if host not in {h.lower() for h in cfg.trusted_hosts}:
        return False
    parts = [p for p in path_str.split("/") if p]
    if len(parts) != 2 or any(p in (".", "..") for p in parts):
        return False
    if not _SAFE_OWNER.fullmatch(parts[0]) or not _SAFE_REPO.fullmatch(parts[1]):
        return False
    owner = parts[0].lower()
    return owner in {o.lower() for o in cfg.trusted_owners}


def _read_fd_bounded(fd: int, deadline: float, limit: int = 65536) -> bytes:
    """Non-blocking deadline- and size-bounded pipe reader."""
    data = bytearray()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        with selectors.PollSelector() as poll:
            poll.register(fd, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not poll.select(left):
                    raise TimeoutError("git config read timed out")
                try:
                    chunk = os.read(fd, min(16384, limit + 1 - len(data)))
                except BlockingIOError:
                    continue
                if not chunk:
                    return bytes(data)
                data.extend(chunk)
                if len(data) > limit:
                    raise CloneGuardError("git config output exceeded limit")
    finally:
        os.set_blocking(fd, blocking)


_SAFE_CREDENTIAL_HELPERS = frozenset(
    {
        "!/usr/bin/gh auth git-credential",
        "!/usr/local/bin/gh auth git-credential",
    }
)


def _has_git_insteadof(
    cfg: CloneGuardConfig,
    cwd: Path | None,
    caller_env: Mapping[str, str] | None = None,
) -> bool:
    """Return True (or fail-closed True on error) if local Git config contains url insteadOf or helper overrides."""
    try:
        git_bin = verify_executable(
            cfg.git_path, allow_user_owned=cfg.allow_user_owned_binaries
        )
        if cwd is not None and not cwd.is_dir():
            return True
        cmd = [
            git_bin,
            "config",
            "--null",
            "--get-regexp",
            (
                r"^(url\..*\.(insteadof|pushinsteadof)|remote\..*\.(vcs|uploadpack)|"
                r"core\.(sshcommand|gitproxy|fsmonitor|hookspath|pager|askpass|editor)|"
                r"fetch\.recursesubmodules|submodule\.recurse|"
                r"http\.|init\.templatedir|pager\.|filter\.|diff\.|difftool\.|merge\.|mergetool\.|gpg\.|uploadpack\.|"
                r"credential\..*helper)$"
            ),
        ]
        src_env = os.environ if caller_env is None else caller_env
        env = {"PATH": TRUSTED_SYSTEM_PATH, "LC_ALL": "C"}
        for key in ("HOME", "XDG_CONFIG_HOME"):
            if key in src_env:
                env[key] = src_env[key]
        deadline = time.monotonic() + 5.0
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        try:
            assert proc.stdout is not None
            data = _read_fd_bounded(proc.stdout.fileno(), deadline, 65536)
            left = max(0.0, deadline - time.monotonic())
            rc = proc.wait(timeout=left)
            if rc not in (0, 1):
                return True
            if rc == 1 and not data:
                return False
            for rec in data.decode("utf-8", "replace").split("\0"):
                if not rec:
                    continue
                key, sep, val = rec.partition("\n")
                if key.startswith("credential.") and key.endswith("helper") and sep:
                    helper_val = val.strip()
                    if helper_val == "":
                        continue
                    if helper_val in cfg.allowed_credential_helpers:
                        helper_bin = helper_val.removeprefix("!").split()[0]
                        verify_executable(
                            helper_bin, allow_user_owned=cfg.allow_user_owned_binaries
                        )
                        continue
                return True
            return False
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
    except (OSError, subprocess.SubprocessError, TimeoutError, CloneGuardError):
        return True


def _strip_shell_comments(text: str) -> str:
    """Strip unquoted POSIX shell comments (# only at true unescaped word start) without evaluating escapes."""
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    at_word_start = True
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            out.append(ch)
            escaped = False
            at_word_start = False
            i += 1
            continue
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            at_word_start = False
            i += 1
            continue
        if in_double:
            out.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            at_word_start = False
            i += 1
            continue
        if ch == "\\":
            out.append(ch)
            escaped = True
            at_word_start = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            at_word_start = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            at_word_start = False
            i += 1
            continue
        if ch == "#" and at_word_start:
            while i < n and text[i] != "\n":
                i += 1
            at_word_start = True
            continue
        out.append(ch)
        at_word_start = ch in " \t\n;|&({"
        i += 1
    if in_single or in_double or escaped:
        raise CloneGuardError("unterminated quote or escape")
    return "".join(out)


def _split_shell_statements(command: str) -> tuple[list[list[str]], bool, bool]:
    """Punctuation-aware POSIX shell splitter; returns (statements, saw_redirection, saw_pipe)."""
    if not command.strip() or "\x00" in command:
        raise CloneGuardError("invalid command")
    normalized = _strip_shell_comments(command.replace("\\\n", ""))
    lex = shlex.shlex(normalized, posix=True, punctuation_chars=";&|<>()\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    stmts: list[list[str]] = [[]]
    saw_redir = False
    saw_pipe = False
    for tok in lex:
        if tok in _STMT_OPS or tok in ("(", ")"):
            if "|" in tok:
                saw_pipe = True
            if stmts[-1]:
                stmts.append([])
        elif any(ch in _REDIR_CHARS for ch in tok):
            saw_redir = True
            stmts[-1].append(tok)
        elif all(ch in ";&|" for ch in tok):
            if "|" in tok:
                saw_pipe = True
            if stmts[-1]:
                stmts.append([])
        else:
            stmts[-1].append(tok)
    return [s for s in stmts if s], saw_redir, saw_pipe


def _has_shell_expansion(text: str) -> bool:
    """True when shell variable, command, or process substitution appears outside single quotes."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch in ("$", "`"):
            return True
        if not in_double and ch in ("{", "}", "*", "?", "[", "~"):
            return True
        if not in_double and ch in ("<", ">") and i + 1 < n and text[i + 1] == "(":
            return True
        i += 1
    return False


def _extract_operands(
    args: list[str],
    value_opts: frozenset[str],
    flag_opts: frozenset[str],
) -> list[str]:
    """Parse known option flags and value-taking options; fail closed on any unknown option."""
    operands: list[str] = []
    it = iter(args)
    for arg in it:
        if arg == "--":
            operands.extend(it)
            break
        if not arg.startswith("-"):
            operands.append(arg)
        elif arg in value_opts:
            val = next(it, None)
            if val is None or "\x00" in val:
                raise CloneGuardError("missing option value")
        elif arg in flag_opts or ("=" in arg and arg.partition("=")[0] in value_opts):
            continue
        else:
            raise CloneGuardError(f"unrecognized option {arg!r}")
    return operands


_SHELL_LAUNCHERS = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "ash",
        "fish",
        "csh",
        "tcsh",
        "eval",
        "source",
        ".",
    }
)


def _is_indirect(name: str) -> bool:
    return name in _INDIRECT_LAUNCHERS or bool(_INTERPRETER_RE.fullmatch(name))


def _has_disallowed_clone_flag(args: list[str]) -> bool:
    for arg in args:
        if "\x00" in arg:
            return True
        if any(arg.startswith(prefix) for prefix in _DISALLOWED_CLONE_PREFIXES):
            return True
    return False


def check_command(
    command: str,
    cfg: CloneGuardConfig,
    *,
    cwd: Path | None = None,
    environ: Mapping[str, str] | None = None,
    check_insteadof: bool = True,
    _depth: int = 0,
) -> CloneDecision:
    """Evaluate a shell command against pre-clone security policy; fails closed on ambiguity or bypasses."""
    validate_config(cfg)
    if _depth > 4:
        return CloneDecision(False, "nested shell depth exceeded; precheck required")
    env = os.environ if environ is None else environ
    try:
        stmts, saw_redir, saw_pipe = _split_shell_statements(command)
    except (ValueError, CloneGuardError):
        return CloneDecision(False, "unparseable shell command; precheck required")

    has_path_key = "PATH" in env
    path_env = env.get("PATH", "")
    unsafe_path = (has_path_key and not path_env) or (
        bool(path_env)
        and any(
            not _is_trusted_path_dir(
                entry, allow_user_owned=cfg.allow_user_owned_binaries
            )
            for entry in path_env.split(":")
        )
    )
    chain_override = (
        saw_redir
        or unsafe_path
        or any(_OVERRIDE_ENV.match(k) and v for k, v in env.items())
    )
    has_expansion = _has_shell_expansion(command)
    if has_expansion and _ACQUISITION_TEXT.search(command):
        return CloneDecision(
            False, "shell expansion containing acquisition syntax; precheck required"
        )
    saw_git_config = False
    targets: list[tuple[str, Path | None]] = []

    for raw_words in stmts:
        words = list(raw_words)
        while words and words[0] in _SHELL_PREFIX_KEYWORDS:
            words = words[1:]
        if not words:
            continue
        if words[0] in _SHELL_BLOCK_KEYWORDS:
            chain_override = True
            if _ACQUISITION_TEXT.search(" ".join(words)):
                return CloneDecision(
                    False,
                    "compound shell construct with acquisition text; precheck required",
                )
            continue
        idx = 0
        while idx < len(words) and "=" in words[idx] and not words[idx].startswith("-"):
            key = words[idx].split("=", 1)[0]
            if _OVERRIDE_ENV.match(key) or _INLINE_CONFIG_HOME.match(key):
                chain_override = True
            idx += 1
        words = words[idx:]
        if not words:
            continue

        prog = Path(words[0]).name
        if prog in ("export", "declare", "typeset"):
            for w in words[1:]:
                key = w.split("=", 1)[0]
                if _OVERRIDE_ENV.match(key) or _INLINE_CONFIG_HOME.match(key):
                    chain_override = True
            continue

        if any(c in words[0] for c in ("$", "`", "*", "?", "[", "{", "}")):
            return CloneDecision(
                False,
                "dynamic, expanded, braced, or globbed command name cannot be verified; precheck required",
            )
        if prog in ("git", "gh"):
            if "/" in words[0]:
                try:
                    verify_executable(
                        words[0], allow_user_owned=cfg.allow_user_owned_binaries
                    )
                except CloneGuardError:
                    return CloneDecision(
                        False,
                        f"untrusted explicit executable path {words[0]!r}; precheck required",
                    )
            elif has_path_key:
                if not path_env:
                    return CloneDecision(
                        False,
                        "empty PATH cannot safely resolve executable; precheck required",
                    )
                resolved = shutil.which(prog, path=path_env)
                if resolved is None:
                    return CloneDecision(
                        False, f"unable to resolve {prog!r} in PATH; precheck required"
                    )
                try:
                    verify_executable(
                        resolved, allow_user_owned=cfg.allow_user_owned_binaries
                    )
                except CloneGuardError:
                    return CloneDecision(
                        False,
                        f"untrusted resolved {prog} binary {resolved!r}; precheck required",
                    )
        if _is_indirect(prog):
            chain_override = True
            joined = " ".join(words[1:])
            flattened = re.sub(r"""['"\\]""", "", joined)
            is_shell_or_interp = prog in _SHELL_LAUNCHERS or bool(
                _INTERPRETER_RE.fullmatch(prog)
            )
            if (
                ((saw_pipe or saw_redir) and is_shell_or_interp)
                or (
                    is_shell_or_interp
                    and (has_expansion or any(c in joined for c in ("$", "`")))
                )
                or _ACQUISITION_TEXT.search(command)
                or _ACQUISITION_TEXT.search(joined)
                or _ACQUISITION_TEXT.search(flattened)
            ):
                return CloneDecision(
                    False,
                    f"indirect launcher {prog!r} with dynamic, piped, or acquisition input; precheck required",
                )
            if prog in _SHELL_LAUNCHERS and prog not in ("eval", "source", "."):
                for opt_i, opt_w in enumerate(words[1:], 1):
                    if opt_w == "--":
                        break
                    if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", opt_w):
                        if opt_i + 1 >= len(words):
                            return CloneDecision(
                                False,
                                "malformed shell -c invocation; precheck required",
                            )
                        inner = check_command(
                            words[opt_i + 1],
                            cfg,
                            cwd=cwd,
                            environ=env,
                            check_insteadof=check_insteadof,
                            _depth=_depth + 1,
                        )
                        if not inner.allow:
                            return inner
                        break
                    if not opt_w.startswith("-"):
                        break
            continue

        if prog == "gh":
            if has_expansion:
                return CloneDecision(
                    False,
                    "shell expansion in gh command cannot be verified; precheck required",
                )
            if len(words) < 2:
                continue
            gh_sub = words[1]
            if gh_sub not in _SAFE_GH_SUBCOMMANDS:
                return CloneDecision(
                    False,
                    f"unrecognized or alias gh subcommand {gh_sub!r}; precheck required",
                )
            if gh_sub == "pr":
                if "checkout" in words[2:] or (
                    len(words) >= 3 and words[2].startswith("-")
                ):
                    return CloneDecision(
                        False, "gh pr checkout or pre-subcommand flags require precheck"
                    )
                continue
            if gh_sub == "repo" and len(words) >= 3 and words[2] == "fork":
                if any(
                    w == "--clone"
                    or w.startswith("--clone=")
                    or bool(re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", w))
                    for w in words[3:]
                ):
                    return CloneDecision(
                        False, "gh repo fork --clone/-c requires precheck"
                    )
                continue
            if gh_sub == "repo" and len(words) >= 3 and words[2] == "clone":
                if chain_override or saw_git_config or has_expansion:
                    return CloneDecision(
                        False,
                        "git/gh environment, expansion, or config override active; precheck required",
                    )
                clone_args = words[3:]
                if _has_disallowed_clone_flag(clone_args):
                    return CloneDecision(
                        False, "unsafe clone or forwarded git option on gh repo clone"
                    )
                before_sep = (
                    clone_args[: clone_args.index("--")]
                    if "--" in clone_args
                    else clone_args
                )
                after_sep = (
                    clone_args[clone_args.index("--") + 1 :]
                    if "--" in clone_args
                    else []
                )
                try:
                    repo_args = _extract_operands(before_sep, frozenset(), frozenset())
                    if after_sep:
                        _extract_operands(
                            after_sep, _CLONE_VALUE_OPTS, _CLONE_FLAG_OPTS
                        )
                except CloneGuardError:
                    return CloneDecision(
                        False, "unsupported gh repo clone option; precheck required"
                    )
                if not repo_args:
                    return CloneDecision(False, "missing gh repo clone target")
                raw_target = repo_args[0]
                if "://" in raw_target or ":" in raw_target:
                    url = raw_target
                else:
                    slug_parts = [p for p in raw_target.split("/") if p]
                    if len(slug_parts) == 3 and _SAFE_HOST.fullmatch(
                        slug_parts[0].lower()
                    ):
                        url = f"https://{slug_parts[0]}/{slug_parts[1]}/{slug_parts[2]}"
                    elif len(slug_parts) == 2:
                        # Two-segment OWNER/REPO shorthand resolves on github.com by default when GH_HOST is unset;
                        # require explicit HOST/OWNER/REPO or URL for non-github.com hosts to avoid host mismatch.
                        default_host = (cfg.gh_default_host or "github.com").lower()
                        if default_host != "github.com" or "github.com" not in {
                            h.lower() for h in cfg.trusted_hosts
                        }:
                            return CloneDecision(
                                False,
                                "non-github.com gh repo clone requires explicit HOST/OWNER/REPO or URL to prevent host mismatch",
                            )
                        url = f"https://github.com/{slug_parts[0]}/{slug_parts[1]}"
                    else:
                        return CloneDecision(False, "invalid gh repo clone target")
                targets.append((url, cwd))
            continue

        if prog != "git":
            if prog in ("cd", "pushd", "popd") or prog not in _SAFE_CHAIN_PREFIX:
                chain_override = True
            continue

        pos = 1
        eff_cwd = cwd
        while pos < len(words) and words[pos].startswith("-"):
            opt = words[pos]
            if opt in ("-c", "--config-env") or opt.startswith(("-c", "--config-env=")):
                if opt in ("-c", "--config-env"):
                    if pos + 1 >= len(words):
                        return CloneDecision(False, "malformed git -c")
                    val = words[pos + 1]
                    step = 2
                elif opt.startswith("-c"):
                    val = opt[2:]
                    step = 1
                else:
                    val = opt.partition("=")[2]
                    step = 1
                k, _, v = val.partition("=")
                if not _SAFE_GIT_CFG_KEY.fullmatch(k.strip()) or v.lstrip().startswith(
                    "!"
                ):
                    return CloneDecision(
                        False, "unapproved git -c config key; precheck required"
                    )
                pos += step
                continue
            if opt in _DISALLOWED_GIT_GLOBAL or any(
                opt.startswith(f"{g}=") for g in _DISALLOWED_GIT_GLOBAL
            ):
                return CloneDecision(False, f"unsafe global git option {opt}")
            if opt == "-C" or opt.startswith("-C"):
                if opt == "-C":
                    if pos + 1 >= len(words):
                        return CloneDecision(False, "malformed git -C")
                    chdir_arg = words[pos + 1]
                    step = 2
                else:
                    chdir_arg = opt[2:]
                    step = 1
                if chdir_arg.startswith("~"):
                    return CloneDecision(
                        False, "tilde expansion in git -C path; precheck required"
                    )
                if os.path.isabs(chdir_arg):
                    eff_cwd = Path(chdir_arg)
                elif eff_cwd is not None:
                    eff_cwd = eff_cwd / chdir_arg
                else:
                    eff_cwd = Path.cwd() / chdir_arg
                pos += step
                continue
            pos += 1

        if pos >= len(words):
            continue
        verb = words[pos]
        rest = words[pos + 1 :]

        if verb == "config":
            saw_git_config = True
            continue

        if verb == "submodule":
            sub_action = next((w for w in rest if not w.startswith("-")), "")
            if not sub_action or sub_action in (
                "update",
                "sync",
                "add",
                "set-url",
                "foreach",
            ):
                return CloneDecision(
                    False, "git submodule acquisition or foreach requires precheck"
                )
            continue

        if verb == "clone":
            if chain_override or saw_git_config or has_expansion:
                return CloneDecision(
                    False,
                    "git config, expansion, redirection, or env override active before clone",
                )
            if _has_disallowed_clone_flag(rest):
                return CloneDecision(
                    False,
                    "unsafe clone option (recursive, config, bundle-uri, or reference)",
                )
            try:
                urls = _extract_operands(rest, _CLONE_VALUE_OPTS, _CLONE_FLAG_OPTS)
            except CloneGuardError:
                return CloneDecision(
                    False,
                    "unrecognized or malformed git clone option; precheck required",
                )
            if not urls:
                return CloneDecision(False, "missing clone target")
            targets.append((urls[0], eff_cwd))
            continue

        if verb == "remote":
            rem_idx = next(
                (idx_r for idx_r, w in enumerate(rest) if not w.startswith("-")), None
            )
            rem_action = rest[rem_idx] if rem_idx is not None else ""
            rem_rest = rest[rem_idx + 1 :] if rem_idx is not None else []
            if rem_action in ("add", "set-url"):
                if chain_override or saw_git_config or has_expansion:
                    return CloneDecision(
                        False, "git config, expansion, or env override active"
                    )
                try:
                    positional = _extract_operands(
                        rem_rest, _REMOTE_VALUE_OPTS, _REMOTE_FLAG_OPTS
                    )
                except CloneGuardError:
                    return CloneDecision(
                        False, "unrecognized git remote option; precheck required"
                    )
                if len(positional) < 2:
                    return CloneDecision(False, "missing remote URL")
                targets.append((positional[1], eff_cwd))
            elif rem_action == "update":
                return CloneDecision(
                    False, "implicit git remote update requires verified remotes"
                )
            elif rem_action in (
                "remove",
                "rm",
                "rename",
                "set-branches",
                "set-head",
                "prune",
            ):
                chain_override = True
            continue

        if verb in ("fetch", "pull", "ls-remote"):
            if chain_override or saw_git_config or has_expansion:
                return CloneDecision(
                    False, "git config, expansion, or env override active"
                )
            if "--all" in rest or any(
                w.startswith(("--rec", "--recurse-submodules", "--upload-pack", "-u"))
                for w in rest
            ):
                return CloneDecision(
                    False,
                    "recursive, --all, or upload-pack fetch/pull requires precheck",
                )
            try:
                operands = _extract_operands(rest, _FETCH_VALUE_OPTS, _FETCH_FLAG_OPTS)
            except CloneGuardError:
                return CloneDecision(
                    False, f"unrecognized git {verb} option; precheck required"
                )
            if not operands:
                return CloneDecision(
                    False,
                    f"implicit remote {verb} requires explicit verified remote URL",
                )
            repo_operand = operands[0]
            if (
                "://" in repo_operand
                or _SCP_RE.fullmatch(repo_operand)
                or repo_operand.startswith("ext::")
            ):
                targets.append((repo_operand, eff_cwd))
            else:
                return CloneDecision(
                    False,
                    f"implicit remote {verb} requires explicit verified remote URL",
                )
            continue

        if verb == "archive":
            has_remote = any(
                tok == "--remote" or tok.startswith("--remote=") for tok in rest
            )
            if has_remote and (chain_override or saw_git_config or has_expansion):
                return CloneDecision(
                    False,
                    "git config, expansion, or env override active before git archive --remote",
                )
            for idx_r, tok in enumerate(rest):
                if tok == "--remote":
                    if idx_r + 1 >= len(rest):
                        return CloneDecision(False, "malformed git archive --remote")
                    targets.append((rest[idx_r + 1], eff_cwd))
                elif tok.startswith("--remote="):
                    targets.append((tok.split("=", 1)[1], eff_cwd))
            continue

        if verb not in _SAFE_LOCAL_GIT_VERBS:
            return CloneDecision(
                False, f"unrecognized git verb or alias {verb!r} requires verification"
            )

    if not targets:
        return CloneDecision(True, "no repository acquisition detected")

    target_urls = tuple(url for url, _ in targets)
    if check_insteadof:
        checked_dirs: set[Path | None] = set()
        for _, target_cwd in targets:
            if target_cwd not in checked_dirs:
                checked_dirs.add(target_cwd)
                if _has_git_insteadof(cfg, target_cwd, env):
                    return CloneDecision(
                        False,
                        "git url.*.insteadOf or helper config active; precheck required",
                        target_urls,
                    )

    for url in target_urls:
        if not is_trusted_url(url, cfg):
            return CloneDecision(
                False,
                "untrusted repository URL; run configured pre-clone scanner (e.g. bouncer scan --runtime podman) first",
                target_urls,
            )
    return CloneDecision(
        True, "all acquisition targets match trusted hosts and owners", target_urls
    )
