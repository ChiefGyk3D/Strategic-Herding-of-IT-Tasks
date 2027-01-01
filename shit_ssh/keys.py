# SPDX-License-Identifier: Apache-2.0
"""Key onboarding, trusted binary resolution, and strict local key validation for shit-ssh."""

from __future__ import annotations

import errno
import os
import signal
import stat
import subprocess
import sys
from pathlib import Path
from typing import TextIO

from .config import (
    DEFAULT_KEYS_DIR,
    GROUP_OR_OTHER_WRITE,
    OWNER_FILE_MODE,
    SshConfigError,
    ensure_private_dir,
    is_inside_git_repo,
    open_owner_file_readonly,
    open_trusted_dir_fd,
    validate_alias,
    validate_safe_path_string,
)

FIDO2_PRESENCE_PROMPT = (
    "Security key presence required: insert your FIDO2 key, enter your PIN if prompted, "
    "and touch the key to confirm presence."
)

TRUSTED_BIN_DIRS: tuple[str, ...] = ("/usr/bin", "/bin", "/usr/local/bin")
SAFE_SUBPROCESS_PATH = "/usr/bin:/bin"

SENSITIVE_ENV_VARS: tuple[str, ...] = (
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
)

KEYGEN_TIMEOUT_SECONDS = 120
_EXEC_BITS = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH


class KeyErrorPolicy(SshConfigError):
    """Raised when key generation, binary resolution, or key validation violates shit-ssh policy."""


def clean_subprocess_env() -> dict[str, str]:
    """Return a minimal environment with fixed safe PATH and SSH_AUTH_SOCK/loader vars stripped."""
    env: dict[str, str] = {
        "PATH": SAFE_SUBPROCESS_PATH,
        "LC_ALL": "C",
    }
    for key in ("HOME", "USER", "LOGNAME", "TERM", "LANG", "DISPLAY"):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    for blocked in SENSITIVE_ENV_VARS:
        env.pop(blocked, None)
    return env


def _verify_executable_path(candidate: Path) -> str:
    """Verify candidate is a regular executable owned by root or euid and not group/other writable."""
    clean = validate_safe_path_string(str(candidate), "binary path")
    parent_fd = open_trusted_dir_fd(
        clean.parent, create=False, require_owner_only=False, allow_root_leaf=True
    )
    try:
        try:
            fd = os.open(
                clean.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=parent_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise KeyErrorPolicy(
                    f"executable must not be a symlink: {clean}"
                ) from None
            raise KeyErrorPolicy(f"cannot open executable {clean}: {exc}") from None
    finally:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise KeyErrorPolicy(f"executable must be a regular file: {clean}")
        if info.st_uid not in (0, os.geteuid()):
            raise KeyErrorPolicy(f"untrusted owner on executable: {clean}")
        if info.st_mode & GROUP_OR_OTHER_WRITE:
            raise KeyErrorPolicy(f"executable is group/other writable: {clean}")
        if not (info.st_mode & _EXEC_BITS):
            raise KeyErrorPolicy(f"file is not executable: {clean}")
        return str(clean)
    finally:
        os.close(fd)


def resolve_trusted_binary(binary: str, *, default_name: str) -> str:
    """Resolve bare system binary names only from fixed trusted directories; verify explicit absolute paths."""
    if not isinstance(binary, str) or not binary:
        raise KeyErrorPolicy(f"invalid executable name for {default_name}")
    if binary == default_name:
        for base in TRUSTED_BIN_DIRS:
            candidate = Path(base) / default_name
            if not candidate.exists() and not candidate.is_symlink():
                continue
            try:
                return _verify_executable_path(candidate)
            except SshConfigError:
                continue
        raise KeyErrorPolicy(
            f"trusted executable '{default_name}' not found in {', '.join(TRUSTED_BIN_DIRS)}"
        )
    if not binary.startswith("/"):
        raise KeyErrorPolicy(
            f"untrusted non-absolute executable path for {default_name}: {binary!r}"
        )
    return _verify_executable_path(Path(binary))


def is_interactive_tty(
    stdin: TextIO | None = None, stderr: TextIO | None = None
) -> bool:
    """Return True only when both stdin and stderr are attached to a TTY."""
    in_stream = sys.stdin if stdin is None else stdin
    err_stream = sys.stderr if stderr is None else stderr
    try:
        return bool(in_stream.isatty() and err_stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _is_default_personal_ssh_key(path: Path) -> bool:
    """Reject default personal ~/.ssh/id_* keys so silent discovery/reuse never occurs."""
    home_ssh = (Path.home() / ".ssh").resolve()
    try:
        parent_resolved = path.parent.resolve()
    except OSError:
        return False
    return parent_resolved == home_ssh and path.name.startswith("id_")


def validate_existing_key_path(key_path: Path, *, allow_read_only: bool = True) -> Path:
    """Validate an existing private key file: absolute, non-git, non-symlink, owner-only 0600/0400."""
    validate_safe_path_string(str(key_path), "key_path")
    if is_inside_git_repo(key_path.parent):
        raise KeyErrorPolicy(
            f"private key path must be outside any Git repository: {key_path}"
        )
    if _is_default_personal_ssh_key(key_path):
        raise KeyErrorPolicy(
            "shared personal ~/.ssh/id_* keys are not allowed; use a dedicated key"
        )
    fd, _ = open_owner_file_readonly(key_path, allow_read_only_mode=allow_read_only)
    os.close(fd)
    return key_path


def _run_keygen(
    argv: list[str],
    *,
    timeout: int = KEYGEN_TIMEOUT_SECONDS,
    interactive: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = clean_subprocess_env()
    with subprocess.Popen(
        argv,
        env=env,
        start_new_session=True,
        stdin=None if interactive else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            raise KeyErrorPolicy("ssh-keygen timed out") from None
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def prepare_key(
    alias: str,
    *,
    key_mode: str,
    key_path: Path | None = None,
    resident: bool = False,
    non_interactive: bool = False,
    unencrypted_local_key: bool = False,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    ssh_keygen_bin: str = "ssh-keygen",
) -> Path:
    """Create or validate the SSH private key for a target alias."""
    validate_alias(alias)
    err = sys.stderr if stderr is None else stderr

    if key_mode == "explicit-local":
        if key_path is None:
            raise KeyErrorPolicy(
                "--key-path is required for key_mode='explicit-local'; silent ~/.ssh/id_* discovery is disabled"
            )
        return validate_existing_key_path(key_path.expanduser(), allow_read_only=True)

    target_key = (
        key_path.expanduser()
        if key_path is not None
        else DEFAULT_KEYS_DIR / f"shit-{alias}"
    )
    validate_safe_path_string(str(target_key), "key_path")
    if is_inside_git_repo(target_key.parent):
        raise KeyErrorPolicy(
            f"generated key path must be outside any Git repository: {target_key}"
        )
    if _is_default_personal_ssh_key(target_key):
        raise KeyErrorPolicy(
            "refusing to write a dedicated key into ~/.ssh/id_*; choose a dedicated path"
        )
    dir_fd = ensure_private_dir(target_key.parent)
    os.close(dir_fd)

    if target_key.exists() or target_key.is_symlink():
        raise KeyErrorPolicy(
            f"key path already exists: {target_key} (use --key-mode explicit-local to bind an existing key)"
        )

    resolved_keygen = resolve_trusted_binary(ssh_keygen_bin, default_name="ssh-keygen")

    if key_mode == "fido2-sk":
        if non_interactive or not is_interactive_tty(stdin=stdin, stderr=err):
            raise KeyErrorPolicy(
                "FIDO2 key creation requires an interactive terminal for security key presence/PIN"
            )
        print(FIDO2_PRESENCE_PROMPT, file=err, flush=True)
        argv = [
            resolved_keygen,
            "-t",
            "ed25519-sk",
            "-O",
            "verify-required",
            "-O",
            f"application=ssh:shit-{alias}",
        ]
        if resident:
            argv.extend(["-O", "resident"])
        argv.extend(["-f", str(target_key), "-C", f"shit-{alias}"])
        result = _run_keygen(argv, interactive=True)
        if result.returncode != 0:
            raise KeyErrorPolicy(
                f"ssh-keygen failed for FIDO2 ed25519-sk key (exit {result.returncode})"
            )
    elif key_mode == "local-ed25519":
        interactive = not non_interactive and is_interactive_tty(
            stdin=stdin, stderr=err
        )
        argv = [
            resolved_keygen,
            "-t",
            "ed25519",
            "-f",
            str(target_key),
            "-C",
            f"shit-{alias}",
        ]
        if unencrypted_local_key:
            argv.extend(["-N", ""])
            interactive = False
        elif not interactive:
            raise KeyErrorPolicy(
                "non-interactive local-ed25519 keygen requires --unencrypted-local-key or an interactive TTY"
            )
        result = _run_keygen(argv, interactive=interactive)
        if result.returncode != 0:
            raise KeyErrorPolicy(
                f"ssh-keygen failed for local ed25519 key (exit {result.returncode})"
            )
    else:
        raise KeyErrorPolicy(f"unsupported key_mode: {key_mode!r}")

    if target_key.is_symlink() or not target_key.is_file():
        raise KeyErrorPolicy(f"expected regular private key file at {target_key}")
    os.chmod(target_key, OWNER_FILE_MODE)
    info = target_key.lstat()
    if stat.S_IMODE(info.st_mode) != OWNER_FILE_MODE:
        raise KeyErrorPolicy(f"failed to enforce 0600 permissions on {target_key}")
    return target_key


def read_public_key(key_path: Path) -> str | None:
    """Read the companion .pub file via pinned dir_fd + O_NOFOLLOW if present and safe."""
    pub_path = Path(f"{key_path}.pub")
    if not pub_path.exists() or pub_path.is_symlink():
        return None
    parent_fd = open_trusted_dir_fd(
        pub_path.parent, create=False, require_owner_only=False, allow_root_leaf=True
    )
    try:
        fd = os.open(
            pub_path.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )
    except OSError:
        return None
    finally:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > 16_384
        ):
            os.close(fd)
            return None
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(16_385)
    except BaseException:
        os.close(fd)
        raise
    text = data.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0] if text else None
