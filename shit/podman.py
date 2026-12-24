# SPDX-License-Identifier: Apache-2.0
"""Tier-2 worker policy. Only the standalone launcher invokes Podman."""

from __future__ import annotations

import grp
import json
import math
import os
import pwd
import re
import secrets
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import FrozenInstanceError, dataclass
from pathlib import Path, PurePosixPath
from typing import NamedTuple, Self


class PodmanError(Exception):
    """Only fixed diagnostics can reach the caller."""

    def __init__(self, reason: str):
        self.reason = (
            reason
            if reason
            in (
                "invalid image reference",
                "invalid network policy",
                "invalid resource limits",
                "invalid environment",
                "invalid container workdir",
                "unsafe worktree",
                "invalid Podman info",
                "invalid Podman inspect",
                "unexpected container mount",
                "rootless Podman required",
                "invalid command",
                "invalid policy switch",
            )
            else "Podman request refused"
        )
        super().__init__(self.reason)


_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_IMAGE = re.compile(
    rf"(?:(?:{_LABEL}\.)*{_LABEL}(?::(?P<port>[0-9]{{1,5}}))?/)?"
    rf"{_COMPONENT}(?:/{_COMPONENT})*"
    r"(?::(?P<tag>[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})|@sha256:(?P<digest>[a-f0-9]{64}))"
)
_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
_SECRET = frozenset(
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "KEY",
        "APIKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "AUTH",
        "AUTHORIZATION",
        "COOKIE",
        "SESSION",
        "PRIVATE",
        "SIGNING",
    ]
)
_MAX_WORKTREE_ENTRIES = 100_000
_MAX_WORKTREE_DEPTH = 128
_MOUNTINFO_MAX_BYTES = 4 * 1024 * 1024
_MOUNTINFO_ESCAPE = re.compile(r"\\([0-7]{3})")
_CONTAINER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
DEFAULT_MOUNTS_FLAG = "--default-mounts-file=/dev/null"
_SENSITIVE_HOME_DIRS = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".config",
    ".kube",
    ".docker",
    ".gemini",
    ".claude",
    ".codex",
)


def _private_group(gid: int) -> bool:
    """Check both supplementary members and accounts with this primary group."""
    if sys.platform != "linux":
        return False
    try:
        user = pwd.getpwuid(os.getuid())
        group = grp.getgrgid(gid)
        return (
            gid == user.pw_gid
            and group.gr_name == user.pw_name
            and all(name == user.pw_name for name in group.gr_mem)
            and all(p.pw_gid != gid or p.pw_uid == user.pw_uid for p in pwd.getpwall())
        )
    except (KeyError, OSError):
        return False


def _mount_path(path: str) -> bool:
    return (
        path.startswith("/")
        and not path.startswith("//")
        and path != "/"
        and path.isprintable()
        and not any(c in path for c in ',"')
        and ".." not in PurePosixPath(path).parts
    )


def _unescape_mountinfo(field: str) -> str:
    return _MOUNTINFO_ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), field)


def _read_mountinfo() -> bytes:
    fd = os.open("/proc/self/mountinfo", os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(_MOUNTINFO_MAX_BYTES + 1)
    if not raw or len(raw) > _MOUNTINFO_MAX_BYTES:
        raise PodmanError("unsafe worktree")
    return raw


def _check_nested_mounts(worktree: Path) -> None:
    """Reject nested mounts inside the worktree and sub-root mounts onto it."""
    if sys.platform != "linux":
        return
    raw = _read_mountinfo()
    lines = raw.decode("utf-8", errors="surrogateescape").splitlines()
    if not lines:
        raise PodmanError("unsafe worktree")
    for line in lines:
        parts = line.split(" ")
        if len(parts) < 5:
            raise PodmanError("unsafe worktree")
        root = _unescape_mountinfo(parts[3])
        mount_point = Path(_unescape_mountinfo(parts[4]))
        if worktree in mount_point.parents or (mount_point == worktree and root != "/"):
            raise PodmanError("unsafe worktree")


def _scan_worktree(
    fd: int,
    remaining: int,
    *,
    root_dev: int,
    blocked_ids: frozenset[tuple[int, int]],
    depth: int = 0,
) -> int:
    """Share one entry budget across all directories without following links."""
    if depth > _MAX_WORKTREE_DEPTH:
        raise PodmanError("unsafe worktree")
    with os.scandir(fd) as entries:
        for entry in entries:
            if remaining <= 0:
                raise PodmanError("unsafe worktree")
            remaining -= 1
            info = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
            mode = info.st_mode
            if stat.S_ISREG(mode):
                if (
                    info.st_nlink > 1
                    or info.st_dev != root_dev
                    or (info.st_dev, info.st_ino) in blocked_ids
                ):
                    raise PodmanError("unsafe worktree")
            elif stat.S_ISDIR(mode):
                child = os.open(
                    entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
                try:
                    child_info = os.fstat(child)
                    if (
                        child_info.st_dev != root_dev
                        or (child_info.st_dev, child_info.st_ino) in blocked_ids
                    ):
                        raise PodmanError("unsafe worktree")
                    remaining = _scan_worktree(
                        child,
                        remaining,
                        root_dev=root_dev,
                        blocked_ids=blocked_ids,
                        depth=depth + 1,
                    )
                finally:
                    os.close(child)
            elif not stat.S_ISLNK(mode):
                raise PodmanError("unsafe worktree")
    return remaining


def _check_worktree(path: Path, *, scan: bool = True) -> tuple[int, int]:
    if not isinstance(path, Path) or not _mount_path(str(path)):
        raise PodmanError("unsafe worktree")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    uid = os.getuid()
    try:
        raw_homes = (Path.home(), Path(pwd.getpwuid(uid).pw_dir))
        homes: list[Path] = []
        for candidate in raw_homes:
            for home in (candidate, candidate.resolve()):
                if home not in homes:
                    homes.append(home)
        sensitive_ids: set[tuple[int, int]] = set()
        home_ancestor_ids: set[tuple[int, int]] = set()
        for home in homes:
            if path == home or path in home.parents:
                raise PodmanError("unsafe worktree")
            for anc in (home, *home.parents):
                try:
                    anc_info = anc.stat()
                except (FileNotFoundError, NotADirectoryError):
                    continue
                home_ancestor_ids.add((anc_info.st_dev, anc_info.st_ino))
            for subdir in _SENSITIVE_HOME_DIRS:
                blocked = home / subdir
                if path == blocked or blocked in path.parents:
                    raise PodmanError("unsafe worktree")
                try:
                    blocked_info = blocked.stat()
                except (FileNotFoundError, NotADirectoryError):
                    continue
                sensitive_ids.add((blocked_info.st_dev, blocked_info.st_ino))
        fd = os.open("/", flags)
        try:
            # The filesystem root may have a mapped owner in a user namespace.
            root_info = os.fstat(fd)
            root_uid = root_info.st_uid
            if root_info.st_mode & 0o002 or (
                root_info.st_mode & 0o020 and not _private_group(root_info.st_gid)
            ):
                raise PodmanError("unsafe worktree")
            for index, part in enumerate(path.parts[1:], 1):
                old = fd
                fd = os.open(part, flags, dir_fd=old)
                os.close(old)
                info = os.fstat(fd)
                leaf = index == len(path.parts) - 1
                mode = info.st_mode
                if leaf:
                    if info.st_uid != uid or mode & 0o007:
                        raise PodmanError("unsafe worktree")
                elif info.st_uid not in (0, root_uid, uid):
                    raise PodmanError("unsafe worktree")
                elif mode & stat.S_ISVTX and info.st_uid in (0, root_uid):
                    # A system temporary directory protects user-owned entries.
                    if (info.st_dev, info.st_ino) in sensitive_ids:
                        raise PodmanError("unsafe worktree")
                    continue
                elif mode & 0o002:
                    raise PodmanError("unsafe worktree")
                if mode & (0o070 if leaf else 0o020) and not _private_group(
                    info.st_gid
                ):
                    raise PodmanError("unsafe worktree")
                if (info.st_dev, info.st_ino) in sensitive_ids:
                    raise PodmanError("unsafe worktree")
            if (info.st_dev, info.st_ino) in home_ancestor_ids:
                raise PodmanError("unsafe worktree")
            _check_nested_mounts(path)
            if scan:
                _scan_worktree(
                    fd,
                    _MAX_WORKTREE_ENTRIES,
                    root_dev=info.st_dev,
                    blocked_ids=frozenset(sensitive_ids | home_ancestor_ids),
                )
            return info.st_dev, info.st_ino
        finally:
            os.close(fd)
    except (OSError, KeyError, RuntimeError, ValueError):
        raise PodmanError("unsafe worktree") from None


class _PodmanFields(NamedTuple):
    image: str
    worktree: Path
    worktree_identity: tuple[int, int]
    network: str = "none"
    cpus: float = 2.0
    memory_mb: int = 2048
    pids_limit: int = 256
    tmpfs_mb: int = 256
    timeout_s: int = 900
    env: Mapping[str, str] = ()
    container_workdir: str = "/work"
    require_digest: bool = False
    allow_latest: bool = False
    allow_network: bool = False


class PodmanConfig(_PodmanFields):
    """Validated, immutable Tier-2 Podman worker configuration."""

    def __new__(
        cls,
        image: str,
        worktree: Path,
        network: str = "none",
        cpus: float = 2.0,
        memory_mb: int = 2048,
        pids_limit: int = 256,
        tmpfs_mb: int = 256,
        timeout_s: int = 900,
        env: Mapping[str, str] = (),
        container_workdir: str = "/work",
        require_digest: bool = False,
        allow_latest: bool = False,
        allow_network: bool = False,
    ) -> Self:
        if any(
            type(s) is not bool for s in (require_digest, allow_latest, allow_network)
        ):
            raise PodmanError("invalid policy switch")
        ref = (
            _IMAGE.fullmatch(image)
            if isinstance(image, str) and len(image) <= 512
            else None
        )
        if (
            not ref
            or image.startswith("-")
            or (ref["port"] and not 1 <= int(ref["port"]) <= 65535)
            or (require_digest and not ref["digest"])
            or (ref["tag"] == "latest" and not allow_latest)
        ):
            raise PodmanError("invalid image reference")
        if network != "none" and not (
            allow_network and network in ("slirp4netns", "pasta")
        ):
            raise PodmanError("invalid network policy")
        if (
            type(cpus) not in (float, int)
            or not 0.25 <= cpus <= 16
            or any(
                type(value) is not int or not low <= value <= high
                for value, low, high in (
                    (memory_mb, 128, 65536),
                    (pids_limit, 16, 4096),
                    (tmpfs_mb, 16, 4096),
                    (timeout_s, 5, 7200),
                )
            )
        ):
            raise PodmanError("invalid resource limits")
        dest = container_workdir
        if (
            not isinstance(dest, str)
            or not _mount_path(dest)
            or str(PurePosixPath(dest)) != dest
        ):
            raise PodmanError("invalid container workdir")
        if env != () and not isinstance(env, Mapping):
            raise PodmanError("invalid environment")
        env_copy = dict(env)
        for key, value in env_copy.items():
            if (
                not isinstance(key, str)
                or not _KEY.fullmatch(key)
                or key.startswith(("AWS_", "DOPPLER_"))
                or key == "SSH_AUTH_SOCK"
                or not _SECRET.isdisjoint(key.split("_"))
                or not isinstance(value, str)
                or not value.isprintable()
            ):
                raise PodmanError("invalid environment")
        identity = _check_worktree(worktree)
        # A dictionary view exposes a read-only proxy for our private copy.
        return super().__new__(
            cls,
            image=image,
            worktree=worktree,
            worktree_identity=identity,
            network=network,
            cpus=cpus,
            memory_mb=memory_mb,
            pids_limit=pids_limit,
            tmpfs_mb=tmpfs_mb,
            timeout_s=timeout_s,
            env=env_copy.items().mapping,
            container_workdir=dest,
            require_digest=require_digest,
            allow_latest=allow_latest,
            allow_network=allow_network,
        )

    def __setattr__(self, name: str, value: object) -> None:
        raise FrozenInstanceError(f"cannot assign to field {name!r}")

    def __delattr__(self, name: str) -> None:
        raise FrozenInstanceError(f"cannot delete field {name!r}")

    def __repr__(self) -> str:
        return (
            f"PodmanConfig(image={self.image!r}, worktree={self.worktree!r}, "
            f"network={self.network!r}, container_workdir={self.container_workdir!r})"
        )


@dataclass(frozen=True)
class PodmanStatus:
    binary: str
    version: str
    rootless: bool
    cgroup_version: str


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError
    return value


def _label(value: object) -> str:
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", value):
        return value
    return "unknown"


def parse_info_json(raw: str | bytes, *, binary: str = "podman") -> PodmanStatus:
    try:
        if not isinstance(raw, (str, bytes)) or len(raw) > 1024 * 1024:
            raise ValueError
        data = json.loads(
            raw, object_pairs_hook=_unique, parse_float=_finite, parse_constant=_finite
        )
        host = data["host"]
        if host["security"]["rootless"] is not True:
            raise PodmanError("rootless Podman required")
        version = data.get("version", {})
        if isinstance(version, dict):
            version = version.get("Version", version.get("version"))
        return PodmanStatus(
            binary, _label(version), True, _label(host.get("cgroupVersion"))
        )
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, RecursionError):
        raise PodmanError("invalid Podman info") from None


def verify_worktree(config: PodmanConfig, *, scan: bool = False) -> None:
    """Reopen every component and compare the leaf with the original descriptor."""
    if _check_worktree(config.worktree, scan=scan) != config.worktree_identity:
        raise PodmanError("unsafe worktree")


def _field(entry: Mapping[str, object], key: str) -> object:
    return entry.get(key, entry.get(key.lower()))


def _verify_tmpfs(config: PodmanConfig, host_config: object) -> None:
    """Confirm HostConfig.Tmpfs defines only the bounded, hardened /tmp mount."""
    if not isinstance(host_config, Mapping):
        raise PodmanError("unexpected container mount")
    volumes_from = _field(host_config, "VolumesFrom")
    if volumes_from is not None and volumes_from != []:
        raise PodmanError("unexpected container mount")
    tmpfs = _field(host_config, "Tmpfs")
    if not isinstance(tmpfs, Mapping) or len(tmpfs) != 1 or "/tmp" not in tmpfs:
        raise PodmanError("unexpected container mount")
    raw_opts = tmpfs["/tmp"]
    if not isinstance(raw_opts, str):
        raise PodmanError("unexpected container mount")
    opts = [part.strip() for part in raw_opts.split(",") if part.strip()]
    opt_set = set(opts)
    if not {"rw", "noexec", "nosuid", "nodev"}.issubset(opt_set):
        raise PodmanError("unexpected container mount")
    if not opt_set.isdisjoint({"exec", "suid", "dev", "ro"}):
        raise PodmanError("unexpected container mount")
    expected_sizes = {f"{config.tmpfs_mb}m", str(config.tmpfs_mb * 1024 * 1024)}
    size_opts = [opt[5:] for opt in opts if opt.lower().startswith("size=")]
    if len(size_opts) != 1 or size_opts[0].lower() not in expected_sizes:
        raise PodmanError("unexpected container mount")


def verify_mounts(config: PodmanConfig, container: object) -> None:
    """Confirm the container mounts only the configured worktree bind and /tmp tmpfs.

    Podman omits tmpfs mounts from `Mounts` and reports them under `HostConfig.Tmpfs`.
    """
    if not isinstance(config, PodmanConfig) or not isinstance(container, Mapping):
        raise PodmanError("unexpected container mount")
    mounts = _field(container, "Mounts")
    if not isinstance(mounts, list):
        raise PodmanError("unexpected container mount")
    seen_bind = False
    seen_tmpfs_mount = False
    for mount in mounts:
        if not isinstance(mount, Mapping):
            raise PodmanError("unexpected container mount")
        kind = _field(mount, "Type")
        source = _field(mount, "Source")
        dest = _field(mount, "Destination")
        if (
            kind == "bind"
            and not seen_bind
            and source == str(config.worktree)
            and dest == config.container_workdir
        ):
            seen_bind = True
        elif (
            kind == "tmpfs"
            and not seen_tmpfs_mount
            and dest == "/tmp"
            and source in (None, "", "tmpfs")
        ):
            seen_tmpfs_mount = True
        else:
            raise PodmanError("unexpected container mount")
    if not seen_bind:
        raise PodmanError("unexpected container mount")
    _verify_tmpfs(config, _field(container, "HostConfig"))


def parse_inspect_mounts(raw: str | bytes, config: PodmanConfig) -> None:
    """Parse `podman inspect --format json` output and verify container mounts."""
    if not isinstance(config, PodmanConfig):
        raise PodmanError("unexpected container mount")
    try:
        if not isinstance(raw, (str, bytes)) or len(raw) > 1024 * 1024:
            raise ValueError
        data = json.loads(
            raw, object_pairs_hook=_unique, parse_float=_finite, parse_constant=_finite
        )
    except (TypeError, ValueError, UnicodeDecodeError, RecursionError):
        raise PodmanError("invalid Podman inspect") from None
    if not isinstance(data, list) or len(data) != 1:
        raise PodmanError("unexpected container mount")
    verify_mounts(config, data[0])


def _validate_client_and_name(binary: str, name: str) -> None:
    if (
        not isinstance(binary, str)
        or not binary
        or "\0" in binary
        or not isinstance(name, str)
        or not _CONTAINER_NAME.fullmatch(name)
    ):
        raise PodmanError("invalid command")


def _build_command(
    config: PodmanConfig,
    argv: Sequence[str],
    verb: Sequence[str],
    *,
    name: str,
    binary: str = "podman",
    env_file: Path | None = None,
) -> list[str]:
    _validate_client_and_name(binary, name)
    if (
        not isinstance(config, PodmanConfig)
        or not isinstance(argv, Sequence)
        or isinstance(argv, (str, bytes))
    ):
        raise PodmanError("invalid command")
    if bool(config.env) != (env_file is not None) or (
        env_file is not None
        and (
            not isinstance(env_file, Path)
            or not env_file.is_absolute()
            or "\0" in str(env_file)
        )
    ):
        raise PodmanError("invalid environment")
    args = list(argv)
    if (
        not args
        or not args[0]
        or any(not isinstance(a, str) or "\0" in a for a in args)
    ):
        raise PodmanError("invalid command")
    # Recheck immediately before handing the bind source name to the client.
    verify_worktree(config, scan=True)
    dest = config.container_workdir
    cpus = str(float(config.cpus)).removesuffix(".0")
    return [
        binary,
        DEFAULT_MOUNTS_FLAG,
        *verb,
        "--name",
        name,
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        f"--network={config.network}",
        f"--pids-limit={config.pids_limit}",
        f"--cpus={cpus}",
        f"--memory={config.memory_mb}m",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={config.tmpfs_mb}m",
        f"--mount=type=bind,src={config.worktree},dst={dest},rw",
        f"--workdir={dest}",
        "--env-host=false",
        *(("--env-file", str(env_file)) if env_file is not None else ()),
        "--",
        config.image,
        *args,
    ]


def build_command(
    config: PodmanConfig,
    argv: Sequence[str],
    *,
    binary: str = "podman",
    env_file: Path | None = None,
) -> list[str]:
    return _build_command(
        config,
        argv,
        ("run", "--rm"),
        name=f"shit-podman-{secrets.token_hex(16)}",
        binary=binary,
        env_file=env_file,
    )


def build_create_command(
    config: PodmanConfig,
    argv: Sequence[str],
    name: str,
    *,
    binary: str = "podman",
    env_file: Path | None = None,
) -> list[str]:
    """Construct a `podman create` argv for a named container removed explicitly."""
    return _build_command(
        config,
        argv,
        ("create",),
        name=name,
        binary=binary,
        env_file=env_file,
    )


def build_start_command(name: str, *, binary: str = "podman") -> list[str]:
    """Construct a `podman start --attach` argv with default mounts disabled."""
    _validate_client_and_name(binary, name)
    return [binary, DEFAULT_MOUNTS_FLAG, "start", "--attach", name]


def client_env(environ: Mapping[str, str]) -> dict[str, str]:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
    for key in ("HOME", "XDG_RUNTIME_DIR"):
        if key in environ:
            env[key] = environ[key]
    return env
