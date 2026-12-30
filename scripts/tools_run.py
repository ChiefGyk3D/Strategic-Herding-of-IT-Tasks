#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Isolated process and network runner for `shit tools check` and `shit tools verify`.

    /usr/bin/python3 -I scripts/tools_run.py check [--manifest PATH] [--cache PATH] [--cooldown-days N] [--timeout S] [--tool NAME] [--json]
    /usr/bin/python3 -I scripts/tools_run.py verify [TOOL] [--manifest PATH] [--json]
    /usr/bin/python3 -I scripts/tools_run.py advisory [--manifest PATH] [--cache PATH] [--cooldown-days N] [--json]
    /usr/bin/python3 -I scripts/tools_run.py registry-verify [--manifest PATH] [--json]

This runner sits outside `shit/` on purpose: no module in `shit/` may spawn subprocesses or
open network sockets (tests/test_hostile.py H-29d / H-29f).

Security controls:
- HTTPS only in production with TLS 1.2 minimum and verified system CAs.
- Single DNS resolution per hop: every resolved IP is validated against public-IP SSRF rules
  (blocking RFC1918, CGNAT 100.64.0.0/10, cloud metadata, link-local, multicast, loopback unless
  loopback testing is explicitly opted in, and IPv6 transition forms carrying blocked IPv4), then
  dialed directly by pinned IP literal (preserving SNI/Host header; zero DNS rebinding).
- Bounded connect/read wall-clock deadline, 1 MiB body cap, identity Content-Encoding only,
  maximum 3 redirects, HTTPS->HTTP downgrade refusal, and unconditional cross-origin stripping
  of Authorization, Proxy-Authorization, and Cookie headers.
- Pinned `binary_sha256` digests are verified BEFORE executing any `--version` or `--help`
  subprocess probe. Probes execute with shell=False, closed stdin, allowlisted environment,
  process-group cleanup (`scripts._process_group`), bounded timeout, and bounded output cap.
"""

from __future__ import annotations

import os
import sys

_ISOLATION_ERROR = "tools_run: use /usr/bin/python3 -I scripts/tools_run.py"

if __name__ == "__main__":
    if not sys.flags.isolated:
        print(_ISOLATION_ERROR, file=sys.stderr)
        sys.exit(2)
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))

import contextlib
import datetime as dt
import hashlib
import hmac
import http.client
import ipaddress
import json
import selectors
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from scripts._process_group import kill_and_reap, manage, prepare_sigchld, wait_unreaped
from shit import _cli, cli_registry, cli_tools, records, tools_registry
from shit.errors import (
    CONFINEMENT,
    FAILED_CLOSED,
    INPUT_LIMIT,
    INTERNAL,
    OK,
    REJECTED,
    USAGE,
    ShitError,
)

_CLOEXEC = os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _CLOEXEC
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH


def _json_line(payload: Mapping[str, Any]) -> str:
    return json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).replace("::", ":\\u003a")


# ---------------------------------------------------------------------------
# Safe pinned HTTP(S) client (single DNS lookup, SSRF guard, no redirect leak)
# ---------------------------------------------------------------------------


def _strip_sensitive_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in tools_registry.SENSITIVE_HEADERS
    }


def _redact_secrets(text: str, headers: Mapping[str, str]) -> str:
    result = text
    for key, value in headers.items():
        if key.lower() in tools_registry.SENSITIVE_HEADERS and value:
            result = result.replace(value, "[REDACTED]")
            parts = value.split()
            if len(parts) == 2 and parts[1]:
                result = result.replace(parts[1], "[REDACTED]")
    return result


def _getaddrinfo_bounded(host: str, port: int, *, deadline: float) -> list[Any]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("upstream DNS lookup deadline exceeded")
    done = threading.Event()
    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["result"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            box["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    if not done.wait(timeout=remaining):
        raise TimeoutError("upstream DNS lookup timed out")
    if "error" in box:
        raise box["error"]
    return box["result"]


def _resolve_and_validate_ips(
    host: str,
    port: int,
    *,
    deadline: float,
    is_allowed: Callable[[ipaddress.IPv4Address | ipaddress.IPv6Address], bool],
    blocked_message: str,
) -> list[str]:
    literal = tools_registry.parse_ip_literal(host)
    if literal is not None:
        if not is_allowed(literal):
            raise tools_registry.ToolsRegistryError(CONFINEMENT, blocked_message)
        return [str(literal)]

    try:
        infos = _getaddrinfo_bounded(host, port, deadline=deadline)
    except TimeoutError:
        raise
    except OSError as exc:
        raise tools_registry.ToolsRegistryError(
            FAILED_CLOSED,
            f"DNS resolution failed: {tools_registry.sanitize_text(str(exc), max_len=120)}",
        ) from None

    addresses: list[str] = []
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        addr = ipaddress.ip_address(ip_str)
        if not is_allowed(addr):
            raise tools_registry.ToolsRegistryError(CONFINEMENT, blocked_message)
        if ip_str not in addresses:
            addresses.append(ip_str)
    if not addresses:
        raise tools_registry.ToolsRegistryError(
            CONFINEMENT, "upstream hostname did not resolve to any address"
        )
    return addresses


def _dial_pinned_ips(
    addresses: Sequence[str], port: int, deadline: float
) -> socket.socket:
    last_err: OSError | None = None
    for ip_str in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("upstream connect deadline exceeded")
        try:
            sock = socket.create_connection((ip_str, port), timeout=remaining)
        except OSError as exc:
            last_err = exc
            continue
        left = deadline - time.monotonic()
        if left <= 0:
            sock.close()
            raise TimeoutError("upstream connect deadline exceeded")
        sock.settimeout(left)
        return sock
    raise last_err or OSError("could not connect to any validated address")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        deadline: float,
        is_allowed: Callable[[ipaddress.IPv4Address | ipaddress.IPv6Address], bool],
        blocked_message: str,
    ) -> None:
        super().__init__(host, port, timeout=max(0.1, deadline - time.monotonic()))
        self._deadline = deadline
        self._is_allowed = is_allowed
        self._blocked_message = blocked_message

    def connect(self) -> None:
        addresses = _resolve_and_validate_ips(
            self.host,
            self.port,
            deadline=self._deadline,
            is_allowed=self._is_allowed,
            blocked_message=self._blocked_message,
        )
        self.sock = _dial_pinned_ips(addresses, self.port, self._deadline)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        deadline: float,
        context: ssl.SSLContext,
        is_allowed: Callable[[ipaddress.IPv4Address | ipaddress.IPv6Address], bool],
        blocked_message: str,
    ) -> None:
        super().__init__(
            host,
            port,
            timeout=max(0.1, deadline - time.monotonic()),
            context=context,
        )
        self._deadline = deadline
        self._is_allowed = is_allowed
        self._blocked_message = blocked_message

    def connect(self) -> None:
        addresses = _resolve_and_validate_ips(
            self.host,
            self.port,
            deadline=self._deadline,
            is_allowed=self._is_allowed,
            blocked_message=self._blocked_message,
        )
        raw_sock = _dial_pinned_ips(addresses, self.port, self._deadline)
        try:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("TLS handshake deadline exceeded")
            raw_sock.settimeout(remaining)
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            raw_sock.close()
            raise


def _read_http_body_bounded(
    resp: http.client.HTTPResponse,
    limit: int,
    *,
    conn: http.client.HTTPConnection,
    deadline: float,
    sock: Any = None,
) -> bytes:
    encodings = resp.headers.get_all("Content-Encoding") or []
    if any(val.strip().lower() not in ("", "identity") for val in encodings):
        raise tools_registry.ToolsRegistryError(
            REJECTED, "upstream response declared an unsupported Content-Encoding"
        )
    chunks: list[bytes] = []
    total = 0
    while True:
        if resp.isclosed():
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise tools_registry.ToolsRegistryError(
                FAILED_CLOSED, "upstream response timed out"
            )
        active_sock = (
            conn.sock or getattr(getattr(resp.fp, "raw", None), "_sock", None) or sock
        )
        if active_sock is not None and active_sock.fileno() != -1:
            active_sock.settimeout(remaining)
        want = min(16_384, limit + 1 - total)
        piece = resp.read1(want)
        if not piece:
            break
        chunks.append(piece)
        total += len(piece)
        if total > limit:
            raise tools_registry.ToolsRegistryError(
                INPUT_LIMIT, f"upstream response exceeded {limit} bytes"
            )
    return b"".join(chunks)


def fetch_json_safe(
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float = tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS,
    max_bytes: int = tools_registry.MAX_RESPONSE_BYTES,
    max_redirects: int = tools_registry.MAX_REDIRECTS,
    allow_loopback: bool = False,
) -> Any:
    """Fetch JSON over HTTP(S) with DNS-pinned SSRF checks, bounded timeout/size, and no redirect leak."""
    timeout_s = tools_registry.validate_timeout(timeout)

    initial_headers: dict[str, str] = {
        "Accept": "application/json",
        "Accept-Encoding": "identity",
        "User-Agent": "shit-tools-verify/1",
    }
    if headers:
        for k, v in headers.items():
            if tools_registry._CTRL_RE.search(k) or tools_registry._CTRL_RE.search(v):
                raise tools_registry.ToolsRegistryError(
                    REJECTED, "request header contains control characters"
                )
            initial_headers[k] = v

    current_url = url
    current_headers = dict(initial_headers)
    deadline = time.monotonic() + timeout_s
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    for hop in range(max_redirects + 1):
        parts = tools_registry.validate_fetch_url(
            current_url, allow_loopback=allow_loopback
        )
        scheme, host, port = parts.origin

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise tools_registry.ToolsRegistryError(
                FAILED_CLOSED, "upstream request timed out"
            )

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(
                host,
                port,
                deadline=deadline,
                context=ssl_ctx,
                is_allowed=lambda addr: tools_registry.is_allowed_fetch_ip(
                    addr, allow_loopback=allow_loopback
                ),
                blocked_message="upstream hostname resolved to a non-public address",
            )
        else:
            conn = _PinnedHTTPConnection(
                host,
                port,
                deadline=deadline,
                is_allowed=tools_registry.is_loopback_ip,
                blocked_message="loopback HTTP hostname resolved to a non-loopback address",
            )

        try:
            conn.request("GET", parts.target_path, headers=current_headers)
            active_sock = conn.sock
            resp = conn.getresponse()
            status = resp.status
            location = resp.getheader("Location")
            if status in (301, 302, 303, 307, 308):
                if hop >= max_redirects:
                    raise tools_registry.ToolsRegistryError(
                        FAILED_CLOSED,
                        f"upstream exceeded maximum redirects ({max_redirects})",
                    )
                if not location:
                    raise tools_registry.ToolsRegistryError(
                        FAILED_CLOSED,
                        f"upstream redirect ({status}) missing Location header",
                    )
                next_url = urllib.parse.urljoin(current_url, location.strip())
                next_parts = tools_registry.validate_fetch_url(
                    next_url, allow_loopback=allow_loopback
                )
                if scheme == "https" and next_parts.scheme != "https":
                    raise tools_registry.ToolsRegistryError(
                        CONFINEMENT, "refusing HTTPS to HTTP redirect downgrade"
                    )
                if next_parts.origin != (scheme, host, port):
                    current_headers = _strip_sensitive_headers(current_headers)
                current_url = next_url
                continue

            raw = _read_http_body_bounded(
                resp, max_bytes, conn=conn, deadline=deadline, sock=active_sock
            )
        except tools_registry.ToolsRegistryError:
            raise
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            safe_err = tools_registry.sanitize_text(
                _redact_secrets(str(exc), initial_headers), max_len=160
            )
            raise tools_registry.ToolsRegistryError(
                FAILED_CLOSED, f"upstream fetch failed: {safe_err}"
            ) from None
        finally:
            with contextlib.suppress(OSError, http.client.HTTPException):
                conn.close()

        if status != 200:
            raise tools_registry.ToolsRegistryError(
                FAILED_CLOSED, f"upstream answered HTTP {status}"
            )
        try:
            return records.parse_value(raw, max_bytes, 16)
        except ShitError as exc:
            raise tools_registry.ToolsRegistryError(
                exc.code, "upstream returned invalid or oversize JSON"
            ) from None

    raise tools_registry.ToolsRegistryError(FAILED_CLOSED, "upstream redirect loop")


# ---------------------------------------------------------------------------
# Safe bounded subprocess probe runner
# ---------------------------------------------------------------------------


def _safe_probe_temp_base() -> str:
    """Choose a trusted temp base ignoring ambient TMPDIR (/run/user/UID or root sticky /tmp)."""
    euid = os.geteuid()
    candidates = [
        (Path(f"/run/user/{euid}"), True),
        (Path("/tmp"), False),
        (Path("/var/tmp"), False),
    ]
    for path, user_owned in candidates:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _CLOEXEC)
        except OSError:
            continue
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        if not stat.S_ISDIR(info.st_mode):
            continue
        if user_owned:
            if info.st_uid == euid and stat.S_IMODE(info.st_mode) == 0o700:
                return str(path)
        elif info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX):
            return str(path)
    raise tools_registry.ToolsRegistryError(
        CONFINEMENT, "no trusted temporary directory available for probe isolation"
    )


@contextlib.contextmanager
def _isolated_probe_env():
    """Yield a scrubbed environment with a fresh 0700 private HOME/XDG/TMPDIR per probe."""
    parent = _safe_probe_temp_base()
    with tempfile.TemporaryDirectory(prefix="shit-probe-", dir=parent) as tmp_dir:
        base = Path(tmp_dir)
        info = base.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise tools_registry.ToolsRegistryError(
                CONFINEMENT, "isolated probe directory failed 0700 verification"
            )
        for sub in ("config", "state", "cache", "tmp"):
            (base / sub).mkdir(mode=0o700)
        yield {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "NO_COLOR": "1",
            "HOME": str(base),
            "XDG_CONFIG_HOME": str(base / "config"),
            "XDG_STATE_HOME": str(base / "state"),
            "XDG_CACHE_HOME": str(base / "cache"),
            "TMPDIR": str(base / "tmp"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }


def _read_pipes_bounded(
    proc: subprocess.Popen[bytes], deadline: float, cap: int
) -> tuple[bytes, bytes, bool, bool]:
    """Drain stdout and stderr concurrently with a hard combined byte cap and wall-clock deadline."""
    out_buf = bytearray()
    err_buf = bytearray()
    capped = False
    timed_out = False
    sel = selectors.DefaultSelector()
    assert proc.stdout is not None and proc.stderr is not None
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)
    sel.register(proc.stdout, selectors.EVENT_READ, data="out")
    sel.register(proc.stderr, selectors.EVENT_READ, data="err")
    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = sel.select(timeout=min(remaining, 0.2))
            if not events:
                continue
            for key, _mask in events:
                stream = key.fileobj
                fd = stream.fileno()
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(stream)
                    continue
                target = out_buf if key.data == "out" else err_buf
                if len(out_buf) + len(err_buf) + len(chunk) > cap:
                    capped = True
                    break
                target.extend(chunk)
            if capped:
                break
    finally:
        sel.close()
    return bytes(out_buf), bytes(err_buf), capped, timed_out


def _verify_fd_sha256(fd: int, expected_sha256: str, *, before: os.stat_result) -> bool:
    """Hash an already-open verified regular binary fd and rewind it before /proc/self/fd execution."""
    if before.st_size > tools_registry.MAX_ARTIFACT_BYTES:
        return False
    hasher = hashlib.sha256()
    total = 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        chunk = os.read(fd, 65_536)
        if not chunk:
            break
        total += len(chunk)
        if total > tools_registry.MAX_ARTIFACT_BYTES:
            return False
        hasher.update(chunk)
    after = os.fstat(fd)
    if (
        tools_registry._stat_snapshot(before) != tools_registry._stat_snapshot(after)
        or total != before.st_size
    ):
        return False
    os.lseek(fd, 0, os.SEEK_SET)
    return hmac.compare_digest(hasher.hexdigest(), expected_sha256)


def run_probe(
    binary_path: str,
    args: Sequence[str],
    env: Mapping[str, str],
    *,
    runner: Callable[..., Any] | None = None,
    timeout: float = tools_registry.PROBE_TIMEOUT_SECONDS,
    expected_sha256: str | None = None,
) -> tuple[int | None, str]:
    """Run an absolute verified binary with closed stdin, isolated HOME/env, bounded timeout and combined output cap."""
    del env
    with _isolated_probe_env() as clean_env:
        if runner is not None:
            try:
                done = runner(
                    [binary_path, *args],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=timeout,
                    env=clean_env,
                )
            except (OSError, subprocess.SubprocessError, UnicodeError):
                return None, ""
            stdout = done.stdout if isinstance(done.stdout, str) else ""
            stderr = done.stderr if isinstance(done.stderr, str) else ""
            combined = (stdout + "\n" + stderr)[: tools_registry.MAX_PROBE_OUTPUT_BYTES]
            return int(done.returncode), combined

        prepare_sigchld()
        euid = os.geteuid()
        bin_path = Path(binary_path)
        try:
            bin_fd = tools_registry._open_regular_nofollow_tree(
                bin_path, label=f"binary {bin_path.name}"
            )
        except (OSError, tools_registry.ToolsRegistryError):
            return None, ""
        try:
            info = os.fstat(bin_fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid not in (0, euid)
                or (info.st_mode & _GROUP_OR_OTHER_WRITE) != 0
                or (info.st_mode & 0o111) == 0
            ):
                return None, ""
            if expected_sha256 is not None and not _verify_fd_sha256(
                bin_fd, expected_sha256, before=info
            ):
                return None, ""

            use_proc_fd = os.path.isdir("/proc/self/fd")
            if expected_sha256 is not None and not use_proc_fd:
                # Fail closed when descriptor-bound execution is unavailable for a digest-pinned binary.
                return None, ""
            exec_target = f"/proc/self/fd/{bin_fd}" if use_proc_fd else binary_path
            pass_fds: tuple[int, ...] = (bin_fd,) if use_proc_fd else ()
            deadline = time.monotonic() + timeout
            proc = subprocess.Popen(
                [binary_path, *args],
                executable=exec_target,
                shell=False,
                env=clean_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                pass_fds=pass_fds,
            )
            manage(proc)
        except (OSError, subprocess.SubprocessError, ValueError):
            return None, ""
        finally:
            os.close(bin_fd)

        try:
            out_b, err_b, capped, timed_out = _read_pipes_bounded(
                proc, deadline, tools_registry.MAX_PROBE_OUTPUT_BYTES
            )
            if not capped and not timed_out:
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    wait_unreaped(proc, remaining)
                except TimeoutError:
                    timed_out = True
        finally:
            kill_and_reap(proc, timeout=5.0)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()

        if capped or timed_out or proc.returncode is None:
            return None, ""
        out_text = out_b.decode("utf-8", errors="replace")
        err_text = err_b.decode("utf-8", errors="replace")
        return (
            int(proc.returncode),
            (out_text + "\n" + err_text)[: tools_registry.MAX_PROBE_OUTPUT_BYTES],
        )


def _probe_local_binary(
    spec: tools_registry.ToolSpec,
    env: Mapping[str, str],
    *,
    runner: Callable[..., Any] | None = None,
    finder: Callable[
        [str, Mapping[str, str]], str | None
    ] = tools_registry.find_trusted_binary,
) -> tuple[str | None, tools_registry.SemVer | None, int | None, int | None]:
    resolved = finder(spec.binary, env)
    if resolved is None:
        return None, None, None, None
    try:
        info = os.stat(resolved)
        mtime_ns = info.st_mtime_ns
        size = info.st_size
    except OSError:
        return resolved, None, None, None

    # Verify pinned binary_sha256 BEFORE launching any subprocess probe.
    digest_error = tools_registry.verify_binary_sha256(spec, resolved)
    if digest_error is not None:
        raise tools_registry.ToolsRegistryError(FAILED_CLOSED, digest_error)

    version_args = (
        spec.verify_contract.version_args if spec.verify_contract else ("--version",)
    )
    code, combined = run_probe(
        resolved,
        version_args,
        env,
        runner=runner,
        expected_sha256=spec.binary_sha256,
    )
    if code != 0:
        return resolved, None, mtime_ns, size
    return resolved, tools_registry.extract_semver(combined), mtime_ns, size


# ---------------------------------------------------------------------------
# Live operations: check_updates & verify_tools
# ---------------------------------------------------------------------------


def check_updates(
    manifest: tools_registry.ToolManifest,
    env: Mapping[str, str],
    *,
    cache_path: Path,
    now: dt.datetime,
    cooldown_days: int | None = None,
    timeout: float = tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS,
    only_tools: Sequence[str] = (),
    fetcher: Callable[..., Any] | None = None,
    runner: Callable[..., Any] | None = None,
    finder: Callable[
        [str, Mapping[str, str]], str | None
    ] = tools_registry.find_trusted_binary,
    allow_loopback: bool = False,
) -> tools_registry.ToolUpdatesCache:
    """Query upstream release timestamps out-of-band and atomically persist an 0600 cache."""
    effective_cooldown = (
        manifest.cooldown_days if cooldown_days is None else cooldown_days
    )
    tools_registry._check_int(
        effective_cooldown,
        "cooldown_days",
        minimum=0,
        maximum=tools_registry.MAX_COOLDOWN_DAYS,
    )
    timeout_s = tools_registry.validate_timeout(timeout)

    selected = list(only_tools) if only_tools else sorted(manifest.tools)
    for tool_name in selected:
        if tool_name not in manifest.tools:
            raise tools_registry.ToolsRegistryError(
                USAGE,
                f"unknown tool: {tools_registry.sanitize_text(tool_name, max_len=64)}",
            )

    entries: dict[str, tools_registry.CachedToolEntry] = {}
    for tool_name in selected:
        spec = manifest.tools[tool_name]
        if spec.availability in ("disabled", "unconfigured"):
            entries[tool_name] = tools_registry.CachedToolEntry(
                name=tool_name,
                status=spec.availability,
                availability=spec.availability,
            )
            continue

        try:
            resolved, installed_ver, mtime_ns, size = _probe_local_binary(
                spec, env, runner=runner, finder=finder
            )
        except tools_registry.ToolsRegistryError as exc:
            entries[tool_name] = tools_registry.CachedToolEntry(
                name=tool_name,
                status="unavailable",
                availability="unavailable",
                error=tools_registry.sanitize_text(exc.detail, max_len=160),
            )
            continue

        if spec.upstream is None:
            entries[tool_name] = tools_registry.CachedToolEntry(
                name=tool_name,
                installed_version=str(installed_ver) if installed_ver else None,
                binary_path=resolved,
                binary_mtime_ns=mtime_ns,
                binary_size=size,
                status="no_upstream",
                availability=spec.availability
                or ("ready" if resolved else "unconfigured"),
            )
            continue

        target_url = spec.upstream.target_url()
        parsed_url = tools_registry.validate_fetch_url(
            target_url, allow_loopback=allow_loopback
        )
        safe_source = parsed_url.sanitized_source()
        active_fetcher = fetch_json_safe if fetcher is None else fetcher
        try:
            payload = active_fetcher(
                target_url, timeout=timeout_s, allow_loopback=allow_loopback
            )
            latest_ver, pub_dt = tools_registry.extract_release_info(
                spec.upstream.kind, payload
            )
        except tools_registry.ToolsRegistryError as exc:
            entries[tool_name] = tools_registry.CachedToolEntry(
                name=tool_name,
                installed_version=str(installed_ver) if installed_ver else None,
                binary_path=resolved,
                binary_mtime_ns=mtime_ns,
                binary_size=size,
                source=safe_source,
                status="unavailable",
                availability="unavailable",
                error=tools_registry.sanitize_text(exc.detail, max_len=160),
            )
            continue

        status = tools_registry.classify_update_state(
            spec,
            installed_ver=installed_ver,
            latest_ver=latest_ver,
            published_at=pub_dt,
            now=now,
            cooldown_days=effective_cooldown,
        )
        entries[tool_name] = tools_registry.CachedToolEntry(
            name=tool_name,
            installed_version=str(installed_ver) if installed_ver else None,
            binary_path=resolved,
            binary_mtime_ns=mtime_ns,
            binary_size=size,
            latest_version=str(latest_ver),
            published_at=tools_registry.format_utc_timestamp(pub_dt),
            source=safe_source,
            status=status,
            availability=spec.availability or ("ready" if resolved else "unconfigured"),
        )

    cache = tools_registry.ToolUpdatesCache(
        schema_version=tools_registry.SCHEMA_VERSION,
        checked_at=tools_registry.format_utc_timestamp(now),
        cooldown_days=effective_cooldown,
        tools=entries,
    )
    return tools_registry.write_cache(
        cache_path, cache, merge_existing=bool(only_tools)
    )


def verify_tool_live(
    spec: tools_registry.ToolSpec,
    env: Mapping[str, str],
    *,
    runner: Callable[..., Any] | None = None,
    finder: Callable[
        [str, Mapping[str, str]], str | None
    ] = tools_registry.find_trusted_binary,
) -> tools_registry.ToolVerifyResult:
    """Verify a tool's live --version, version policy, binary SHA-256 pin, and --help contracts."""
    if spec.availability == "disabled":
        return tools_registry.ToolVerifyResult(
            name=spec.name, status="disabled", availability="disabled"
        )
    resolved = finder(spec.binary, env)
    if resolved is None:
        return tools_registry.evaluate_tool_probes(
            spec,
            resolved=None,
            version_exit=None,
            version_output="",
            help_results=(),
        )

    # Verify pinned binary_sha256 BEFORE launching any subprocess probe.
    digest_error = tools_registry.verify_binary_sha256(spec, resolved)
    if digest_error is not None:
        return tools_registry.ToolVerifyResult(
            name=spec.name,
            status="drift",
            binary_path=resolved,
            min_version=spec.min_version,
            availability="unavailable" if spec.availability else None,
            issues=(digest_error,),
        )

    contract = spec.verify_contract or tools_registry.VerifyContract()
    vcode, vtext = run_probe(
        resolved,
        contract.version_args,
        env,
        runner=runner,
        expected_sha256=spec.binary_sha256,
    )
    help_results: list[tuple[tools_registry.HelpCheck, int | None, str]] = []
    if vcode == 0 and tools_registry.extract_semver(vtext) is not None:
        for check in contract.help_checks:
            hcode, htext = run_probe(
                resolved,
                check.args,
                env,
                runner=runner,
                expected_sha256=spec.binary_sha256,
            )
            help_results.append((check, hcode, htext))
    return tools_registry.evaluate_tool_probes(
        spec,
        resolved=resolved,
        version_exit=vcode,
        version_output=vtext,
        help_results=help_results,
    )


def verify_tools_live(
    manifest: tools_registry.ToolManifest,
    env: Mapping[str, str],
    *,
    tool_names: Sequence[str] = (),
    runner: Callable[..., Any] | None = None,
    finder: Callable[
        [str, Mapping[str, str]], str | None
    ] = tools_registry.find_trusted_binary,
) -> tuple[list[tools_registry.ToolVerifyResult], int]:
    """Verify one or all configured tools live; returns (results, exit_code)."""
    selected = list(tool_names) if tool_names else sorted(manifest.tools)
    for name in selected:
        if name not in manifest.tools:
            raise tools_registry.ToolsRegistryError(
                USAGE, f"unknown tool: {tools_registry.sanitize_text(name, max_len=64)}"
            )
    results = [
        verify_tool_live(manifest.tools[name], env, runner=runner, finder=finder)
        for name in selected
    ]
    failed = any(
        r.status in ("drift", "unreadable")
        or (
            r.status == "missing"
            and (manifest.tools[r.name].required or bool(tool_names))
        )
        for r in results
    )
    return results, FAILED_CLOSED if failed else OK


# ---------------------------------------------------------------------------
# CLI entrypoint for scripts/tools_run.py
# ---------------------------------------------------------------------------


def build_parser() -> _cli.SafeParser:
    parser = _cli.SafeParser(
        prog="tools_run.py",
        allow_abbrev=False,
        description="Isolated network/process runner for shit tools and registry verification.",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    check = sub.add_parser(
        "check",
        allow_abbrev=False,
        help="query upstream release dates out-of-band and update the 0600 local cooldown cache",
    )
    check.add_argument("--manifest", default="")
    check.add_argument("--cache", default="")
    check.add_argument("--cooldown-days", type=int, default=None)
    check.add_argument(
        "--timeout", type=float, default=tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS
    )
    check.add_argument("--tool", action="append", default=[])
    check.add_argument("--json", dest="as_json", action="store_true")

    verify = sub.add_parser(
        "verify",
        allow_abbrev=False,
        help="run live --version and --help flag/subcommand contract checks against expected pins",
    )
    verify.add_argument("--manifest", default="")
    verify.add_argument("tool", nargs="?", default="")
    verify.add_argument("--json", dest="as_json", action="store_true")

    advisory = sub.add_parser(
        "advisory",
        allow_abbrev=False,
        help="strictly offline advisory reader (delegates to shit.cli_tools)",
    )
    advisory.add_argument("--manifest", default="")
    advisory.add_argument("--cache", default="")
    advisory.add_argument("--cooldown-days", type=int, default=None)
    advisory.add_argument("--json", dest="as_json", action="store_true")

    reg = sub.add_parser(
        "registry-verify",
        allow_abbrev=False,
        help="verify pinned artifacts (delegates to shit.cli_registry)",
    )
    reg.add_argument("--manifest", default="")
    reg.add_argument("--json", dest="as_json", action="store_true")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    now: dt.datetime | None = None,
    stdout: Any = None,
    stderr: Any = None,
    fetcher: Callable[..., Any] | None = None,
    runner: Callable[..., Any] | None = None,
    finder: Callable[
        [str, Mapping[str, str]], str | None
    ] = tools_registry.find_trusted_binary,
    allow_loopback: bool = False,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    active_env = os.environ if env is None else env
    active_now = dt.datetime.now(dt.UTC) if now is None else now
    try:
        args = build_parser().parse_args(argv)
        if args.action == "advisory":
            fwd = ["advisory"]
            if args.manifest:
                fwd += ["--manifest", args.manifest]
            if args.cache:
                fwd += ["--cache", args.cache]
            if args.cooldown_days is not None:
                fwd += ["--cooldown-days", str(args.cooldown_days)]
            if args.as_json:
                fwd.append("--json")
            return cli_tools.main(
                fwd, env=active_env, now=active_now, stdout=out, stderr=err
            )
        if args.action == "registry-verify":
            fwd = ["verify"]
            if args.manifest:
                fwd += ["--manifest", args.manifest]
            if args.as_json:
                fwd.append("--json")
            return cli_registry.main(fwd, env=active_env, stdout=out, stderr=err)

        manifest_path = (
            tools_registry.validate_file_path(
                args.manifest, "--manifest", env=active_env
            )
            if args.manifest
            else tools_registry.default_manifest_path(active_env)
        )
        manifest = tools_registry.load_manifest(manifest_path, required=False)

        if args.action == "check":
            cache_path = (
                tools_registry.validate_file_path(args.cache, "--cache", env=active_env)
                if args.cache
                else tools_registry.default_cache_path(active_env)
            )
            cache = check_updates(
                manifest,
                active_env,
                cache_path=cache_path,
                now=active_now,
                cooldown_days=args.cooldown_days,
                timeout=args.timeout,
                only_tools=args.tool,
                fetcher=fetcher,
                runner=runner,
                finder=finder,
                allow_loopback=allow_loopback,
            )
            checked_names = set(args.tool) if args.tool else set(cache.tools)
            has_unavailable = any(
                entry.status == "unavailable"
                for name, entry in cache.tools.items()
                if name in checked_names
            )
            exit_code = FAILED_CLOSED if has_unavailable else OK
            if args.as_json:
                payload = {
                    "ok": not has_unavailable,
                    "schema_version": cache.schema_version,
                    "checked_at": cache.checked_at,
                    "cooldown_days": cache.cooldown_days,
                    "cache_path": str(cache_path),
                    "tools": {
                        name: asdict(entry)
                        for name, entry in sorted(cache.tools.items())
                    },
                }
                print(_json_line(payload), file=out)
                return exit_code
            for name, entry in sorted(cache.tools.items()):
                installed = entry.installed_version or "-"
                latest = entry.latest_version or "-"
                detail = f" ({entry.error})" if entry.error else ""
                print(
                    f"{entry.status:<20} {name:<16} installed={installed} latest={latest}{detail}",
                    file=out,
                )
            return exit_code

        selected = [args.tool] if args.tool else []
        results, exit_code = verify_tools_live(
            manifest,
            active_env,
            tool_names=selected,
            runner=runner,
            finder=finder,
        )
        if args.as_json:
            payload = {
                "ok": exit_code == OK,
                "mode": "live",
                "results": [asdict(r) for r in results],
            }
            print(_json_line(payload), file=out)
            return exit_code
        for r in results:
            ver = r.installed_version or "-"
            suffix = f" ({'; '.join(r.issues)})" if r.issues else ""
            print(f"{r.status:<12} {r.name:<16} version={ver}{suffix}", file=out)
        return exit_code
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else OK
    except ShitError as exc:
        code = exc.code if exc.code in _cli.ALL_MESSAGES else INTERNAL
        print(f"shit: {_cli.ALL_MESSAGES[code]} (exit {code})", file=err)
        return code
    except (ValueError, OSError, LookupError, TypeError):
        print(f"shit: {_cli.ALL_MESSAGES[USAGE]} (exit {USAGE})", file=err)
        return USAGE


if __name__ == "__main__":
    raise SystemExit(main())
