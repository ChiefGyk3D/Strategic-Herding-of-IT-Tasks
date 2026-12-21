# SPDX-License-Identifier: Apache-2.0
"""Live HTTPS transport for the optional overflow provider (docs/overflow.md).

The `shit` package stays network-free. This launcher owns the only `urllib` and `ssl` use and hands
`post` to `shit.overflow.generate` as its transport. Import it and call `generate`, or pass `post` yourself.
"""

from __future__ import annotations

import os
import sys

if __name__ == "__main__":
    # Exclude the current directory, script directory and PYTHONPATH on direct use.
    _root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    _prefixes = tuple(
        os.path.realpath(p) + os.sep for p in (sys.prefix, sys.base_prefix)
    )
    _excluded = {
        os.path.realpath(p) for p in os.environ.get("PYTHONPATH", "").split(os.pathsep)
    }
    _excluded.add(os.path.dirname(os.path.realpath(__file__)))
    sys.path[:] = [_root] + [
        p
        for p in sys.path
        if os.path.isabs(p)
        and os.path.realpath(p).startswith(_prefixes)
        and os.path.realpath(p) not in _excluded
    ]

import http.client
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

from shit import overflow
from shit.overflow import OverflowError


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise OverflowError("redirect refused")

    def http_error_302(self, req, fp, code, msg, headers):
        fp.close()
        raise OverflowError("redirect refused")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _resolve_public_ips(host, port):
    """Resolve host and require every answer to be a globally routable IP."""
    if overflow.is_public_ip(host):
        return (host,)
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = []
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip = sockaddr[0]
        if not overflow.is_public_ip(ip):
            raise OverflowError("endpoint address refused")
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise OverflowError("endpoint address refused")
    return tuple(ips)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Resolve, require public IPs, and pin TCP to the validated IP with TLS SNI verification."""

    def connect(self):
        if self._tunnel_host:
            raise OverflowError("proxy refused")
        ips = _resolve_public_ips(self.host, self.port)
        last_error = None
        raw = None
        for ip in ips:
            try:
                raw = socket.create_connection(
                    (ip, self.port), self.timeout, self.source_address
                )
                break
            except OSError as exc:
                last_error = exc
        if raw is None:
            raise last_error or OSError("connection failed")
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


def _exchange(message, deadline, max_bytes):
    """One bounded HTTPS POST. Returns the raw body bytes."""
    request = urllib.request.Request(
        message.url, data=message.body, headers={"Content-Type": "application/json"}
    )
    request.add_unredirected_header("Authorization", message.authorization)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        _PinnedHTTPSHandler(context=ssl.create_default_context()),
    )
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    try:
        response = opener.open(request, timeout=remaining)
    except urllib.error.HTTPError as error:
        error.close()
        raise
    with response:
        if not 200 <= response.status < 300:
            raise ValueError
        length = response.headers.get("Content-Length")
        if length is not None and (
            not re.fullmatch("[0-9]+", length) or int(length) > max_bytes
        ):
            raise ValueError
        data = bytearray()
        while len(data) <= max_bytes:
            if time.monotonic() >= deadline:
                raise TimeoutError
            chunk = response.read1(max_bytes + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > max_bytes or (length is not None and len(data) != int(length)):
            raise ValueError
    return bytes(data)


# Socket timeouts alone do not bound name resolution or trickled headers.
_slots = threading.BoundedSemaphore(8)


def post(message, *, timeout, max_bytes):
    """Transport for `shit.overflow.generate`: return the raw response body or raise OverflowError."""
    overflow.validate_endpoint(message.url)
    if (
        type(timeout) not in (int, float)
        or not 0 < timeout <= 300
        or type(max_bytes) is not int
        or not 0 < max_bytes <= 1048576
    ):
        raise OverflowError("invalid transport limits")
    deadline = time.monotonic() + timeout
    result = []

    def run():
        try:
            result.append(_exchange(message, deadline, max_bytes))
        except Exception:  # noqa: BLE001 - never print a worker traceback
            return
        finally:
            _slots.release()

    if not _slots.acquire(blocking=False):
        raise OverflowError("transport busy")
    worker = threading.Thread(target=run, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        _slots.release()
        raise OverflowError("transport unavailable") from None
    worker.join(max(0, deadline - time.monotonic()))
    if worker.is_alive() or time.monotonic() >= deadline:
        raise OverflowError("deadline exceeded")
    if not result:
        raise OverflowError("exchange failed")
    return result[0]


def generate(prompt, cfg, **kwargs):
    """`shit.overflow.generate` with the live HTTPS transport."""
    return overflow.generate(prompt, cfg, transport=post, **kwargs)
