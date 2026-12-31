# SPDX-License-Identifier: Apache-2.0
"""Single-attempt bearer POST with a pinned destination and bounded response."""

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

from shit import config, overflow
from shit.overflow import OverflowError


def validate_url(url, allowed_hosts, *, _test_loopback=False):
    """Validate the exact destination before a caller obtains credentials."""
    parts = config.parse_endpoint(url)
    if not parts or type(_test_loopback) is not bool:
        raise OverflowError("invalid endpoint")
    scheme, host, _, path = parts
    if (
        type(allowed_hosts) not in (list, tuple, set, frozenset)
        or any(type(name) is not str or not name.isascii() for name in allowed_hosts)
        or host.lower() not in {name.lower() for name in allowed_hosts}
    ):
        raise OverflowError("endpoint refused")
    for name in allowed_hosts:
        if _test_loopback:
            if not _loopback(name):
                raise OverflowError("invalid test host")
        else:
            authority = f"[{name}]" if ":" in name else name
            candidate = overflow.validate_endpoint(f"https://{authority}/v1")
            if config.parse_endpoint(candidate)[1] != name:
                raise OverflowError("invalid host")
    if not _test_loopback:
        return overflow.validate_endpoint(url)
    if (
        scheme != "http"
        or not _loopback(host)
        or (url.startswith("http://[") and ":" not in host)
        or any(part in (".", "..") for part in path.split("/"))
    ):
        raise OverflowError("invalid test endpoint")
    return url


def _loopback(host):
    try:
        return "%" not in host and ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Intercept every 3xx before urllib processes Location or reads a body."""

    def redirect_request(self, req, *args, **kwargs):
        req.headers.clear()
        req.unredirected_hdrs.clear()
        raise OverflowError("redirect refused")

    def http_response(self, req, response):
        if 300 <= response.status < 400:
            response.close()
            self.redirect_request(req)
        return response

    https_response = http_response


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def _public_address(host, port):
    if overflow.is_public_ip(host):
        return host
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not answers or not all(overflow.is_public_ip(a[4][0]) for a in answers):
        raise OverflowError("endpoint address refused")
    return answers[0][4][0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, deadline, **kwargs):
        super().__init__(*args, **kwargs)
        self.deadline = deadline

    def connect(self):
        if self._tunnel_host:
            raise OverflowError("proxy refused")
        _remaining(self.deadline)
        ip = _public_address(self.host, self.port)
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        # Connect a numeric socket directly so there is no second resolver call.
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(_remaining(self.deadline))
            raw.connect((ip, self.port))
            raw.settimeout(_remaining(self.deadline))
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
            self.sock.settimeout(_remaining(self.deadline))


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, deadline):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        super().__init__(context=context)
        self.deadline = deadline

    def https_open(self, req):
        return self.do_open(
            _PinnedHTTPSConnection, req, context=self._context, deadline=self.deadline
        )


def _read(response, limit, deadline):
    if not 200 <= response.status < 300:
        raise OverflowError("request refused")
    length = response.length
    if length is not None and not 0 <= length <= limit:
        raise OverflowError("response refused")
    lengths = response.headers.get_all("Content-Length", [])
    if lengths and (
        len(lengths) != 1
        or not re.fullmatch("[0-9]+", lengths[0])
        or int(lengths[0]) != length
    ):
        raise OverflowError("response refused")
    data = bytearray()
    while len(data) <= limit:
        _remaining(deadline)
        chunk = response.read1(min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    if len(data) > limit or (length is not None and len(data) != length):
        raise OverflowError("response refused")
    return bytes(data)


def _exchange(url, body, key, limit, deadline):
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    request.add_unredirected_header("Authorization", "Bearer " + key)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(), _PinnedHTTPSHandler(deadline)
    )
    try:
        response = opener.open(request, timeout=_remaining(deadline))
    except urllib.error.HTTPError as error:
        error.close()
        raise
    with response:
        return _read(response, limit, deadline)


# Bound both caller latency and the number of stuck resolver or socket calls.
_slots = threading.BoundedSemaphore(8)


def post(
    url,
    allowed_hosts,
    body,
    key,
    timeout_seconds,
    max_response_bytes,
    *,
    _test_loopback=False,
) -> bytes:
    """Return response bytes or a fixed diagnostic without provider details."""
    validate_url(url, allowed_hosts, _test_loopback=_test_loopback)
    if (
        type(body) is not bytes
        or type(key) is not str
        or not re.fullmatch(r"[!-~]{1,4096}", key)
        or type(timeout_seconds) not in (int, float)
        or not 0 < timeout_seconds <= 300
        or type(max_response_bytes) is not int
        or not 0 < max_response_bytes <= 1048576
    ):
        raise OverflowError("invalid transport input")
    deadline = time.monotonic() + timeout_seconds
    result = []

    def run():
        try:
            result.append(_exchange(url, body, key, max_response_bytes, deadline))
        except Exception:  # noqa: BLE001 - sanitize every network failure
            # No tracebacks, URLs, credentials or provider error bodies escape.
            return
        finally:
            _slots.release()

    if not _slots.acquire(blocking=False):
        raise OverflowError("transport busy")
    try:
        worker = threading.Thread(target=run, daemon=True)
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
