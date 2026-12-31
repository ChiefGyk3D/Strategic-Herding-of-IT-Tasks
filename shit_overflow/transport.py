# SPDX-License-Identifier: Apache-2.0
"""Single-attempt bearer POST with a pinned destination and bounded response."""

import contextlib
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


# A system resolver call cannot be canceled. Only the resolver thread and
# its own slot stay occupied if the call outlives the exchange.
_resolver_slots = threading.BoundedSemaphore(8)


def _public_address(host, port, deadline):
    if overflow.is_public_ip(host):
        return host
    answers = []

    def resolve():
        try:
            _remaining(deadline)
            answers.extend(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except Exception:  # noqa: BLE001 - keep resolver errors out of thread logs
            answers.clear()
            return
        finally:
            _resolver_slots.release()

    if not _resolver_slots.acquire(blocking=False):
        raise OverflowError("resolver busy")
    try:
        resolver = threading.Thread(target=resolve, daemon=True)
        resolver.start()
    except RuntimeError:
        _resolver_slots.release()
        raise
    resolver.join(_remaining(deadline))
    if resolver.is_alive():
        raise TimeoutError
    if not answers or not all(overflow.is_public_ip(a[4][0]) for a in answers):
        raise OverflowError("endpoint address refused")
    return answers[0][4][0]


class _ExchangeSocket:
    """Retain the socket even when urllib hands ownership to a response file."""

    def __init__(self, deadline):
        self.deadline = deadline
        self.sock = None

    def refresh(self):
        try:
            self.sock.settimeout(_remaining(self.deadline))
        except TimeoutError:
            self.abort()
            raise

    def abort(self):
        sock = self.sock
        if sock is not None:
            # close alone leaves the descriptor open while makefile() owns it.
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()

    def dial(self, ip, port):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        raw = socket.socket(family, socket.SOCK_STREAM)
        # Publish before checking time so a concurrent expiry cannot miss us.
        self.sock = raw
        try:
            raw.settimeout(_remaining(self.deadline))
            raw.connect((ip, port))
            return raw
        except Exception:
            raw.close()
            raise


class _DeadlineMixin:
    def __init__(self, *args, deadline, exchange=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.exchange = exchange or _ExchangeSocket(deadline)

    def send(self, data):
        if self.sock is None:
            self.connect()
        self.exchange.sock = self.sock
        self.exchange.refresh()
        super().send(data)

    def getresponse(self):
        self.exchange.refresh()
        return super().getresponse()


class _LoopbackConnection(_DeadlineMixin, http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # HTTPConnection.connect calls this hook with a validated numeric IP.
        dial = self.exchange.dial
        self._create_connection = lambda address, *_: dial(*address)


class _PinnedHTTPSConnection(_DeadlineMixin, http.client.HTTPSConnection):
    def connect(self):
        if self._tunnel_host:
            raise OverflowError("proxy refused")
        ip = _public_address(self.host, self.port, self.exchange.deadline)
        raw = self.exchange.dial(ip, self.port)
        try:
            raw.settimeout(_remaining(self.exchange.deadline))
            self.sock = self._context.wrap_socket(
                raw, server_hostname=self.host, do_handshake_on_connect=False
            )
        except Exception:
            raw.close()
            raise
        # TLS owns the descriptor now. Register it before the blocking handshake.
        self.exchange.sock = self.sock
        try:
            self.exchange.refresh()
            self.sock.do_handshake()
            self.exchange.refresh()
        except Exception:
            self.close()
            raise


class _LoopbackHandler(urllib.request.HTTPHandler):
    def __init__(self, exchange):
        super().__init__()
        self.exchange = exchange

    def http_open(self, req):
        return self.do_open(
            _LoopbackConnection,
            req,
            deadline=self.exchange.deadline,
            exchange=self.exchange,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, exchange):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        super().__init__(context=context)
        self.exchange = exchange

    def https_open(self, req):
        return self.do_open(
            _PinnedHTTPSConnection,
            req,
            context=self._context,
            deadline=self.exchange.deadline,
            exchange=self.exchange,
        )


def _read(response, limit, exchange):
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
    while len(data) <= limit and not response.isclosed():
        exchange.refresh()
        chunk = response.read1(min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    if len(data) > limit or (length is not None and len(data) != length):
        raise OverflowError("response refused")
    return bytes(data)


def _exchange(url, body, key, limit, exchange):
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    request.add_unredirected_header("Authorization", "Bearer " + key)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        _PinnedHTTPSHandler(exchange),
        _LoopbackHandler(exchange),
    )
    try:
        response = opener.open(request, timeout=_remaining(exchange.deadline))
    except urllib.error.HTTPError as error:
        error.close()
        raise
    with response:
        return _read(response, limit, exchange)


# Bound exchange workers independently of the resolver cap.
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
    exchange = _ExchangeSocket(deadline)
    result = []

    def run():
        try:
            result.append(_exchange(url, body, key, max_response_bytes, exchange))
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
        exchange.abort()
        raise OverflowError("deadline exceeded")
    if not result:
        raise OverflowError("exchange failed")
    return result[0]
