# SPDX-License-Identifier: Apache-2.0
"""Socket lifetime and wall-clock limits for the overflow transport."""

import io
import socket
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from shit.overflow import OverflowError
from shit_overflow import transport


class TransportTests(unittest.TestCase):
    def test_wrapping_transfers_socket_ownership_to_tls(self):
        raw = MagicMock(_closed=False)
        raw.close.side_effect = lambda: setattr(raw, "_closed", True)
        raw.__enter__.return_value = raw
        raw.__exit__.side_effect = lambda *_: raw.close()
        context = Mock()
        wrapped = context.wrap_socket.return_value
        connection = transport._PinnedHTTPSConnection(
            "api.example.invalid", context=context, deadline=time.monotonic() + 2
        )
        self.addCleanup(connection.close)
        with (
            patch.object(transport, "_public_address", return_value="93.184.216.34"),
            patch.object(socket, "socket", return_value=raw),
        ):
            connection.connect()
        raw.connect.assert_called_once_with(("93.184.216.34", 443))
        self.assertIs(context.wrap_socket.call_args.args[0], raw)
        self.assertEqual(
            context.wrap_socket.call_args.kwargs["server_hostname"], connection.host
        )
        self.assertIs(connection.sock, wrapped)
        self.assertFalse(raw._closed)
        raw.close.assert_not_called()
        wrapped.close.assert_not_called()
        connection.close()
        wrapped.close.assert_called_once_with()

    def loopback(self, wire, timeout):
        with patch.object(socket, "socket", return_value=wire):
            return transport.post(
                "http://127.0.0.1:8080/v1",
                ["127.0.0.1"],
                b"{}",
                "fake",
                timeout,
                16,
                _test_loopback=True,
            )

    def assert_slots_free(self):
        acquired = 0
        try:
            for _ in range(8):
                self.assertTrue(transport._slots.acquire(timeout=0.5))
                acquired += 1
        finally:
            for _ in range(acquired):
                transport._slots.release()

    def test_each_body_read_uses_the_remaining_budget(self):
        exchange = transport._ExchangeSocket(deadline=10)
        exchange.sock = Mock()
        response = Mock(status=200, length=2)
        response.headers.get_all.return_value = ["2"]
        response.isclosed.side_effect = [False, False, True]
        timeouts = []

        def read_chunk(size):
            timeouts.append(exchange.sock.settimeout.call_args.args[0])
            return b"x"

        response.read1.side_effect = read_chunk
        with patch.object(transport.time, "monotonic", side_effect=[5, 9]):
            self.assertEqual(transport._read(response, 16, exchange), b"xx")
        self.assertEqual(timeouts, [5, 1])

    def test_dripping_headers_stop_at_deadline_and_release_slot(self):
        stop = threading.Event()
        self.addCleanup(stop.set)

        class Drip(io.RawIOBase):
            chunks = 0

            def readable(self):
                return True

            def readinto(self, buffer):
                if self.chunks == 0:
                    data = b"HTTP/1.1 200 OK\r\nX-Slow: "
                elif self.chunks >= 200 or stop.wait(0.02):
                    return 0
                else:
                    data = b"x"
                self.chunks += 1
                buffer[: len(data)] = data
                return len(data)

        source = Drip()
        wire = Mock()
        wire.makefile.return_value = io.BufferedReader(source)
        wire.shutdown.side_effect = lambda how: stop.set()
        before = time.monotonic()
        with self.assertRaisesRegex(OverflowError, "deadline exceeded"):
            self.loopback(wire, 0.4)
        self.assertGreater(source.chunks, 1)
        self.assertLess(time.monotonic() - before, 1.5)
        wire.shutdown.assert_called_with(socket.SHUT_RDWR)
        self.assert_slots_free()

    def test_stalled_dns_does_not_exhaust_transport(self):
        resume = threading.Event()
        resolvers = []

        def stalled(*args, **kwargs):
            resolvers.append(threading.current_thread())
            resume.wait(10)
            return []

        with patch.object(socket, "getaddrinfo", stalled):
            try:
                for _ in range(8):
                    with self.assertRaisesRegex(OverflowError, "deadline exceeded"):
                        transport.post(
                            "https://api.example.invalid/v1",
                            ["api.example.invalid"],
                            b"{}",
                            "fake",
                            0.2,
                            16,
                        )
                self.assertEqual(len(resolvers), 8)
                self.assert_slots_free()
                wire = Mock()
                wire.makefile.return_value = io.BytesIO(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                )
                self.assertEqual(self.loopback(wire, 2), b"ok")
            finally:
                resume.set()
                for resolver in resolvers:
                    resolver.join(1)
