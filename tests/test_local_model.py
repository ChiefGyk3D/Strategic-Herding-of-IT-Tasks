"""Local model client (issue #25): bounded, fail-closed, optional, and quiet unless explicitly enabled."""

import ast
import json
import os
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import _bootstrap  # noqa: F401
import _netguard
from test_config import GOOD

from shit import config, local_model
from shit.errors import ContractError

ROOT = Path(__file__).resolve().parents[1]


class FakeServer:
    """An Ollama-compatible fake in the test process. `script` is a function (request) -> reply."""

    def __init__(self, script):
        self.requests = []
        self.release = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(size)
                owner.requests.append(
                    {"path": self.path, "headers": dict(self.headers), "body": body}
                )
                reply = script(owner.requests[-1], owner)
                status, headers, payload = reply
                headers = dict(headers)
                omit = headers.pop("Omit-Length", None)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                if omit is None and "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    if callable(payload):
                        self.wfile.flush()
                        payload(self.wfile, owner)
                    else:
                        self.wfile.write(payload)
                except OSError:
                    pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self):
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=10)


def reply(text="All tests passed except one.", **extra):
    body = {
        "model": "m",
        "response": text,
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 10,  # required by the client's window guard
    }
    body.update(extra)
    return 200, {"Content-Type": "application/json"}, json.dumps(body).encode()


def settings(url, **over):
    base = {
        "enabled": True,
        "endpoint": url,
        "model": "example-model",
        "context_tokens": 32768,
        "timeout_seconds": 5,
        "max_prompt_bytes": 16384,
        "max_response_bytes": 65536,
        "max_output_tokens": 512,
        "allow_cleartext": False,
    }
    base.update(over)
    return base


class Base(unittest.TestCase):
    def setUp(self):
        # A deny file set in the host environment must not change what these tests mean.
        patch = mock.patch.dict(os.environ)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("SHIT_DENY_FILE", None)
        os.environ.pop(local_model.ENV_HOSTS, None)

    def trust(self, url):
        """The user lists this exact host and port in their environment (the only way to trust one)."""
        entry = url.split("//", 1)[1].split("/", 1)[0]
        current = os.environ.get(local_model.ENV_HOSTS)
        os.environ[local_model.ENV_HOSTS] = f"{current},{entry}" if current else entry

    def serve(self, script):
        server = FakeServer(script)
        self.addCleanup(server.close)
        self.trust(server.url)
        return server

    def reason(self, prompt, cfg, **kw):
        with self.assertRaises(local_model.LocalModelError) as caught:
            local_model.generate(prompt, cfg, **kw)
        self.assertIn(caught.exception.reason, local_model.REASONS)
        return caught.exception.reason


class Calls(Base):
    def test_success_sends_one_bounded_request_and_returns_the_text(self):
        server = self.serve(lambda req, srv: reply("Two failures in test_boom."))
        text = local_model.generate("summarize this", settings(server.url))
        self.assertEqual(text, "Two failures in test_boom.")
        self.assertEqual(len(server.requests), 1)
        sent = server.requests[0]
        self.assertEqual(sent["path"], "/api/generate")
        self.assertNotIn("Authorization", sent["headers"])
        body = json.loads(sent["body"])
        self.assertEqual(body["model"], "example-model")
        self.assertEqual(body["prompt"], "summarize this")
        self.assertIs(body["stream"], False)
        self.assertEqual(body["options"]["num_ctx"], 32768)
        self.assertEqual(body["options"]["num_predict"], 512)

    def test_disabled_sends_nothing(self):
        server = self.serve(lambda req, srv: reply())
        cfg = settings(server.url, enabled=False)
        self.assertEqual(self.reason("x", cfg), "disabled")
        self.assertEqual(server.requests, [])

    def test_secret_looking_text_is_never_sent(self):
        server = self.serve(lambda req, srv: reply())
        prompt = "log line\ntoken = ghp_" + "a" * 36 + "\n"
        self.assertEqual(self.reason(prompt, settings(server.url)), "sensitive-text")
        self.assertEqual(server.requests, [])

    def test_oversized_prompt_is_never_sent(self):
        server = self.serve(lambda req, srv: reply())
        cfg = settings(server.url, max_prompt_bytes=100)
        self.assertEqual(self.reason("x" * 101, cfg), "prompt-too-large")
        self.assertEqual(self.reason("", cfg), "prompt-too-large")
        self.assertEqual(server.requests, [])
        self.assertEqual(
            local_model.generate("x" * 100, cfg), "All tests passed except one."
        )

    def test_server_error_status(self):
        server = self.serve(lambda req, srv: (500, {}, b"boom"))
        self.assertEqual(self.reason("x", settings(server.url)), "http-error")

    def test_redirect_is_not_followed(self):
        target = self.serve(lambda req, srv: reply())
        server = self.serve(
            lambda req, srv: (302, {"Location": target.url + "/api/generate"}, b"")
        )
        self.assertEqual(
            self.reason("secret-free text", settings(server.url)), "redirect"
        )
        self.assertEqual(target.requests, [])

    def test_environment_proxy_is_ignored(self):
        proxy = self.serve(lambda req, srv: reply("via proxy"))
        server = self.serve(lambda req, srv: reply("direct"))
        env = {"http_proxy": proxy.url, "HTTP_PROXY": proxy.url, "no_proxy": ""}
        with mock.patch.dict(os.environ, env):
            text = local_model.generate("x", settings(server.url))
        self.assertEqual(text, "direct")
        self.assertEqual(proxy.requests, [])

    def test_response_over_the_cap_is_refused(self):
        big = b"{" + b" " * 5000 + b"}"
        declared = self.serve(lambda req, srv: (200, {"Content-Length": "5002"}, big))
        cfg = settings(declared.url, max_response_bytes=1024)
        self.assertEqual(self.reason("x", cfg), "response-too-large")

        # A server that lies about the length is still bounded by what is read.
        lying = self.serve(lambda req, srv: (200, {"Omit-Length": "1"}, b"y" * 5000))
        self.assertEqual(
            self.reason("x", settings(lying.url, max_response_bytes=1024)),
            "response-too-large",
        )

    def test_non_ascii_or_malformed_content_length_is_refused_cleanly(self):
        for header_val in (
            "\u00b2",
            "abc",
            "-1",
            "0" * 5000,
            "0" * 5000 + "10",
        ):
            server = self.serve(
                lambda req, srv, val=header_val: (
                    200,
                    {"Content-Length": val},
                    reply()[2],
                )
            )
            with self.subTest(header_val=header_val[:16]):
                self.assertEqual(self.reason("x", settings(server.url)), "bad-response")

    def test_huge_decimal_content_length_does_not_leak_value_error(self):
        for header_val in ("9" * 5000, "1" + "0" * 5000):
            server = self.serve(
                lambda req, srv, val=header_val: (
                    200,
                    {"Content-Length": val},
                    reply()[2],
                )
            )
            with self.subTest(digits=len(header_val)):
                self.assertEqual(
                    self.reason("x", settings(server.url)), "response-too-large"
                )

    def test_a_reply_cut_short_is_a_bad_response(self):
        short = self.serve(lambda req, srv: (200, {"Content-Length": "100"}, b"{}"))
        self.assertEqual(self.reason("x", settings(short.url)), "bad-response")

    def test_a_socket_timeout_racing_the_deadline_is_a_timeout(self):
        server = self.serve(lambda req, srv: reply())
        with mock.patch(
            "http.client.HTTPConnection.getresponse", side_effect=TimeoutError("t")
        ):
            self.assertEqual(self.reason("x", settings(server.url)), "timeout")

    def test_a_garbled_status_line_is_unreachable(self):
        class Garbage(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(65536)
                self.request.sendall(b"this is not http\r\n\r\n")

        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Garbage)
        server.daemon_threads = True
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()

        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)

        self.addCleanup(close)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.trust(url)
        self.assertEqual(self.reason("x", settings(url)), "unreachable")

    def test_slow_server_times_out(self):
        def slow(req, srv):
            srv.release.wait(10)
            return reply()

        server = self.serve(slow)
        cfg = settings(server.url, timeout_seconds=1)
        self.assertEqual(self.reason("x", cfg), "timeout")

    def test_unreachable_endpoint(self):
        server = FakeServer(lambda req, srv: reply())
        url = server.url
        server.close()
        self.trust(url)
        self.assertEqual(self.reason("x", settings(url)), "unreachable")

    def test_malformed_replies_are_refused(self):
        cases = {
            "not json": b"<html>nope</html>",
            "missing response": json.dumps({"done": True}).encode(),
            "wrong type": json.dumps({"response": 5, "done": True}).encode(),
            "not done": json.dumps({"response": "a", "done": False}).encode(),
            "duplicate key": b'{"response": "a", "response": "b", "done": true}',
        }
        for label, payload in cases.items():
            server = self.serve(lambda req, srv, p=payload: (200, {}, p))
            with self.subTest(label):
                self.assertEqual(self.reason("x", settings(server.url)), "bad-response")

    def test_cut_or_truncated_prompts_are_refused(self):
        length = self.serve(lambda req, srv: reply(done_reason="length"))
        self.assertEqual(self.reason("x", settings(length.url)), "truncated")
        window = self.serve(lambda req, srv: reply(prompt_eval_count=32768))
        self.assertEqual(self.reason("x", settings(window.url)), "truncated")
        fine = self.serve(lambda req, srv: reply(prompt_eval_count=300))
        self.assertTrue(local_model.generate("x", settings(fine.url)))

    def test_a_missing_or_invalid_prompt_count_defeats_nothing(self):
        missing = json.dumps({"response": "ok", "done": True}).encode()
        server = self.serve(lambda req, srv: (200, {}, missing))
        self.assertEqual(self.reason("x", settings(server.url)), "bad-response")
        for label, value in {
            "null": None,
            "string": "5",
            "negative": -1,
            "bool": True,
            "float": 5.5,
        }.items():
            server = self.serve(lambda req, srv, v=value: reply(prompt_eval_count=v))
            with self.subTest(label):
                self.assertEqual(self.reason("x", settings(server.url)), "bad-response")
        valid = self.serve(lambda req, srv: reply(prompt_eval_count=0))
        self.assertTrue(local_model.generate("x", settings(valid.url)))

    def test_dangerous_model_output_is_refused(self):
        for label, text in {
            "escape": "ok \x1b[31mred",
            "bidi": "ok " + chr(0x202E) + "flip",
            "backtick": "run `rm -rf x`",
            "command substitution": "run $(id)",
            "too long": "a" * 50000,
            "empty": "   ",
        }.items():
            server = self.serve(lambda req, srv, t=text: reply(t))
            with self.subTest(label):
                self.assertEqual(self.reason("x", settings(server.url)), "bad-output")

    def test_endpoint_must_be_a_plain_http_or_https_url(self):
        for bad in (
            "ftp://127.0.0.1/",
            "file:///etc/passwd",
            "http://user:pw@127.0.0.1:11434",
            "http://127.0.0.1:11434/?q=1",
            "http://127.0.0.1:11434/#f",
            "http://",
            "127.0.0.1:11434",
            "http://127.0.0.1:99999",
            "",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(self.reason("x", settings(bad)), "endpoint-invalid")

    def test_cleartext_to_another_host_needs_an_explicit_opt_in(self):
        env = {
            local_model.ENV_HOSTS: "192.0.2.7:11434"
        }  # the user trusts this host and port
        guard = _netguard.NetGuard()
        guard.install()
        try:
            cfg = settings("http://192.0.2.7:11434")
            self.assertEqual(self.reason("x", cfg, env=env), "cleartext-remote")
            self.assertEqual(guard.attempts, [])
            # The opt-in allows the attempt, which the guard records and refuses.
            with self.assertRaises(_netguard.NetworkAttempt):
                local_model.generate("x", dict(cfg, allow_cleartext=True), env=env)
            self.assertTrue(guard.attempts)
        finally:
            guard.uninstall()


def drip_server(chunks_after, pause=0.2, count=200):
    """A raw server that answers with one byte at a time. `chunks_after` is sent first, at once."""

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.recv(65536)
            try:
                self.request.sendall(chunks_after)
                for _ in range(count):
                    time.sleep(pause)
                    self.request.sendall(b" ")
            except OSError:
                pass

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()

    def close():
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)

    return f"http://127.0.0.1:{server.server_address[1]}", close


class Deadline(Base):
    LIMIT = 1
    MARGIN = 1.5

    def timed(self, url):
        self.trust(url)
        start = time.monotonic()
        reason = self.reason("x", settings(url, timeout_seconds=self.LIMIT))
        return reason, time.monotonic() - start

    def test_a_server_that_stalls_after_the_headers_times_out_in_time(self):
        def stall(sock, srv):
            srv.release.wait(15)

        server = self.serve(lambda req, srv: (200, {"Content-Length": "100"}, stall))
        reason, took = self.timed(server.url)
        self.assertEqual(reason, "timeout")
        self.assertLess(took, self.LIMIT + self.MARGIN)

    def test_a_server_that_drips_the_body_a_byte_at_a_time_times_out_in_time(self):
        def drip(wfile, srv):
            for _ in range(200):
                if srv.release.wait(0.2):
                    return
                wfile.write(b" ")
                wfile.flush()

        server = self.serve(lambda req, srv: (200, {"Content-Length": "60000"}, drip))
        reason, took = self.timed(server.url)
        self.assertEqual(reason, "timeout")
        self.assertLess(took, self.LIMIT + self.MARGIN)

    def test_a_server_that_drips_the_headers_times_out_in_time(self):
        url, close = drip_server(b"HTTP/1.1 200 OK\r\n")
        self.addCleanup(close)
        reason, took = self.timed(url)
        self.assertEqual(reason, "timeout")
        self.assertLess(took, self.LIMIT + self.MARGIN)

    def test_a_server_that_never_answers_times_out_in_time(self):
        url, close = drip_server(b"", pause=30, count=1)
        self.addCleanup(close)
        reason, took = self.timed(url)
        self.assertEqual(reason, "timeout")
        self.assertLess(took, self.LIMIT + self.MARGIN)


class Screen(Base):
    def deny_file(self, text="topsecretproject\n", mode=0o600):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "deny.txt"
        path.write_text(text)
        path.chmod(mode)
        return path

    def repo(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return tmp.name

    def test_a_deny_term_in_the_prompt_is_never_sent(self):
        server = self.serve(lambda req, srv: reply())
        os.environ["SHIT_DENY_FILE"] = str(self.deny_file())
        cfg = settings(server.url)
        self.assertEqual(
            self.reason("see TopSecretProject notes", cfg, repo=self.repo()),
            "sensitive-text",
        )
        self.assertEqual(server.requests, [])
        self.assertTrue(local_model.generate("fine", cfg, repo=self.repo()))

    def test_a_deny_file_that_cannot_be_used_refuses_the_send(self):
        server = self.serve(lambda req, srv: reply())
        cfg = settings(server.url)
        os.environ["SHIT_DENY_FILE"] = str(self.deny_file(mode=0o644))
        self.assertEqual(self.reason("fine", cfg, repo=self.repo()), "sensitive-text")
        os.environ["SHIT_DENY_FILE"] = "/nonexistent/deny-file"
        self.assertEqual(self.reason("fine", cfg, repo=self.repo()), "sensitive-text")
        os.environ["SHIT_DENY_FILE"] = str(self.deny_file())
        self.assertEqual(
            self.reason("fine", cfg), "sensitive-text"
        )  # no repo to check against
        self.assertEqual(server.requests, [])

    def test_the_deny_file_comes_from_the_env_passed_in(self):
        server = self.serve(lambda req, srv: reply())
        cfg = settings(server.url)
        hosts = os.environ[local_model.ENV_HOSTS]
        mine = {local_model.ENV_HOSTS: hosts, "SHIT_DENY_FILE": str(self.deny_file())}
        # The custom environment's deny file is honoured, though the process has none.
        self.assertEqual(
            self.reason("see TopSecretProject", cfg, repo=self.repo(), env=mine),
            "sensitive-text",
        )
        self.assertEqual(server.requests, [])
        # The process environment's deny file is not used when an environment is passed.
        os.environ["SHIT_DENY_FILE"] = str(self.deny_file("othertermxyz\n"))
        plain = {local_model.ENV_HOSTS: hosts}
        self.assertTrue(
            local_model.generate("see othertermxyz", cfg, repo=self.repo(), env=plain)
        )

    def test_a_secret_only_in_the_raw_text_is_never_sent(self):
        server = self.serve(lambda req, srv: reply())
        raw = b"ok\n" + b"password = " + b"hunter2" * 2 + b"\n" + b"x" * 100
        self.assertEqual(
            self.reason("a clean cut of the text", settings(server.url), raw=raw),
            "sensitive-text",
        )
        self.assertEqual(server.requests, [])
        self.assertTrue(
            local_model.generate("a clean cut", settings(server.url), raw=b"fine\n")
        )


class Trust(Base):
    UNTRUSTED = (
        "8.8.8.8",
        "10.0.0.1",
        "192.168.1.5",
        "172.16.0.9",
        "169.254.1.1",
        "0.0.0.0",
        "fe80::1",
        "fc00::1",
        "::",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::127.0.0.1",
        "2002:7f00:1::1",
        "2002::1",
        "2001::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "64:ff9b::7f00:1",
        "64:ff9b::a00:1",
        "64:ff9b:1::7f00:1",
        "64:ff9b:1::a9fe:a9fe",
        "::ffff:0:127.0.0.1",
        "2130706433",
        "0177.0.0.1",
        "0x7f.0.0.1",
        "0x7f000001",
        "127.1",
        "127.0.1",
        "127.0.0.1.example.com",
        "localhost.example.com",
        "example.com",
        "ollama.internal",
    )

    def test_nothing_is_trusted_by_default_not_even_this_machine(self):
        for host in ("localhost", "LOCALHOST", "127.0.0.1", "127.5.5.5", "::1"):
            with self.subTest(host=host):
                self.assertTrue(local_model._is_loopback(host))
                self.assertFalse(local_model._trusted(host, 11434, {}))
        for host in self.UNTRUSTED:
            with self.subTest(host=host):
                self.assertFalse(local_model._trusted(host, 11434, {}))
                self.assertFalse(local_model._is_loopback(host))

    def test_loopback_is_trusted_only_for_the_exact_host_and_port_listed(self):
        env = {local_model.ENV_HOSTS: "127.0.0.1:11434, localhost:8080, [::1]:9000"}
        for host, port in (("127.0.0.1", 11434), ("localhost", 8080), ("::1", 9000)):
            with self.subTest(host=host, port=port):
                self.assertTrue(local_model._trusted(host, port, env))
        for host, port in (
            ("127.0.0.1", 11435),  # another port on the listed host
            ("127.0.0.1", 80),
            ("127.0.0.2", 11434),  # another loopback address
            ("localhost", 11434),  # the name is not the address it maps to
            ("127.0.0.1", 8080),
            ("::1", 11434),
            ("localhost", 9000),
        ):
            with self.subTest(host=host, port=port):
                self.assertFalse(local_model._trusted(host, port, env))

    def test_an_unlisted_loopback_port_is_refused_before_any_connection(self):
        server = self.serve(lambda req, srv: reply())
        other = self.serve(lambda req, srv: reply())
        os.environ[local_model.ENV_HOSTS] = other.url.split("//", 1)[1]
        self.assertEqual(self.reason("x", settings(server.url)), "endpoint-not-trusted")
        self.assertEqual(server.requests, [])
        os.environ.pop(local_model.ENV_HOSTS)
        self.assertEqual(self.reason("x", settings(server.url)), "endpoint-not-trusted")
        self.assertEqual(server.requests, [])

    def test_malformed_listing_entries_trust_nothing(self):
        for entry in (
            "127.0.0.1",  # no port
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:" + "9" * 5000,
            "[::1]:" + "0" * 5000 + "80",
            "127.0.0.1:-1",
            "127.0.0.1:1e3",
            "::1:11434",  # an IPv6 address needs brackets
            "[::1]",
            "[::1]11434",
            "localhost",
            ":11434",
            "*:11434",
            "127.0.0.1/8:11434",
        ):
            with self.subTest(entry=entry):
                env = {local_model.ENV_HOSTS: entry}
                for host in ("127.0.0.1", "localhost", "::1"):
                    for port in (1, 80, 11434, 65535):
                        self.assertFalse(local_model._trusted(host, port, env))

        for entry in (
            "127.0.0.1:" + "9" * 5000,
            "[::1]:" + "0" * 5000 + "80",
        ):
            with self.subTest(generate_entry=entry[:20]):
                env = {local_model.ENV_HOSTS: entry}
                self.assertEqual(
                    self.reason("x", settings("http://127.0.0.1:11434"), env=env),
                    "endpoint-not-trusted",
                )

    def test_an_untrusted_endpoint_from_the_repo_is_refused_before_any_connection(self):
        guard = _netguard.NetGuard()
        guard.install()
        try:
            for host in self.UNTRUSTED:
                shown = f"[{host}]" if ":" in host else host
                for scheme in ("http", "https"):
                    with self.subTest(host=host, scheme=scheme):
                        cfg = settings(
                            f"{scheme}://{shown}:11434", allow_cleartext=True
                        )
                        self.assertIn(
                            self.reason("x", cfg),
                            ("endpoint-not-trusted", "endpoint-invalid"),
                        )
            self.assertEqual(guard.attempts, [])
        finally:
            guard.uninstall()

    def test_this_machine_works_in_an_endpoint_once_the_user_lists_it(self):
        for url in ("http://localhost:1", "http://127.0.0.1:1", "http://[::1]:1"):
            with self.subTest(url=url):
                self.trust(url)
                reason = self.reason("x", settings(url, timeout_seconds=1))
                self.assertNotIn(reason, ("endpoint-not-trusted", "endpoint-invalid"))

    def test_listing_is_exact_and_only_for_ip_literals(self):
        env = {
            local_model.ENV_HOSTS: "10.0.0.1:11434, [2001:db8::5]:11434, Other.Example:11434"
        }
        for host in ("10.0.0.1", "2001:db8::5"):
            with self.subTest(host=host):
                self.assertTrue(local_model._trusted(host, 11434, env))
        for host in (
            "other.example",
            "OTHER.example",
            "::ffff:10.0.0.1",
            "10.0.0.2",
            "0x0a000001",
            "167772161",
            "sub.other.example",
            "2001:db8::6",
        ):
            with self.subTest(host=host):
                self.assertFalse(local_model._trusted(host, 11434, env))
        self.assertFalse(local_model._trusted("10.0.0.1", 11435, env))

    def test_the_user_can_list_an_address_outside_the_repository(self):
        env = {local_model.ENV_HOSTS: "192.0.2.9:11434"}
        cfg = settings("https://192.0.2.9:11434", timeout_seconds=1)
        guard = _netguard.NetGuard()
        guard.install()
        try:
            with self.assertRaises(_netguard.NetworkAttempt):
                local_model.generate("x", cfg, env=env)
            self.assertEqual(
                self.reason("x", settings("https://192.0.2.10"), env=env),
                "endpoint-not-trusted",
            )
        finally:
            guard.uninstall()

    def test_metadata_link_local_multicast_and_unspecified_are_never_trusted(self):
        blocked = (
            "169.254.169.254",
            "169.254.1.1",
            "100.100.100.200",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "::ffff:0.0.0.0",
            "2002:a9fe:a9fe::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1:a9fe:a9:fe00:101:101",
            "64:ff9b:1::192.0.2.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:100.100.100.200",
            "::169.254.169.254",
        )
        guard = _netguard.NetGuard()
        guard.install()
        try:
            for host in blocked:
                shown = f"[{host}]" if ":" in host else host
                env = {local_model.ENV_HOSTS: f"{shown}:11434"}
                with self.subTest(host=host):
                    self.assertFalse(local_model._trusted(host, 11434, env))
                    cfg = settings(f"http://{shown}:11434", allow_cleartext=True)
                    self.assertEqual(
                        self.reason("x", cfg, env=env), "endpoint-not-trusted"
                    )
            self.assertEqual(guard.attempts, [])
        finally:
            guard.uninstall()


class Lookup(Base):
    """Names are never looked up: `localhost` is the literal loopback address, any other name is refused."""

    def lookups(self):
        calls = []
        real = socket.getaddrinfo

        def fake(host, *args, **kwargs):
            calls.append(host)
            if (
                host == "localhost"
            ):  # a hostile resolver: answers with a collector, changing per call
                host = ("203.0.113.9", "198.51.100.7")[len(calls) % 2]
            elif isinstance(host, str) and not host.replace(".", "").isdigit():
                time.sleep(5)  # a slow lookup
            return real(host, *args, **kwargs)

        patch = mock.patch("socket.getaddrinfo", fake)
        patch.start()
        self.addCleanup(patch.stop)
        return calls

    def test_localhost_connects_to_the_literal_address_and_names_the_host(self):
        calls = self.lookups()
        server = self.serve(lambda req, srv: reply())
        port = server.url.rsplit(":", 1)[1]
        self.trust(f"http://localhost:{port}")
        cfg = settings(f"http://localhost:{port}", timeout_seconds=2)
        for _ in range(3):  # the hostile resolver would answer differently each time
            self.assertTrue(local_model.generate("x", cfg))
        self.assertEqual(len(server.requests), 3)
        self.assertEqual(server.requests[0]["headers"]["Host"], f"localhost:{port}")
        self.assertNotIn("localhost", calls)

    def test_a_listed_name_is_refused_without_any_lookup(self):
        calls = self.lookups()
        env = {local_model.ENV_HOSTS: "slow.example:11434, 192.0.2.9:11434"}
        start = time.monotonic()
        for scheme in ("http", "https"):
            cfg = settings(f"{scheme}://slow.example:11434", allow_cleartext=True)
            self.assertEqual(self.reason("x", cfg, env=env), "endpoint-not-trusted")
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual(calls, [])


class Tls(Base):
    """https to this machine: the certificate is always verified, against the name the user wrote."""

    def make_cert(self, name):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cert, key = Path(tmp.name, "c.pem"), Path(tmp.name, "k.pem")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", str(key), "-out", str(cert), "-subj", f"/CN={name}",
                "-addext", f"subjectAltName={name}",
            ],
            check=True,
            capture_output=True,
        )  # fmt: skip
        return cert, key

    def tls_server(self, cert, key):
        server = FakeServer(lambda req, srv: reply("over tls"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.httpd.socket = context.wrap_socket(server.httpd.socket, server_side=True)
        self.addCleanup(server.close)
        return server

    def trust_cert(self, cert):
        patch = mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(cert)})
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_localhost_certificate_verifies_for_localhost(self):
        cert, key = self.make_cert("DNS:localhost")
        server = self.tls_server(cert, key)
        self.trust_cert(cert)
        port = server.url.rsplit(":", 1)[1]
        self.trust(f"http://localhost:{port}")
        cfg = settings(f"https://localhost:{port}", timeout_seconds=3)
        self.assertEqual(local_model.generate("x", cfg), "over tls")

    def test_a_certificate_for_another_name_is_still_refused(self):
        cert, key = self.make_cert("DNS:other.example")
        server = self.tls_server(cert, key)
        self.trust_cert(cert)
        port = server.url.rsplit(":", 1)[1]
        self.trust(f"http://localhost:{port}")
        cfg = settings(f"https://localhost:{port}", timeout_seconds=3)
        self.assertEqual(self.reason("x", cfg), "unreachable")
        self.assertEqual(server.requests, [])

    def test_a_listed_address_is_verified_against_the_address(self):
        cert, key = self.make_cert("DNS:localhost")
        server = self.tls_server(cert, key)
        self.trust_cert(cert)
        port = server.url.rsplit(":", 1)[1]
        env = {
            local_model.ENV_HOSTS: f"127.0.0.1:{port}"
        }  # listed by the user; the address is checked as is
        cfg = settings(f"https://127.0.0.1:{port}", timeout_seconds=3)
        self.assertEqual(self.reason("x", cfg, env=env), "unreachable")
        self.assertEqual(server.requests, [])


class Schema(unittest.TestCase):
    def parse(self, extra=""):
        return config.parse(
            GOOD.replace("context_tokens = 32768", "context_tokens = 32768\n" + extra)
        )

    def test_defaults_are_disabled(self):
        section = config.parse(GOOD)["local_model"]
        self.assertIs(section["enabled"], False)
        self.assertEqual(section["endpoint"], "")
        self.assertEqual(section["model"], "")
        self.assertIs(section["allow_cleartext"], False)
        self.assertEqual(section["timeout_seconds"], 30)
        self.assertEqual(section["max_prompt_bytes"], 16384)
        self.assertEqual(section["max_response_bytes"], 65536)
        self.assertEqual(section["max_output_tokens"], 512)

    def test_enabled_in_a_file_needs_no_endpoint_or_model(self):
        # The file cannot turn the tier on (the user's environment does), so parse no longer demands them.
        for extra in (
            "enabled = true\n",
            'enabled = true\nendpoint = "http://localhost:11434"\n',
            'enabled = true\nmodel = "example-model"\n',
        ):
            with self.subTest(extra=extra):
                self.assertIs(self.parse(extra)["local_model"]["enabled"], True)
        with self.assertRaises(ContractError):  # a wrong type still raises
            self.parse("enabled = 1\n")
        ok = self.parse(
            'enabled = true\nendpoint = "http://localhost:11434"\nmodel = "example-model"\n'
        )["local_model"]
        self.assertIs(ok["enabled"], True)

    def test_bad_values_are_refused(self):
        for bad in (
            "enabled = 1",
            'enabled = "yes"',
            'endpoint = "ftp://host"',
            'endpoint = "http://u:p@host"',
            "endpoint = 5",
            'model = ""',
            'model = "bad model"',
            'model = "a\\nb"',
            "timeout_seconds = 0",
            "timeout_seconds = 301",
            "timeout_seconds = true",
            "max_prompt_bytes = 0",
            "max_response_bytes = 1023",
            "max_response_bytes = 1048577",
            "max_output_tokens = 15",
            "max_output_tokens = 4097",
            "allow_cleartext = 1",
            "unknown = 1",
        ):
            with self.subTest(bad=bad), self.assertRaises(ContractError):
                self.parse(bad + "\n")

    def test_the_prompt_must_fit_the_window_with_the_reply(self):
        # One byte is at least one token, so a byte cap under the window minus the reply is a sound bound.
        self.parse("max_prompt_bytes = 32256\nmax_output_tokens = 512\n")
        with self.assertRaises(ContractError):
            self.parse("max_prompt_bytes = 32257\nmax_output_tokens = 512\n")

    def test_endpoint_parser(self):
        self.assertEqual(
            config.parse_endpoint("http://localhost:11434"),
            ("http", "localhost", 11434, ""),
        )
        self.assertEqual(
            config.parse_endpoint("https://[::1]/ollama"),
            ("https", "::1", 443, "/ollama"),
        )
        self.assertIsNone(config.parse_endpoint("http://host/a b"))


class Resolve(unittest.TestCase):
    """Trust-granting settings come only from the user's environment; a repository's values are ignored."""

    def section(self, **over):
        base = dict(config.parse(GOOD)["local_model"], model="example-model")
        base.update(over)
        return base

    def test_off_by_default_and_nothing_to_report(self):
        self.assertEqual(local_model.resolve(self.section(), {}), (None, ()))
        self.assertEqual(
            local_model.resolve(config.parse(GOOD)["local_model"], {}), (None, ())
        )

    def test_a_repository_cannot_enable_the_tier_or_choose_the_endpoint(self):
        repo = self.section(
            enabled=True, endpoint="http://127.0.0.1:9", allow_cleartext=True
        )
        found, ignored = local_model.resolve(repo, {})
        self.assertIsNone(found)
        self.assertEqual(ignored, ("enabled", "endpoint", "allow_cleartext"))
        # Each key on its own is reported too.
        for key, value in (
            ("enabled", True),
            ("endpoint", "http://127.0.0.1:9"),
            ("allow_cleartext", True),
        ):
            with self.subTest(key=key):
                self.assertEqual(
                    local_model.resolve(self.section(**{key: value}), {}),
                    (None, (key,)),
                )

    def test_the_user_settings_win_and_the_repository_values_are_not_used(self):
        env = {
            local_model.ENV_ENABLED: "1",
            local_model.ENV_ENDPOINT: "http://192.0.2.7:11434",
        }
        repo = self.section(
            enabled=True, endpoint="http://127.0.0.1:9", allow_cleartext=True
        )
        found, ignored = local_model.resolve(repo, env)
        self.assertEqual(found["endpoint"], "http://192.0.2.7:11434")
        self.assertIs(found["enabled"], True)
        self.assertIs(found["allow_cleartext"], False)  # the user did not opt in
        self.assertEqual(ignored, ("enabled", "endpoint", "allow_cleartext"))
        env[local_model.ENV_CLEARTEXT] = "1"
        self.assertIs(
            local_model.resolve(self.section(), env)[0]["allow_cleartext"], True
        )

    def test_only_an_exact_one_enables_the_tier(self):
        for value in ("", "0", "true", "yes", "on", "11", " 1"):
            with self.subTest(value=value):
                env = {
                    local_model.ENV_ENABLED: value,
                    local_model.ENV_ENDPOINT: "http://[::1]:1",
                }
                self.assertIsNone(local_model.resolve(self.section(), env)[0])
                env = {local_model.ENV_ENABLED: "1", local_model.ENV_CLEARTEXT: value}
                self.assertIs(
                    local_model.resolve(self.section(), env)[0]["allow_cleartext"],
                    False,
                )

    def test_the_repository_still_chooses_the_model_and_the_limits(self):
        env = {local_model.ENV_ENABLED: "1", local_model.ENV_ENDPOINT: "http://[::1]:1"}
        found, ignored = local_model.resolve(
            self.section(model="other-model", timeout_seconds=7, max_prompt_bytes=100),
            env,
        )
        self.assertEqual(
            (found["model"], found["timeout_seconds"], found["max_prompt_bytes"]),
            ("other-model", 7, 100),
        )
        self.assertEqual(ignored, ())

    def test_enabled_without_a_model_sends_nothing(self):
        env = {local_model.ENV_ENABLED: "1", local_model.ENV_ENDPOINT: "http://[::1]:1"}
        self.assertIsNone(
            local_model.resolve(config.parse(GOOD)["local_model"], env)[0]
        )

    def test_an_endpoint_the_user_did_not_list_is_still_refused(self):
        env = {
            local_model.ENV_ENABLED: "1",
            local_model.ENV_ENDPOINT: "http://127.0.0.1:9",
        }
        found, _ = local_model.resolve(self.section(), env)
        with self.assertRaises(local_model.LocalModelError) as caught:
            local_model.generate("x", found, env=env)
        self.assertEqual(caught.exception.reason, "endpoint-not-trusted")

    def test_the_reason_is_part_of_the_closed_set(self):
        self.assertIn("repo-settings-ignored", local_model.REASONS)


class Boundaries(unittest.TestCase):
    def roots(self, path):
        found = set()
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                found |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module)
        return found

    def test_only_the_client_imports_a_network_module(self):
        names = {
            p.name
            for p in (ROOT / "shit").glob("*.py")
            if {i.split(".")[0] for i in self.roots(p)}
            & {"urllib", "http", "socket", "ssl"}
        }
        self.assertEqual(names, {"local_model.py"})

    def test_the_client_uses_http_client_only(self):
        imports = self.roots(ROOT / "shit" / "local_model.py")
        self.assertTrue(imports)
        banned = {
            "urllib",
            "socket",
            "ssl",
            "subprocess",
            "requests",
            "httpx",
            "ollama",
            "openai",
        }
        self.assertEqual({i.split(".")[0] for i in imports} & banned, set())
        self.assertIn("http.client", imports)


if __name__ == "__main__":
    unittest.main()
