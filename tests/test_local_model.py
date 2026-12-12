"""Local model client (issue #25): bounded, fail-closed, optional, and quiet unless explicitly enabled."""

import ast
import json
import os
import socketserver
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
    body = {"model": "m", "response": text, "done": True, "done_reason": "stop"}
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
    def serve(self, script):
        server = FakeServer(script)
        self.addCleanup(server.close)
        return server

    def reason(self, prompt, cfg):
        with self.assertRaises(local_model.LocalModelError) as caught:
            local_model.generate(prompt, cfg)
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

    def test_a_reply_cut_short_is_a_bad_response(self):
        short = self.serve(lambda req, srv: (200, {"Content-Length": "100"}, b"{}"))
        self.assertEqual(self.reason("x", settings(short.url)), "bad-response")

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
        guard = _netguard.NetGuard()
        guard.install()
        try:
            self.assertEqual(
                self.reason("x", settings("http://192.0.2.7:11434")), "cleartext-remote"
            )
            self.assertEqual(guard.attempts, [])
            # The opt-in allows the attempt, which the guard records and refuses.
            with self.assertRaises(_netguard.NetworkAttempt):
                local_model.generate(
                    "x", settings("http://192.0.2.7:11434", allow_cleartext=True)
                )
            self.assertTrue(guard.attempts)
        finally:
            guard.uninstall()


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

    def test_enabled_needs_an_endpoint_and_a_model(self):
        for extra in (
            "enabled = true\n",
            'enabled = true\nendpoint = "http://localhost:11434"\n',
            'enabled = true\nmodel = "example-model"\n',
        ):
            with self.subTest(extra=extra), self.assertRaises(ContractError):
                self.parse(extra)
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

    def test_the_client_uses_urllib_only(self):
        imports = self.roots(ROOT / "shit" / "local_model.py")
        self.assertTrue(imports)
        banned = {
            "http",
            "socket",
            "ssl",
            "subprocess",
            "requests",
            "httpx",
            "ollama",
            "openai",
        }
        self.assertEqual({i.split(".")[0] for i in imports} & banned, set())
        self.assertIn("urllib.request", imports)


if __name__ == "__main__":
    unittest.main()
