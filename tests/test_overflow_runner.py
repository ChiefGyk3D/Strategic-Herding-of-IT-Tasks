"""Lease-backed overflow calls against synthetic responses and a loopback server."""

import io
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import _netguard
from test_approval_leases import CLIENT, ISSUE, OWNER, TestSignerStub, trusted_ancestors

import shit_lease_broker as broker
from shit import approval_leases, audit_chain, cli, overflow, overflow_runner
from shit_overflow import transport

KEY = "OVERFLOW_TEST_API_KEY"
SECRET = "fake-provider-credential"
PROMPT = "sample question"
COST = 1024 + 2 * 64
REPO = ISSUE.split("#")[0]


def completion(content):
    return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


class RunnerCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(trusted_ancestors())
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = approval_leases.LeaseStore(root / "leases", TestSignerStub())
        self.enterContext(patch.dict(os.environ, {KEY: SECRET, "SHIT_DENY_FILE": ""}))
        self.provider = {
            "base_url": "http://127.0.0.1:8080/v1",
            "allowed_hosts": ["127.0.0.1"],
            "model": "demo",
            "pricing": {"input_usd_per_million": 1, "output_usd_per_million": 2},
            "timeout_seconds": 2,
            "max_response_bytes": 256,
            "max_prompt_bytes": 128,
            "max_output_tokens": 64,
            "max_input_tokens": 1024,
            "secrets_backend": "env",
            "secret_key": KEY,
            "data_classes_allowed": ["public", "internal"],
        }
        self.cfg = {
            "overflow": {"enabled": True, "providers": {"demo": self.provider}},
            "repos": {REPO: {"data_class": "public"}},
        }
        self.lease = self.grant()

    def grant(self, **changes):
        params = {
            "caller_uid": OWNER,
            "target_uid": CLIENT,
            "scope": "api-overflow",
            "issues": [ISSUE],
            "ttl_seconds": 300,
            "budget_microusd_cap": 10 * COST,
            "max_calls": 10,
            "note": "test",
        }
        return self.store.grant(**(params | changes))

    def call(self, **changes):
        params = {
            "lease_id": self.lease["lease_id"],
            "issue": ISSUE,
            "provider": "demo",
            "data_class": "public",
            "prompt": PROMPT,
            "_test_loopback": True,
        }
        return overflow_runner.run(self.store, self.cfg, CLIENT, **(params | changes))

    def check_debit(self, count):
        (row,) = self.store.list_leases(caller_uid=CLIENT)
        self.assertEqual(row["calls_used"], count)
        self.assertEqual(row["budget_microusd_spent"], count * COST)


class Refusals(RunnerCase):
    def setUp(self):
        super().setUp()
        self.guard = _netguard.NetGuard().install()
        self.addCleanup(self.guard.uninstall)
        self.read = self.enterContext(patch.object(overflow_runner, "_read_secret"))
        self.post = self.enterContext(patch.object(transport, "post"))

    def refuse(self, **changes):
        before = self.store.list_leases(caller_uid=CLIENT)
        with self.assertRaises(ValueError):
            self.call(**changes)
        self.assert_no_effects(before)

    def assert_no_effects(self, before):
        self.read.assert_not_called()
        self.post.assert_not_called()
        self.assertEqual(self.guard.attempts, [])
        self.assertEqual(self.store.list_leases(caller_uid=CLIENT), before)

    def refuse_cli(self, label):
        before = self.store.list_leases(caller_uid=CLIENT)
        args = [
            "overflow",
            "--config",
            "/client.toml",
            "--lease-id",
            self.lease["lease_id"],
            "--issue",
            ISSUE,
            "--provider",
            "demo",
            "--data-class",
            label,
        ]
        out, err = io.StringIO(), io.StringIO()

        def dispatch(client, action, fields):
            self.assertEqual(action, "overflow")
            self.assertEqual(fields["data_class"], label)
            return overflow_runner.run(
                self.store, self.cfg, CLIENT, **fields, _test_loopback=True
            )

        with (
            patch.object(broker, "read_config", return_value={}),
            patch.object(broker, "call", side_effect=dispatch) as call,
            patch("sys.stdin", io.TextIOWrapper(io.BytesIO(PROMPT.encode()))),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            self.assertEqual(cli.main(args), 12)
        call.assert_called_once()
        self.assertEqual(
            (out.getvalue(), err.getvalue()), ("", "shit: lease refused (exit 12)\n")
        )
        self.assert_no_effects(before)

    def test_public_caller_cannot_relax_source(self):
        with patch.dict(self.cfg):
            del self.cfg["repos"]
            self.refuse_cli("public")
        for repos in (
            {"org/other": {"data_class": "public"}},
            {REPO: {}},
            {REPO: {"data_class": "unknown"}},
            {REPO: {"data_class": "private"}},
            {REPO: {"data_class": "sensitive"}},
        ):
            with self.subTest(repos=repos), patch.dict(self.cfg, repos=repos):
                self.refuse_cli("public")
                self.refuse(prompt="classification: public\n" + PROMPT)

    def test_stricter_source_wins_in_both_directions(self):
        for direct, nested in (("public", "private"), ("sensitive", "public")):
            with self.subTest(direct=direct, nested=nested):
                self.cfg["repos"] = {REPO: {"data_class": direct}}
                self.cfg["dlp"] = {"repos": {REPO: {"data_class": nested}}}
                self.refuse()

    def test_prompt_headers_tighten_public_source(self):
        self.provider["data_classes_allowed"] = ["public"]
        for header in ("data_class", "sensitivity", "classification"):
            for label in ("internal", "private", "sensitive"):
                with self.subTest(header=header, label=label):
                    self.refuse(prompt=f"{header}: {label}\n" + PROMPT)

    def test_internal_source_requires_provider_permission(self):
        self.provider["data_classes_allowed"] = ["public"]
        self.cfg["repos"][REPO]["data_class"] = "internal"
        self.refuse()

    def test_data_classes(self):
        self.refuse_cli("private")
        for label in ("private", "sensitive", "unknown", None, ""):
            with self.subTest(label=label):
                self.refuse(data_class=label)
        self.provider["data_classes_allowed"] = ["public"]
        self.refuse(data_class="internal")
        self.refuse(prompt="data_class: private\n" + PROMPT)

    def test_binding_and_lifetime(self):
        self.refuse(lease_id=None)
        self.refuse(lease_id="0" * 32)
        self.refuse(issue="org/demo#13")
        self.cfg["repos"]["org/other"] = {"data_class": "public"}
        self.refuse(issue="org/other#12")
        self.refuse(lease_id=self.grant(scope="branch-push")["lease_id"])
        with patch("time.time", return_value=self.lease["expires_at"]):
            self.refuse()
        self.store.revoke(caller_uid=OWNER, lease_id=self.lease["lease_id"])
        self.refuse()

    def test_lease_and_config_caps(self):
        for cap, value in (("max_calls", 1), ("budget_microusd_cap", COST)):
            for source in ("lease", "config"):
                with self.subTest(cap=cap, source=source):
                    self.cfg.pop("budgets", None)
                    lease = (
                        self.grant(**{cap: value})
                        if source == "lease"
                        else self.grant()
                    )
                    self.store.authorize_lease(
                        caller_uid=CLIENT,
                        lease_id=lease["lease_id"],
                        scope="api-overflow",
                        issue=ISSUE,
                        cost_microusd=COST,
                    )
                    if source == "config":
                        self.cfg["budgets"] = {
                            "max_calls": 10,
                            "max_microusd": 10 * COST,
                        }
                        self.cfg["budgets"][
                            "max_calls" if cap == "max_calls" else "max_microusd"
                        ] = value
                    self.refuse(lease_id=lease["lease_id"])

    def test_required_settings_and_limits(self):
        for key in (
            "pricing",
            "max_response_bytes",
            "max_prompt_bytes",
            "max_output_tokens",
            "max_input_tokens",
            "timeout_seconds",
            "allowed_hosts",
            "data_classes_allowed",
        ):
            with self.subTest(key=key), patch.dict(self.provider):
                del self.provider[key]
                self.refuse()
        with patch.dict(self.provider["pricing"], output_usd_per_million=0):
            self.refuse()
        with patch.dict(self.provider, max_input_tokens=32):
            self.refuse()
        self.refuse(prompt="é" * 65)
        self.refuse(provider="absent")
        self.cfg["overflow"]["enabled"] = False
        self.refuse()

    def test_endpoint(self):
        self.refuse(_test_loopback=False)
        with patch.dict(self.provider, allowed_hosts=["127.0.0.2"]):
            self.refuse()
        with patch.dict(self.provider, base_url="ftp://127.0.0.1/v1"):
            self.refuse()


class Exchanges(RunnerCase):
    """Keep urllib, HTTPResponse and the real request serialization in the loop."""

    def test_server_loads_public_source_from_either_table(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "broker.toml"
        policy = f'''[leases]
broker_uid = {os.geteuid()}
operator_uid = {OWNER}
caller_uid = {CLIENT}
socket_path = "{root}/broker.sock"
store_path = "{root}/state"
signer = "external"
helper = "/example"
allowed_scopes = ["api-overflow"]
[overflow]
enabled = true
[overflow.providers.demo]
base_url = "https://example.invalid/v1"
allowed_hosts = ["example.invalid"]
model = "demo"
pricing = {{input_usd_per_million = 1, output_usd_per_million = 2}}
timeout_seconds = 2
max_response_bytes = 256
max_prompt_bytes = 128
max_output_tokens = 64
max_input_tokens = 1024
secrets_backend = "env"
secret_key = "{KEY}"
data_classes_allowed = ["public"]
'''
        for count, table in enumerate(("repos", "dlp.repos"), 1):
            with self.subTest(table=table), patch.object(broker, "_trusted_parent"):
                path.write_text(policy + f'[{table}."{REPO}"]\ndata_class = "public"\n')
                path.chmod(0o600)
                self.cfg = broker.read_config(path, server=True)
                with patch.object(transport, "post", return_value=completion("answer")):
                    self.assertEqual(
                        self.call(_test_loopback=False), {"content": "answer"}
                    )
                self.check_debit(count)

    def exchange(self, body, *, status=200, headers=None, fails=False):
        if headers is None:
            headers = f"Content-Length: {len(body)}"
        response = (
            f"HTTP/1.1 {status} Test\r\n{headers}\r\n\r\n".encode() + body
            if status
            else b""
        )
        wire = bytearray()

        def connect(connection):
            self.check_debit(1)
            connection.sock = Mock()
            connection.sock.makefile.return_value = io.BytesIO(response)
            connection.sock.sendall.side_effect = wire.extend

        logs = io.StringIO()
        with (
            patch(
                "http.client.HTTPConnection.connect", autospec=True, side_effect=connect
            ) as opened,
            redirect_stdout(logs),
            redirect_stderr(logs),
            self.assertNoLogs(),
        ):
            if fails:
                with self.assertRaises(ValueError) as caught:
                    self.call()
                logs.write(str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
            else:
                self.assertEqual(
                    self.call(data_class="internal"), {"content": "answer"}
                )
        opened.assert_called_once()
        self.assertEqual(wire.count(b"POST "), 1)
        self.assertIn(b"Authorization: Bearer " + SECRET.encode() + b"\r\n", wire)
        self.check_debit(1)
        logs.write(str(audit_chain.export_since(self.store.ledger)))
        for private in (SECRET, PROMPT):
            self.assertNotIn(private, logs.getvalue())
        return wire

    def test_content_and_charge(self):
        self.cfg["budgets"] = {"max_calls": 1, "max_microusd": COST}
        wire = self.exchange(completion("answer"))
        headers, body = wire.split(b"\r\n\r\n", 1)
        self.assertTrue(headers.startswith(b"POST /v1/chat/completions HTTP/"))
        payload = json.loads(body)
        self.assertEqual(payload["model"], "demo")
        self.assertEqual(payload["messages"], [{"role": "user", "content": PROMPT}])
        self.assertEqual(payload["max_tokens"], 64)
        self.assertNotIn(SECRET.encode(), body)

    def test_oversized_length(self):
        with patch("http.client.HTTPResponse.read1", return_value=b"") as read:
            self.exchange(completion("answer") + b" " * 256, fails=True)
        read.assert_not_called()

    def test_redirect_removes_credentials(self):
        request = urllib.request.Request("https://example.invalid/v1")
        request.add_header("Cookie", "value")
        request.add_unredirected_header("Authorization", "Bearer " + SECRET)
        response = Mock(status=307)
        with self.assertRaises(overflow.OverflowError):
            transport.NoRedirect().https_response(request, response)
        response.close.assert_called_once()
        self.assertFalse(request.has_header("Cookie"))
        self.assertFalse(request.has_header("Authorization"))

    def test_oversized_chunked_response(self):
        payload = completion("answer") + b" " * 256
        chunk = f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
        self.exchange(chunk, headers="Transfer-Encoding: chunked", fails=True)

    def test_cross_host_redirect(self):
        self.exchange(
            b"",
            status=302,
            headers="Location: http://127.0.0.2:8081/other\r\nContent-Length: 0",
            fails=True,
        )

    def test_error_no_retry(self):
        self.exchange(SECRET.encode(), status=503, fails=True)

    def test_disconnect_after_post_no_retry(self):
        self.exchange(b"", status=None, fails=True)

    def test_mixed_dns_no_connect(self):
        self.provider.update(
            base_url="https://example.invalid/v1", allowed_hosts=["example.invalid"]
        )
        addresses = [(2, 1, 6, "", (ip, 443)) for ip in ("93.184.216.34", "127.0.0.1")]
        with (
            patch("socket.getaddrinfo", return_value=addresses) as resolve,
            patch("socket.socket") as create,
            self.assertRaises(ValueError),
        ):
            self.call(_test_loopback=False)
        resolve.assert_called_once()
        create.assert_not_called()
        self.check_debit(1)

    def test_credential_failure_after_debit(self):
        del os.environ[KEY]
        with (
            patch("shit_overflow.transport.post") as post,
            self.assertRaises(ValueError),
        ):
            self.call()
        post.assert_not_called()
        self.check_debit(1)

    def test_fractional_charge_rounds_up_once(self):
        self.provider["pricing"] = {
            "input_usd_per_million": 0.1,
            "output_usd_per_million": 0.1,
        }
        with patch("shit_overflow.transport.post", return_value=completion("answer")):
            self.assertEqual(self.call(), {"content": "answer"})
        (row,) = self.store.list_leases(caller_uid=CLIENT)
        # 102.4 + 6.4 microdollars, rounded after summing both rates.
        self.assertEqual(row["budget_microusd_spent"], 109)

    def test_echoed_secret(self):
        self.exchange(completion(SECRET), fails=True)

    def test_private_term_in_response(self):
        with (
            patch("shit.privacy.resolve_deny_path", return_value="deny.txt"),
            patch("shit.privacy.load_deny", return_value=["reserved-term"]),
        ):
            self.exchange(completion("Contains reserved-term"), fails=True)


class Loopback(RunnerCase):
    def server(self, redirect=None):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                requests.append((self.path, self.headers.get("Authorization")))
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self.send_response(302 if redirect else 200)
                if redirect:
                    self.send_header("Location", redirect)
                self.end_headers()
                self.wfile.write(completion("answer"))

            do_GET = do_POST

        try:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        except PermissionError as exc:
            self.skipTest(f"loopback server denied: {exc}")
        self.addCleanup(server.server_close)
        thread = threading.Thread(
            target=server.serve_forever, args=(0.01,), daemon=True
        )
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return server.server_port, requests

    def test_success(self):
        port, requests = self.server()
        self.provider["base_url"] = f"http://127.0.0.1:{port}/v1"
        self.assertEqual(self.call(), {"content": "answer"})
        self.assertEqual(requests, [("/v1/chat/completions", "Bearer " + SECRET)])
        self.check_debit(1)

    def test_redirect(self):
        other, received = self.server()
        port, requests = self.server(f"http://localhost:{other}/other")
        self.provider["base_url"] = f"http://127.0.0.1:{port}/v1"
        with self.assertRaises(ValueError):
            self.call()
        self.assertEqual(requests, [("/v1/chat/completions", "Bearer " + SECRET)])
        self.assertEqual(received, [])
        self.check_debit(1)
