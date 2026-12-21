"""Offline contract tests for the optional overflow client and its launcher transport."""

import ast
import importlib.util
import io
import json
import os
import tempfile
import threading
import time
import traceback
import unittest
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import _bootstrap
from test_config import GOOD

from shit import config, overflow
from shit.errors import ContractError

_SPEC = importlib.util.spec_from_file_location(
    "overflow_run", _bootstrap.ROOT / "scripts" / "overflow_run.py"
)
overflow_run = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(overflow_run)

ENV = {
    "SHIT_OVERFLOW_ENABLED": "1",
    "SHIT_OVERFLOW_ENDPOINT": "https://example.invalid/v1/chat/completions",
    "SHIT_OVERFLOW_MODEL": "small",
    "SHIT_OVERFLOW_ALLOWED_MODELS": "small,large",
    "SHIT_OVERFLOW_CREDENTIAL_REF": "ref/overflow",
    "SHIT_OVERFLOW_MAX_REQUEST_COST_MICROUNITS": "10",
    "SHIT_OVERFLOW_PRICE_MICROUNITS": "7",
}
PROJECT = {"enabled": True, "max_request_cost_microunits": 8}
BODY = b'{"choices":[{"message":{"content":"ok"}}]}'


class Response(io.BytesIO):
    def __init__(self, body=BODY, status=200, headers=None):
        super().__init__(body)
        self.code = self.status = status
        self.msg = "test"
        self.headers = headers or {}
        self.count = 0

    def info(self):
        return self.headers

    def read1(self, n):
        data = super().read1(n)
        self.count += len(data)
        return data


class OverflowTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"SHIT_DENY_FILE": ""}))
        self.build_opener = urllib.request.build_opener
        self.opener = self.enterContext(
            patch("urllib.request.build_opener")
        ).return_value
        self.opener.open.return_value = Response()
        self.enterContext(patch("ssl.create_default_context"))
        self.cfg = overflow.resolve(PROJECT, ENV)
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.ledger_path = Path(self.tmpdir.name) / "overflow.jsonl"
        self.ledger = overflow.OverflowLedger(self.ledger_path)
        self.provider = Mock(return_value="opaque-value")
        self.kw = {
            "sensitivity": "public",
            "credential_provider": self.provider,
            "approval": Mock(return_value=True),
            "budget": overflow.PrepaidBudget(7),
            "ledger": self.ledger,
        }

    def send(self, prompt="unique prompt", **changes):
        kw = {"transport": overflow_run.post} | self.kw | changes
        return overflow.generate(prompt, self.cfg, **kw)

    def test_module_is_network_free_and_transport_required(self):
        banned = {"urllib", "ssl", "http", "socket"}
        tree = ast.parse((_bootstrap.ROOT / "shit" / "overflow.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                self.assertNotIn(name.split(".")[0], banned)
        for transport in (None, "not callable"):
            with self.assertRaises(overflow.OverflowError):
                self.send(transport=transport)
        self.provider.assert_not_called()
        self.kw["approval"].assert_not_called()
        self.opener.open.assert_not_called()

    def test_injected_transport(self):
        transport = Mock(return_value=BODY)
        self.assertEqual(self.send(transport=transport), "ok")
        message = transport.call_args.args[0]
        self.assertEqual(message.url, self.cfg.endpoint)
        self.assertEqual(message.authorization, "Bearer opaque-value")
        self.assertNotIn("opaque-value", repr(message))
        limits = {"timeout": 15, "max_bytes": 262144}
        self.assertEqual(transport.call_args.kwargs, limits)
        failing = Mock(side_effect=ValueError("opaque-value unique prompt"))
        with self.assertRaises(overflow.OverflowError) as caught:
            self.send(transport=failing, budget=overflow.PrepaidBudget(7))
        self.assertNotIn("opaque-value", str(caught.exception))
        self.opener.open.assert_not_called()

    def test_config(self):
        self.assertEqual(config.parse(GOOD)["overflow"], config.OVERFLOW_DEFAULTS)
        for entry in (
            'endpoint="https://example.invalid/path"',
            "enabled=1",
            "prepaid_only=false",
            "require_approval=false",
            "max_prompt_bytes=true",
            'allowed_sensitivity=["public","public"]',
            'allowed_sensitivity=["other"]',
            'allowed_sensitivity=["private"]',
            'allowed_sensitivity=["sensitive"]',
            'allowed_sensitivity=["unknown"]',
            'allowed_sensitivity=["public","private"]',
            "max_request_cost_microunits=-1",
            "timeout_seconds=0",
            "max_response_bytes=0",
            "max_output_tokens=0",
        ):
            with self.subTest(entry=entry), self.assertRaises(ContractError):
                config.parse(GOOD + "\n[overflow]\n" + entry)

    def test_disabled(self):
        for self.cfg in (overflow.resolve({}, ENV), overflow.resolve(PROJECT, {})):
            with self.assertRaises(overflow.OverflowError):
                self.send()
        self.provider.assert_not_called()
        self.opener.open.assert_not_called()

    def test_operator_grants(self):
        for key in ("endpoint", "model", "credential_ref", "allowed_models"):
            with self.assertRaises(overflow.OverflowError):
                overflow.resolve(PROJECT | {key: "changed"}, ENV)
        with self.assertRaises(overflow.OverflowError):
            overflow.resolve(PROJECT, ENV | {"SHIT_OVERFLOW_MODEL": "unlisted"})
        with self.assertRaises(overflow.OverflowError):
            overflow.resolve(
                PROJECT | {"allowed_sensitivity": ["public", "private"]}, ENV
            )
        self.cfg = overflow.resolve(
            PROJECT
            | {
                "max_request_cost_microunits": 99,
                "allowed_sensitivity": ["public"],
            },
            ENV,
        )
        self.assertEqual(self.cfg.max_request_cost_microunits, 10)
        self.assertEqual(self.cfg.allowed_sensitivity, ("public",))
        self.assertEqual(overflow.resolve(PROJECT, ENV).max_request_cost_microunits, 8)

    def test_limits_only_narrow(self):
        cfg = overflow.resolve(
            PROJECT | {"max_output_tokens": 5000, "timeout_seconds": 4},
            ENV | {"SHIT_OVERFLOW_MAX_PROMPT_BYTES": "128"},
        )
        self.assertEqual(cfg.max_prompt_bytes, 128)
        self.assertEqual(cfg.max_output_tokens, 1024)
        self.assertEqual(cfg.timeout_seconds, 4)

    def test_clean_url(self):
        for url in (
            "http://example.invalid/path",
            "https://a:b@example.invalid/path",
            "https://a/path?",
            "https://a/path#",
            "https://a/path?q=x",
            "https://bad..name/path",
            "https://-bad/path",
            "https://a:0/path",
            "https://[:::]/path",
            "https://[127.0.0.1]/path",
            "https://999.0.0.1/path",
            "https://127.0.0.1/path",
            "https://10.0.0.1/path",
            "https://169.254.169.254/path",
            "https://192.168.1.1/path",
            "https://100.64.0.1/path",
            "https://0.0.0.0/path",
            "https://[::1]/path",
            "https://[fc00::1]/path",
            "https://[fe80::1]/path",
            "https://[::ffff:127.0.0.1]/path",
            "https://2130706433/path",
            "https://0x7f000001/path",
            "https://0177.0.0.1/path",
            "https://127.1/path",
            "https://localhost/path",
            "https://sub.localhost/path",
            "https://a/../path",
            "https://a",
            "https://a\n/path",
        ):
            with self.subTest(url=url), self.assertRaises(overflow.OverflowError):
                overflow.build_request("x", replace(self.cfg, endpoint=url), "key")
        self.assertEqual(
            overflow.validate_endpoint("https://93.184.216.34/v1/chat/completions"),
            "https://93.184.216.34/v1/chat/completions",
        )

    def test_dns_resolution_and_ip_pinning(self):
        fake_sock = Mock()
        fake_ctx = Mock()
        fake_ctx.wrap_socket.return_value = Mock()
        for answers in (
            [(2, 1, 6, "", ("127.0.0.1", 443))],
            [(10, 1, 6, "", ("::1", 443, 0, 0))],
            [(2, 1, 6, "", ("169.254.169.254", 443))],
            [
                (2, 1, 6, "", ("93.184.216.34", 443)),
                (2, 1, 6, "", ("10.0.0.5", 443)),
            ],
            [],
        ):
            with (
                patch("socket.getaddrinfo", return_value=answers),
                patch("socket.create_connection") as dial,
                self.assertRaises(overflow.OverflowError),
            ):
                conn = overflow_run._PinnedHTTPSConnection(
                    "api.example.invalid", 443, context=fake_ctx
                )
                conn.connect()
            dial.assert_not_called()

        with (
            patch(
                "socket.getaddrinfo",
                return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
            ),
            patch("socket.create_connection", return_value=fake_sock) as dial,
        ):
            conn = overflow_run._PinnedHTTPSConnection(
                "api.example.invalid", 443, timeout=7, context=fake_ctx
            )
            conn.connect()
        dial.assert_called_once_with(("93.184.216.34", 443), 7, None)
        fake_ctx.wrap_socket.assert_called_once_with(
            fake_sock, server_hostname="api.example.invalid"
        )

    def test_redirects(self):
        # Run the real opener and status handlers. Replace only the wire.
        with (
            patch("urllib.request.build_opener", self.build_opener),
            patch.object(overflow_run._PinnedHTTPSHandler, "https_open") as wire,
        ):
            for status in range(300, 400):
                response = Response(
                    status=status, headers={"location": "https://example.invalid/other"}
                )
                wire.side_effect = [response, Response()]
                with (
                    self.subTest(status=status),
                    self.assertRaises(overflow.OverflowError),
                ):
                    self.send(budget=overflow.PrepaidBudget(7))
                self.assertTrue(response.closed)
            self.assertEqual(wire.call_count, 100)

    def test_proxy_ignored_and_redirect_handler_installed(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "https://example.invalid"}):
            self.send()
        proxy, redirect, tls = urllib.request.build_opener.call_args.args
        self.assertEqual(proxy.proxies, {})
        self.assertIsInstance(redirect, overflow_run.NoRedirect)
        self.assertIsInstance(tls, urllib.request.HTTPSHandler)

    def test_sensitivity(self):
        for label in ("private", "unknown", "sensitive", "other", None):
            with self.assertRaises(overflow.OverflowError):
                self.send(sensitivity=label)
        self.provider.assert_not_called()

    def test_nonpublic_never_reaches_transport(self):
        transport = Mock(return_value=BODY)
        for label in ("private", "sensitive", "unknown"):
            with self.subTest(label=label):
                with self.assertRaises(overflow.OverflowError):
                    overflow.resolve(
                        PROJECT | {"allowed_sensitivity": [label]},
                        ENV | {"SHIT_OVERFLOW_ALLOWED_SENSITIVITY": label},
                    )
                # A hand-built policy that lists the label still cannot send.
                cfg = replace(self.cfg, allowed_sensitivity=(label,))
                with self.assertRaises(overflow.OverflowError):
                    overflow.generate(
                        "unique prompt",
                        cfg,
                        **({"transport": transport} | self.kw | {"sensitivity": label}),
                    )
                with self.assertRaises(overflow.OverflowError):
                    overflow.authorize(
                        overflow.Request(label, "digest", 1),
                        cfg,
                        self.kw["approval"],
                        self.kw["budget"],
                    )
        transport.assert_not_called()
        self.provider.assert_not_called()
        self.kw["approval"].assert_not_called()
        self.opener.open.assert_not_called()

    def test_privacy_and_utf8_limit_before_lookup(self):
        with self.assertRaises(overflow.OverflowError):
            self.send("password=" + "x" * 20)
        self.cfg = overflow.resolve(PROJECT | {"max_prompt_bytes": 3}, ENV)
        with self.assertRaises(overflow.OverflowError):
            self.send("éé")
        self.provider.assert_not_called()
        self.kw["approval"].assert_not_called()

    def test_missing_grants(self):
        for changes in (
            {"approval": None},
            {"approval": lambda *_: 1},
            {"budget": None},
            {"budget": overflow.PrepaidBudget(6)},
        ):
            with self.assertRaises(overflow.OverflowError):
                self.send(**changes)
        for price in ("0", "9"):
            self.cfg = overflow.resolve(
                PROJECT, ENV | {"SHIT_OVERFLOW_PRICE_MICROUNITS": price}
            )
            with self.assertRaises(overflow.OverflowError):
                self.send()
        self.provider.assert_not_called()
        self.opener.open.assert_not_called()

    def test_default_verifiers_and_missing_price(self):
        request = overflow.Request("public", "digest", 1)
        with self.assertRaises(overflow.OverflowError):
            overflow.authorize(request, self.cfg)
        env = ENV.copy()
        del env["SHIT_OVERFLOW_PRICE_MICROUNITS"]
        self.cfg = overflow.resolve(PROJECT, env)
        with self.assertRaises(overflow.OverflowError):
            self.send()
        self.kw["approval"].assert_not_called()
        self.provider.assert_not_called()

    def test_deny_file_requires_repo(self):
        with patch.dict(os.environ, {"SHIT_DENY_FILE": "list"}):
            with self.assertRaises(overflow.OverflowError):
                self.send()
            with (
                patch("shit.privacy.load_deny", return_value=("unique",)),
                self.assertRaises(overflow.OverflowError),
            ):
                self.send(repo=".")
        self.provider.assert_not_called()

    def test_atomic(self):
        barrier = threading.Barrier(8, timeout=5)

        def attempt(_):
            barrier.wait()
            try:
                return self.send()
            except overflow.OverflowError:
                return None

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(attempt, range(8))).count("ok"), 1)
        self.opener.open.assert_called_once()

    def test_timeout_preserves_reservation(self):
        self.opener.open.side_effect = TimeoutError
        for _ in range(2):
            with self.assertRaises(overflow.OverflowError):
                self.send()
        self.opener.open.assert_called_once()
        self.assertTrue(0 < self.opener.open.call_args.kwargs["timeout"] <= 15)

    def test_elapsed_deadline(self):
        release = threading.Event()
        finished = threading.Event()

        def slow(*args, **kwargs):
            release.wait(2)
            finished.set()
            return Response()

        self.opener.open.side_effect = slow
        request = overflow.build_request("test", self.cfg, "key")
        start = time.monotonic()
        try:
            with self.assertRaisesRegex(overflow.OverflowError, "deadline"):
                overflow_run.post(request, timeout=0.1, max_bytes=100)
            self.assertLess(time.monotonic() - start, 1)
        finally:
            release.set()
            self.assertTrue(finished.wait(1))

    def test_response_limit(self):
        self.cfg = overflow.resolve(PROJECT | {"max_response_bytes": 10}, ENV)
        for headers, count in (({}, 11), ({"Content-Length": "42"}, 0)):
            response = Response(headers=headers)
            self.opener.open.return_value = response
            with self.assertRaises(overflow.OverflowError):
                self.send(budget=overflow.PrepaidBudget(7))
            self.assertEqual(response.count, count)

    def test_invalid_response(self):
        for body in (
            b"\xff",
            b"{",
            b"{}",
            b'{"choices":[]}',
            b'{"choices":[{}]}',
            BODY.replace(b'"ok"', b"1"),
            BODY.replace(b'"ok"', b'"ok","content":"bad"'),
            BODY.replace(b'"ok"', b"NaN"),
            BODY + b"junk",
        ):
            self.opener.open.return_value = Response(body)
            with self.assertRaises(overflow.OverflowError):
                self.send(budget=overflow.PrepaidBudget(7))

    def test_diagnostics(self):
        for callback in (self.opener.open, self.provider, self.kw["approval"]):
            callback.side_effect = ValueError("opaque-value unique prompt")
            try:
                self.send(budget=overflow.PrepaidBudget(7))
            except overflow.OverflowError:
                detail = traceback.format_exc()
                for value in ("opaque-value", "unique prompt"):
                    self.assertNotIn(value, detail)
            else:
                self.fail("expected refusal")

    def test_completion(self):
        self.assertEqual(self.send("café"), "ok")
        self.provider.assert_called_once_with("ref/overflow")
        req = self.opener.open.call_args.args[0]
        self.assertEqual(req.full_url, self.cfg.endpoint)
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.get_header("Authorization"), "Bearer opaque-value")
        self.assertEqual(
            json.loads(req.data),
            {
                "model": "small",
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": "café"}],
                "stream": False,
            },
        )

    def test_forged_or_mutated_policy_refused(self):
        forged = overflow.Policy(
            enabled=True,
            endpoint="https://example.invalid/v1/chat/completions",
            model="small",
            credential_ref="ref/overflow",
            allowed_sensitivity=("public",),
            max_request_cost_microunits=8,
            price_microunits=7,
        )
        mutated = replace(self.cfg, max_request_cost_microunits=100)
        tampered = overflow.resolve(PROJECT, ENV)
        object.__setattr__(tampered, "endpoint", "https://other.invalid/v1/chat")
        request = overflow.Request("public", "0" * 64, 5)
        for bad in (forged, mutated, tampered):
            with self.subTest(bad=bad):
                with self.assertRaises(overflow.OverflowError):
                    overflow.generate(
                        "unique prompt",
                        bad,
                        **({"transport": overflow_run.post} | self.kw),
                    )
                with self.assertRaises(overflow.OverflowError):
                    overflow.authorize(
                        request, bad, self.kw["approval"], self.kw["budget"]
                    )
        self.kw["approval"].assert_not_called()
        self.provider.assert_not_called()
        self.opener.open.assert_not_called()

    def test_ledger_required_and_verified_before_debit(self):
        for bad_ledger in (None, 123, ""):
            with (
                self.subTest(ledger=bad_ledger),
                self.assertRaises(overflow.OverflowError),
            ):
                self.send(ledger=bad_ledger)
        self.kw["approval"].assert_not_called()
        self.provider.assert_not_called()
        self.opener.open.assert_not_called()

        # Tampering with an existing ledger fails closed before authorization/debit.
        self.assertEqual(self.send("initial"), "ok")
        self.ledger_path.write_text('{"tampered":true}\n', encoding="utf-8")
        approval = Mock(return_value=True)
        budget = overflow.PrepaidBudget(7)
        with self.assertRaises(overflow.OverflowError):
            self.send(approval=approval, budget=budget)
        approval.assert_not_called()
        self.assertTrue(budget.reserve(7))

    def test_ledger_records_outcomes_and_reconciles_across_restarts(self):
        # 1. Success
        self.assertEqual(self.send("unique public prompt"), "ok")
        # 2. Refused at authorization (zero budget left)
        with self.assertRaises(overflow.OverflowError):
            self.send("second prompt")
        # 3. Failed credential lookup after debit
        with self.assertRaises(overflow.OverflowError):
            self.send(
                "third prompt",
                budget=overflow.PrepaidBudget(7),
                credential_provider=Mock(return_value=None),
            )
        # 4. Unknown transport outcome after debit
        with self.assertRaises(overflow.OverflowError):
            self.send(
                "fourth prompt",
                budget=overflow.PrepaidBudget(7),
                transport=Mock(side_effect=TimeoutError("network lost")),
            )
        # 5. Failed response parse after debit
        with self.assertRaises(overflow.OverflowError):
            self.send(
                "fifth prompt",
                budget=overflow.PrepaidBudget(7),
                transport=Mock(return_value=b"not json"),
            )

        # Re-open ledger cleanly (simulating a new process/restart)
        reopened = overflow.OverflowLedger(self.ledger_path, create=False)
        summary = reopened.summary()
        self.assertEqual(summary["total_requests"], 5)
        self.assertEqual(summary["estimated_spend_microunits"], 28)
        self.assertEqual(
            summary["counts"],
            {"failed": 2, "ok": 1, "refused": 1, "unknown": 1},
        )
        raw_ledger = self.ledger_path.read_text(encoding="utf-8")
        for forbidden in (
            "unique public prompt",
            "second prompt",
            "opaque-value",
            "network lost",
            "not json",
        ):
            self.assertNotIn(forbidden, raw_ledger)
        details = [row["detail"] for row in reopened.entries()]
        self.assertEqual(
            [
                (d["status"], d["reason"], d["estimated_spend_microunits"])
                for d in details
            ],
            [
                ("ok", "ok", 7),
                ("refused", "authorization_refused", 0),
                ("failed", "credential_unavailable", 7),
                ("unknown", "transport_error", 7),
                ("failed", "invalid_response", 7),
            ],
        )
