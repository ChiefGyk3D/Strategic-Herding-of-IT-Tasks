"""Exercise the local-model protocols through the HTTP client without opening sockets."""

import io
import json
import multiprocessing
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401

from shit import config
from shit import local_model as lm

HEALTH = {"status": "ok"}
MODELS = {"data": [{"id": "draft"}]}
RUNNING = {"running": [{"model": "draft", "state": "ready"}]}


def chat(text="Summary", count=12, finish="stop", completion=1):
    return {
        "choices": [
            {"message": {"role": "assistant", "content": text}, "finish_reason": finish}
        ],
        "usage": {
            "prompt_tokens": count,
            "completion_tokens": completion,
            "total_tokens": count + completion,
        },
    }


class Response(io.BytesIO):
    def __init__(self, data, status=200, length=None):
        super().__init__(data if isinstance(data, bytes) else json.dumps(data).encode())
        self.status = status
        self.length = length

    def getheader(self, key):
        return self.length if key == "Content-Length" else None


def _hold_generation(cfg, env, ready, release):
    def reply(*args):
        ready.send(True)
        if not release.poll(5) or not release.recv():
            raise TimeoutError
        return json.dumps(chat()).encode()

    with mock.patch.object(lm, "_post", side_effect=reply):
        lm.generate("digest", cfg, env=env)


class Backends(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(mock.patch.dict(os.environ, XDG_STATE_HOME=str(self.state)))
        self.env = {
            lm.ENV_ENABLED: "1",
            lm.ENV_HOSTS: "127.0.0.1:9001,127.0.0.1:9002",
            lm.ENV_ENDPOINT: "http://127.0.0.1:9001",
        }
        self.connect = self.enterContext(
            mock.patch.object(lm.http.client, "HTTPConnection")
        )
        self.tls = self.enterContext(
            mock.patch.object(lm.http.client, "HTTPSConnection")
        )
        self.conn = self.connect.return_value

    def settings(self, backend="llama-cpp", **options):
        section = {
            **config.DEFAULTS["local_model"],
            "model": "draft",
            "context_tokens": 32768,
            "backend": backend,
            **options,
        }
        cfg, _ = lm.resolve(section, env=self.env)
        self.assertIsNotNone(cfg)
        return cfg

    def replies(self, *values):
        self.conn.getresponse.side_effect = [
            v if isinstance(v, (Response, Exception)) else Response(v) for v in values
        ]

    def requests(self):
        return [call.args[:2] for call in self.conn.request.call_args_list]

    def payload(self):
        return json.loads(self.conn.request.call_args.kwargs["body"])

    def test_chat_uses_selected_template_options_and_largest_deadline(self):
        self.env[lm.ENV_ENDPOINT] += "/prefix"
        for backend, thinking_off, cold, ram in (
            ("llama-cpp", False, 60, 0),
            ("llama-swap", True, 60, 120),
        ):
            with self.subTest(backend=backend):
                cfg = self.settings(
                    backend,
                    thinking_off=thinking_off,
                    cold_load_timeout_seconds=cold,
                    ram_offload_timeout_seconds=ram,
                )
                self.replies(chat())
                self.assertEqual(lm.generate("summarize", cfg, env=self.env), "Summary")
                self.connect.assert_called_with(
                    "127.0.0.1", 9001, timeout=max(30, cold, ram)
                )
                self.assertEqual(
                    self.requests()[-1], ("POST", "/prefix/v1/chat/completions")
                )
                body = self.payload()
                self.assertEqual(
                    body["messages"], [{"role": "user", "content": "summarize"}]
                )
                self.assertEqual(body["model"], "draft")
                self.assertIs(body["stream"], False)
                self.assertEqual(body["max_tokens"], cfg["max_output_tokens"])
                self.assertEqual(body["temperature"], 0)
                if thinking_off:
                    self.assertEqual(
                        body["chat_template_kwargs"], {"enable_thinking": False}
                    )
                else:
                    self.assertNotIn("chat_template_kwargs", body)

    def test_missing_or_invalid_counts_and_unusable_completions(self):
        missing = chat()
        del missing["usage"]
        for data, reason in (
            (missing, "bad-response"),
            (chat(count=True), "bad-response"),
            (chat(count=-1), "bad-response"),
            (chat(completion=True), "bad-response"),
            (chat(completion=-1), "bad-response"),
            (chat(completion=513), "truncated"),
            (chat(count=32768), "truncated"),
            (chat(count=32768 - 511), "truncated"),
            ({**chat(), "truncated": True}, "truncated"),
            (chat(finish="length"), "truncated"),
            (chat(text="  "), "bad-output"),
            (chat(text="example\u202e"), "bad-output"),
            (chat(text="x" * 4097), "bad-output"),
            ({"choices": []}, "bad-response"),
            (b"not json", "bad-response"),
        ):
            with self.subTest(reason=reason):
                self.replies(data)
                with self.assertRaisesRegex(lm.LocalModelError, f"^{reason}$"):
                    lm.generate("summary", self.settings(), env=self.env)

    def test_probe_gets_are_direct_and_bodyless(self):
        self.replies(HEALTH, MODELS, RUNNING)
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9002"}):
            state = lm.probe(self.settings("llama-swap"), env=self.env)
        self.assertEqual(state["models"], ["draft"])
        self.assertEqual(state["running"], ["draft"])
        self.assertEqual(
            self.requests(),
            [("GET", "/health"), ("GET", "/v1/models"), ("GET", "/running")],
        )
        for call in self.connect.call_args_list:
            self.assertEqual(call.args[:2], ("127.0.0.1", 9001))
        for call in self.conn.request.call_args_list:
            self.assertIsNone(call.kwargs.get("body"))
            self.assertNotIn("Authorization", call.kwargs["headers"])

    def test_cpp_and_ollama_probes(self):
        self.replies(HEALTH, MODELS, {"models": [{"name": "draft"}]}, {"models": []})
        self.assertEqual(lm.probe(self.settings(), env=self.env)["models"], ["draft"])
        state = lm.probe(self.settings("ollama"), env=self.env)
        self.assertEqual(state["models"], ["draft"])
        self.assertEqual(state["running"], [])
        self.assertEqual(
            self.requests(),
            [
                ("GET", "/health"),
                ("GET", "/v1/models"),
                ("GET", "/api/tags"),
                ("GET", "/api/ps"),
            ],
        )

    def test_bounded_reads_and_redirect_refusal_for_probe_and_chat(self):
        for operation in (lm.probe, lm.generate):
            for status, length, consumed, reason in (
                (302, None, 0, "redirect"),
                (200, "65537", 0, "response-too-large"),
                (200, None, 65537, "response-too-large"),
            ):
                with self.subTest(operation=operation, status=status, length=length):
                    response = Response(b"x" * 70000, status, length)
                    self.replies(response)
                    before = self.connect.call_count
                    args = ("draft",) if operation is lm.generate else ()
                    with self.assertRaisesRegex(lm.LocalModelError, f"^{reason}$"):
                        operation(*args, self.settings(), env=self.env)
                    self.assertEqual(response.tell(), consumed)
                    self.assertEqual(self.connect.call_count, before + 1)

    def test_public_address_refused_even_when_listed(self):
        self.env[lm.ENV_HOSTS] = "8.8.8.8:443"
        self.env[lm.ENV_ENDPOINT] = "https://8.8.8.8:443"
        cfg = self.settings("llama-swap", unload_path="/api/models/unload/draft")
        for operation, args in (
            (lm.probe, ()),
            (lm.generate, ("draft",)),
            (lm.unload, ()),
        ):
            with (
                self.subTest(operation=operation),
                self.assertRaises(lm.LocalModelError),
            ):
                operation(*args, cfg, env=self.env)
        self.connect.assert_not_called()
        self.tls.assert_not_called()

    def pool(self):
        self.env.update(
            SHIT_LOCAL_MODEL_ENDPOINT_A="http://127.0.0.1:9001",
            SHIT_LOCAL_MODEL_ENDPOINT_B="http://127.0.0.1:9002",
        )
        return self.settings(
            nodes=[
                {"id": "A", "backend": "ollama"},
                {"id": "B", "backend": "llama-swap", "model": "second"},
            ]
        )

    def test_pool_checks_input_before_even_probing(self):
        cfg = self.pool()
        for prompt, raw, reason in (
            ("é" * 8193, None, "prompt-too-large"),
            ("trimmed", b"token = ghp_" + b"a" * 36, "sensitive-text"),
        ):
            with self.assertRaisesRegex(lm.LocalModelError, f"^{reason}$"):
                lm.generate(prompt, cfg, env=self.env, raw=raw)
        self.connect.assert_not_called()

    def timed_replies(self, clock, *values):
        clock.monotonic.return_value = 100
        replies = iter(values)

        def receive():
            self.assertLessEqual(self.conn.request.call_count, len(values))
            elapsed, reply = next(replies)
            clock.monotonic.return_value += elapsed
            return reply

        self.conn.request.reset_mock()
        self.conn.getresponse.side_effect = receive

    def test_pool_shares_one_deadline_across_nodes_and_requests(self):
        cfg = self.pool()
        cfg["timeout_seconds"] = 4
        cfg["nodes"][0]["timeout_seconds"] = 1
        with mock.patch.object(lm, "time") as clock:
            self.timed_replies(
                clock,
                (1, Response({"models": []})),
                (1, Response({"models": []})),
                (2, Response(HEALTH)),
            )
            with self.assertRaisesRegex(lm.LocalModelError, "^timeout$"):
                lm.generate("digest", cfg, env=self.env)
        self.assertEqual(
            [call.kwargs["timeout"] for call in self.connect.call_args_list],
            [1, 1, 2],
        )
        self.assertEqual(
            self.requests(),
            [("GET", "/api/tags"), ("GET", "/api/ps"), ("GET", "/health")],
        )

    def test_pool_stops_at_deadline_even_if_probe_finishes(self):
        cfg = self.pool()
        cfg["timeout_seconds"] = 2
        for status in (200, 503):
            with self.subTest(status=status), mock.patch.object(lm, "time") as clock:
                self.timed_replies(
                    clock,
                    (1, Response({"models": [{"name": "draft"}]})),
                    (1, Response({"models": []}, status)),
                )
                with self.assertRaisesRegex(lm.LocalModelError, "^timeout$"):
                    lm.generate("digest", cfg, env=self.env)
                self.assertEqual(
                    self.requests(), [("GET", "/api/tags"), ("GET", "/api/ps")]
                )

    def test_pool_skips_wrong_model_and_uses_second_node(self):
        self.replies(
            {"models": [{"name": "other"}]},
            {"models": []},
            HEALTH,
            {"data": [{"id": "second"}]},
            {"running": []},
            chat(),
        )
        self.assertEqual(lm.generate("digest", self.pool(), env=self.env), "Summary")
        self.assertEqual(
            [call.args[1] for call in self.connect.call_args_list],
            [9001, 9001, 9002, 9002, 9002, 9002],
        )
        self.assertEqual(
            [r for r in self.requests() if r[0] == "POST"],
            [("POST", "/v1/chat/completions")],
        )
        self.assertEqual(self.payload()["model"], "second")

    def test_pre_send_connect_failure_can_fail_over(self):
        self.conn.connect.side_effect = [None, None, OSError(), None, None, None, None]
        self.replies(
            {"models": [{"name": "draft"}]},
            {"models": []},
            HEALTH,
            {"data": [{"id": "second"}]},
            {"running": []},
            chat(),
        )
        self.assertEqual(lm.generate("digest", self.pool(), env=self.env), "Summary")
        self.assertEqual(
            [r for r in self.requests() if r[0] == "POST"],
            [("POST", "/v1/chat/completions")],
        )

    def test_missing_node_endpoint_never_uses_default(self):
        self.env["SHIT_LOCAL_MODEL_ENDPOINT_B"] = "http://127.0.0.1:9002"
        cfg = self.settings(nodes=[{"id": "A"}, {"id": "B"}])
        self.replies(HEALTH, MODELS, chat())
        self.assertEqual(lm.generate("digest", cfg, env=self.env), "Summary")
        self.assertEqual([c.args[1] for c in self.connect.call_args_list], [9002] * 3)

    def test_failed_probe_and_unavailable_model_never_send_prompt(self):
        self.replies(Response(b"unavailable", 503), HEALTH, MODELS, RUNNING)
        with self.assertRaisesRegex(lm.LocalModelError, "^model-unavailable$"):
            lm.generate("digest", self.pool(), env=self.env)
        self.assertEqual([method for method, _ in self.requests()], ["GET"] * 4)

    def test_timeout_after_post_does_not_replay_prompt(self):
        self.replies({"models": [{"name": "draft"}]}, {"models": []}, TimeoutError())
        with self.assertRaisesRegex(lm.LocalModelError, "^timeout$"):
            lm.generate("digest", self.pool(), env=self.env)
        self.assertEqual(
            self.requests(),
            [("GET", "/api/tags"), ("GET", "/api/ps"), ("POST", "/api/generate")],
        )

    def test_unload_requires_single_supported_node(self):
        for cfg in (self.pool(), self.settings(), self.settings("llama-swap")):
            with self.assertRaises(lm.LocalModelError):
                lm.unload(cfg, env=self.env)
        self.connect.assert_not_called()

    def test_unload_refuses_invalid_or_mismatched_routes(self):
        for route in ("/unload", "/unload/draft", "/api/models/unload/Draft"):
            cfg = self.settings("llama-swap", unload_path=route)
            with (
                self.subTest(route=route),
                self.assertRaisesRegex(lm.LocalModelError, "^unload-disabled$"),
            ):
                lm.unload(cfg, env=self.env)
        for model in (
            ".",
            "..",
            "a/../b",
            "a/b",
            "a\\b",
            "a%2fb",
            "a?x",
            "a#x",
            "a\n",
            "a\r",
            "a\x00",
            "x" * 101,
        ):
            cfg = self.settings(
                "llama-swap", model=model, unload_path=f"/api/models/unload/{model}"
            )
            with (
                self.subTest(model=model),
                self.assertRaisesRegex(lm.LocalModelError, "^unload-disabled$"),
            ):
                lm.unload(cfg, env=self.env)
        self.connect.assert_not_called()

    def test_explicit_unload_only(self):
        self.replies({"done": True, "done_reason": "unload", "response": ""}, b"OK")
        lm.unload(self.settings("ollama"), env=self.env)
        self.assertEqual(self.payload()["model"], "draft")
        self.assertEqual(self.payload()["keep_alive"], 0)
        lm.unload(
            self.settings("llama-swap", unload_path="/api/models/unload/draft"),
            env=self.env,
        )
        self.assertEqual(
            self.requests(),
            [("POST", "/api/generate"), ("POST", "/api/models/unload/draft")],
        )

    def test_unload_refused_until_another_process_finishes_on_same_node(self):
        cfg = self.settings("llama-swap", unload_path="/api/models/unload/draft")
        other = self.pool()["nodes"][1]["endpoint"]
        context = multiprocessing.get_context("spawn")
        ready, started = context.Pipe(duplex=False)
        wait, release = context.Pipe(duplex=False)
        for pipe in (ready, started, wait, release):
            self.addCleanup(pipe.close)
        process = context.Process(
            target=_hold_generation, args=(cfg, self.env, started, wait)
        )
        process.start()
        self.replies(chat(), b"OK", b"OK")
        try:
            self.assertTrue(ready.poll(5) and ready.recv())
            with self.assertRaisesRegex(lm.LocalModelError, "^busy$"):
                lm.unload(
                    {**cfg, "endpoint": cfg["endpoint"] + "/prefix"}, env=self.env
                )
            self.connect.assert_not_called()
            self.assertEqual(lm.generate("digest", cfg, env=self.env), "Summary")
            lm.unload({**cfg, "endpoint": other}, env=self.env)
        finally:
            release.send(True)
            process.join(5)
            if process.is_alive():
                process.kill()
                process.join(5)
        self.assertEqual(process.exitcode, 0)
        lm.unload(cfg, env=self.env)
        self.assertEqual(
            self.requests(),
            [("POST", "/v1/chat/completions")]
            + [("POST", "/api/models/unload/draft")] * 2,
        )

    def test_generation_wait_is_bounded_during_unload(self):
        cfg = self.settings("llama-swap", unload_path="/api/models/unload/draft")

        def during_unload():
            with self.assertRaisesRegex(lm.LocalModelError, "^busy$"):
                lm.generate("digest", {**cfg, "timeout_seconds": 0.02}, env=self.env)
            return Response(b"OK")

        self.conn.getresponse.side_effect = during_unload
        lm.unload(cfg, env=self.env)
        self.assertEqual(self.requests(), [("POST", "/api/models/unload/draft")])

    def test_private_node_lock_required(self):
        cfg = self.settings("ollama")
        self.replies({"done": True, "done_reason": "unload"})
        lm.unload(cfg, env=self.env)
        (lock,) = self.state.rglob("*.lock")
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        self.assertEqual(lock.parent.stat().st_mode & 0o777, 0o700)
        for path in (lock, lock.parent):
            mode = path.stat().st_mode
            path.chmod(mode | 0o004)
            with self.assertRaisesRegex(lm.LocalModelError, "^lock-unavailable$"):
                lm.generate("digest", cfg, env=self.env)
            path.chmod(mode)
        alias = self.state / "alias"
        alias.hardlink_to(lock)
        with self.assertRaisesRegex(lm.LocalModelError, "^lock-unavailable$"):
            lm.unload(cfg, env=self.env)
        lock.unlink()
        lock.symlink_to(alias)
        with self.assertRaisesRegex(lm.LocalModelError, "^lock-unavailable$"):
            lm.unload(cfg, env=self.env)
        self.assertEqual(self.requests(), [("POST", "/api/generate")])

    def test_unload_refuses_while_generation_is_in_flight(self):
        entered, release = threading.Event(), threading.Event()

        def blocked_reply():
            entered.set()
            self.assertTrue(release.wait(5))
            return Response(chat())

        self.conn.getresponse.side_effect = blocked_reply
        cfg = self.settings("llama-swap", unload_path="/api/models/unload/draft")
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(lm.generate, "digest", cfg, env=self.env)
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaisesRegex(lm.LocalModelError, "^busy$"):
                    lm.unload(cfg, env=self.env)
            finally:
                release.set()
            self.assertEqual(future.result(timeout=5), "Summary")
        self.assertEqual(self.requests(), [("POST", "/v1/chat/completions")])
