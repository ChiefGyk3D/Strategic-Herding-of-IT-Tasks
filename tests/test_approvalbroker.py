# SPDX-License-Identifier: Apache-2.0
"""Tests for the portable approval broker protocol, policy, and Unix-socket runner (SHIT #294, #334, #432)."""

from __future__ import annotations

import datetime as dt
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Self

from scripts import approval_broker_run as runner
from shit import approvalbroker as broker
from shit import denialbreaker

ROOT = Path(__file__).resolve().parents[1]
RUNNER_SCRIPT = ROOT / "scripts" / "approval_broker_run.py"


class _MockUnixBroker:
    """Minimal real AF_UNIX server for end-to-end protocol and fail-closed testing."""

    def __init__(self, socket_path: Path, responder):
        self.socket_path = socket_path
        self.responder = responder
        self.received: list[bytes] = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                try:
                    header = b""
                    while len(header) < 4:
                        chunk = conn.recv(4 - len(header))
                        if not chunk:
                            break
                        header += chunk
                    if len(header) != 4:
                        continue
                    length = struct.unpack(">I", header)[0]
                    body = b""
                    while len(body) < length:
                        chunk = conn.recv(length - len(body))
                        if not chunk:
                            break
                        body += chunk
                    self.received.append(body)
                    reply = self.responder(body)
                    if reply is not None:
                        conn.sendall(reply)
                except OSError:
                    continue


class ApprovalBrokerProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.now = dt.datetime(2026, 12, 30, 12, 0, 0, tzinfo=dt.UTC)

    def test_build_and_parse_canonical_request(self) -> None:
        body = broker.build_request(
            model="review-model",
            route="pr-create",
            prompt="approve PR",
            client="test-client",
            issue="Org/Repo#42",
            task="pr-create",
            now=self.now,
            ttl_seconds=120,
        )
        parsed = broker.parse_request(body)
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["route"], "pr-create")
        self.assertEqual(parsed["created"], "2026-12-30T12:00:00Z")
        self.assertEqual(parsed["expires"], "2026-12-30T12:02:00Z")
        lines = broker.display_lines(parsed)
        self.assertTrue(all(line.isascii() for line in lines))

        # Non-canonical spacing fails closed.
        with self.assertRaises(broker.Refusal) as ctx:
            broker.parse_request(b" " + body)
        self.assertEqual(ctx.exception.code, "noncanonical")

        # Duplicate keys, floats, non-NFC, and bidi controls fail closed.
        for bad, code in (
            (b'{"version":1,"version":1}', "duplicate"),
            (b'{"version":1.0}', "number"),
            (b'{"version":-0}', "number"),
            (b'{"version":NaN}', "number"),
            (b'{"x":"e\xcc\x81"}', "unicode"),
            (b'{"x":"\xe2\x80\xae"}', "unicode"),
        ):
            with self.subTest(bad=bad), self.assertRaises(broker.Refusal) as exc:
                broker.parse_request(bad)
            self.assertEqual(exc.exception.code, code)

    def test_framing_and_reply_strictness(self) -> None:
        body = broker.build_request(
            model="m1", route="r1", prompt="hello", client="c1", now=self.now
        )
        frame = broker.frame_request(body)
        pos = [0]

        def reader(n: int) -> bytes:
            chunk = frame[pos[0] : pos[0] + n]
            pos[0] += len(chunk)
            return chunk

        self.assertEqual(broker.read_frame(reader), body)

        # Oversize frame rejected.
        with self.assertRaises(broker.FrameError) as ctx:
            broker.read_frame(lambda _n: struct.pack(">I", broker.MAX_FRAME_BYTES + 1))
        self.assertEqual(ctx.exception.code, "too_large")

        # Reply parsing.
        self.assertTrue(
            broker.parse_reply(b'{"code":"ok","status":"approved"}\n').approved
        )
        for bad in (
            b"",
            b'{"code":"ok","status":"approved"}',
            b'{"code":"ok","status":"approved"}\nextra\n',
            b'{"code":"ok","status":"approved","extra":1}\n',
            b'{"code":"denied","status":"approved"}\n',
            b'{"code":"ok","status":"refused"}\n',
            b'{"code":"BAD UPPER","status":"refused"}\n',
            b'{"code":"ok","status":"approved","code":"ok"}\n',
        ):
            with self.subTest(bad=bad):
                self.assertFalse(broker.parse_reply(bad).approved)

    def test_policy_parsing_and_floor_anti_downgrade(self) -> None:
        toml_bytes = (
            b"schema_version = 1\n"
            b'method_floor = "broker"\n'
            b'socket_path = "/run/shit-approval-broker.sock"\n'
            b"expected_uid = 0\n"
            b'expected_peer_user = "shit-approval-broker"\n'
            b"timeout_seconds = 5.0\n"
            b"ttl_seconds = 300\n"
            b'gated_routes = ["pr-create"]\n'
            b'gated_models = ["frontier-x"]\n'
            b'gated_actions = ["deploy"]\n'
        )
        pol = broker.parse_policy_bytes(toml_bytes, "toml")
        self.assertTrue(pol.requires_broker(route="pr-create"))
        self.assertTrue(pol.requires_broker(model="frontier-x"))
        self.assertTrue(pol.requires_broker(action="deploy"))
        self.assertFalse(pol.requires_broker(route="read-only"))

        # Unknown keys or invalid floor rejected.
        with self.assertRaises(broker.Refusal):
            broker.parse_policy_bytes(b"schema_version = 1\nunknown = true\n", "toml")
        with self.assertRaises(broker.Refusal):
            broker.parse_policy_bytes(
                b'schema_version = 1\nmethod_floor = "magic"\n', "toml"
            )

        # Anti-downgrade check.
        broker.validate_floor_transition("none", "key")
        broker.validate_floor_transition("key", "broker")
        broker.validate_floor_transition("broker", "broker")
        for cur, req in (("broker", "key"), ("broker", "none"), ("key", "none")):
            with (
                self.subTest(cur=cur, req=req),
                self.assertRaises(broker.Refusal) as exc,
            ):
                broker.validate_floor_transition(cur, req)
            self.assertEqual(exc.exception.code, "floor-downgrade")

    def test_socket_path_verification_refuses_unsafe_targets(self) -> None:
        # Regular file, missing file, relative path, and world-writable socket rejected.
        reg = self.root / "not-a-sock"
        reg.write_text("x", encoding="utf-8")
        with self.assertRaises(PermissionError):
            broker.verify_socket_path(reg, expected_uid=os.geteuid())
        with self.assertRaises(ValueError):
            broker.verify_socket_path("relative.sock", expected_uid=os.geteuid())
        with self.assertRaises(FileNotFoundError):
            broker.verify_socket_path(
                self.root / "missing.sock", expected_uid=os.geteuid()
            )

    def test_unix_socket_end_to_end_and_peer_uid_separation(self) -> None:
        sock_path = self.root / "broker.sock"
        uid = os.geteuid()

        # Approved decision.
        with _MockUnixBroker(
            sock_path, lambda _body: b'{"code":"ok","status":"approved"}\n'
        ) as srv:
            self.assertTrue(broker.socket_available(sock_path, expected_uid=uid))
            dec = runner.request_approval(
                model="review-gate",
                route="pr-create",
                prompt="approve commit",
                client="codex",
                socket_path=sock_path,
                expected_uid=uid,
                expected_peer_uid=uid,
            )
            self.assertTrue(dec.approved)
            self.assertEqual(dec.status, "approved")
            self.assertEqual(len(srv.received), 1)

            # Peer UID mismatch fails closed even when socket owner matches!
            mismatch = runner.request_approval(
                model="review-gate",
                route="pr-create",
                prompt="approve commit",
                client="codex",
                socket_path=sock_path,
                expected_uid=uid,
                expected_peer_uid=uid + 99999,
            )
            self.assertFalse(mismatch.approved)
            self.assertEqual(mismatch.code, "socket-untrusted")
            self.assertEqual(mismatch.diagnostic, "peer-uid-mismatch")

        sock_path.unlink()

        # Refused decision.
        with _MockUnixBroker(
            sock_path, lambda _body: b'{"code":"policy-denied","status":"refused"}\n'
        ):
            refused = runner.request_approval(
                model="review-gate",
                route="pr-create",
                prompt="approve commit",
                client="codex",
                socket_path=sock_path,
                expected_uid=uid,
                expected_peer_uid=uid,
            )
            self.assertFalse(refused.approved)
            self.assertEqual(refused.status, "refused")
            self.assertEqual(refused.code, "policy-denied")

        sock_path.unlink()

        # Missing socket fails closed.
        missing = runner.request_approval(
            model="review-gate",
            route="pr-create",
            prompt="approve commit",
            client="codex",
            socket_path=sock_path,
            expected_uid=uid,
            expected_peer_uid=uid,
        )
        self.assertFalse(missing.approved)
        self.assertEqual(missing.diagnostic, "socket-missing")

        # Separate root socket owner vs unprivileged peer user resolution.
        self.assertEqual(
            runner.resolve_peer_uids(0, 1234, "ignored"), frozenset({1234})
        )
        self.assertEqual(
            runner.resolve_peer_uids(0, None, "nonexistent-broker-user-xyz"),
            frozenset(),
        )
        self.assertIsNone(runner.resolve_peer_uids(None, None, None))

    def test_runner_cli_hook_with_policy_and_denialbreaker(self) -> None:
        sock_path = self.root / "hook-broker.sock"
        policy_dir = self.root / "policy"
        policy_dir.mkdir(mode=0o700)
        policy_file = policy_dir / "broker.json"
        uid = os.geteuid()
        policy_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "method_floor": "broker",
                    "socket_path": str(sock_path),
                    "expected_uid": uid,
                    "expected_peer_uid": uid,
                    "timeout_seconds": 3.0,
                    "ttl_seconds": 60,
                    "gated_actions": ["deploy"],
                }
            ),
            encoding="utf-8",
        )
        policy_file.chmod(0o600)
        breaker_dir = self.root / "breaker"
        breaker_dir.mkdir(mode=0o700)

        def invoke_hook(payload: dict) -> dict:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(RUNNER_SCRIPT),
                    "--hook",
                    "--client",
                    "antigravity",
                    "--user-policy",
                    str(policy_file),
                    "--denial-breaker-dir",
                    str(breaker_dir),
                    "--denial-breaker-mode",
                    "enforce",
                ],
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

        # Ungated action passes without socket.
        res = invoke_hook(
            {
                "session_id": "s-hook-1",
                "tool_name": "read_file",
                "tool_input": {"action": "read", "path": "a.py"},
            }
        )
        self.assertEqual(res["decision"], "allow")

        # Gated action without running socket fails closed; after 3 denials breaker trips!
        for _ in range(3):
            res = invoke_hook(
                {
                    "session_id": "s-hook-1",
                    "tool_name": "run_command",
                    "tool_input": {"action": "deploy", "command": "deploy prod"},
                }
            )
            self.assertEqual(res["decision"], "deny")

        # Now even an ungated read_file call is blocked by the tripped denial circuit breaker!
        tripped = invoke_hook(
            {
                "session_id": "s-hook-1",
                "tool_name": "read_file",
                "tool_input": {"action": "read", "path": "a.py"},
            }
        )
        self.assertEqual(tripped["decision"], "deny")
        self.assertIn("Denial circuit breaker", tripped["reason"])

        # After reset + live approving broker, gated action succeeds.
        self.assertEqual(denialbreaker.reset(breaker_dir, "s-hook-1"), "")
        with _MockUnixBroker(
            sock_path, lambda _body: b'{"code":"ok","status":"approved"}\n'
        ):
            ok_res = invoke_hook(
                {
                    "session_id": "s-hook-1",
                    "tool_name": "run_command",
                    "tool_input": {"action": "deploy", "command": "deploy prod"},
                }
            )
            self.assertEqual(ok_res["decision"], "allow")

    def test_round1_review_regressions_precedence_truncation_depth_and_ancestors(
        self,
    ) -> None:
        uid = os.geteuid()
        # Finding 8: verify_socket_path rejects symlinked grandparent for non-zero expected_uid.
        real_gp = self.root / "real-gp"
        real_gp.mkdir(mode=0o700)
        real_parent = real_gp / "child"
        real_parent.mkdir(mode=0o700)
        real_sock = real_parent / "b.sock"
        link_gp = self.root / "link-gp"
        os.symlink(real_gp, link_gp)
        with _MockUnixBroker(
            real_sock, lambda _body: b'{"code":"ok","status":"approved"}\n'
        ):
            self.assertTrue(broker.socket_available(real_sock, expected_uid=uid))
            with self.assertRaises(PermissionError):
                broker.verify_socket_path(
                    link_gp / "child" / "b.sock", expected_uid=uid
                )

        # Findings 1, 2, 6: CLI/tool_name precedence, no silent 4096 truncation, deep JSON fail-closed.
        sock_path = self.root / "r1-broker.sock"
        policy_dir = self.root / "r1-policy"
        policy_dir.mkdir(mode=0o700)
        policy_file = policy_dir / "broker.json"
        policy_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "method_floor": "broker",
                    "socket_path": str(sock_path),
                    "expected_uid": uid,
                    "expected_peer_uid": uid,
                    "timeout_seconds": 3.0,
                    "ttl_seconds": 60,
                    "gated_routes": ["pr-create"],
                    "gated_models": ["frontier-x"],
                    "gated_actions": ["deploy"],
                }
            ),
            encoding="utf-8",
        )
        policy_file.chmod(0o600)

        def invoke_raw(raw_stdin: str, extra: tuple[str, ...] = ()) -> dict:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(RUNNER_SCRIPT),
                    "--hook",
                    "--client",
                    "antigravity",
                    "--user-policy",
                    str(policy_file),
                    *extra,
                ],
                input=raw_stdin,
                text=True,
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

        # Finding 1a: untrusted tool_input.route="benign" cannot suppress gated CLI --route pr-create.
        res_cli_override = invoke_raw(
            json.dumps(
                {
                    "tool_name": "run_command",
                    "tool_input": {
                        "route": "benign",
                        "action": "read",
                        "command": "echo hi",
                    },
                }
            ),
            extra=("--route", "pr-create"),
        )
        self.assertEqual(res_cli_override["decision"], "deny")

        # Finding 1b: untrusted tool_input.action="read" cannot suppress gated tool_name="deploy".
        res_tool_override = invoke_raw(
            json.dumps(
                {
                    "tool_name": "deploy",
                    "tool_input": {"action": "read", "command": "deploy prod"},
                }
            )
        )
        self.assertEqual(res_tool_override["decision"], "deny")

        # Finding 2a: > MAX_TEXT_BYTES fails closed instead of silently truncating.
        oversize_cmd = "x" * (broker.MAX_TEXT_BYTES + 10)
        res_over = invoke_raw(
            json.dumps(
                {
                    "tool_name": "deploy",
                    "tool_input": {"command": oversize_cmd},
                }
            )
        )
        self.assertEqual(res_over["decision"], "deny")
        self.assertIn("request-too-large", res_over["reason"])

        # Finding 2b & Round 2 Finding 2: full canonical invocation (5000-byte command + sibling params)
        # is delivered intact to the broker without truncation or dropping sibling parameters.
        full_cmd = "echo " + ("a" * 5000)
        with _MockUnixBroker(
            sock_path, lambda _body: b'{"code":"ok","status":"approved"}\n'
        ) as srv:
            res_full = invoke_raw(
                json.dumps(
                    {
                        "tool_name": "deploy",
                        "tool_input": {
                            "command": full_cmd,
                            "target": "production",
                            "cwd": "/srv/prod",
                        },
                    }
                )
            )
            self.assertEqual(res_full["decision"], "allow")
            self.assertEqual(len(srv.received), 1)
            sent_req = broker.parse_request(srv.received[0])
            sent_payload = json.loads(sent_req["messages"][0]["content"])
            self.assertEqual(
                sent_payload,
                {
                    "tool_name": "deploy",
                    "tool_input": {
                        "command": full_cmd,
                        "target": "production",
                        "cwd": "/srv/prod",
                    },
                },
            )

            # Round 2 Finding 1: ungated CLI --route/--model never masks gated tool_input route/model.
            res_gated_field = invoke_raw(
                json.dumps(
                    {
                        "tool_name": "run_command",
                        "tool_input": {
                            "route": "pr-create",
                            "model": "frontier-x",
                            "command": "echo deploy",
                        },
                    }
                ),
                extra=("--route", "safe", "--model", "safe-model"),
            )
            self.assertEqual(res_gated_field["decision"], "allow")
            self.assertEqual(len(srv.received), 2)
            gated_req = broker.parse_request(srv.received[1])
            self.assertEqual(gated_req["route"], "pr-create")
            self.assertEqual(gated_req["model"], "frontier-x")

        # Finding 6: deeply nested JSON never crashes with uncaught RecursionError.
        for depth in (30, 1500):
            deep_json = ('{"a":' * depth) + "1" + ("}" * depth)
            res_deep = invoke_raw(deep_json)
            self.assertEqual(res_deep["decision"], "deny")

    def test_copilot_review_regressions_keepalive_floor_group_ancestor_and_ambiguous_cmd(
        self,
    ) -> None:
        uid = os.geteuid()

        # Thread 5104684195: line-oriented reply returns immediately without waiting for EOF.
        class _KeepAliveSocket:
            def __init__(self) -> None:
                self.sent = bytearray()
                self._delivered = False

            def settimeout(self, _value: float | None) -> None:
                pass

            def send(self, data: memoryview) -> int:
                self.sent.extend(data)
                return len(data)

            def recv(self, _size: int) -> bytes:
                if not self._delivered:
                    self._delivered = True
                    return b'{"code":"ok","status":"approved"}\n'
                raise TimeoutError("server kept connection open")

        body = broker.build_request(
            model="m1", route="r1", prompt="hello", client="c1", now=self.now
        )
        keepalive_res = broker.send_request_on_socket(_KeepAliveSocket(), body)
        self.assertTrue(keepalive_res.approved)

        # Thread 5104684107: expected_uid=None still rejects group-writable ancestor dirs.
        grp_dir = self.root / "grp-writable"
        grp_dir.mkdir(mode=0o700)
        os.chmod(grp_dir, 0o770)
        self.addCleanup(lambda: os.chmod(grp_dir, 0o700))
        grp_sock = grp_dir / "b.sock"
        with (
            _MockUnixBroker(
                grp_sock, lambda _body: b'{"code":"ok","status":"approved"}\n'
            ),
            self.assertRaises(PermissionError),
        ):
            broker.verify_socket_path(grp_sock, expected_uid=None)

        # Thread 5104684126: min_floor enforces anti-downgrade at policy load time.
        for downgraded in ("none", "key"):
            with self.subTest(downgraded=downgraded):
                with self.assertRaises(broker.Refusal) as exc:
                    broker.parse_policy_bytes(
                        f'schema_version = 1\nmethod_floor = "{downgraded}"\n'.encode(),
                        "toml",
                        min_floor="broker",
                    )
                self.assertEqual(exc.exception.code, "floor-downgrade")

        policy_dir = self.root / "cop-policy"
        policy_dir.mkdir(mode=0o700)
        downgraded_file = policy_dir / "downgraded.json"
        downgraded_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "method_floor": "none",
                    "socket_path": str(self.root / "unused.sock"),
                    "expected_uid": uid,
                    "expected_peer_uid": uid,
                    "gated_actions": ["deploy"],
                }
            ),
            encoding="utf-8",
        )
        downgraded_file.chmod(0o600)
        proc_down = subprocess.run(
            [
                sys.executable,
                "-I",
                str(RUNNER_SCRIPT),
                "--hook",
                "--client",
                "antigravity",
                "--user-policy",
                str(downgraded_file),
            ],
            input=json.dumps({"tool_name": "read_file", "tool_input": {"path": "a"}}),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_down.returncode, 0, proc_down.stderr)
        self.assertEqual(json.loads(proc_down.stdout)["decision"], "deny")

        # Thread 5104684182: ambiguous dual command keys fail closed before breaker checks.
        valid_file = policy_dir / "valid.json"
        valid_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "method_floor": "broker",
                    "socket_path": str(self.root / "unused.sock"),
                    "expected_uid": uid,
                    "expected_peer_uid": uid,
                    "gated_actions": ["deploy"],
                }
            ),
            encoding="utf-8",
        )
        valid_file.chmod(0o600)
        proc_ambig = subprocess.run(
            [
                sys.executable,
                "-I",
                str(RUNNER_SCRIPT),
                "--hook",
                "--client",
                "antigravity",
                "--user-policy",
                str(valid_file),
            ],
            input=json.dumps(
                {
                    "tool_name": "run_command",
                    "tool_input": {
                        "command": "echo safe",
                        "CommandLine": "review_gate_run.py --breaker-reset --session s1",
                    },
                }
            ),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_ambig.returncode, 0, proc_ambig.stderr)
        ambig_out = json.loads(proc_ambig.stdout)
        self.assertEqual(ambig_out["decision"], "deny")
        self.assertIn("Ambiguous", ambig_out["reason"])


if __name__ == "__main__":
    unittest.main()
