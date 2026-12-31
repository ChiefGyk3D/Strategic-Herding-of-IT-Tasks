"""Approval lease transport tests including real kernel peer credentials on Linux."""

import io
import json
import os
import socket
import struct
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest import mock

import _bootstrap  # noqa: F401

import shit_lease_broker as broker
from shit import audit_chain, cli_lease
from shit.approval_leases import LeaseStore

OPERATOR = 41
CALLER = 42
POLICY = {"operator_uid": OPERATOR, "caller_uid": CALLER}
GRANT = [
    "grant",
    "--scope",
    "review",
    "--issues",
    "org/repo#10,org/repo#11",
    "--ttl",
    "2m",
    "--max-calls",
    "3",
    "--note",
    "private",
    "--budget-usd",
    "1.000001",
]
LEASE = "a" * 32


def endpoint(uid, pid=1):
    conn = mock.MagicMock()
    conn.getsockopt.return_value = struct.pack("iII", pid, uid, 1)
    return conn


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.store = mock.Mock()
        self.store.grant.return_value = {"lease_id": LEASE}
        self.store.authorize_lease.return_value = {
            "lease_id": LEASE,
            "scope": "review",
            "issues": ["org/repo#10"],
            "calls_used": 1,
            "budget_microusd_spent": 130001,
            "revoked_at": None,
        }
        self.store.revoke.return_value = {"lease_id": LEASE}
        self.store.list_leases.return_value = [{"lease_id": LEASE}]

    def invoke(self, uid, argv, *, expected=0, broker_uid=80):
        client = endpoint(broker_uid)
        server = endpoint(uid)

        def exchange(frame):
            server.recv.side_effect = io.BytesIO(frame).read
            broker._handle(server, self.store, POLICY)
            client.recv.side_effect = io.BytesIO(server.sendall.call_args.args[0]).read

        client.sendall.side_effect = exchange
        config = {"broker_uid": 80, "socket_path": "/example", "timeout_seconds": 5}
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(broker, "read_config", return_value=config),
            mock.patch.object(
                broker.wire, "verify_socket_path", return_value="/example"
            ),
            mock.patch.object(socket, "socket") as connect,
        ):
            connect.return_value.__enter__.return_value = client
            code = cli_lease.main([*argv, "--json"], out, err)
        self.assertEqual(code, expected, err.getvalue())
        if expected:
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("private", err.getvalue())
            return None
        self.assertEqual(err.getvalue(), "")
        return json.loads(out.getvalue())

    def test_overflow_requires_caller_and_exact_fields(self):
        fields = {
            "lease_id": LEASE,
            "issue": "org/repo#10",
            "provider": "example",
            "data_class": "public",
            "prompt": "Hello",
        }
        with mock.patch(
            "shit.overflow_runner.run", return_value={"content": "ok"}
        ) as run:
            for uid, sent, expected in (
                (OPERATOR, fields, {"refused": True}),
                (CALLER, fields | {"cost_microusd": 1}, {"refused": True}),
                (CALLER, fields, {"result": {"content": "ok"}}),
            ):
                conn = endpoint(uid)
                broker._send(conn, {"action": "overflow", "fields": sent})
                conn.recv.side_effect = io.BytesIO(conn.sendall.call_args.args[0]).read
                broker._handle(conn, self.store, POLICY)
                conn.recv.side_effect = io.BytesIO(conn.sendall.call_args.args[0]).read
                self.assertEqual(broker._receive(conn, 1), expected)
            run.assert_called_once_with(self.store, POLICY, CALLER, **fields)
    def test_cli_frames_and_exact_charge(self):
        self.assertEqual(self.invoke(OPERATOR, GRANT), {"lease_id": LEASE})
        self.store.grant.assert_called_once_with(
            caller_uid=OPERATOR,
            target_uid=CALLER,
            scope="review",
            issues=["org/repo#10", "org/repo#11"],
            ttl_seconds=120,
            budget_microusd_cap=1_000_001,
            max_calls=3,
            note="private",
        )
        self.assertEqual(self.invoke(CALLER, ["list"]), [{"lease_id": LEASE}])
        args = [
            "authorize",
            LEASE,
            "--scope",
            "review",
            "--issue",
            "org/repo#10",
            "--cost-microusd",
            "130001",
        ]
        self.assertEqual(self.invoke(CALLER, args)["calls_used"], 1)
        self.store.authorize_lease.assert_called_once_with(
            caller_uid=CALLER,
            lease_id=LEASE,
            scope="review",
            issue="org/repo#10",
            cost_microusd=130001,
        )
        self.invoke(OPERATOR, ["revoke", LEASE])
        self.store.revoke.assert_called_once_with(caller_uid=OPERATOR, lease_id=LEASE)

    def test_framed_lease_lifecycle(self):
        from test_approval_leases import TestSignerStub, trusted_ancestors

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = LeaseStore(
            root / "leases", TestSignerStub(), allowed_scopes=["review"]
        )
        with trusted_ancestors():
            grant = self.invoke(OPERATOR, GRANT)
            lease_id = grant["lease_id"]
            self.assertEqual(grant["target_uid"], CALLER)
            self.assertNotIn("note", grant)
            self.assertNotIn("signature", grant)
            self.assertEqual(self.invoke(CALLER, ["list"]), [grant])
            charge = [
                "authorize",
                lease_id,
                "--scope",
                "review",
                "--issue",
                "org/repo#10",
                "--cost-microusd",
                "130001",
            ]
            debit = self.invoke(CALLER, charge)
            self.assertEqual(debit["calls_used"], 1)
            self.assertEqual(debit["budget_microusd_spent"], 130001)
            revoked = self.invoke(OPERATOR, ["revoke", lease_id])
            self.assertIsNotNone(revoked["revoked_at"])
            self.invoke(CALLER, charge, expected=12)
            self.assertEqual(self.invoke(OPERATOR, ["list"]), [revoked])

    def test_page_and_malformed_result(self):
        self.assertEqual(
            len(self.invoke(CALLER, ["list", "--offset", "4", "--limit", "2"])), 1
        )
        self.store.list_leases.assert_called_once_with(
            caller_uid=CALLER, offset=4, limit=2
        )
        self.store.authorize_lease.return_value = {"lease_id": LEASE}
        self.invoke(
            CALLER,
            [
                "authorize",
                LEASE,
                "--scope",
                "review",
                "--issue",
                "org/repo#10",
                "--cost-microusd",
                "1",
            ],
            expected=12,
        )

    def test_refusal_burst_still_allows_valid_authorization(self):
        from test_approval_leases import TestSignerStub, trusted_ancestors

        self.enterContext(trusted_ancestors())
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = LeaseStore(
            root / "leases", TestSignerStub(), allowed_scopes=["review"]
        )
        lease_id = self.invoke(OPERATOR, GRANT)["lease_id"]
        charge = [
            "authorize",
            lease_id,
            "--scope",
            "review",
            "--issue",
            "org/repo#10",
            "--cost-microusd",
            "1",
        ]
        for _ in range(12):
            conn = endpoint(CALLER)
            conn.recv.side_effect = io.BytesIO(b"\x00\x00\x00\x02{}").read
            broker._handle(conn, self.store, POLICY)
            self.assertEqual(conn.sendall.call_args.args[0][4:], b'{"refused":true}')
            self.invoke(CALLER, [*charge[:-1], "2000000"], expected=12)
        self.invoke(99, ["list"], expected=12)
        self.assertEqual(self.invoke(CALLER, charge)["calls_used"], 1)
        events = audit_chain.export_since(self.store.ledger)
        refusals = [event for event in events if event["event"] == "lease.refuse"]
        self.assertEqual(
            [event["detail"]["operation"] for event in refusals],
            ["dispatch", "consume"] * 4 + ["rate_limit", "dispatch"],
        )
        self.assertEqual(refusals[-1]["actor"], "99")
        self.assertEqual(events[-1]["event"], "lease.consume")

    def test_refusal_window_bounds_peer_state_and_resets(self):
        with mock.patch.object(broker.time, "monotonic", return_value=0) as clock:
            limiter = broker._RefusalLimiter(POLICY)
            decisions = [limiter(uid) for uid in range(100, 300)]
            self.assertEqual(decisions.count("record"), 64 + 8)
            self.assertEqual(decisions.count("marker"), 1)
            self.assertEqual(limiter(None), "suppress")
            self.assertEqual(limiter(CALLER), "record")
            self.assertEqual(limiter(OPERATOR), "record")
            clock.return_value = 60
            self.assertEqual(limiter(None), "record")

    def test_bad_money_and_untrusted_peers_never_reach_store(self):
        for amount in ("1.0000001", "1e-5", "NaN", "-0.5"):
            self.invoke(OPERATOR, [*GRANT[:-1], amount], expected=2)
        self.invoke(OPERATOR, GRANT, broker_uid=81, expected=12)
        self.invoke(99, ["list"], expected=12)
        self.invoke(CALLER, GRANT, expected=12)
        self.invoke(CALLER, ["revoke", LEASE], expected=12)
        self.invoke(
            OPERATOR,
            [
                "authorize",
                LEASE,
                "--scope",
                "review",
                "--issue",
                "org/repo#10",
                "--cost-microusd",
                "3",
            ],
            expected=12,
        )
        self.assertEqual(
            self.store.mock_calls,
            [mock.call.refuse(caller_uid=u) for u in (99, CALLER, CALLER, OPERATOR)],
        )

    def test_no_identity_or_policy_in_request(self):
        for body in (
            b'{"action":"list","fields":{"caller_uid":41}}',
            b'{"action":"list","fields":{},"signer":"external"}',
            b'{"action":"grant","action":"list","fields":{}}',
            b"[]",
            b'{"action":"list","fields":null}',
        ):
            conn = endpoint(CALLER)
            conn.recv.side_effect = io.BytesIO(struct.pack(">I", len(body)) + body).read
            broker._handle(conn, self.store, POLICY)
            self.assertEqual(conn.sendall.call_args.args[0][4:], b'{"refused":true}')
        self.assertEqual(
            self.store.mock_calls, [mock.call.refuse(caller_uid=CALLER)] * 5
        )

    def test_refusal_does_not_leak_or_retry(self):
        self.store.grant.side_effect = ValueError("private")
        self.invoke(OPERATOR, GRANT, expected=12)
        self.store.grant.assert_called_once()

    def test_partial_client_does_not_block_valid_request(self):
        slow, first = socket.socketpair()
        client, second = socket.socketpair()
        listener = mock.Mock()
        listener.accept.side_effect = [(first, None), (second, None), OSError("stop")]
        with (
            first,
            second,
            mock.patch.object(broker, "_peer_credentials", return_value=(1, CALLER)),
            ThreadPoolExecutor(max_workers=1) as server,
            slow,
            client,
        ):
            slow.sendall(b"\x00")
            serving = server.submit(
                broker._serve_connections, listener, self.store, POLICY
            )
            client.settimeout(2)
            broker._send(
                client, {"action": "list", "fields": {"offset": 0, "limit": None}}
            )
            self.assertEqual(
                broker._receive(client, 2), {"result": [{"lease_id": LEASE}]}
            )
            self.store.refuse.assert_not_called()
            slow.shutdown(socket.SHUT_WR)
            self.assertEqual(broker._receive(slow, 2), {"refused": True})
            with self.assertRaisesRegex(OSError, "stop"):
                serving.result(timeout=2)
            self.assertEqual((first.fileno(), second.fileno()), (-1, -1))

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "requires SO_PEERCRED")
    def test_partial_frames_leave_capacity_for_other_peers(self):
        callers = [(CALLER, 1)] * 4 + [(CALLER, 2)] * 4
        operators = [(OPERATOR, 3)] * 4 + [(OPERATOR, 4)] * 4
        for peers, admitted in (
            ([(CALLER, 1)] * 16, 4),
            ([(OPERATOR, 1)] * 16, 4),
            (callers + [(CALLER, 3)] * 8, 8),
            (callers + operators, 16),
        ):
            with self.subTest(admitted=admitted, uid=peers[0][0]):
                self._check_admission(peers, admitted)

    def _check_admission(self, peers, admitted):
        release = Event()
        answered = Event()

        def partial():
            yield b"\x00"
            release.wait(5)
            yield b""

        slow = [endpoint(uid, pid) for uid, pid in peers]
        for conn in slow:
            conn.recv.side_effect = partial()
        fields = {
            "scope": "review",
            "issues": ["org/repo#10"],
            "ttl_seconds": 120,
            "budget_microusd_cap": 1000000,
            "max_calls": 3,
            "note": "private",
        }
        valid = endpoint(OPERATOR, 5)
        request = {"action": "grant", "fields": fields}
        body = broker.wire.encode_canonical(request).encode()
        valid.recv.side_effect = io.BytesIO(struct.pack(">I", len(body)) + body).read
        valid.sendall.side_effect = lambda reply: answered.set()
        valid.close.side_effect = answered.set
        listener = mock.Mock()
        listener.accept.side_effect = [
            *((conn, None) for conn in slow),
            (valid, None),
            OSError("stop"),
        ]
        self.store.grant.reset_mock()
        with ThreadPoolExecutor(max_workers=1) as server:
            serving = server.submit(
                broker._serve_connections, listener, self.store, POLICY
            )
            try:
                self.assertTrue(answered.wait(2))
                for conn in slow[:admitted]:
                    conn.close.assert_not_called()
                for conn in slow[admitted:]:
                    conn.close.assert_called_once_with()
                    conn.recv.assert_not_called()
                if admitted == 16:
                    valid.close.assert_called_once_with()
                    self.store.grant.assert_not_called()
                else:
                    self.store.grant.assert_called_once_with(
                        caller_uid=OPERATOR, target_uid=CALLER, **fields
                    )
                    self.assertEqual(
                        json.loads(valid.sendall.call_args.args[0][4:]),
                        {"result": {"lease_id": LEASE}},
                    )
            finally:
                release.set()
            with self.assertRaisesRegex(OSError, "stop"):
                serving.result(timeout=2)

    def test_write_timeout_does_not_restart_reply(self):
        conn = endpoint(CALLER)
        conn.sendall.side_effect = TimeoutError
        with mock.patch.object(broker, "_request", return_value=("list", {})):
            broker._handle(conn, self.store, POLICY)
        conn.settimeout.assert_called_once_with(broker.wire.DEFAULT_TIMEOUT_SECONDS)
        conn.sendall.assert_called_once()
    def test_serve_reads_policy_and_binds_before_accepting(self):
        from shit_lease_broker import signer

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "shit.toml"
        uid = os.geteuid()
        helper = root / "helper"
        helper.touch(mode=0o700)
        address = root / "broker.sock"
        path.write_text(f'''[leases]
broker_uid = {uid}
operator_uid = {uid + 1}
caller_uid = {uid + 2}
socket_path = "{address}"
store_path = "{root}/state"
signer = "external"
helper = "{helper}"
''')
        path.chmod(0o600)
        with (
            mock.patch.object(broker, "_trusted_parent"),
            mock.patch.object(signer, "_trusted", return_value=str(helper)) as verify,
            mock.patch.object(socket, "socket") as create,
        ):
            listener = create.return_value.__enter__.return_value
            listener.bind.side_effect = lambda name: Path(name).touch()
            listener.accept.side_effect = OSError("stop")
            out, err = io.StringIO(), io.StringIO()
            code = cli_lease.main(["serve", "--config", str(path)], out, err)
            self.assertEqual(code, 12)
            self.assertNotIn("stop", err.getvalue())
            verify.assert_called_once_with(helper)
            listener.bind.assert_called_once_with(str(address))
            listener.accept.assert_called_once()
            self.assertFalse(address.exists())

    def test_config_requires_separate_users_and_protected_policy(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "shit.toml"
        uid = os.geteuid()
        config = f'''[leases]
broker_uid = {uid}
operator_uid = {uid + 1}
caller_uid = {uid + 2}
socket_path = "{root}/broker.sock"
store_path = "{root}/state"
allowed_scopes = ["review"]
max_ttl_seconds = 600
signer = "external"
helper = "/example"
'''
        path.write_text(config)
        path.chmod(0o600)
        with mock.patch.object(broker, "_trusted_parent"):
            self.assertEqual(
                broker.read_config(path, server=True)["operator_uid"], uid + 1
            )
            with self.assertRaises(PermissionError):
                broker.read_config(path, server=False)
            path.chmod(0o666)
            with self.assertRaises(PermissionError):
                broker.read_config(path, server=True)
            path.chmod(0o600)
            for invalid in (
                config.replace(f"caller_uid = {uid + 2}", f"caller_uid = {uid + 1}"),
                config + "allow_same_uid_for_tests = true\n",
                config + "timeout_seconds = true\n",
                config + "[overflow]\nenabled = true\n",
                config + "[overflow]\nenabled = true\nproviders = []\n",
            ):
                path.write_text(invalid)
                with self.assertRaises(ValueError):
                    broker.read_config(path, server=True)

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "requires SO_PEERCRED")
    def test_kernel_credentials_and_framing(self):
        client, server = socket.socketpair()
        with client, server:
            uid = os.geteuid()
            self.assertEqual(broker._peer_credentials(client), (os.getpid(), uid))
            self.assertEqual(broker._peer_uid(client), uid)
            client.settimeout(2)
            broker._send(
                client, {"action": "list", "fields": {"offset": 0, "limit": None}}
            )
            broker._handle(
                server, self.store, {"operator_uid": uid, "caller_uid": uid + 1}
            )
            self.assertEqual(
                broker._receive(client, 2), {"result": [{"lease_id": LEASE}]}
            )
            self.store.list_leases.assert_called_once_with(
                caller_uid=uid, offset=0, limit=None
            )

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "requires SO_PEERCRED")
    def test_filesystem_socket(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = str(root / "broker.sock")
        with (
            socket.socket(socket.AF_UNIX) as listener,
            socket.socket(socket.AF_UNIX) as client,
        ):
            listener.settimeout(2)
            client.settimeout(2)
            listener.bind(path)
            listener.listen()
            client.connect(path)
            conn, _ = listener.accept()
            with conn:
                self.assertEqual(broker._peer_uid(conn), os.geteuid())
                self.assertEqual(broker._peer_uid(client), os.geteuid())
