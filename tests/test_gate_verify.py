"""Approval verifier ordering and message-binding tests."""

import base64
import hashlib
import inspect

from test_gate_signature import fixture
from test_store_queue import Base

from shit import gate_challenge, gate_signature, gate_store, gate_verify


class VerifyTests(Base):
    def setUp(self):
        super().setUp()
        self.sig = fixture(flags=5)
        self.key = gate_signature.parse_signature(self.sig).public_key
        self.fingerprint = "SHA256:" + base64.b64encode(
            hashlib.sha256(self.key).digest()
        ).rstrip(b"=").decode("ascii")
        self.message = gate_challenge.canonical_challenge(
            "apply",
            b"request",
            b"a" * 16,
            100,
            200,
            "worker",
            "policy",
            self.fingerprint,
        )
        self.digest = hashlib.sha256(b"request").hexdigest()
        gate_store.issue_challenge(
            self.conn,
            challenge_bytes=self.message,
            created_by="worker",
            now=100,
        )

    def strict_backend(
        self,
        public_key_blob,
        namespace,
        message,
        signature_blob,
        executable="ssh-keygen",
    ):
        if not all(
            (
                isinstance(public_key_blob, bytes),
                isinstance(namespace, str),
                isinstance(message, bytes),
                isinstance(signature_blob, bytes),
            )
        ):
            raise TypeError("invalid backend argument type")
        return (
            public_key_blob == self.key
            and namespace == "shit-approval"
            and message == self.message
            and signature_blob == self.sig
        )

    def verify(self, **changes):
        args = {
            "challenge_bytes": self.message,
            "signature_bytes": self.sig,
            "public_key_blob": self.key,
            "expected_worker": "worker",
            "expected_policy_id": "policy",
            "expected_action_class": "apply",
            "expected_request_digest": self.digest,
            "now": 150,
            "config": {"skew": 0},
            "verify_signature": self.strict_backend,
        }
        args.update(changes)
        return gate_verify.verify_approval(self.conn, **args)

    def test_identity_binding_before_backend_and_store(self):
        class Untouchable:
            def __getattr__(self, name):
                raise AssertionError("store touched")

        for field, value, reason in (
            ("expected_worker", "other", "worker-mismatch"),
            ("expected_policy_id", "other", "policy-mismatch"),
            (
                "challenge_bytes",
                gate_challenge.canonical_challenge(
                    "apply",
                    b"request",
                    b"a" * 16,
                    100,
                    200,
                    "worker",
                    "policy",
                    "other",
                ),
                "key-mismatch",
            ),
        ):
            calls = []

            def backend(*args, calls=calls):
                calls.append(True)
                return self.strict_backend(*args)

            args = {
                "challenge_bytes": self.message,
                "signature_bytes": self.sig,
                "public_key_blob": self.key,
                "expected_worker": "worker",
                "expected_policy_id": "policy",
                "expected_action_class": "apply",
                "expected_request_digest": self.digest,
                "now": 150,
                "config": {},
                "verify_signature": backend,
            }
            args[field] = value
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(gate_verify.GateVerifyError, reason),
            ):
                gate_verify.verify_approval(Untouchable(), **args)
            self.assertEqual(calls, [])

    def test_required_uv_refuses_before_backend_and_store(self):
        class Untouchable:
            def __getattr__(self, name):
                raise AssertionError("store touched")

        calls = []
        with self.assertRaisesRegex(
            gate_verify.GateVerifyError, "^user-verification-required$"
        ):
            gate_verify.verify_approval(
                Untouchable(),
                challenge_bytes=self.message,
                signature_bytes=fixture(flags=1),
                public_key_blob=self.key,
                expected_worker="worker",
                expected_policy_id="policy",
                expected_action_class="apply",
                expected_request_digest=self.digest,
                now=150,
                config={},
                require_uv=True,
                verify_signature=lambda *args: calls.append(True),
            )
        self.assertEqual(calls, [])

    def test_uv_policy_acceptance_and_default(self):
        self.assertIs(
            inspect.signature(gate_verify.verify_approval)
            .parameters["require_uv"]
            .default,
            True,
        )
        self.assertTrue(self.verify(require_uv=True).user_verified)

    def test_optional_uv_accepts_up_only(self):
        self.sig = fixture(flags=1)
        self.assertFalse(self.verify(require_uv=False).user_verified)

    def test_strict_real_helper_contract(self):
        self.assertTrue(self.verify().verified)

    def test_success_replay(self):
        result = self.verify()
        self.assertTrue(result.verified)
        self.assertTrue(result.key_fingerprint.startswith("SHA256:"))
        with self.assertRaisesRegex(gate_verify.GateVerifyError, "already-consumed"):
            self.verify()

    def test_signature_failure_does_not_consume(self):
        with self.assertRaises(gate_verify.GateVerifyError):
            self.verify(verify_signature=lambda *args: False)
        self.assertEqual(
            gate_store.get_challenge(self.conn, (b"a" * 16).hex())["state"], "issued"
        )
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM gate_key_counters").fetchone()[0], 0
        )

    def test_refusals(self):
        for changes in (
            {"expected_action_class": "other"},
            {"expected_request_digest": "0" * 64},
            {"signature_bytes": fixture(namespace=b"wrong")},
            {"now": 201},
            {"verify_signature": None},
            {"public_key_blob": b"wrong"},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaises(gate_verify.GateVerifyError),
            ):
                self.verify(**changes)
        for i in range(len(self.message)):
            altered = bytearray(self.message)
            altered[i] ^= 1
            with self.subTest(i=i), self.assertRaises(gate_verify.GateVerifyError):
                self.verify(challenge_bytes=bytes(altered))

    def test_stored_action_mismatch_is_not_consumed(self):
        self.conn.execute("UPDATE gate_challenges SET action_class = ?", ("other",))
        with self.assertRaisesRegex(gate_verify.GateVerifyError, "challenge mismatch"):
            self.verify()
        self.assertEqual(
            gate_store.get_challenge(self.conn, (b"a" * 16).hex())["state"], "issued"
        )

    def test_presence_before_store_access(self):
        class Untouchable:
            def __getattr__(self, name):
                raise AssertionError("store touched")

        with self.assertRaises(gate_verify.GateVerifyError):
            gate_verify.verify_approval(
                Untouchable(),
                challenge_bytes=self.message,
                signature_bytes=fixture(flags=0),
                public_key_blob=self.key,
                expected_worker="worker",
                expected_policy_id="policy",
                expected_action_class="apply",
                expected_request_digest=self.digest,
                now=150,
                config={"skew": 0},
            )

    def test_signed_input(self):
        parsed = gate_signature.parse_signature(self.sig)
        from test_gate_signature import string

        self.assertEqual(
            parsed.signed_message_digest_input(b"x"),
            b"SSHSIG"
            + string(b"shit-approval")
            + string(b"")
            + string(b"sha256")
            + string(hashlib.sha256(b"x").digest()),
        )
        self.assertEqual(parsed.public_key_blob, self.key)
        self.assertEqual(parsed.flags, 5)
