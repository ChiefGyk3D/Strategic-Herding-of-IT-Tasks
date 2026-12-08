"""Persistent approval challenge tests."""

import unittest

from test_store_queue import Base

from shit import gate_store


class GateStoreTests(Base):
    def test_issue_then_consume_and_replay(self):
        fields = {
            "nonce": "a" * 32,
            "action": "apply",
            "request_sha256": "b" * 64,
            "issued_at": 100,
            "expires_at": 200,
            "worker": "worker",
        }
        gate_store.issue_challenge(self.conn, fields, 100)
        result = gate_store.consume_challenge(
            self.conn, fields["nonce"], "key", 0, 200, 0
        )
        self.assertTrue(result.ok)
        self.assertEqual(
            gate_store.consume_challenge(
                self.conn, fields["nonce"], "key", 1, 200, 0
            ).reason,
            "already-consumed",
        )


if __name__ == "__main__":
    unittest.main()


class IssuePruneTests(Base):
    def issue(self, nonce="a" * 32, **changes):
        fields = {
            "nonce": nonce,
            "action_class": "apply",
            "request_digest": "digest",
            "issued_at": 100,
            "expires_at": 200,
            "created_by": "worker",
        }
        fields.update(changes)
        gate_store.issue_challenge(self.conn, **fields)

    def test_issue_get_duplicate_and_validation(self):
        self.issue()
        self.assertEqual(
            gate_store.get_challenge(self.conn, "a" * 32)["state"], "issued"
        )
        self.assertIsNone(gate_store.get_challenge(self.conn, "b" * 32))
        for changes in (
            {},
            {"nonce": "A" * 32},
            {"issued_at": 200},
            {"expires_at": 3701},
            {"action_class": ""},
            {"request_digest": ""},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(
                    gate_store.GateStoreError, "^invalid challenge$"
                ),
            ):
                self.issue(**changes)

    def test_revoke_only_once(self):
        self.issue()
        self.assertTrue(gate_store.revoke_challenge(self.conn, "a" * 32))
        self.assertFalse(gate_store.revoke_challenge(self.conn, "a" * 32))
        self.assertFalse(gate_store.revoke_challenge(self.conn, "b" * 32))

    def test_prune_keeps_consumed_and_unexpired(self):
        self.issue()
        self.issue("b" * 32)
        self.issue("c" * 32, expires_at=400)
        self.conn.execute(
            "UPDATE gate_challenges SET state = 'consumed' WHERE nonce = ?", ("b" * 32,)
        )
        self.assertEqual(gate_store.prune_expired(self.conn, 300, 50), 1)
        self.assertIsNone(gate_store.get_challenge(self.conn, "a" * 32))
        self.assertIsNotNone(gate_store.get_challenge(self.conn, "b" * 32))
        self.assertIsNotNone(gate_store.get_challenge(self.conn, "c" * 32))
