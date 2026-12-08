"""Persistent approval challenge tests."""

import unittest

from shit import gate_store
from test_store_queue import Base


class GateStoreTests(Base):
    def test_issue_then_consume_and_replay(self):
        fields = {"nonce": "a" * 32, "action": "apply", "request_sha256": "b" * 64,
                  "issued_at": 100, "expires_at": 200, "worker": "worker"}
        gate_store.issue_challenge(self.conn, fields, 100)
        result = gate_store.consume_challenge(self.conn, fields["nonce"], "key", 0, 200, 0)
        self.assertTrue(result.ok)
        self.assertEqual(gate_store.consume_challenge(self.conn, fields["nonce"], "key", 1, 200, 0).reason,
                         "already-consumed")


if __name__ == "__main__":
    unittest.main()
