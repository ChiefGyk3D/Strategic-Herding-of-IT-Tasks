"""Gate bookkeeping rejects inconsistent rows at the database boundary."""

import sqlite3
import unittest

from shit import store


class GateConstraintTests(unittest.TestCase):
    def test_invalid_rows_are_rejected(self):
        for version in (3, 4):
            with self.subTest(version=version):
                conn = sqlite3.connect(":memory:")
                self.addCleanup(conn.close)
                for statement in store.gate_schema_statements():
                    conn.execute(statement)
                if version == 4:
                    conn.execute(store.gate_actions_schema())
                base = [
                    "a" * 32,
                    "apply",
                    "b" * 64,
                    1,
                    2,
                    None,
                    None,
                    "issued",
                    "",
                    "c" * 64,
                    "worker",
                    "policy",
                    "key",
                ]
                sql = "INSERT INTO gate_challenges (nonce, action_class, request_digest, issued_at, expires_at, consumed_at, consumed_key_fingerprint, state, created_by, challenge_digest, worker, policy_id, key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                for index, value in (
                    (0, "A" * 32),
                    (0, "a" * 31),
                    (0, "a" * 32 + "\0x"),
                    (1, ""),
                    (1, "é"),
                    (1, "a" * 129),
                    (2, "z" * 64),
                    (2, "a" * 63),
                    (2, "a" * 64 + "\0x"),
                    (4, 1),
                    (5, 2),
                    (6, "SHA256:key"),
                    (7, "consumed"),
                ):
                    row = base.copy()
                    row[index] = value
                    with (
                        self.subTest(index=index, value=value),
                        self.assertRaisesRegex(
                            sqlite3.IntegrityError, "CHECK constraint failed"
                        ),
                    ):
                        conn.execute(sql, row)
                conn.execute(sql, base)
                with self.assertRaisesRegex(
                    sqlite3.IntegrityError, "CHECK constraint failed"
                ):
                    conn.execute("UPDATE gate_challenges SET state='consumed'")
                for fingerprint, counter in (
                    ("key", 0),
                    ("SHA256:key", -1),
                    ("SHA256:key", 4294967296),
                ):
                    with (
                        self.subTest(counter=counter, fingerprint=fingerprint),
                        self.assertRaisesRegex(
                            sqlite3.IntegrityError, "CHECK constraint failed"
                        ),
                    ):
                        conn.execute(
                            "INSERT INTO gate_key_counters VALUES (?, ?, 1)",
                            (fingerprint, counter),
                        )
                with self.assertRaisesRegex(
                    sqlite3.IntegrityError, "CHECK constraint failed"
                ):
                    conn.execute("UPDATE gate_clock SET floor=-1")

    def test_state_consistency_check(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        for statement in store.gate_schema_statements():
            conn.execute(statement)
        conn.execute(
            "INSERT INTO gate_challenges (nonce, action_class, request_digest, issued_at, expires_at, challenge_digest, worker, policy_id, key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("a" * 32, "apply", "b" * 64, 1, 2, "c" * 64, "worker", "policy", "key"),
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK constraint failed"):
            conn.execute("UPDATE gate_challenges SET state='consumed'")

    def test_action_requires_exactly_one_outcome(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        for statement in store.gate_schema_statements():
            conn.execute(statement)
        conn.execute(store.gate_actions_schema())
        for executed, reissued in ((None, None), (1, "b" * 32)):
            with (
                self.subTest(executed=executed),
                self.assertRaises(sqlite3.IntegrityError),
            ):
                conn.execute(
                    "INSERT INTO gate_actions VALUES (?, ?, ?)",
                    ("a" * 32, executed, reissued),
                )

    def test_verify_challenge_digest_and_action_outcome(self):
        import hashlib

        from shit import gate_challenge

        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        for statement in store.gate_schema_statements():
            conn.execute(statement)
        conn.execute(store.gate_actions_schema())
        nonce = "a" * 32
        blob = gate_challenge.challenge_from_digest(
            "apply", "b" * 64, bytes.fromhex(nonce), 1, 31, "worker", "policy", "key"
        )
        conn.execute(
            "INSERT INTO gate_challenges (nonce, action_class, request_digest, issued_at, expires_at, challenge_digest, worker, policy_id, key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                nonce,
                "apply",
                "b" * 64,
                1,
                31,
                hashlib.sha256(blob).hexdigest(),
                "worker",
                "policy",
                "key",
            ),
        )
        found = set()
        store._verify_gate(conn, found, 4)
        self.assertEqual(found, set())
        conn.execute("UPDATE gate_challenges SET challenge_digest = ?", ("c" * 64,))
        conn.execute("PRAGMA ignore_check_constraints=ON")
        conn.execute("INSERT INTO gate_actions (nonce) VALUES (?)", (nonce,))
        store._verify_gate(conn, found, 4)
        self.assertIn("gate_challenge_digest_mismatch: aaaaaaaa", found)
        self.assertIn("gate_action_outcome_invalid", found)
