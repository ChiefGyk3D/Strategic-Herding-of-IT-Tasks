"""Persistent approval challenge tests."""

from test_store_queue import Base

from shit import gate_store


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


class ConsumeTests(IssuePruneTests):
    def consume(self, nonce="a" * 32, counter=0, now=200, skew=0):
        return gate_store.consume_challenge(self.conn, nonce, "key", counter, now, skew)

    def refused(self, reason, **kwargs):
        before = list(self.conn.execute("SELECT * FROM gate_challenges ORDER BY nonce"))
        counters = list(
            self.conn.execute(
                "SELECT * FROM gate_key_counters ORDER BY key_fingerprint"
            )
        )
        with self.assertRaisesRegex(gate_store.GateStoreError, "^" + reason + "$"):
            self.consume(**kwargs)
        self.assertEqual(
            before,
            list(self.conn.execute("SELECT * FROM gate_challenges ORDER BY nonce")),
        )
        self.assertEqual(
            counters,
            list(
                self.conn.execute(
                    "SELECT * FROM gate_key_counters ORDER BY key_fingerprint"
                )
            ),
        )

    def test_success_and_replay(self):
        self.issue()
        self.assertEqual(
            self.consume(),
            {"ok": True, "action_class": "apply", "request_digest": "digest"},
        )
        self.assertEqual(
            gate_store.get_challenge(self.conn, "a" * 32)["consumed_at"], 200
        )
        self.refused("already-consumed", counter=1)

    def test_unknown_revoked_expiry_and_skew(self):
        self.refused("unknown-nonce")
        self.issue()
        gate_store.revoke_challenge(self.conn, "a" * 32)
        self.refused("revoked")
        self.issue("b" * 32)
        self.refused("expired", nonce="b" * 32, now=211, skew=10)
        self.assertTrue(self.consume(nonce="b" * 32, now=210, skew=10)["ok"])
        for skew in (-1, 121, True):
            self.refused("invalid challenge", nonce="b" * 32, skew=skew)

    def test_counter_regression(self):
        self.issue()
        self.consume(counter=5)
        self.issue("b" * 32)
        self.refused("counter-regression", nonce="b" * 32, counter=5)
        self.refused("counter-regression", nonce="b" * 32, counter=4)
        self.assertTrue(self.consume(nonce="b" * 32, counter=6)["ok"])
