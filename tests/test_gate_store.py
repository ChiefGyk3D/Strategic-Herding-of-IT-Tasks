"""Persistent approval challenge tests."""

import hashlib

from test_store_queue import Base

from shit import gate_challenge, gate_store


class IssuePruneTests(Base):
    def issue(self, nonce="a" * 32, **changes):
        fields = {
            "action": "apply",
            "request": b"request",
            "nonce": nonce,
            "issued_at": 100,
            "expires_at": 200,
            "worker": "worker",
            "policy_id": "policy",
            "key_id": "key",
        }
        floor = self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0]
        if floor > 100 and "issued_at" not in changes:
            fields.update(issued_at=floor, expires_at=floor + 100)
        if "action_class" in changes:
            changes["action"] = changes.pop("action_class")
        if "request_digest" in changes:
            raise gate_store.GateStoreError("invalid challenge")
        fields.update(changes)
        try:
            if len(fields["nonce"]) != 32 or fields["nonce"] != fields["nonce"].lower():
                raise ValueError()
            fields["nonce"] = bytes.fromhex(fields["nonce"])
            blob = gate_challenge.canonical_challenge(**fields)
        except (ValueError, gate_challenge.ChallengeError):
            raise gate_store.GateStoreError("invalid challenge") from None
        return gate_store.issue_challenge(
            self.conn,
            challenge_bytes=blob,
            created_by="worker",
            now=fields["issued_at"],
        )

    def test_challenge_bytes_are_bound(self):
        import hashlib

        from shit import gate_challenge

        blob = gate_challenge.canonical_challenge(
            "apply",
            b"request",
            bytes.fromhex("a" * 32),
            100,
            200,
            "worker",
            "policy",
            "key",
        )
        row = gate_store.issue_challenge(
            self.conn, challenge_bytes=blob, created_by="actor", now=100
        )
        self.assertEqual(row["challenge_digest"], hashlib.sha256(blob).hexdigest())
        parsed = gate_challenge.parse_challenge(blob)
        for field in ("worker", "policy_id", "key_id"):
            self.assertEqual(row[field], parsed[field])
        for invalid in (blob + b" ", blob.replace(b'"v":1', b'"v":2')):
            with self.assertRaisesRegex(gate_store.GateStoreError, "^bad-challenge$"):
                gate_store.issue_challenge(
                    self.conn, challenge_bytes=invalid, created_by="actor", now=100
                )
        with self.assertRaisesRegex(gate_store.GateStoreError, "^invalid challenge$"):
            gate_store.issue_challenge(
                self.conn, challenge_bytes=blob, created_by="actor", now=100
            )
        future = gate_challenge.canonical_challenge(
            "apply", b"request", b"b" * 16, 102, 202, "worker", "policy", "key"
        )
        with self.assertRaisesRegex(gate_store.GateStoreError, "^not-yet-valid$"):
            gate_store.issue_challenge(
                self.conn, challenge_bytes=future, created_by="actor", now=100, skew=1
            )

    def test_issue_constraints(self):
        import sqlite3

        for column, value in (
            ("challenge_digest", "z" * 64),
            ("worker", ""),
            ("policy_id", ""),
            ("key_id", ""),
        ):
            with self.subTest(column=column), self.assertRaises(sqlite3.IntegrityError):
                self.conn.execute(
                    "INSERT INTO gate_challenges (nonce, action_class, request_digest, challenge_digest, worker, policy_id, key_id, issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        "a" * 32,
                        "apply",
                        "b" * 64,
                        *(
                            value if column == name else default
                            for name, default in (
                                ("challenge_digest", "c" * 64),
                                ("worker", "worker"),
                                ("policy_id", "policy"),
                                ("key_id", "key"),
                            )
                        ),
                        1,
                        100,
                    ),
                )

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
            "UPDATE gate_challenges SET state = 'consumed', consumed_at = 200, consumed_key_fingerprint = 'SHA256:key' WHERE nonce = ?",
            ("b" * 32,),
        )
        self.assertEqual(gate_store.prune_expired(self.conn, 300, 50), 1)
        self.assertIsNone(gate_store.get_challenge(self.conn, "a" * 32))
        self.assertIsNotNone(gate_store.get_challenge(self.conn, "b" * 32))
        self.assertIsNotNone(gate_store.get_challenge(self.conn, "c" * 32))


class ConsumeTests(IssuePruneTests):
    def test_counter_uint32_validation(self):
        from shit import store

        self.issue()
        for value in (4294967296, -1, True, 1.5, "1"):
            with self.subTest(value=value):
                self.refused("bad-counter", counter=value)
                self.assertEqual(
                    store.gate_consume(
                        self.conn,
                        "a" * 32,
                        "key",
                        value,
                        200,
                        0,
                        challenge_digest="0" * 64,
                    ),
                    "bad-counter",
                )
        self.assertTrue(self.consume(counter=4294967295)["ok"])

    def test_execution_advances_persistent_floor(self):
        from shit import store

        self.issue()
        self.issue("b" * 32, expires_at=2000)
        self.consume(now=200)
        gate_store.mark_executed(self.conn, "a" * 32, now=1000)
        self.conn.close()
        self.conn = store.connect(self.proj)
        self.assertEqual(
            self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0], 1000
        )
        with self.assertRaisesRegex(gate_store.GateStoreError, "^clock-rollback$"):
            self.issue("c" * 32, issued_at=500, expires_at=600)
        self.refused("clock-rollback", nonce="b" * 32, now=500)

    def test_clock_floor_and_not_yet_valid(self):
        self.issue()
        self.conn.execute("UPDATE gate_clock SET floor = 0")
        self.refused("not-yet-valid", now=98, skew=1)
        self.issue("b" * 32)
        self.consume(now=200)
        self.refused("clock-rollback", nonce="b" * 32, now=198, skew=1, counter=1)
        self.assertEqual(
            self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0], 200
        )

    def test_floor_persists_and_failed_consume_does_not_advance(self):
        from shit import store

        self.issue()
        self.refused("expired", now=300)
        self.assertEqual(
            self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0], 100
        )
        self.consume(now=200)
        self.conn.close()
        self.conn = store.connect(self.proj)
        self.assertEqual(
            self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0], 200
        )
        with self.assertRaisesRegex(gate_store.GateStoreError, "^clock-rollback$"):
            self.issue("b" * 32, issued_at=199, expires_at=300)

    def test_gate_state_constraint(self):
        import sqlite3

        self.issue()
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE gate_challenges SET state = 'consumed'")

    def test_verify_corrupt_gate_state(self):
        from shit import store

        self.issue()
        self.assertEqual(store.verify(self.conn), [])
        self.conn.execute("PRAGMA ignore_check_constraints = ON")
        self.conn.execute("UPDATE gate_challenges SET state = 'consumed'")
        self.conn.execute("PRAGMA ignore_check_constraints = OFF")
        self.assertIn("gate_challenge_invalid", store.verify(self.conn))

    def consume(self, nonce="a" * 32, counter=0, now=200, skew=0):
        return gate_store.consume_challenge(
            self.conn,
            nonce,
            "SHA256:key",
            counter,
            now,
            skew,
            challenge_digest=(gate_store.get_challenge(self.conn, nonce) or {}).get(
                "challenge_digest", "0" * 64
            ),
        )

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

    def test_presented_digest_must_match_issued_challenge(self):
        issued = gate_challenge.canonical_challenge(
            "apply", b"request", b"a" * 16, 100, 2000, "worker", "policy", "key"
        )
        presented = gate_challenge.canonical_challenge(
            "apply", b"request", b"a" * 16, 100, 200, "worker", "policy", "key"
        )
        gate_store.issue_challenge(
            self.conn, challenge_bytes=issued, created_by="worker", now=100
        )
        self.conn.execute("INSERT INTO gate_key_counters VALUES ('SHA256:key', 3, 100)")
        original = list(self.conn.execute("SELECT * FROM gate_challenges"))
        counters = list(self.conn.execute("SELECT * FROM gate_key_counters"))
        floor = self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0]
        genuine = hashlib.sha256(issued).hexdigest()
        altered = ("0" if genuine[0] != "0" else "1") + genuine[1:]
        for digest in (hashlib.sha256(presented).hexdigest(), altered):
            with (
                self.subTest(digest=digest),
                self.assertRaisesRegex(
                    gate_store.GateStoreError, "^challenge-mismatch$"
                ),
            ):
                gate_store.consume_challenge(
                    self.conn,
                    "61" * 16,
                    "SHA256:key",
                    4,
                    500,
                    0,
                    challenge_digest=digest,
                )
            self.assertEqual(
                original, list(self.conn.execute("SELECT * FROM gate_challenges"))
            )
            self.assertEqual(
                counters, list(self.conn.execute("SELECT * FROM gate_key_counters"))
            )
            self.assertEqual(
                floor, self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0]
            )
        self.assertTrue(
            gate_store.consume_challenge(
                self.conn,
                "61" * 16,
                "SHA256:key",
                4,
                500,
                0,
                challenge_digest=genuine,
            )["ok"]
        )

    def test_success_and_replay(self):
        self.issue()
        self.assertEqual(
            self.consume(),
            {
                "ok": True,
                "action_class": "apply",
                "request_digest": hashlib.sha256(b"request").hexdigest(),
            },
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


class AtomicConsumeTests(IssuePruneTests):
    def race(self, attempts):
        import threading

        from shit import store

        barrier = threading.Barrier(2, timeout=30)
        results = [None, None]

        def worker(index, nonce, counter):
            conn = None
            try:
                conn = store.connect(self.proj, busy_timeout_ms=30000)
                barrier.wait()
                try:
                    gate_store.consume_challenge(
                        conn,
                        nonce,
                        "SHA256:key",
                        counter,
                        200,
                        0,
                        challenge_digest=gate_store.get_challenge(conn, nonce)[
                            "challenge_digest"
                        ],
                    )
                    results[index] = "accepted"
                except gate_store.GateStoreError as exc:
                    results[index] = str(exc)
            except Exception as exc:  # noqa: BLE001 - surface unexpected worker errors in the test
                results[index] = exc
            finally:
                if conn is not None:
                    conn.close()

        threads = [
            threading.Thread(target=worker, args=(i, *attempt))
            for i, attempt in enumerate(attempts)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(35)
            self.assertFalse(thread.is_alive())
        return results

    def test_same_nonce_two_threads_one_winner(self):
        for iteration in range(30):
            nonce = f"{iteration:032x}"
            self.issue(nonce)
            counters = (iteration * 2 + 1, iteration * 2 + 2)
            results = self.race([(nonce, counters[0]), (nonce, counters[1])])
            self.assertEqual(sorted(results), ["accepted", "already-consumed"])
            winner = counters[results.index("accepted")]
            self.assertEqual(
                gate_store.get_challenge(self.conn, nonce)["state"], "consumed"
            )
            self.assertEqual(
                self.conn.execute(
                    "SELECT last_counter FROM gate_key_counters WHERE key_fingerprint = 'SHA256:key'"
                ).fetchone()[0],
                winner,
            )

    def test_counter_update_failure_rolls_back_challenge(self):
        class FailingCounterConnection:
            def __init__(self, conn):
                self.conn = conn

            def __getattr__(self, name):
                return getattr(self.conn, name)

            def execute(self, sql, *args):
                if sql.startswith("INSERT INTO gate_key_counters"):
                    raise RuntimeError("injected")
                return self.conn.execute(sql, *args)

        self.issue()
        self.conn.execute("INSERT INTO gate_key_counters VALUES ('SHA256:key', 0, 100)")
        with self.assertRaises(RuntimeError):
            gate_store.consume_challenge(
                FailingCounterConnection(self.conn),
                "a" * 32,
                "SHA256:key",
                1,
                200,
                0,
                challenge_digest=gate_store.get_challenge(self.conn, "a" * 32)[
                    "challenge_digest"
                ],
            )
        self.assertEqual(
            gate_store.get_challenge(self.conn, "a" * 32)["state"], "issued"
        )
        self.assertEqual(
            self.conn.execute("SELECT last_counter FROM gate_key_counters").fetchone()[
                0
            ],
            0,
        )

    def test_different_nonces_concurrent_counters(self):
        self.issue("a" * 32)
        self.issue("b" * 32)
        results = self.race([("a" * 32, 1), ("b" * 32, 2)])
        self.assertEqual(results[1], "accepted")
        self.assertIn(results[0], ("accepted", "counter-regression"))
        self.assertEqual(
            self.conn.execute(
                "SELECT last_counter FROM gate_key_counters WHERE key_fingerprint = 'SHA256:key'"
            ).fetchone()[0],
            2,
        )
        self.assertEqual(
            gate_store.get_challenge(self.conn, "a" * 32)["state"],
            "consumed" if results[0] == "accepted" else "issued",
        )
        self.assertEqual(
            gate_store.get_challenge(self.conn, "b" * 32)["state"], "consumed"
        )


class ExecutionChronologyTests(ConsumeTests):
    def test_execution_chronology_and_clock_floor(self):
        self.issue()
        self.consume()
        with self.assertRaisesRegex(
            gate_store.GateStoreError, "^executed-before-consumed$"
        ):
            gate_store.mark_executed(self.conn, "a" * 32, 199)
        self.assertEqual(
            self.conn.execute("SELECT count(*) FROM gate_actions").fetchone()[0], 0
        )
        self.conn.execute("UPDATE gate_clock SET floor = 220")
        with self.assertRaisesRegex(gate_store.GateStoreError, "^clock-rollback$"):
            gate_store.mark_executed(self.conn, "a" * 32, 201, skew=18)
        gate_store.mark_executed(self.conn, "a" * 32, 201, skew=19)
        self.issue("b" * 32)
        self.consume(nonce="b" * 32, counter=1, now=220)
        gate_store.mark_executed(self.conn, "b" * 32, 220)

    def test_verify_execution_before_consumption(self):
        from shit import store

        self.issue()
        self.consume()
        self.conn.execute(
            "INSERT INTO gate_actions (nonce, executed_at) VALUES (?, ?)",
            ("a" * 32, 199),
        )
        self.assertIn(
            "gate_action_executed_before_consumed: aaaaaaaa", store.verify(self.conn)
        )

    def test_execution_clock_read_under_lock(self):
        from unittest.mock import patch

        self.issue()
        self.consume()
        with patch("shit.store.time.time", return_value=200):
            gate_store.mark_executed(self.conn, "a" * 32, None)
        self.assertEqual(
            self.conn.execute("SELECT executed_at FROM gate_actions").fetchone()[0], 200
        )


class RecoveryTests(ConsumeTests):
    def test_reissue_preserves_identity_and_digest(self):
        self.issue(worker="worker2", policy_id="policy2", key_id="key2")
        self.consume()
        result = gate_store.reissue_after_crash(self.conn, "a" * 32, 201, 100)
        blob = result["challenge_bytes"]
        data = gate_challenge.parse_challenge(blob)
        self.assertEqual(
            (data["worker"], data["policy_id"], data["key_id"], data["action"]),
            ("worker2", "policy2", "key2", "apply"),
        )
        self.assertEqual(data["request_sha256"], hashlib.sha256(b"request").hexdigest())
        self.assertEqual((data["issued_at"], data["expires_at"]), (201, 301))
        self.assertNotEqual(data["nonce"], "a" * 32)
        self.assertEqual(result["nonce"], data["nonce"])
        row = gate_store.get_challenge(self.conn, data["nonce"])
        self.assertEqual(row["challenge_digest"], hashlib.sha256(blob).hexdigest())
        self.refused("already-consumed", counter=1, now=202)

    def test_crash_reissue_and_execute(self):
        self.issue()
        self.consume()
        new = gate_store.reissue_after_crash(self.conn, "a" * 32, 201, 100)
        self.assertEqual(
            (new["action_class"], new["request_digest"]),
            ("apply", hashlib.sha256(b"request").hexdigest()),
        )
        self.refused("already-consumed", counter=1, now=202)
        self.assertTrue(self.consume(nonce=new["nonce"], counter=1, now=202)["ok"])
        gate_store.mark_executed(self.conn, new["nonce"], 203)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^already-executed$"):
            gate_store.mark_executed(self.conn, new["nonce"], 204)

    def test_reissue_refusals(self):
        for nonce in ("a" * 32, "b" * 32):
            with self.assertRaisesRegex(gate_store.GateStoreError, "^not-consumed$"):
                gate_store.reissue_after_crash(self.conn, nonce, 201, 100)
        self.issue("d" * 32)
        gate_store.revoke_challenge(self.conn, "d" * 32)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^not-consumed$"):
            gate_store.mark_executed(self.conn, "d" * 32, 201)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^not-consumed$"):
            gate_store.reissue_after_crash(self.conn, "d" * 32, 201, 100)
        self.issue()
        with self.assertRaisesRegex(gate_store.GateStoreError, "^not-consumed$"):
            gate_store.mark_executed(self.conn, "a" * 32, 201)
        self.consume()
        gate_store.mark_executed(self.conn, "a" * 32, 201)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^already-executed$"):
            gate_store.reissue_after_crash(self.conn, "a" * 32, 202, 100)
        self.issue("c" * 32)
        self.consume(nonce="c" * 32, counter=1, now=201)
        gate_store.reissue_after_crash(self.conn, "c" * 32, 201, 100)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^already-reissued$"):
            gate_store.reissue_after_crash(self.conn, "c" * 32, 202, 100)


class LockedClockTests(Base):
    """The clock is read under the write lock (follow-up to #267), never before it."""

    issue = IssuePruneTests.issue
    consume = ConsumeTests.consume

    def probe(self, value):
        seen = []

        def clock():
            seen.append(self.conn.in_transaction)
            return value

        return clock, seen

    def test_consume_reads_clock_under_the_lock(self):
        self.issue()
        clock, seen = self.probe(200)
        digest = gate_store.get_challenge(self.conn, "a" * 32)["challenge_digest"]
        gate_store.consume_challenge(
            self.conn,
            "a" * 32,
            "SHA256:key",
            0,
            0,
            0,
            challenge_digest=digest,
            clock=clock,
        )
        self.assertEqual(seen, [True])

    def test_locked_clock_overrides_the_caller_time(self):
        self.issue()
        digest = gate_store.get_challenge(self.conn, "a" * 32)["challenge_digest"]
        clock, _ = self.probe(5000)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^expired$"):
            gate_store.consume_challenge(
                self.conn,
                "a" * 32,
                "SHA256:key",
                0,
                150,
                0,
                challenge_digest=digest,
                clock=clock,
            )

    def test_mark_executed_and_issue_read_clock_under_the_lock(self):
        self.issue()
        self.consume(now=200)
        clock, seen = self.probe(300)
        gate_store.mark_executed(self.conn, "a" * 32, clock=clock)
        self.assertEqual(seen, [True])
        self.assertEqual(
            self.conn.execute("SELECT executed_at FROM gate_actions").fetchone()[0],
            300,
        )
        blob = gate_challenge.canonical_challenge(
            "apply", b"r", bytes.fromhex("b" * 32), 300, 400, "worker", "policy", "key"
        )
        clock, seen = self.probe(300)
        gate_store.issue_challenge(
            self.conn, challenge_bytes=blob, created_by="w", now=0, clock=clock
        )
        self.assertEqual(seen, [True])

    def test_clock_failure_leaves_no_change(self):
        self.issue()
        digest = gate_store.get_challenge(self.conn, "a" * 32)["challenge_digest"]

        def broken():
            raise OSError("clock")

        with self.assertRaises(OSError):
            gate_store.consume_challenge(
                self.conn,
                "a" * 32,
                "SHA256:key",
                0,
                200,
                0,
                challenge_digest=digest,
                clock=broken,
            )
        self.assertEqual(
            gate_store.get_challenge(self.conn, "a" * 32)["state"], "issued"
        )

    def test_bad_clock_values_refused(self):
        self.issue()
        digest = gate_store.get_challenge(self.conn, "a" * 32)["challenge_digest"]
        for value in (True, 1.5, "200", -1, 2**63):
            with self.subTest(value=value):
                clock, _ = self.probe(value)
                with self.assertRaisesRegex(
                    gate_store.GateStoreError, "^invalid challenge$"
                ):
                    gate_store.consume_challenge(
                        self.conn,
                        "a" * 32,
                        "SHA256:key",
                        0,
                        200,
                        0,
                        challenge_digest=digest,
                        clock=clock,
                    )
        self.assertEqual(
            gate_store.get_challenge(self.conn, "a" * 32)["state"], "issued"
        )

    def blob(self, nonce="d", issued_at=100, expires_at=200):
        return gate_challenge.canonical_challenge(
            "apply",
            b"r",
            bytes.fromhex(nonce * 32),
            issued_at,
            expires_at,
            "worker",
            "policy",
            "key",
        )

    def snapshot(self):
        return (
            self.conn.execute("SELECT count(*) FROM gate_challenges").fetchone()[0],
            self.conn.execute("SELECT floor FROM gate_clock").fetchone()[0],
            self.conn.execute("SELECT count(*) FROM gate_actions").fetchone()[0],
        )

    def test_bad_clock_values_refused_by_issue(self):
        before = self.snapshot()
        for value in (True, 1.5, "200", -1, 2**63):
            with self.subTest(value=value):
                clock, _ = self.probe(value)
                with self.assertRaisesRegex(
                    gate_store.GateStoreError, "^invalid challenge$"
                ):
                    gate_store.issue_challenge(
                        self.conn,
                        challenge_bytes=self.blob(),
                        created_by="w",
                        now=100,
                        clock=clock,
                    )
        self.assertEqual(self.snapshot(), before)

    def test_locked_issue_reads_clock_inside_the_held_transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")
        clock, seen = self.probe(50)
        with self.assertRaisesRegex(gate_store.GateStoreError, "^not-yet-valid$"):
            gate_store.issue_challenge(
                self.conn,
                challenge_bytes=self.blob(issued_at=100),
                created_by="w",
                now=100,
                _locked=True,
                clock=clock,
            )
        self.assertEqual(seen, [True])
        self.conn.execute("ROLLBACK")
        self.assertEqual(self.snapshot()[0], 0)

    def test_locked_issue_refuses_bad_clock_values(self):
        for value in (True, 1.5, -1, 2**63):
            with self.subTest(value=value):
                self.conn.execute("BEGIN IMMEDIATE")
                clock, _ = self.probe(value)
                with self.assertRaisesRegex(
                    gate_store.GateStoreError, "^invalid challenge$"
                ):
                    gate_store.issue_challenge(
                        self.conn,
                        challenge_bytes=self.blob(),
                        created_by="w",
                        now=100,
                        _locked=True,
                        clock=clock,
                    )
                self.conn.execute("ROLLBACK")
                self.assertEqual(self.snapshot()[0], 0)

    def test_bad_clock_values_refused_by_mark_executed(self):
        self.issue()
        self.consume(now=200)
        before = self.snapshot()
        for value in (True, 1.5, "300", -1, 2**63):
            with self.subTest(value=value):
                clock, _ = self.probe(value)
                with self.assertRaisesRegex(
                    gate_store.GateStoreError, "^invalid challenge$"
                ):
                    gate_store.mark_executed(self.conn, "a" * 32, clock=clock)
                self.assertEqual(self.snapshot(), before)
