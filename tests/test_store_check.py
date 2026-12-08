"""`shit check` reports the queue state read-only from the SQLite store (issue 63, C6).

Real databases in temporary repositories. Every scenario runs `check.run_check` and proves it wrote nothing: the rows
of every table, the export's bytes and modification time, and the files under `.shit/` are the same afterwards.
"""

import hashlib
import os
import sqlite3
import unittest

import _bootstrap  # noqa: F401
from _helpers import BRIEF, CLEANUP, REPORT
from test_audit_export import Flow, code_of

from shit import (
    audit_export,
    check,
    errors,
    gate_challenge,
    records,
    store,
    store_check,
    store_queue,
)


def lines_with(lines, prefix):
    return [line for line in lines if line.startswith(prefix)]


class StoreCheckCase(Flow):
    def rows(self):
        conn = sqlite3.connect(
            self.db_path(), isolation_level=None
        )  # plain: also works on a refused database
        try:
            out = {}
            for (name,) in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE "
                "'sqlite_%' ORDER BY name"
            ).fetchall():
                out[name] = conn.execute(
                    "SELECT * FROM " + name + " ORDER BY 1, 2"
                ).fetchall()
            return out
        finally:
            conn.close()

    def files(self):
        shit = self.repo / ".shit"
        listing = sorted(
            p.name for p in shit.iterdir() if not p.name.startswith(store.DB_NAME + "-")
        )
        export = self.export_path
        return (
            listing,
            export.read_bytes() if export.exists() else None,
            export.stat().st_mtime_ns if export.exists() else None,
        )

    def run_checked(self):
        """(code, lines) of the check, with the proof that it changed nothing."""
        before = (self.rows(), self.files())
        code, lines = check.run_check(self.repo)
        self.assertEqual((self.rows(), self.files()), before)
        return code, lines

    def raw_write(self, sql, *args):
        raw = sqlite3.connect(self.db_path(), isolation_level=None)
        try:
            raw.execute(sql, args)
        finally:
            raw.close()


class ReportTests(StoreCheckCase):
    def workflow_files(self, task_id="a"):
        for directory in ("briefs", "reports", "cleanup"):
            (self.repo / ".shit" / directory).mkdir(exist_ok=True)
        (self.repo / ".shit" / "briefs" / f"{task_id}.md").write_text(BRIEF)
        (self.repo / ".shit" / "reports" / f"{task_id}.md").write_text(REPORT)
        (self.repo / ".shit" / "cleanup" / f"{task_id}.md").write_text(CLEANUP)

    def test_a_project_without_a_store_has_no_store_section(self):
        code, lines = check.run_check(self.repo)
        self.assertEqual(
            (code, lines), (0, ["approval-tier: unset", "check: ok (0 tasks)"])
        )

    def test_an_unindexed_task_body_without_a_database_fails_closed(self):
        body = {
            "schema": "task",
            "schema_version": 1,
            "id": "t1",
            "title": "T",
            "summary": "S",
            "state": "open",
            "owner": "human",
            "created_at": "2026-11-28T10:00:00Z",
            "updated_at": "2026-11-28T10:00:00Z",
            "history": [],
        }
        (self.repo / ".shit" / "tasks" / "t1.json").write_bytes(records.dump_task(body))
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: record body_orphan does not verify", lines)

    def test_an_unexpected_body_name_fails_closed(self):
        store.init_store(self.proj)
        (self.repo / ".shit" / "tasks" / "weird name.json").write_text("{}")
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: record body_unexpected_name does not verify", lines)

    def test_a_special_body_entry_fails_closed_without_opening_it(self):
        store.init_store(self.proj)
        fifo = self.repo / ".shit" / "tasks" / "extra.json"
        os.mkfifo(fifo)
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: record body_unreadable does not verify", lines)

    def test_removed_file_backend_state_is_refused_without_a_database(self):
        (self.repo / ".shit" / "queue.jsonl").write_text("state")
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, errors.PRECONDITION)
        self.assertIn(
            "store: found file-protocol state (queue.jsonl); file protocol was removed; start a new store",
            lines,
        )

    def test_a_consistent_store_reports_its_queue_and_its_export(self):
        self.flow()
        self.workflow_files()
        code, lines = self.run_checked()
        self.assertEqual(code, 0, lines)
        self.assertEqual(
            lines_with(lines, "store: queue"),
            ["store: queue 2 tasks (ready 1, review 1)"],
        )
        self.assertEqual(
            lines_with(lines, "store: pending"),
            ["store: pending 1, leases 0 live, 0 past expiry"],
        )
        self.assertEqual(
            len(lines_with(lines, "store: audit export verified (events 4, queue 9)")),
            1,
        )
        self.assertEqual(lines[-1], "check: ok (2 tasks)")
        self.assertEqual(lines_with(lines, "warning"), [])

    def test_leases_and_expiries_are_counted_from_the_clock_given(self):
        self.task("a")
        self.task("b")
        self.claim("a")
        lease = self.claim("b")
        store_queue.start(self.proj, self.present(lease), now=self.tick())
        found, lines, warnings = store_check.diagnose(self.proj, now=self.tick())
        self.assertEqual((found, warnings), ([], []))
        self.assertEqual(
            lines_with(lines, "store: pending"),
            ["store: pending 0, leases 2 live, 0 past expiry"],
        )
        found, lines, _ = store_check.diagnose(self.proj, now="2027-01-01T00:00:00Z")
        self.assertEqual(found, [])
        self.assertEqual(
            lines_with(lines, "store: pending"),
            ["store: pending 0, leases 2 live, 2 past expiry"],
        )
        self.assertEqual(
            lines_with(lines, "store: queue"),
            ["store: queue 2 tasks (dispatched 1, running 1)"],
        )

    def test_waiting_and_ready_tasks_are_pending(self):
        self.task("a", enqueue=False)
        self.task("b")
        store_queue.enqueue(self.proj, "a", "human", now=self.tick())
        store_queue.add_edge(self.proj, "a", "b", "review", "human", now=self.tick())
        _, lines, _ = store_check.diagnose(self.proj, now=self.tick())
        self.assertEqual(
            lines_with(lines, "store: pending"),
            ["store: pending 2, leases 0 live, 0 past expiry"],
        )

    def test_an_empty_store_is_ok_and_says_the_export_is_not_written(self):
        store.init_store(self.proj)
        code, lines = self.run_checked()
        self.assertEqual(code, 0)
        self.assertIn("store: audit export not written yet (no entries)", lines)
        self.assertIn("store: queue 0 tasks", lines)

    def test_the_task_option_does_not_hide_the_store(self):
        self.flow()
        self.workflow_files()
        code, lines = check.run_check(self.repo, task=None)
        self.assertEqual(code, 0)
        self.assertEqual(len(lines_with(lines, "store: queue")), 1)


class FailureTests(StoreCheckCase):
    def setUp(self):
        super().setUp()
        self.task("a")
        self.saved = self.save_db("old.sqlite3")
        self.flow_rest()

    def flow_rest(self):
        self.task("b")
        lease = self.claim("b")
        store_queue.start(self.proj, self.present(lease), now=self.tick())

    def test_a_restored_database_fails_the_check_with_exit_8(self):
        self.restore_db(self.saved)
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn(
            "store: database is older than its audit export (restored or truncated)",
            lines,
        )
        self.assertEqual(lines[-1], "check: failed (1 task)")

    def test_a_lost_export_fails_the_check(self):
        self.export_path.unlink()
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn(
            "store: audit export is missing but the database has entries", lines
        )

    def test_a_damaged_export_fails_the_check_even_when_its_footer_matches(self):
        data = bytearray(self.export_bytes())
        data[60] ^= 1  # inside the first record; the footer is untouched
        self.export_path.write_bytes(bytes(data))
        os.chmod(self.export_path, 0o600)
        self.assertEqual(
            self.status().state, audit_export.CURRENT
        )  # the open-time comparison reads only the footer
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: audit export does not verify", lines)

    def test_a_loose_export_mode_is_confinement(self):
        os.chmod(self.export_path, 0o644)
        code, lines = self.run_checked()
        self.assertEqual(code, errors.CONFINEMENT)
        self.assertIn(
            "store: cannot be opened or its audit export cannot be read", lines
        )

    def test_a_broken_invariant_is_named(self):
        self.raw_write("DELETE FROM leases WHERE task_id = ?", "b")
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: invariant claim_without_lease does not hold", lines)

    def test_a_task_without_its_body_record_is_named(self):
        self.raw_write("DELETE FROM records WHERE kind = 'task' AND record_id = ?", "a")
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: invariant task_without_body_record does not hold", lines)

    def test_a_missing_indexed_body_is_named_and_the_check_is_read_only(self):
        (self.repo / ".shit" / "tasks" / "a.json").unlink()
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn("store: record body_missing does not verify", lines)

    def test_an_altered_indexed_body_is_named_and_the_check_is_read_only(self):
        (self.repo / ".shit" / "tasks" / "a.json").write_bytes(b"{}")
        code, lines = self.run_checked()
        self.assertEqual(code, errors.REJECTED)
        self.assertIn("store: record body_differs_from_index does not verify", lines)

    def test_a_linked_indexed_body_is_named_and_the_check_is_read_only(self):
        body = self.repo / ".shit" / "tasks" / "a.json"
        saved = self.repo / "saved-body.json"
        saved.write_bytes(body.read_bytes())
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                body.unlink()
                if kind == "symlink":
                    body.symlink_to(saved)
                else:
                    os.link(saved, body)
                code, lines = self.run_checked()
                self.assertEqual(code, errors.CONFINEMENT)
                self.assertIn("store: record body_unreadable does not verify", lines)

    def test_a_database_that_cannot_be_opened_fails_with_the_code_of_the_refusal(self):
        self.raw_write("DROP TRIGGER tasks_no_delete")
        code, lines = self.run_checked()
        self.assertEqual(code, errors.FAILED_CLOSED)
        self.assertIn(
            "store: cannot be opened or its audit export cannot be read", lines
        )

    def test_a_loose_database_mode_is_confinement(self):
        os.chmod(self.db_path(), 0o644)
        code, lines = self.run_checked()
        self.assertEqual(code, errors.CONFINEMENT)
        self.assertEqual(
            lines_with(lines, "store:")[0],
            "store: cannot be opened or its audit export cannot be read",
        )

    def test_no_failure_text_carries_a_path_or_a_record(self):
        self.restore_db(self.saved)
        _, lines = self.run_checked()
        text = "\n".join(lines)
        self.assertNotIn(str(self.repo), text)
        self.assertTrue(text.isascii())


class PriorityTests(unittest.TestCase):
    def test_a_busy_store_is_the_code_of_the_check_when_nothing_worse_is_found(self):
        failures = check._Failures()
        failures.add(errors.BUSY, "store", "x")
        self.assertEqual(failures.code(), errors.BUSY)
        failures.add(errors.PRECONDITION, "store", "y")
        self.assertEqual(failures.code(), errors.PRECONDITION)
        failures.add(errors.FAILED_CLOSED, "store", "z")
        self.assertEqual(failures.code(), errors.FAILED_CLOSED)
        self.assertIsNone(code_of(lambda: None))


if __name__ == "__main__":
    unittest.main()


class VersionDiagnosticTests(StoreCheckCase):
    def make_v1(self):
        from v1_schema import V1_DDL

        conn = sqlite3.connect(self.db_path(), isolation_level=None)
        try:
            for sql in V1_DDL:
                conn.execute(sql)
            self.assertEqual(store.fingerprint(conn), store.PINNED_FINGERPRINT_V1)
        finally:
            conn.close()
        os.chmod(self.db_path(), 0o600)

    def test_check_reports_older(self):
        self.make_v1()
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, 8)
        self.assertIn("store: schema 1 is older; migration required", lines)

    def test_check_reports_newer(self):
        self.make_v1()
        self.raw_write("PRAGMA user_version = 5")
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, 8)
        self.assertIn("store: schema is newer than supported", lines)

    def test_diagnose_reports_older_directly(self):
        self.make_v1()
        findings, lines, warnings = store_check.diagnose(self.proj)
        self.assertEqual(findings, [(8, "schema 1 is older; migration required")])
        self.assertEqual((lines, warnings), ([], []))

    def test_diagnose_reports_newer_directly(self):
        self.make_v1()
        self.raw_write("PRAGMA user_version = 123456789")
        findings, lines, warnings = store_check.diagnose(self.proj)
        self.assertEqual(findings, [(8, "schema is newer than supported")])
        self.assertEqual((lines, warnings), ([], []))

    def test_newer_diagnostic_does_not_echo_version_or_path(self):
        self.make_v1()
        self.raw_write("PRAGMA user_version = 123456789")
        with self.assertRaises(store.SchemaVersionError) as caught:
            store.connect(self.proj)
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, 8)
        diagnostic = next(line for line in lines if line.startswith("store: schema"))
        self.assertEqual(diagnostic, "store: schema is newer than supported")
        self.assertEqual(str(caught.exception), diagnostic)
        for text in (str(caught.exception), diagnostic):
            self.assertNotIn(str(self.repo), text)
            self.assertNotIn("123456789", text)

    def test_older_diagnostic_does_not_echo_path(self):
        self.make_v1()
        with self.assertRaises(store.SchemaVersionError) as caught:
            store.connect(self.proj)
        code, lines = check.run_check(self.repo)
        self.assertEqual(code, 8)
        diagnostic = next(line for line in lines if line.startswith("store: schema"))
        self.assertEqual(diagnostic, "store: schema 1 is older; migration required")
        self.assertEqual(str(caught.exception), diagnostic)
        self.assertNotIn(str(self.repo), diagnostic)


class GateIntegrityTests(StoreCheckCase):
    def test_consumed_gate_is_consistent(self):
        store.init_store(self.proj)
        conn = store.connect(self.proj)
        try:
            nonce = "b" * 32
            digest = hashlib.sha256(
                gate_challenge.challenge_from_digest(
                    "apply",
                    "d" * 64,
                    bytes.fromhex(nonce),
                    1,
                    31,
                    "worker",
                    "policy",
                    "key",
                )
            ).hexdigest()
            store.gate_issue(
                conn,
                nonce,
                "apply",
                "d" * 64,
                digest,
                "worker",
                "policy",
                "key",
                1,
                31,
                "",
            )
            store.gate_consume(
                conn, nonce, "SHA256:key", 3, 2, 0, challenge_digest=digest
            )
            self.assertEqual(store.verify(conn), [])
            self.assertEqual(
                conn.execute("SELECT consumed_counter FROM gate_challenges").fetchone()[
                    0
                ],
                3,
            )
        finally:
            conn.close()
        self.assertEqual(self.run_checked()[0], 0)

    def test_gate_corruption_is_reported(self):
        store.init_store(self.proj)
        nonce = "a" * 32
        raw = sqlite3.connect(self.db_path(), isolation_level=None)
        try:
            raw.execute("PRAGMA ignore_check_constraints=ON")
            digest = hashlib.sha256(
                gate_challenge.challenge_from_digest(
                    "apply",
                    "d" * 64,
                    bytes.fromhex(nonce),
                    1,
                    31,
                    "worker",
                    "policy",
                    "key",
                )
            ).hexdigest()
            raw.execute(
                "INSERT INTO gate_challenges (nonce, action_class, request_digest, issued_at, expires_at, challenge_digest, worker, policy_id, key_id) VALUES (?, 'apply', ?, 1, 31, ?, 'worker', 'policy', 'key')",
                (nonce, "d" * 64, digest),
            )
            self.assertEqual(self.run_checked()[0], 0)
            cases = (
                ("UPDATE gate_challenges SET state='bad'", "gate_challenge_invalid"),
                (
                    "UPDATE gate_challenges SET state='issued', request_digest='BAD'",
                    "gate_challenge_digest",
                ),
                (
                    "UPDATE gate_challenges SET request_digest='"
                    + "d" * 64
                    + "', state='consumed', consumed_at=2, consumed_key_fingerprint='SHA256:key', consumed_counter=3",
                    "gate_counter",
                ),
                (
                    "INSERT INTO gate_key_counters VALUES ('SHA256:key', 3, 2)",
                    "gate_clock",
                ),
                (
                    "UPDATE gate_challenges SET state='issued', consumed_at=NULL, consumed_key_fingerprint=NULL, consumed_counter=NULL",
                    "gate_action_state",
                ),
            )
            for sql, reason in cases:
                if reason == "gate_action_state":
                    raw.execute("INSERT INTO gate_actions (nonce) VALUES (?)", (nonce,))
                raw.execute(sql)
                code, lines = self.run_checked()
                self.assertNotEqual(code, 0)
                self.assertIn(f"store: invariant {reason} does not hold", lines)
        finally:
            raw.close()
