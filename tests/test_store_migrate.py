"""Migration checks using a populated v1 database."""

import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap
from v1_fixture import _stamp, build_v1_store, verify_v1_fixture

from shit import store, store_migrate
from shit.project import Project


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "store.db"
        build_v1_store(self.path)
        self.conn = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(self.conn.close)

    def test_v2_to_v3_preserves_rows_and_checks_gate_constraints(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        before = store_migrate._snapshot(self.conn)
        store_migrate.migrate_v2_to_v3(self.conn)
        self.assertEqual(self.conn.execute("PRAGMA user_version").fetchone()[0], 3)
        self.assertEqual(store.fingerprint(self.conn), store.PINNED_FINGERPRINT_V3)
        self.assertEqual(
            self.conn.execute("SELECT id, floor FROM gate_clock").fetchall(), [(1, 0)]
        )
        after = store_migrate._snapshot(self.conn)
        self.assertEqual(before, {name: after[name] for name in before})
        sql = (
            "INSERT INTO gate_challenges (nonce, action_class, request_digest, issued_at, expires_at, state, challenge_digest, worker, policy_id, key_id) "
            "VALUES (?, ?, ?, ?, ?, ?, 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'worker', 'policy', 'key')"
        )
        for nonce, state in (("z" * 32, "issued"), ("a" * 32, "invalid")):
            with (
                self.subTest(nonce=nonce, state=state),
                self.assertRaises(sqlite3.IntegrityError),
            ):
                self.conn.execute(sql, (nonce, "apply", "d" * 64, 1, 2, state))
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO gate_key_counters VALUES (?, ?, ?)", ("SHA256:key", -1, 1)
            )
        self.conn.execute(sql, ("a" * 32, "apply", "d" * 64, 1, 2, "issued"))
        self.conn.execute(
            "INSERT INTO gate_key_counters VALUES (?, ?, ?)", ("SHA256:key", 0, 1)
        )

    def test_happy(self):
        before = store_migrate._snapshot(self.conn)
        indices = []
        store_migrate.migrate_v1_to_v2(self.conn, _after_statement=indices.append)
        self.assertEqual(self.conn.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertEqual(store.fingerprint(self.conn), store.PINNED_FINGERPRINT_V2)
        self.assertEqual(
            before,
            store_migrate._snapshot(self.conn, {k: v[2] for k, v in before.items()}),
        )
        self.assertTrue(indices)
        for table in ("leases", "queue_entries"):
            sql = self.conn.execute(
                "SELECT sql FROM sqlite_master WHERE name=?", (table,)
            ).fetchone()[0]
            self.assertEqual(
                sql,
                next(
                    s
                    for s in store.schema_statements()
                    if s.startswith("CREATE TABLE " + table + " (")
                ),
            )

    def test_checks_run_before_version_change_and_commit(self):
        real = store_migrate._checks

        def inspect(conn, before):
            self.assertTrue(conn.in_transaction)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
            return real(conn, before)

        with mock.patch.object(store_migrate, "_checks", side_effect=inspect) as check:
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(check.call_count, 1)

    def test_ordinary_v2_api_after_migration(self):
        root = Path(self.tmp.name) / "repo"
        root.mkdir()
        _bootstrap.make_git_dir(root / ".git")
        project = Project.init(root)
        self.addCleanup(project.close)
        path = root / ".shit" / store.DB_NAME
        build_v1_store(path)
        with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as raw:
            store_migrate.migrate_v1_to_v2(raw)
            store_migrate.migrate_v2_to_v3(raw)
            store_migrate.migrate_v3_to_v4(raw)
        with contextlib.closing(store.connect(project)) as conn:

            def presented(task):
                row = conn.execute(
                    "SELECT task_id, lease_id, generation FROM leases WHERE task_id = ?",
                    (task,),
                ).fetchone()
                return dict(
                    zip(("task_id", "lease_id", "generation"), row, strict=True)
                )

            store.queue_renew(conn, presented("release"), _stamp(4050))
            store.queue_release(conn, presented("live-one"), _stamp(4051))
            store.queue_claim(
                conn,
                {
                    "task_id": "live-one",
                    "step": "draft",
                    "worker": "worker",
                    "worker_kind": "ai",
                },
                _stamp(4052),
            )
            store.queue_maintain(conn, _stamp(9000))
            self.assertIsNone(
                conn.execute("SELECT 1 FROM leases WHERE task_id='live-two'").fetchone()
            )
            self.assertFalse(store.verify(conn, deep=True))
            self.assertFalse(store.verify_tasks(conn))

    def test_schema_and_rows_match_fresh_v2(self):
        before = store_migrate._snapshot(self.conn)
        sequences = self.conn.execute(
            "SELECT rowid, name, seq FROM sqlite_sequence ORDER BY rowid"
        ).fetchall()
        rowids = {}
        for name, sql in self.conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table'"
        ):
            if "WITHOUT ROWID" not in sql.upper():
                rowids[name] = self.conn.execute(
                    'SELECT rowid FROM "' + name + '" ORDER BY rowid'
                ).fetchall()
        store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(
            sequences,
            self.conn.execute(
                "SELECT rowid, name, seq FROM sqlite_sequence ORDER BY rowid"
            ).fetchall(),
        )
        for name, rows in rowids.items():
            with self.subTest(table=name):
                self.assertEqual(
                    rows,
                    self.conn.execute(
                        'SELECT rowid FROM "' + name + '" ORDER BY rowid'
                    ).fetchall(),
                )
        self.assertEqual(
            before,
            store_migrate._snapshot(self.conn, {k: v[2] for k, v in before.items()}),
        )
        for name in ("queue_entries", "leases"):
            self.assertEqual(
                self.conn.execute(
                    "SELECT count(*) FROM " + name + " WHERE provider IS NOT NULL"
                ).fetchone()[0],
                0,
            )
        with contextlib.closing(
            sqlite3.connect(":memory:", isolation_level=None)
        ) as fresh:
            for statement in store.schema_statements():
                if not statement.startswith(
                    (
                        "CREATE TABLE gate_challenges ",
                        "CREATE TABLE gate_key_counters ",
                        "CREATE TABLE gate_actions ",
                        "CREATE TABLE gate_clock ",
                        "INSERT INTO gate_clock ",
                    )
                ):
                    fresh.execute(statement)
            self.assertEqual(store.fingerprint(self.conn), store.fingerprint(fresh))
            query = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name, tbl_name, sql"
            self.assertEqual(
                self.conn.execute(query).fetchall(), fresh.execute(query).fetchall()
            )

    def test_unexpected_errors_are_fixed_and_rollback(self):
        before = store_migrate._snapshot(self.conn)
        for error in (
            RuntimeError("canary-secret"),
            sqlite3.OperationalError("canary-secret"),
            KeyboardInterrupt(),
        ):
            with self.subTest(error=type(error).__name__):

                def fail(index, injected=error):
                    if index == 3:
                        raise injected

                with self.assertRaises(store_migrate.MigrationRefused) as caught:
                    store_migrate.migrate_v1_to_v2(self.conn, _after_statement=fail)
                self.assertEqual(
                    str(caught.exception), store_migrate.MESSAGES["unexpected"]
                )
                self.assertNotIn("canary-secret", str(caught.exception))
                self.assertEqual(before, store_migrate._snapshot(self.conn))
                self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def _snapshot_refusal(self, key):
        before = store_migrate._snapshot(self.conn)
        real = store_migrate._snapshot

        def altered(conn, columns=None):
            result = real(conn, columns)
            if columns is not None:
                count, digest, names = result["leases"]
                result["leases"] = (
                    count + (key == "counts"),
                    "0" * 64 if key == "digests" else digest,
                    names,
                )
            return result

        with (
            mock.patch.object(store_migrate, "_snapshot", side_effect=altered),
            self.assertRaises(store_migrate.MigrationRefused) as caught,
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES[key])
        self.assertEqual(before, real(self.conn))
        self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def test_counts_check(self):
        self._snapshot_refusal("counts")

    def test_digests_check(self):
        self._snapshot_refusal("digests")

    def test_fingerprint_check(self):
        before = store_migrate._snapshot(self.conn)
        real = store.fingerprint

        def altered(conn):
            value = real(conn)
            return "invalid" if value == store.PINNED_FINGERPRINT_V2 else value

        with (
            mock.patch.object(store, "fingerprint", side_effect=altered),
            self.assertRaises(store_migrate.MigrationRefused) as caught,
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES["fingerprint"])
        self.assertEqual(before, store_migrate._snapshot(self.conn))
        self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def _pragma_refusal(self, key):
        before = store_migrate._snapshot(self.conn)
        real = self.conn

        class ConnectionProxy:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if (
                    key == "foreign_keys"
                    and sql == "PRAGMA foreign_key_check"
                    and store.fingerprint(real) == store.PINNED_FINGERPRINT_V2
                ):
                    return real.execute("SELECT 1")
                if key == "integrity" and sql == "PRAGMA integrity_check":
                    return real.execute("SELECT 'invalid'")
                if key == "provider" and "WHERE provider IS NOT NULL" in sql:
                    return real.execute("SELECT 1")
                return real.execute(sql, *args)

        with self.assertRaises(store_migrate.MigrationRefused) as caught:
            store_migrate.migrate_v1_to_v2(ConnectionProxy())
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES[key])
        self.assertEqual(before, store_migrate._snapshot(self.conn))
        self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def test_foreign_keys_check(self):
        self._pragma_refusal("foreign_keys")

    def test_integrity_check(self):
        self._pragma_refusal("integrity")

    def test_provider_check(self):
        self._pragma_refusal("provider")

    def test_post_chains_check(self):
        before = store_migrate._snapshot(self.conn)
        real = store_migrate.audit_export.verify_bytes

        def altered(data):
            if store.fingerprint(self.conn) == store.PINNED_FINGERPRINT_V2:
                raise ValueError("injected")
            return real(data)

        with (
            mock.patch.object(
                store_migrate.audit_export, "verify_bytes", side_effect=altered
            ),
            self.assertRaises(store_migrate.MigrationRefused) as caught,
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES["chains"])
        self.assertEqual(before, store_migrate._snapshot(self.conn))
        self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def test_post_reconciliation_check(self):
        before = store_migrate._snapshot(self.conn)
        real = store.verify

        def altered(conn, *args, **kwargs):
            if store.fingerprint(conn) == store.PINNED_FINGERPRINT_V2:
                return ["injected"]
            return real(conn, *args, **kwargs)

        with (
            mock.patch.object(store, "verify", side_effect=altered),
            self.assertRaises(store_migrate.MigrationRefused) as caught,
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(
            str(caught.exception), store_migrate.MESSAGES["reconciliation"]
        )
        self.assertEqual(before, store_migrate._snapshot(self.conn))
        self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def test_injected_failure_rolls_back(self):
        def fail(_index):
            raise KeyboardInterrupt

        with self.assertRaises(store_migrate.MigrationRefused):
            store_migrate.migrate_v1_to_v2(self.conn, _after_statement=fail)
        self.assertTrue(verify_v1_fixture(self.path))
        store_migrate.migrate_v1_to_v2(self.conn)

    def test_every_write_rolls_back_and_retries(self):
        indices = []
        store_migrate.migrate_v1_to_v2(self.conn, _after_statement=indices.append)
        for index in indices:
            with self.subTest(index=index), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "store.db"
                build_v1_store(path)
                with contextlib.closing(
                    sqlite3.connect(path, isolation_level=None)
                ) as conn:
                    before = store_migrate._snapshot(conn)

                    def fail(current, target=index):
                        if current == target:
                            raise RuntimeError("private data")

                    with self.assertRaises(store_migrate.MigrationRefused) as caught:
                        store_migrate.migrate_v1_to_v2(conn, _after_statement=fail)
                    self.assertEqual(
                        str(caught.exception), store_migrate.MESSAGES["unexpected"]
                    )
                    self.assertEqual(store_migrate._snapshot(conn), before)
                    self.assertTrue(verify_v1_fixture(path))
                    store_migrate.migrate_v1_to_v2(conn)
                    self.assertEqual(
                        conn.execute("PRAGMA user_version").fetchone()[0], 2
                    )

    def test_transaction_refused(self):
        self.conn.execute("BEGIN")
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["transaction"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.conn.execute("ROLLBACK")

    def test_application_refused(self):
        self.conn.execute("PRAGMA application_id = 0")
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["application"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_schema_refused(self):
        self.conn.execute("DROP TRIGGER events_no_update")
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["schema"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_chain_refused(self):
        trigger = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE name='queue_entries_no_update'"
        ).fetchone()[0]
        self.conn.execute("DROP TRIGGER queue_entries_no_update")
        self.conn.execute(
            "UPDATE queue_entries SET hash = CASE substr(hash,1,1) WHEN '0' THEN '1' ELSE '0' END || substr(hash,2) WHERE seq=1"
        )
        self.conn.execute(trigger)
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["chains"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_reconciliation_refused(self):
        self.conn.execute(
            "DELETE FROM leases WHERE task_id = (SELECT min(task_id) FROM leases)"
        )
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["reconciliation"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_precheck_reconciliation_before_writes(self):
        self.conn.execute(
            "DELETE FROM leases WHERE task_id = (SELECT min(task_id) FROM leases)"
        )
        before = store_migrate._snapshot(self.conn)
        self.assertTrue(store.verify(self.conn))
        store_migrate._chains(self.conn)
        writes = []
        with self.assertRaises(store_migrate.MigrationRefused) as caught:
            store_migrate.migrate_v1_to_v2(self.conn, _after_statement=writes.append)
        self.assertEqual(
            str(caught.exception), store_migrate.MESSAGES["reconciliation"]
        )
        self.assertEqual(writes, [])
        self.assertEqual(self.conn.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual(store.fingerprint(self.conn), store.PINNED_FINGERPRINT_V1)
        self.assertEqual(store_migrate._snapshot(self.conn), before)

    def test_cleanup_failure_after_commit_marks_committed(self):
        real = store.migration_foreign_keys
        calls = 0

        def fail_restore(conn, enabled=None):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise ValueError("cleanup failed")
            return real(conn, enabled)

        with (
            mock.patch.object(
                store, "migration_foreign_keys", side_effect=fail_restore
            ),
            self.assertRaises(store_migrate.MigrationCommitted) as caught,
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES["committed"])
        self.assertEqual(store_migrate.schema_version(self.conn), 2)

    def test_foreign_keys_restored_after_success(self):
        self.conn.execute("PRAGMA foreign_keys = ON")
        store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_foreign_keys_restored_after_failure(self):
        self.conn.execute("PRAGMA foreign_keys = ON")

        def fail(_index):
            raise RuntimeError("injected")

        with self.assertRaises(store_migrate.MigrationRefused):
            store_migrate.migrate_v1_to_v2(self.conn, _after_statement=fail)
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_foreign_keys_off_after_success_and_failure(self):
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 0)

        def fail(_index):
            raise RuntimeError("injected")

        with self.assertRaises(store_migrate.MigrationRefused):
            store_migrate.migrate_v1_to_v2(self.conn, _after_statement=fail)
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 0)
        store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 0)

    def test_begin_immediate_precedes_rebuild(self):
        statements = []
        self.conn.set_trace_callback(statements.append)
        store_migrate.migrate_v1_to_v2(self.conn)
        statements = [statement.strip().upper() for statement in statements]
        self.assertNotIn("BEGIN", statements)
        self.assertLess(
            statements.index("BEGIN IMMEDIATE"),
            next(
                i for i, sql in enumerate(statements) if sql.startswith("CREATE TABLE")
            ),
        )

    def test_write_lock_refused_without_writes(self):
        before = store_migrate._snapshot(self.conn)
        self.conn.execute("PRAGMA busy_timeout = 50")
        writes = []
        with contextlib.closing(
            sqlite3.connect(self.path, isolation_level=None)
        ) as other:
            other.execute("BEGIN IMMEDIATE")
            with self.assertRaises(store_migrate.MigrationRefused):
                store_migrate.migrate_v1_to_v2(
                    self.conn, _after_statement=writes.append
                )
            self.assertTrue(other.in_transaction)
            other.execute("COMMIT")
        self.assertEqual(writes, [])
        self.assertEqual(store_migrate._snapshot(self.conn), before)
        self.assertTrue(verify_v1_fixture(self.path))

    def test_provider_check_leases(self):
        before = store_migrate._snapshot(self.conn)
        real = self.conn

        class ConnectionProxy:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if sql.startswith("INSERT INTO leases (rowid, "):
                    sql = sql.replace(") SELECT _rid, ", ", provider) SELECT _rid, ", 1)
                    sql = sql.replace(
                        " FROM leases_v1save", ", 'injected' FROM leases_v1save", 1
                    )
                return real.execute(sql, *args)

        with self.assertRaises(store_migrate.MigrationRefused) as caught:
            store_migrate.migrate_v1_to_v2(ConnectionProxy())
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES["provider"])
        self.assertEqual(store_migrate._snapshot(self.conn), before)
        self.assertTrue(verify_v1_fixture(self.path))

    def test_second_precheck_under_write_lock(self):
        normal_path = Path(self.tmp.name) / "normal.db"
        build_v1_store(normal_path)
        with contextlib.closing(
            sqlite3.connect(normal_path, isolation_level=None)
        ) as normal:
            order = []
            real_precheck = store_migrate._precheck
            real_begin = store.migration_begin

            def precheck(conn):
                order.append(("precheck", conn.in_transaction))
                return real_precheck(conn)

            def begin(conn):
                real_begin(conn)
                order.append(("begin", conn.in_transaction))

            with (
                mock.patch.object(
                    store_migrate, "_precheck", side_effect=precheck
                ) as spy,
                mock.patch.object(store, "migration_begin", side_effect=begin),
            ):
                store_migrate.migrate_v1_to_v2(normal)
            self.assertEqual(spy.call_count, 2)
            self.assertEqual(
                order, [("precheck", False), ("begin", True), ("precheck", True)]
            )

        real_begin = store.migration_begin
        left = {}

        def change_before_begin(conn):
            with contextlib.closing(
                sqlite3.connect(self.path, isolation_level=None)
            ) as other:
                other.execute("PRAGMA user_version = 3")
                left["snapshot"] = store_migrate._snapshot(other)
                left["fingerprint"] = store.fingerprint(other)
            real_begin(conn)

        writes = mock.Mock()
        with (
            mock.patch.object(
                store, "migration_begin", side_effect=change_before_begin
            ),
            mock.patch.object(
                store, "migration_rebuild", wraps=store.migration_rebuild
            ) as rebuild,
            self.assertRaises(store_migrate.MigrationRefused) as caught,
        ):
            store_migrate.migrate_v1_to_v2(self.conn, _after_statement=writes)
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES["version"])
        writes.assert_not_called()
        rebuild.assert_not_called()
        self.assertEqual(store_migrate._snapshot(self.conn), left["snapshot"])
        self.assertEqual(store.fingerprint(self.conn), left["fingerprint"])
        self.assertEqual(store.migration_version(self.conn), 3)

    def test_provider_check_queue_only(self):
        before = store_migrate._snapshot(self.conn)
        real = self.conn

        class ConnectionProxy:
            def __getattr__(self, name):
                return getattr(real, name)

            def execute(self, sql, *args):
                if sql.startswith("INSERT INTO queue_entries (rowid, "):
                    sql = sql.replace(") SELECT _rid, ", ", provider) SELECT _rid, ", 1)
                    sql = sql.replace(
                        " FROM queue_entries_v1save",
                        ", CASE WHEN kind = 'claimed' THEN 'injected' END FROM queue_entries_v1save",
                        1,
                    )
                return real.execute(sql, *args)

        real_check = store.migration_queue_providers

        def inspect(conn):
            self.assertGreater(
                real.execute(
                    "SELECT count(*) FROM queue_entries WHERE provider IS NOT NULL"
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                real.execute(
                    "SELECT count(*) FROM leases WHERE provider IS NOT NULL"
                ).fetchone()[0],
                0,
            )
            return real_check(conn)

        with (
            mock.patch.object(store, "migration_queue_providers", side_effect=inspect),
            self.assertRaises(store_migrate.MigrationRefused) as caught,
        ):
            store_migrate.migrate_v1_to_v2(ConnectionProxy())
        self.assertEqual(str(caught.exception), store_migrate.MESSAGES["provider"])
        self.assertEqual(store.migration_version(self.conn), 1)
        self.assertEqual(store.fingerprint(self.conn), store.PINNED_FINGERPRINT_V1)
        self.assertEqual(store_migrate._snapshot(self.conn), before)
        self.assertTrue(verify_v1_fixture(self.path))

    def test_precheck_refusal_takes_no_lock_or_pragma_change(self):
        for key in ("version", "schema", "application"):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "store.db"
                build_v1_store(path)
                with contextlib.closing(
                    sqlite3.connect(path, isolation_level=None)
                ) as conn:
                    if key == "version":
                        conn.execute("PRAGMA user_version = 3")
                    elif key == "schema":
                        conn.execute("DROP TRIGGER events_no_update")
                    else:
                        conn.execute("PRAGMA application_id = 0")
                    statements = []
                    conn.set_trace_callback(statements.append)
                    with (
                        mock.patch.object(
                            store, "migration_begin", wraps=store.migration_begin
                        ) as begin,
                        mock.patch.object(
                            store,
                            "migration_foreign_keys",
                            wraps=store.migration_foreign_keys,
                        ) as foreign_keys,
                        mock.patch.object(
                            store, "migration_rebuild", wraps=store.migration_rebuild
                        ) as rebuild,
                        self.assertRaises(store_migrate.MigrationRefused) as caught,
                    ):
                        store_migrate.migrate_v1_to_v2(conn)
                    self.assertEqual(str(caught.exception), store_migrate.MESSAGES[key])
                    forbidden = [
                        sql
                        for sql in statements
                        if sql.strip()
                        .upper()
                        .startswith(("BEGIN", "COMMIT", "ROLLBACK", "PRAGMA"))
                        and sql.strip().upper()
                        not in ("PRAGMA USER_VERSION", "PRAGMA APPLICATION_ID")
                    ]
                    self.assertEqual(forbidden, [])
                    begin.assert_not_called()
                    foreign_keys.assert_not_called()
                    rebuild.assert_not_called()

    def test_snapshot_queries_cover_v1_columns(self):
        tables = {
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        snapshot = store.migration_snapshot(self.conn)
        self.assertEqual(set(snapshot), tables)
        for name, (_, actual) in snapshot.items():
            expected = [
                row[1] for row in self.conn.execute('PRAGMA table_info("' + name + '")')
            ]
            self.assertEqual(actual, expected, name)

    def test_idempotence(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        before = store_migrate._snapshot(self.conn)
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["version"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(before, store_migrate._snapshot(self.conn))

    def test_version_refused(self):
        self.conn.execute("PRAGMA user_version = 3")
        with self.assertRaisesRegex(
            store_migrate.MigrationRefused, store_migrate.MESSAGES["version"]
        ):
            store_migrate.migrate_v1_to_v2(self.conn)


class GateRecoveryMigrationTests(unittest.TestCase):
    def test_v3_to_v4_recovery(self):
        import sqlite3

        conn = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(conn.close)
        for sql in store.schema_statements():
            conn.execute(sql)
        conn.execute("DROP TABLE gate_actions")
        conn.execute("PRAGMA user_version = 3")
        store_migrate.migrate_v3_to_v4(conn)
        self.assertEqual(store.migration_version(conn), 4)
        self.assertEqual(
            conn.execute("SELECT id, floor FROM gate_clock").fetchall(), [(1, 0)]
        )
        self.assertEqual(store.fingerprint(conn), store.PINNED_FINGERPRINT)
