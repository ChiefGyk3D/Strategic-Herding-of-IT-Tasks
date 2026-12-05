"""Migration checks using a populated v1 database."""
import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from v1_fixture import build_v1_store, verify_v1_fixture
 
from shit import store, store_migrate


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'store.db'
        build_v1_store(self.path)
        self.conn = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(self.conn.close)

    def test_happy(self):
        before = store_migrate._snapshot(self.conn)
        indices = []
        store_migrate.migrate_v1_to_v2(self.conn, _after_statement=indices.append)
        self.assertEqual(self.conn.execute('PRAGMA user_version').fetchone()[0], 2)
        self.assertEqual(store.fingerprint(self.conn), store.PINNED_FINGERPRINT)
        self.assertEqual(before, store_migrate._snapshot(self.conn, {k: v[2] for k, v in before.items()}))
        self.assertTrue(indices)
        for table in ('leases', 'queue_entries'):
            sql = self.conn.execute('SELECT sql FROM sqlite_master WHERE name=?', (table,)).fetchone()[0]
            self.assertEqual(sql, next(s for s in store.schema_statements() if s.startswith('CREATE TABLE ' + table + ' (')))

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
                path = Path(folder) / 'store.db'
                build_v1_store(path)
                with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as conn:
                    before = store_migrate._snapshot(conn)
                    def fail(current, target=index):
                        if current == target:
                            raise RuntimeError('private data')
                    with self.assertRaises(store_migrate.MigrationRefused) as caught:
                        store_migrate.migrate_v1_to_v2(conn, _after_statement=fail)
                    self.assertEqual(str(caught.exception), store_migrate.MESSAGES['unexpected'])
                    self.assertEqual(store_migrate._snapshot(conn), before)
                    self.assertTrue(verify_v1_fixture(path))
                    store_migrate.migrate_v1_to_v2(conn)
                    self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 2)

    def test_transaction_refused(self):
        self.conn.execute('BEGIN')
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['transaction']):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.conn.execute('ROLLBACK')

    def test_application_refused(self):
        self.conn.execute('PRAGMA application_id = 0')
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['application']):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_schema_refused(self):
        self.conn.execute('DROP TRIGGER events_no_update')
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['schema']):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_chain_refused(self):
        trigger = self.conn.execute("SELECT sql FROM sqlite_master WHERE name='queue_entries_no_update'").fetchone()[0]
        self.conn.execute('DROP TRIGGER queue_entries_no_update')
        self.conn.execute("UPDATE queue_entries SET hash = CASE substr(hash,1,1) WHEN '0' THEN '1' ELSE '0' END || substr(hash,2) WHERE seq=1")
        self.conn.execute(trigger)
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['chains']):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_reconciliation_refused(self):
        self.conn.execute('DELETE FROM leases WHERE task_id = (SELECT min(task_id) FROM leases)')
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['reconciliation']):
            store_migrate.migrate_v1_to_v2(self.conn)

    def test_idempotence(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        before = store_migrate._snapshot(self.conn)
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['version']):
            store_migrate.migrate_v1_to_v2(self.conn)
        self.assertEqual(before, store_migrate._snapshot(self.conn))

    def test_version_refused(self):
        self.conn.execute('PRAGMA user_version = 3')
        with self.assertRaisesRegex(store_migrate.MigrationRefused, store_migrate.MESSAGES['version']):
            store_migrate.migrate_v1_to_v2(self.conn)
