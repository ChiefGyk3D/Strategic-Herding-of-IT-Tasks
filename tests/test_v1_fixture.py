"""A real populated v1 store for migration tests."""
import hashlib
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from _bootstrap import make_git_dir
from v1_fixture import build_v1_store, verify_v1_fixture

from shit import store
from shit.project import Project


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / 'repo'
        root.mkdir()
        make_git_dir(root / '.git')
        self.project = Project.init(root)
        self.addCleanup(self.project.close)
        self.path = root / '.shit' / store.DB_NAME
        start = time.monotonic()
        self.summary = build_v1_store(self.path)
        self.assertLess(time.monotonic() - start, 5)

    def raw(self):
        conn = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(conn.close)
        return conn

    def test_header_integrity_and_refusal(self):
        conn = self.raw()
        self.assertEqual(store.fingerprint(conn), store.PINNED_FINGERPRINT_V1)
        self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 1)
        before = hashlib.sha256(self.path.read_bytes()).digest()
        with self.assertRaises(store.SchemaVersionError) as caught:
            store.connect(self.project)
        self.assertEqual(caught.exception.message, 'store: schema 1 is older; migration required')
        self.assertEqual(before, hashlib.sha256(self.path.read_bytes()).digest())
        self.assertTrue(verify_v1_fixture(self.path))

    def test_summary_and_history(self):
        conn = self.raw()
        for table, info in self.summary['tables'].items():
            self.assertEqual(info['count'], conn.execute('SELECT count(*) FROM ' + table).fetchone()[0])
            self.assertEqual(len(info['sha256']), 64)
        live = {row[0] for row in conn.execute('SELECT lease_id FROM leases')}
        ended = {row[0] for row in conn.execute("SELECT lease_id FROM queue_entries WHERE kind IN "
                                                  "('released', 'submitted', 'failed', 'expired', 'held')")}
        self.assertEqual(live, set(self.summary['live_leases']))
        self.assertEqual(ended, set(self.summary['ended_leases']))
        self.assertGreaterEqual(len(live), 2)
        self.assertGreaterEqual(len(ended), 4)
        kinds = {row[0] for row in conn.execute('SELECT kind FROM queue_entries')}
        self.assertTrue({'released', 'submitted', 'failed', 'expired', 'held'} <= kinds)
        self.assertEqual(conn.execute('SELECT max(renewals) FROM leases').fetchone()[0], 2)
        self.assertGreaterEqual(conn.execute('SELECT max(generation) FROM leases').fetchone()[0], 2)
        self.assertGreater(conn.execute('SELECT max(seq) FROM queue_entries').fetchone()[0], 10)

    def test_hostile_hash(self):
        conn = self.raw()
        trigger = conn.execute("SELECT sql FROM sqlite_master WHERE name='queue_entries_no_update'").fetchone()[0]
        conn.execute('DROP TRIGGER queue_entries_no_update')
        conn.execute("UPDATE queue_entries SET hash = CASE substr(hash, 1, 1) WHEN '0' THEN '1' ELSE '0' END || substr(hash, 2) WHERE seq = 1")
        conn.execute(trigger)
        self.assertEqual(store.fingerprint(conn), store.PINNED_FINGERPRINT_V1)
        self.assertFalse(verify_v1_fixture(self.path))

    def test_hostile_missing_lease(self):
        conn = self.raw()
        conn.execute('DELETE FROM leases WHERE task_id = (SELECT min(task_id) FROM leases)')
        self.assertFalse(verify_v1_fixture(self.path))

    def test_hostile_trigger(self):
        conn = self.raw()
        conn.execute('DROP TRIGGER events_no_update')
        conn.execute('CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT 1; END')
        self.assertFalse(verify_v1_fixture(self.path))

    def test_builder_rejects_wrong_fingerprint(self):
        other = self.path.parent / 'bad.db'
        real = store.fingerprint

        def wrong(conn):
            result = real(conn)
            return '0' * 64 if result == store.PINNED_FINGERPRINT_V1 else result

        with mock.patch.object(store, 'fingerprint', side_effect=wrong), self.assertRaises(AssertionError):
            build_v1_store(other)

    def test_conversion_checks_all_rows_and_chains(self):
        # Conversion compares every v1 column, rowid, and both serialized chains before closing the source.
        from v1_fixture import _convert
        other = self.path.parent / 'second.db'
        conn = self.raw()
        with mock.patch.object(store, 'audit_chains', wraps=store.audit_chains) as chains:
            _convert(conn, other)
            self.assertEqual(chains.call_count, 2)
        self.assertTrue(verify_v1_fixture(other))


if __name__ == '__main__':
    unittest.main()
