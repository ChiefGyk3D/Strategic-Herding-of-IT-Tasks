"""Backup and migration-open smoke and refusal tests."""
import contextlib
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from v1_fixture import build_v1_store

from shit import audit_export, store, store_backup, store_migrate
from shit.errors import ShitError


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / 'source.db'
        build_v1_store(self.db)
        self.conn = store.connect_for_migration(self.db)
        self.addCleanup(self.conn.close)
        self.target = self.root / 'canary-backup'

    def test_backup(self):
        before = hashlib.sha256(self.db.read_bytes()).digest()
        result = store_backup.make_backup(self.conn, self.target)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o700)
        manifest = Path(result['manifest']).read_bytes()
        self.assertEqual(hashlib.sha256(manifest).hexdigest(), result['manifest_sha256'])
        decoded = json.loads(manifest)
        self.assertEqual(decoded['schema_version'], 1)
        self.assertEqual(decoded['manifest_version'], 1)
        canonical = json.dumps(store_migrate._snapshot(self.conn), sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(decoded['row_digests_sha256'], hashlib.sha256(canonical).hexdigest())
        self.assertEqual({p.name for p in self.target.iterdir()}, {'store-v1.db', 'audit-export-v1', 'manifest.json'})
        self.assertEqual(Path(result['manifest']).stat().st_mode & 0o777, 0o600)
        for item in decoded['files']:
            path = self.target / item['name']
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), item['sha256'])
            self.assertEqual(path.stat().st_size, item['size'])
        audit_export.verify_bytes(Path(result['audit_export']).read_bytes())
        with contextlib.closing(store.connect_for_migration(result['database'])) as copy:
            store_migrate._precheck(copy)
            self.assertEqual(store_migrate._snapshot(copy), store_migrate._snapshot(self.conn))
        self.assertEqual(before, hashlib.sha256(self.db.read_bytes()).digest())

    def test_exists(self):
        self.target.mkdir()
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['exists']):
            store_backup.make_backup(self.conn, self.target)

    def test_missing_parent(self):
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['parent']):
            store_backup.make_backup(self.conn, self.root / 'missing' / 'backup')

    def test_symlink_parent(self):
        link = self.root / 'link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['parent']):
            store_backup.make_backup(self.conn, link / 'backup')

    def test_writable_parent(self):
        self.root.chmod(0o770)
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, self.target)

    def test_cleanup(self):
        with (mock.patch.object(store_backup, '_sync_dir', side_effect=ValueError('canary')),
              self.assertRaises(store_backup.BackupRefused) as caught):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())
        self.assertNotIn('canary', str(caught.exception))

    def test_missing_store(self):
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.root / 'missing')

    def test_symlink_store(self):
        link = self.root / 'link'
        link.symlink_to(self.db)
        with self.assertRaises(ShitError):
            store.connect_for_migration(link)

    def test_writable_store(self):
        self.db.chmod(0o660)
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.db)

    def test_precheck_before_mkdir(self):
        self.conn.execute('DROP TRIGGER events_no_update')
        with mock.patch.object(store_backup.os, 'mkdir', wraps=store_backup.os.mkdir) as mkdir:
            with self.assertRaises(store_backup.BackupRefused) as caught:
                store_backup.make_backup(self.conn, self.target)
            self.assertEqual(str(caught.exception), store_backup.MESSAGES['failure'])
            mkdir.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_cleanup_rmdir_failure_is_masked(self):
        with (mock.patch.object(store_backup, '_sync_dir', side_effect=ValueError()),
              mock.patch.object(store_backup.os, 'rmdir', side_effect=OSError('canary-backup private')),
              self.assertRaises(store_backup.BackupRefused) as caught):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES['failure'])
        self.target.rmdir()

    def test_cleanup_unlink_failure_is_masked(self):
        with (mock.patch.object(store_backup, '_sync_dir', side_effect=ValueError()),
              mock.patch.object(store_backup.os, 'unlink', side_effect=OSError('private')),
              self.assertRaises(store_backup.BackupRefused) as caught):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES['failure'])
        for item in self.target.iterdir():
            item.unlink()
        self.target.rmdir()

    def test_existing_file(self):
        self.target.touch()
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['exists']):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(self.target.read_bytes(), b'')

    def test_existing_symlink(self):
        self.target.symlink_to(self.db)
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['exists']):
            store_backup.make_backup(self.conn, self.target)

    def test_dangling_symlink(self):
        self.target.symlink_to(self.root / 'absent')
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['exists']):
            store_backup.make_backup(self.conn, self.target)

    def test_manifest_failure_cleans(self):
        write = store_backup._write
        def fail(path, data):
            if str(path).endswith('manifest.json.tmp'):
                raise OSError('canary-backup private')
            return write(path, data)
        with (mock.patch.object(store_backup, '_write', side_effect=fail),
              self.assertRaises(store_backup.BackupRefused) as caught):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES['failure'])
        self.assertFalse(self.target.exists())

    def test_corrupt_copy_refused(self):
        original = store_backup.store.connect_for_migration
        def corrupt(path, **kwargs):
            with open(path, 'r+b') as f:
                f.write(b'corrupt!')
            return original(path, **kwargs)
        with (mock.patch.object(store_backup.store, 'connect_for_migration', side_effect=corrupt),
              self.assertRaises(store_backup.BackupRefused)):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())

    def test_corrupt_export_refused(self):
        write = store_backup._write
        def corrupt(path, data):
            if str(path).endswith('audit-export-v1'):
                data = b'corrupt'
            return write(path, data)
        with (mock.patch.object(store_backup, '_write', side_effect=corrupt),
              self.assertRaises(store_backup.BackupRefused)):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())

    def test_wal_backup_has_only_expected_files(self):
        self.conn.execute('PRAGMA wal_autocheckpoint = 0')
        self.conn.execute("INSERT INTO meta (key, value) VALUES ('wal-test', 'committed')")
        self.assertGreater(Path(str(self.db) + '-wal').stat().st_size, 0)
        result = store_backup.make_backup(self.conn, self.target)
        self.assertEqual({p.name for p in self.target.iterdir()},
                         {'store-v1.db', 'audit-export-v1', 'manifest.json'})
        with contextlib.closing(store.connect_for_migration(result['database'])) as copy:
            self.assertEqual(copy.execute("SELECT value FROM meta WHERE key='wal-test'").fetchone()[0], 'committed')

    def test_directory_store(self):
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.root)

    def test_wrong_application(self):
        self.conn.execute('PRAGMA application_id = 0')
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.db)

    def test_busy_timeout(self):
        import time
        self.conn.execute('BEGIN IMMEDIATE')
        with contextlib.closing(store.connect_for_migration(self.db, timeout=0.2)) as other:
            start = time.monotonic()
            with self.assertRaises(store.sqlite3.OperationalError):
                other.execute('BEGIN IMMEDIATE')
            self.assertGreaterEqual(time.monotonic() - start, 0.15)
            self.assertLess(time.monotonic() - start, 2)
        self.conn.execute('ROLLBACK')

    def test_exclusive_writes_and_sync(self):
        import os
        real_open = os.open
        calls = []
        def record(path, flags, *args, **kwargs):
            if str(path).startswith(str(self.target)) and flags & os.O_CREAT:
                calls.append(flags)
            return real_open(path, flags, *args, **kwargs)
        with (mock.patch.object(store_backup.os, 'open', side_effect=record),
              mock.patch.object(store_backup.os, 'fsync', wraps=os.fsync) as sync):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(f & os.O_EXCL and f & os.O_NOFOLLOW for f in calls))
        self.assertGreaterEqual(sync.call_count, 6)

    def test_v2_open(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        with contextlib.closing(store.connect_for_migration(self.db)) as opened:
            self.assertEqual(opened.execute('PRAGMA user_version').fetchone()[0], 2)

    def test_world_writable_store(self):
        self.db.chmod(0o606)
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.db)

    def test_row_digest_mismatch_cleans(self):
        real = store_migrate._snapshot
        count = 0
        def altered(conn):
            nonlocal count
            count += 1
            result = real(conn)
            return {} if count == 2 else result
        with (mock.patch.object(store_migrate, '_snapshot', side_effect=altered),
              self.assertRaises(store_backup.BackupRefused) as caught):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES['failure'])
        self.assertFalse(self.target.exists())

    def test_symlink_ancestor(self):
        real = self.root / 'real'
        real.mkdir()
        (real / 'parent').mkdir()
        link = self.root / 'alias'
        link.symlink_to(real, target_is_directory=True)
        target = link / 'parent' / 'backup'
        with self.assertRaisesRegex(store_backup.BackupRefused, store_backup.MESSAGES['parent']):
            store_backup.make_backup(self.conn, target)
        self.assertFalse(target.exists())

    def test_copy_precheck_failure_cleans(self):
        real = store_migrate.precheck_v1
        def verify(conn):
            if conn is not self.conn:
                raise store_migrate.MigrationRefused('private')
            real(conn)
        with (mock.patch.object(store_migrate, 'precheck_v1', side_effect=verify),
              self.assertRaises(store_backup.BackupRefused) as caught):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES['failure'])
        self.assertFalse(self.target.exists())

    def test_cleanup_does_not_use_recursive_delete(self):
        import shutil
        with (mock.patch.object(store_backup, '_sync_dir', side_effect=ValueError()),
              mock.patch.object(shutil, 'rmtree', side_effect=AssertionError('recursive')) as recursive,
              self.assertRaises(store_backup.BackupRefused)):
            store_backup.make_backup(self.conn, self.target)
        recursive.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_manifest_written_last(self):
        write = store_backup._write
        names = []
        def record(path, data):
            names.append(Path(path).name)
            return write(path, data)
        with mock.patch.object(store_backup, '_write', side_effect=record):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(names, ['store-v1.db', 'audit-export-v1', 'manifest.json.tmp'])
