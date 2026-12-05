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
        for item in json.loads(manifest)['files']:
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
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, self.target)

    def test_missing_parent(self):
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, self.root / 'missing' / 'backup')

    def test_symlink_parent(self):
        link = self.root / 'link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, link / 'backup')

    def test_writable_parent(self):
        self.root.chmod(0o770)
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, self.target)

    def test_cleanup(self):
        with (mock.patch.object(store_backup.audit_export, 'verify_bytes', side_effect=ValueError('canary')),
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
