"""Backup and migration-open smoke and refusal tests."""

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from v1_fixture import build_v1_store

from shit import audit_export, store, store_backup, store_migrate
from shit.errors import CONFINEMENT, FAILED_CLOSED, USAGE, ShitError


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "source.db"
        build_v1_store(self.db)
        self.conn = store.connect_for_migration(self.db)
        self.addCleanup(self.conn.close)
        self.target = self.root / "canary-backup"

    def test_backup_accepts_schema_v2(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        backup = store_backup.make_backup(self.conn, self.target)
        store_backup.verify_backup(backup)
        manifest = json.loads((self.target / "manifest.json").read_text())
        self.assertEqual(manifest["schema_version"], 2)

    def test_backup_accepts_schema_v3_and_v4(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        for version, migrate in (
            (3, store_migrate.migrate_v2_to_v3),
            (4, store_migrate.migrate_v3_to_v4),
        ):
            migrate(self.conn)
            target = self.root / f"backup-{version}"
            backup = store_backup.make_backup(self.conn, target)
            store_backup.verify_backup(backup)
            manifest = json.loads((target / "manifest.json").read_text())
            self.assertEqual(manifest["schema_version"], version)
            self.assertEqual(
                manifest["row_counts"],
                {
                    name: value[0]
                    for name, value in store_migrate._snapshot(self.conn).items()
                },
            )

    def test_backup_v2_rejects_schema_tampering(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        self.conn.execute("CREATE TABLE unexpected (value INTEGER)")
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())

    def test_readonly_migration_open_refuses_writes(self):
        with contextlib.closing(
            store.connect_for_migration(self.db, readonly=True)
        ) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM meta")

    def test_migration_bool_timeout_refused_before_open(self):
        for timeout in (True, False):
            with (
                self.subTest(timeout=timeout),
                mock.patch.object(store.os, "open") as opened,
            ):
                with self.assertRaises(ShitError) as caught:
                    store.connect_for_migration(self.db, timeout=timeout)
                self.assertEqual(caught.exception.code, USAGE)
                opened.assert_not_called()

    def test_migration_timeout_range(self):
        maximum = store.MAX_BUSY_TIMEOUT_MS / 1000
        for timeout in (-0.001, maximum + 0.001, float("nan"), float("inf")):
            with self.subTest(timeout=timeout), self.assertRaises(ShitError) as caught:
                store.connect_for_migration(self.db, timeout=timeout)
            self.assertEqual(caught.exception.code, USAGE)
        for timeout in (0, maximum):
            with (
                self.subTest(timeout=timeout),
                contextlib.closing(
                    store.connect_for_migration(self.db, timeout=timeout)
                ) as conn,
            ):
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)

    def test_migration_symlink_parent_refused(self):
        real = self.root / "real"
        real.mkdir(mode=0o700)
        inner = real / "inner"
        inner.mkdir(mode=0o700)
        db = inner / "store.db"
        build_v1_store(db)
        link = self.root / "alias"
        link.symlink_to(real, target_is_directory=True)
        with (
            mock.patch.object(store, "_open_once") as opened,
            self.assertRaises(ShitError) as caught,
        ):
            store.connect_for_migration(link / "inner" / "store.db")
        self.assertEqual(caught.exception.code, CONFINEMENT)
        opened.assert_not_called()
        with contextlib.closing(store.connect_for_migration(db)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)

    def test_migration_floor_checked_before_store_open(self):
        with (
            mock.patch.object(
                store, "_check_floor", side_effect=ShitError(FAILED_CLOSED)
            ) as floor,
            mock.patch.object(store, "_open_once") as opened,
            self.assertRaises(ShitError) as caught,
        ):
            store.connect_for_migration(self.db)
        self.assertEqual(caught.exception.code, FAILED_CLOSED)
        floor.assert_called_once_with()
        opened.assert_not_called()

    def test_backup_symlink_parent_leaves_source_and_target_untouched(self):
        real = self.root / "real"
        real.mkdir()
        inner = real / "inner"
        inner.mkdir(mode=0o700)
        link = self.root / "alias"
        link.symlink_to(real, target_is_directory=True)
        before = self.db.read_bytes()
        with self.assertRaises(store_backup.BackupRefused) as caught:
            store_backup.make_backup(self.conn, link / "inner" / "backup")
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["parent"])
        self.assertEqual(list(inner.iterdir()), [])
        self.assertFalse((link / "inner" / "backup").exists())
        self.assertEqual(self.db.read_bytes(), before)

    def test_backup_regular_file_parent(self):
        parent = self.root / "file"
        parent.write_bytes(b"canary")
        parent.chmod(0o600)
        with self.assertRaises(store_backup.BackupRefused) as caught:
            store_backup.make_backup(self.conn, parent / "dest")
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["parent"])
        self.assertEqual(parent.read_bytes(), b"canary")

    def test_backup_foreign_parent(self):
        with (
            mock.patch.object(
                store_backup.os, "geteuid", return_value=self.root.stat().st_uid + 1
            ),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["parent"])
        self.assertFalse(self.target.exists())

    def test_backup_directory_mode_refused_and_cleaned(self):
        before = self.db.read_bytes()
        old = os.umask(0o277)
        try:
            with (
                mock.patch.object(
                    store_backup, "_write", wraps=store_backup._write
                ) as write,
                self.assertRaises(store_backup.BackupRefused) as caught,
            ):
                store_backup.make_backup(self.conn, self.target)
            write.assert_not_called()
        finally:
            os.umask(old)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
        self.assertFalse(self.target.exists())
        self.assertEqual(self.db.read_bytes(), before)

    def test_backup_cleanup_removes_wal_side_files(self):
        real = store_migrate.precheck_v1
        connections = []

        def verify(conn):
            if conn is self.conn:
                return real(conn)
            side = store.sqlite3.connect(
                self.target / "store-v1.db", isolation_level=None
            )
            connections.append(side)
            side.execute("PRAGMA journal_mode = WAL")
            side.execute("CREATE TABLE cleanup_canary (value INTEGER)")
            self.assertTrue((self.target / "store-v1.db-wal").exists())
            self.assertTrue((self.target / "store-v1.db-shm").exists())
            raise ValueError("verification failed")

        try:
            with (
                mock.patch.object(store_migrate, "precheck_v1", side_effect=verify),
                self.assertRaises(store_backup.BackupRefused) as caught,
            ):
                store_backup.make_backup(self.conn, self.target)
            self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
            self.assertFalse(self.target.exists())
        finally:
            for conn in connections:
                conn.close()

    def test_parent_swap_does_not_redirect_mkdir(self):
        parent = self.root / "parent"
        parent.mkdir(mode=0o700)
        other = self.root / "other"
        other.mkdir()
        moved = self.root / "moved"
        real_mkdir = os.mkdir

        def swap(name, mode=0o777, *, dir_fd=None):
            parent.rename(moved)
            parent.symlink_to(other, target_is_directory=True)
            return real_mkdir(name, mode, dir_fd=dir_fd)

        with mock.patch.object(store_backup.os, "mkdir", side_effect=swap) as mkdir:
            try:
                store_backup.make_backup(self.conn, parent / "backup")
            except store_backup.BackupRefused:
                pass
        mkdir.assert_called_once()
        self.assertEqual(list(other.iterdir()), [])

    def test_cleanup_does_not_unlink_replacement(self):
        parent = self.root / "parent"
        parent.mkdir(mode=0o700)
        replacement = self.root / "replacement"
        replacement.mkdir()
        victim = replacement / "backup"
        victim.mkdir()
        (victim / "store-v1.db").write_bytes(b"keep")
        moved = self.root / "moved"

        def fail(fd):
            parent.rename(moved)
            parent.symlink_to(replacement, target_is_directory=True)
            raise ValueError("forced")

        with (
            mock.patch.object(store_backup, "_sync_dir", side_effect=fail) as sync,
            self.assertRaises(store_backup.BackupRefused),
        ):
            store_backup.make_backup(self.conn, parent / "backup")
        sync.assert_called_once()
        self.assertEqual((victim / "store-v1.db").read_bytes(), b"keep")
        self.assertFalse((moved / "backup").exists())

    def test_copy_directory_swap_refused(self):
        victim = self.root / "victim"
        victim.mkdir()
        sentinel = victim / "store-v1.db"
        with contextlib.closing(sqlite3.connect(sentinel)) as conn:
            conn.execute("CREATE TABLE sentinel (value TEXT)")
            conn.execute("INSERT INTO sentinel VALUES ('keep')")
            conn.commit()
        original = sentinel.read_bytes()
        moved = self.root / "moved"
        real_open = os.open
        swapped = False

        def swap(path, flags, *args, **kwargs):
            nonlocal swapped
            fd = real_open(path, flags, *args, **kwargs)
            if path == self.target.name and flags & os.O_DIRECTORY and not swapped:
                swapped = True
                self.target.rename(moved)
                self.target.symlink_to(victim, target_is_directory=True)
            return fd

        with mock.patch.object(os, "open", side_effect=swap):
            try:
                store_backup.make_backup(self.conn, self.target)
            except store_backup.BackupRefused:
                pass
        self.assertTrue(swapped)
        self.assertEqual(sentinel.read_bytes(), original)
        self.assertEqual({p.name for p in victim.iterdir()}, {"store-v1.db"})

    def test_backup_never_opens_destination_for_writing_with_sqlite(self):
        real_connect = sqlite3.connect
        paths = []

        def connect(path, *args, **kwargs):
            paths.append(str(path))
            return real_connect(path, *args, **kwargs)

        with mock.patch.object(sqlite3, "connect", side_effect=connect):
            store_backup.make_backup(self.conn, self.target)
        self.assertIn(":memory:", paths)
        self.assertTrue(
            all(
                path == ":memory:" or ("mode=ro" in path and "immutable=1" in path)
                for path in paths
            ),
            paths,
        )

    def test_verification_directory_swap_refused(self):
        real = store.connect_for_migration
        moved = self.root / "moved"

        def swap(path, **kwargs):
            self.target.rename(moved)
            self.target.mkdir(mode=0o700)
            (self.target / "store-v1.db").write_bytes(
                (moved / "store-v1.db").read_bytes()
            )
            (self.target / "store-v1.db").chmod(0o600)
            return real(path, **kwargs)

        with (
            mock.patch.object(store, "connect_for_migration", side_effect=swap),
            self.assertRaises(store_backup.BackupRefused),
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual({p.name for p in self.target.iterdir()}, {"store-v1.db"})

    def test_backup(self):
        before = hashlib.sha256(self.db.read_bytes()).digest()
        result = store_backup.make_backup(self.conn, self.target)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o700)
        manifest = Path(result["manifest"]).read_bytes()
        self.assertEqual(
            hashlib.sha256(manifest).hexdigest(), result["manifest_sha256"]
        )
        decoded = json.loads(manifest)
        self.assertEqual(decoded["schema_version"], 1)
        self.assertEqual(decoded["manifest_version"], 1)
        canonical = json.dumps(
            store_migrate._snapshot(self.conn), sort_keys=True, separators=(",", ":")
        ).encode()
        self.assertEqual(
            decoded["row_digests_sha256"], hashlib.sha256(canonical).hexdigest()
        )
        self.assertEqual(
            {p.name for p in self.target.iterdir()},
            {"store-v1.db", "audit-export-v1", "manifest.json"},
        )
        self.assertEqual(Path(result["manifest"]).stat().st_mode & 0o777, 0o600)
        for item in decoded["files"]:
            path = self.target / item["name"]
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), item["sha256"]
            )
            self.assertEqual(path.stat().st_size, item["size"])
        audit_export.verify_bytes(Path(result["audit_export"]).read_bytes())
        with contextlib.closing(
            store.connect_for_migration(result["database"])
        ) as copy:
            store_migrate._precheck(copy)
            self.assertEqual(
                store_migrate._snapshot(copy), store_migrate._snapshot(self.conn)
            )
        self.assertEqual(before, hashlib.sha256(self.db.read_bytes()).digest())

    def test_exists(self):
        self.target.mkdir()
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["exists"]
        ):
            store_backup.make_backup(self.conn, self.target)

    def test_missing_parent(self):
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["parent"]
        ):
            store_backup.make_backup(self.conn, self.root / "missing" / "backup")

    def test_symlink_parent(self):
        link = self.root / "link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["parent"]
        ):
            store_backup.make_backup(self.conn, link / "backup")

    def test_writable_parent(self):
        self.root.chmod(0o770)
        with self.assertRaises(store_backup.BackupRefused):
            store_backup.make_backup(self.conn, self.target)

    def test_cleanup(self):
        with (
            mock.patch.object(
                store_backup, "_sync_dir", side_effect=ValueError("canary")
            ),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())
        self.assertNotIn("canary", str(caught.exception))

    def test_missing_store(self):
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.root / "missing")

    def test_symlink_store(self):
        link = self.root / "link"
        link.symlink_to(self.db)
        with self.assertRaises(ShitError):
            store.connect_for_migration(link)

    def test_writable_store(self):
        self.db.chmod(0o660)
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.db)

    def test_precheck_before_mkdir(self):
        self.conn.execute("DROP TRIGGER events_no_update")
        with mock.patch.object(
            store_backup.os, "mkdir", wraps=store_backup.os.mkdir
        ) as mkdir:
            with self.assertRaises(store_backup.BackupRefused) as caught:
                store_backup.make_backup(self.conn, self.target)
            self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
            mkdir.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_cleanup_rmdir_failure_is_masked(self):
        with (
            mock.patch.object(store_backup, "_sync_dir", side_effect=ValueError()),
            mock.patch.object(
                store_backup.os, "rmdir", side_effect=OSError("canary-backup private")
            ),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
        self.target.rmdir()

    def test_cleanup_unlink_failure_is_masked(self):
        with (
            mock.patch.object(store_backup, "_sync_dir", side_effect=ValueError()),
            mock.patch.object(
                store_backup.os, "unlink", side_effect=OSError("private")
            ),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
        for item in self.target.iterdir():
            item.unlink()
        self.target.rmdir()

    def test_existing_file(self):
        self.target.touch()
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["exists"]
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(self.target.read_bytes(), b"")

    def test_existing_symlink(self):
        self.target.symlink_to(self.db)
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["exists"]
        ):
            store_backup.make_backup(self.conn, self.target)

    def test_dangling_symlink(self):
        self.target.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["exists"]
        ):
            store_backup.make_backup(self.conn, self.target)

    def test_manifest_failure_cleans(self):
        write = store_backup._write

        def fail(path, data):
            if str(path).endswith("manifest.json.tmp"):
                raise OSError("canary-backup private")
            return write(path, data)

        with (
            mock.patch.object(store_backup, "_write", side_effect=fail),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
        self.assertFalse(self.target.exists())

    def test_corrupt_copy_refused(self):
        original = store_backup.store.connect_for_migration

        def corrupt(path, **kwargs):
            with open(path, "r+b") as f:
                f.write(b"corrupt!")
            return original(path, **kwargs)

        with (
            mock.patch.object(
                store_backup.store, "connect_for_migration", side_effect=corrupt
            ),
            self.assertRaises(store_backup.BackupRefused),
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())

    def test_corrupt_export_refused(self):
        write = store_backup._write

        def corrupt(path, data):
            if str(path).endswith("audit-export-v1"):
                data = b"corrupt"
            return write(path, data)

        with (
            mock.patch.object(store_backup, "_write", side_effect=corrupt),
            self.assertRaises(store_backup.BackupRefused),
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertFalse(self.target.exists())

    def test_wal_backup_has_only_expected_files(self):
        self.conn.execute("PRAGMA wal_autocheckpoint = 0")
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('wal-test', 'committed')"
        )
        self.assertGreater(Path(str(self.db) + "-wal").stat().st_size, 0)
        result = store_backup.make_backup(self.conn, self.target)
        self.assertEqual(
            {p.name for p in self.target.iterdir()},
            {"store-v1.db", "audit-export-v1", "manifest.json"},
        )
        with contextlib.closing(
            store.connect_for_migration(result["database"])
        ) as copy:
            self.assertEqual(
                copy.execute("SELECT value FROM meta WHERE key='wal-test'").fetchone()[
                    0
                ],
                "committed",
            )

    def test_directory_store(self):
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.root)

    def test_wrong_application(self):
        self.conn.execute("PRAGMA application_id = 0")
        with self.assertRaises(ShitError):
            store.connect_for_migration(self.db)

    def test_busy_timeout(self):
        import time

        self.conn.execute("BEGIN IMMEDIATE")
        with contextlib.closing(
            store.connect_for_migration(self.db, timeout=0.2)
        ) as other:
            start = time.monotonic()
            with self.assertRaises(store.sqlite3.OperationalError):
                other.execute("BEGIN IMMEDIATE")
            self.assertGreaterEqual(time.monotonic() - start, 0.15)
            self.assertLess(time.monotonic() - start, 2)
        self.conn.execute("ROLLBACK")

    def test_exclusive_writes_and_sync(self):
        import os

        real_open = os.open
        calls = []

        def record(path, flags, *args, **kwargs):
            if kwargs.get("dir_fd") is not None and flags & os.O_CREAT:
                calls.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with (
            mock.patch.object(store_backup.os, "open", side_effect=record),
            mock.patch.object(store_backup.os, "fsync", wraps=os.fsync) as sync,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(f & os.O_EXCL and f & os.O_NOFOLLOW for f in calls))
        self.assertGreaterEqual(sync.call_count, 5)

    def test_v2_open(self):
        store_migrate.migrate_v1_to_v2(self.conn)
        with contextlib.closing(store.connect_for_migration(self.db)) as opened:
            self.assertEqual(opened.execute("PRAGMA user_version").fetchone()[0], 2)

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

        with (
            mock.patch.object(store_migrate, "_snapshot", side_effect=altered),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
        self.assertFalse(self.target.exists())

    def test_symlink_ancestor(self):
        real = self.root / "real"
        real.mkdir()
        (real / "parent").mkdir()
        link = self.root / "alias"
        link.symlink_to(real, target_is_directory=True)
        target = link / "parent" / "backup"
        with self.assertRaisesRegex(
            store_backup.BackupRefused, store_backup.MESSAGES["parent"]
        ):
            store_backup.make_backup(self.conn, target)
        self.assertFalse(target.exists())

    def test_copy_precheck_failure_cleans(self):
        real = store_migrate.precheck_v1

        def verify(conn):
            if conn is not self.conn:
                raise store_migrate.MigrationRefused("private")
            real(conn)

        with (
            mock.patch.object(store_migrate, "precheck_v1", side_effect=verify),
            self.assertRaises(store_backup.BackupRefused) as caught,
        ):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(str(caught.exception), store_backup.MESSAGES["failure"])
        self.assertFalse(self.target.exists())

    def test_cleanup_does_not_use_recursive_delete(self):
        import shutil

        with (
            mock.patch.object(store_backup, "_sync_dir", side_effect=ValueError()),
            mock.patch.object(
                shutil, "rmtree", side_effect=AssertionError("recursive")
            ) as recursive,
            self.assertRaises(store_backup.BackupRefused),
        ):
            store_backup.make_backup(self.conn, self.target)
        recursive.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_manifest_written_last(self):
        write = store_backup._write
        names = []

        def record(fd, name, data):
            names.append(name)
            return write(fd, name, data)

        with mock.patch.object(store_backup, "_write", side_effect=record):
            store_backup.make_backup(self.conn, self.target)
        self.assertEqual(names, ["store-v1.db", "audit-export-v1", "manifest.json.tmp"])
