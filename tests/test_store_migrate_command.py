"""End-to-end command and stale backup checks."""

import contextlib
import hashlib
import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401
from v1_fixture import build_v1_store, verify_v1_fixture

from shit import (
    audit_export,
    cli,
    cli_store,
    privacy,
    project,
    store,
    store_backup,
    store_migrate,
)


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="canary-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / ".git").mkdir()
        (self.root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        (self.root / ".git" / "objects").mkdir()
        (self.root / ".git" / "refs").mkdir()
        (self.root / ".shit").mkdir(mode=0o700)
        self.db = self.root / ".shit" / "store.sqlite3"
        build_v1_store(self.db)
        self.backup = self.root / "backup"

    def run_command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        try:
            os.chdir(self.root)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["store", *args])
        finally:
            os.chdir(old)
        self.assertNotIn(str(self.root), out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_v2_chain_and_backup_refusal(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            store_migrate.migrate_v1_to_v2(conn)
        before = hashlib.sha256(self.db.read_bytes()).digest()
        self.backup.mkdir()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup)),
            (2, "", store_backup.MESSAGES["exists"] + "\n"),
        )
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)
        self.backup.rmdir()
        with mock.patch.object(
            store_backup, "verify_backup", wraps=store_backup.verify_backup
        ) as verify:
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup))[0], 0
            )
            self.assertGreaterEqual(verify.call_count, 3)
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            self.assertEqual(store_migrate.schema_version(conn), 4)
            self.assertEqual(store.fingerprint(conn), store.PINNED_FINGERPRINT)
            self.assertFalse(store.verify(conn, deep=True) or store.verify_tasks(conn))

    def test_v2_chain_crash_before_first_commit_preserves_database(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            store_migrate.migrate_v1_to_v2(conn)
        before = hashlib.sha256(self.db.read_bytes()).digest()
        backup_result = []
        make_backup = store_backup.make_backup

        def capture_backup(*args):
            result = make_backup(*args)
            backup_result.append(result)
            return result

        with (
            mock.patch.object(store_backup, "make_backup", side_effect=capture_backup),
            mock.patch.object(store_backup, "verify_backup", side_effect=RuntimeError),
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup))[0], 8
            )
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)
        self.assertEqual(len(backup_result), 1)
        store_backup.verify_backup(backup_result[0])

    def test_v2_chain_crash_between_steps_keeps_verified_v3(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            store_migrate.migrate_v1_to_v2(conn)
        with mock.patch.object(
            store_migrate, "migrate_v3_to_v4", side_effect=RuntimeError
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", cli_store.POST_FAILURE + "\n"),
            )
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            self.assertEqual(store_migrate.schema_version(conn), 3)
            self.assertEqual(store.fingerprint(conn), store.PINNED_FINGERPRINT_V3)
            self.assertFalse(store.verify(conn, deep=True) or store.verify_tasks(conn))
        self.assertTrue((self.backup / "manifest.json").is_file())

    def test_post_failure_includes_recovery_instruction(self):
        self.assertIn(
            "restore the verified backup at BACKUPDIR", cli_store.POST_FAILURE
        )
        self.assertIn(
            "restore the verified backup at BACKUPDIR", cli_store.BACKUP_POST_FAILURE
        )

    def test_post_commit_store_verification_failure(self):
        real_verify = store.verify

        def verify(conn, *args, **kwargs):
            if store_migrate.schema_version(conn) == 4:
                return ["problem"]
            return real_verify(conn, *args, **kwargs)

        with mock.patch.object(store, "verify", side_effect=verify):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", cli_store.POST_FAILURE + "\n"),
            )

    def test_ambiguous_commit_is_not_retried(self):
        with mock.patch.object(
            store, "migration_commit", side_effect=store.AmbiguousCommit
        ) as migrate:
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", cli_store.POST_FAILURE + "\n"),
            )
            migrate.assert_called_once()

    def test_v2_ordinary_open_explains_migration(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            store_migrate.migrate_v1_to_v2(conn)
        root, identity = privacy.repo_root_identity(str(self.root))
        with (
            contextlib.closing(project.Project.open(root, identity)) as proj,
            self.assertRaises(store.SchemaVersionError) as caught,
        ):
            store.connect(proj)
        self.assertIn(
            "shit store migrate --backup-dir BACKUPDIR", caught.exception.message
        )

    def test_later_steps_guard_snapshot_and_commit(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            store_migrate.migrate_v1_to_v2(conn)
            for version, migrate in (
                (2, store_migrate.migrate_v2_to_v3),
                (3, store_migrate.migrate_v3_to_v4),
            ):
                with self.assertRaises(store_migrate.MigrationRefused):
                    migrate(conn, expect_snapshot_sha256="bad")
                with self.assertRaises(store_migrate.MigrationRefused):
                    migrate(
                        conn, before_commit=lambda: (_ for _ in ()).throw(ValueError())
                    )
                self.assertEqual(store_migrate.schema_version(conn), version)
                migrate(
                    conn,
                    expect_snapshot_sha256=store_migrate.snapshot_digest(
                        store_migrate._snapshot(conn)
                    ),
                )

    def test_unknown_subcommand_is_usage_and_creates_nothing(self):
        before = self.db.read_bytes()
        self.assertEqual(
            self.run_command("frobnicate", "--backup-dir", str(self.backup)),
            (2, "", "shit: usage error\n"),
        )
        self.assertFalse(self.backup.exists())
        self.assertEqual(self.db.read_bytes(), before)

    def test_newer_schema_is_reported_without_changes(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            conn.execute("PRAGMA user_version = 5")
        before = self.db.read_bytes()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup)),
            (8, "", "store: schema is newer than supported\n"),
        )
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse(self.backup.exists())

    def test_delete_mode_refusals_do_not_modify_store(self):
        for version in (2, 3):
            with self.subTest(version=version):
                self.db.unlink()
                with contextlib.closing(sqlite3.connect(self.db)) as conn:
                    conn.execute("PRAGMA journal_mode = DELETE")
                    conn.execute(f"PRAGMA application_id = {store.APPLICATION_ID}")
                    conn.execute(f"PRAGMA user_version = {version}")
                self.db.chmod(0o600)
                before = hashlib.sha256(self.db.read_bytes()).digest()
                entries = sorted(p.name for p in self.db.parent.iterdir())
                result = self.run_command("migrate", "--backup-dir", str(self.backup))
                self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)
                self.assertEqual(result, (8, "", "migrate: migration failed\n"))
                self.assertEqual(
                    sorted(p.name for p in self.db.parent.iterdir()), entries
                )
                with contextlib.closing(sqlite3.connect(self.db)) as conn:
                    self.assertEqual(
                        conn.execute("PRAGMA journal_mode").fetchone()[0], "delete"
                    )
                self.assertFalse(self.backup.exists())

    def test_cleanup_exception_after_commit(self):
        real = store_migrate.migrate_v1_to_v2

        class Proxy:
            def __init__(self, conn, error):
                self.conn, self.error, self.committed = conn, error, False

            @property
            def in_transaction(self):
                return self.conn.in_transaction

            def execute(self, sql, *args):
                if self.committed and sql.startswith("PRAGMA foreign_keys ="):
                    raise self.error
                result = self.conn.execute(sql, *args)
                if sql == "COMMIT":
                    self.committed = True
                return result

        for error in (ValueError(), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):

                def migrate(conn, _error=error, **kwargs):
                    return real(Proxy(conn, _error), **kwargs)

                with mock.patch.object(
                    store_migrate, "migrate_v1_to_v2", side_effect=migrate
                ):
                    self.assertEqual(
                        self.run_command("migrate", "--backup-dir", str(self.backup)),
                        (8, "", cli_store.POST_FAILURE + "\n"),
                    )
                with contextlib.closing(store.connect_for_migration(self.db)) as conn:
                    self.assertEqual(store_migrate.schema_version(conn), 2)
                if isinstance(error, ValueError):
                    self.backup = self.root / "backup2"
                    self.db.unlink()
                    build_v1_store(self.db)

    def test_version_reread_after_unmarked_commit(self):
        real = store_migrate.migrate_v1_to_v2

        def migrate(conn, **kwargs):
            real(conn, **kwargs)
            raise ValueError("ambiguous")

        with mock.patch.object(store_migrate, "migrate_v1_to_v2", side_effect=migrate):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", cli_store.POST_FAILURE + "\n"),
            )

    def test_success_and_order(self):
        real = store_backup.make_backup

        def backup(conn, path):
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
            result = real(conn, path)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
            return result

        with mock.patch.object(store_backup, "make_backup", side_effect=backup) as spy:
            code, out, err = self.run_command(
                "migrate", "--backup-dir", str(self.backup)
            )
        spy.assert_called_once()
        digest = hashlib.sha256(
            (self.backup / "manifest.json").read_bytes()
        ).hexdigest()
        self.assertEqual(
            (code, out, err),
            (
                0,
                f"store migrated to schema 4\nbackup verified after commit, manifest sha256 {digest}\n",
                "",
            ),
        )
        self.assertEqual(
            {p.name for p in self.backup.iterdir()},
            {"store-v1.db", "audit-export-v1", "manifest.json"},
        )
        self.assertTrue(verify_v1_fixture(self.backup / "store-v1.db"))
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 4)
            self.assertFalse(store.verify(conn, deep=True) or store.verify_tasks(conn))
            self.assertEqual(
                audit_export.render(store.audit_chains(conn)),
                (self.backup / "audit-export-v1").read_bytes(),
            )

    def test_backup_removed_after_precommit_verification(self):
        real = store_migrate.migrate_v1_to_v2

        def migrate(conn, **kwargs):
            verify = kwargs["before_commit"]

            def remove_after_verify():
                verify()
                for path in self.backup.iterdir():
                    path.unlink()
                self.backup.rmdir()

            kwargs["before_commit"] = remove_after_verify
            return real(conn, **kwargs)

        with mock.patch.object(store_migrate, "migrate_v1_to_v2", side_effect=migrate):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", cli_store.BACKUP_POST_FAILURE + "\n"),
            )
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            self.assertEqual(store_migrate.schema_version(conn), 2)

    def test_backup_removed_after_export_comparison(self):
        real = cli_store._export_matches

        def compare_then_remove(path, exported):
            matches = real(path, exported)
            for entry in self.backup.iterdir():
                entry.unlink()
            self.backup.rmdir()
            return matches

        with mock.patch.object(
            cli_store, "_export_matches", side_effect=compare_then_remove
        ):
            code, out, err = self.run_command(
                "migrate", "--backup-dir", str(self.backup)
            )
        self.assertEqual((code, err), (0, ""))
        self.assertFalse(self.backup.exists())
        self.assertIn("backup verified after commit, manifest sha256 ", out)
        self.assertFalse(
            any(line.startswith("backup manifest sha256 ") for line in out.splitlines())
        )

    def test_docs_describe_backup_verification_limit(self):
        docs = (Path(__file__).resolve().parents[1] / "docs" / "store.md").read_text()
        self.assertIn(
            "The backup is not guaranteed to still exist when the line is read", docs
        )
        self.assertIn(
            "any process running as the same user can remove it at any moment", docs
        )

    def _tampered_backup_refused(self, name):
        before = self.db.read_bytes()
        real = store_backup.make_backup

        def backup(conn, path):
            result = real(conn, path)
            (self.backup / name).write_bytes(b"not a sqlite backup")
            return result

        with mock.patch.object(store_backup, "make_backup", side_effect=backup):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", store_migrate.MESSAGES["unexpected"] + "\n"),
            )
        self.assertEqual(self.db.read_bytes(), before)
        self.assertTrue(verify_v1_fixture(self.db))

    def test_backup_database_reverified_before_commit(self):
        self._tampered_backup_refused("store-v1.db")

    def test_backup_manifest_reverified_before_commit(self):
        self._tampered_backup_refused("manifest.json")

    def test_lease_renew_and_release_after_migration(self):
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup))[0], 0
        )
        root, identity = privacy.repo_root_identity(str(self.root))
        with (
            contextlib.closing(project.Project.open(root, identity)) as proj,
            contextlib.closing(store.connect(proj)) as conn,
        ):
            row = conn.execute(
                "SELECT task_id, lease_id, generation FROM leases WHERE task_id = 'live-one'"
            ).fetchone()
            lease = dict(zip(("task_id", "lease_id", "generation"), row, strict=True))
            store.queue_renew(conn, lease, "2026-01-01T01:07:20Z")
            store.queue_release(conn, lease, "2026-01-01T01:07:21Z")
            self.assertFalse(store.verify(conn, deep=True) or store.verify_tasks(conn))

    def test_order_backup_completes_before_migration(self):
        original_backup = store_backup.make_backup
        original_migrate = store_migrate.migrate_v1_to_v2
        steps = []
        before = self.db.read_bytes()

        def backup(conn, path):
            self.assertEqual(self.db.read_bytes(), before)
            result = original_backup(conn, path)
            self.assertEqual(self.db.read_bytes(), before)
            steps.append("backup")
            return result

        def migrate(conn, **kwargs):
            self.assertEqual(steps, ["backup"])
            steps.append("migration")
            return original_migrate(conn, **kwargs)

        with (
            mock.patch.object(store_backup, "make_backup", side_effect=backup),
            mock.patch.object(store_migrate, "migrate_v1_to_v2", side_effect=migrate),
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup))[0], 0
            )
        self.assertEqual(steps, ["backup", "migration"])

    def test_post_deep_verification_failure(self):
        original = store.verify

        def verify(conn, **kwargs):
            if conn.execute("PRAGMA user_version").fetchone()[0] == 4:
                return ["failed"]
            return original(conn, **kwargs)

        with mock.patch.object(store, "verify", side_effect=verify):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", cli_store.POST_FAILURE + "\n"),
            )

    def test_interrupt_before_commit_is_fixed(self):
        with mock.patch.object(
            store_backup, "make_backup", side_effect=KeyboardInterrupt
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", "migrate: migration failed\n"),
            )
        self.assertTrue(verify_v1_fixture(self.db))
        self.assertFalse(self.backup.exists())

    def test_tampered_chain_refused_without_changes(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            trigger = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='queue_entries_no_update'"
            ).fetchone()[0]
            conn.execute("DROP TRIGGER queue_entries_no_update")
            conn.execute(
                "UPDATE queue_entries SET hash = CASE substr(hash,1,1) WHEN '0' THEN '1' ELSE '0' END || substr(hash,2) WHERE seq=1"
            )
            conn.execute(trigger)
        before = hashlib.sha256(self.db.read_bytes()).digest()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup)),
            (8, "", "migrate: migration failed\n"),
        )
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)
        self.assertFalse(self.backup.exists())

    def test_corrupt_backup_export_is_removed(self):
        original = store_backup._write

        def corrupt(fd, name, data):
            return original(fd, name, b"corrupt" if name == "audit-export-v1" else data)

        before = hashlib.sha256(self.db.read_bytes()).digest()
        with mock.patch.object(store_backup, "_write", side_effect=corrupt):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", "migrate: migration failed\n"),
            )
        self.assertEqual(hashlib.sha256(self.db.read_bytes()).digest(), before)
        self.assertFalse(self.backup.exists())

    def test_stale_backup(self):
        real = store_backup.make_backup

        def backup(conn, path):
            result = real(conn, path)
            with contextlib.closing(store.connect_for_migration(self.db)) as other:
                other.execute("INSERT INTO meta (key, value) VALUES ('new', 'x')")
            return result

        with mock.patch.object(store_backup, "make_backup", side_effect=backup):
            code, out, err = self.run_command(
                "migrate", "--backup-dir", str(self.backup)
            )
        self.assertEqual(
            (code, out, err), (8, "", store_migrate.MESSAGES["changed"] + "\n")
        )
        self.assertTrue(verify_v1_fixture(self.db))
        self.assertTrue(self.backup.exists())

    def test_usage(self):
        for args in (
            (),
            ("migrate",),
            ("migrate", "--backup-dir", ""),
            ("migrate", "--backup-dir", "x", "--backup-dir", "y"),
            ("migrate", "--other", "x"),
        ):
            with self.subTest(args=args):
                self.assertEqual(
                    self.run_command(*args), (2, "", "shit: usage error\n")
                )

    def test_existing_destination(self):
        self.backup.mkdir()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup)),
            (2, "", store_backup.MESSAGES["exists"] + "\n"),
        )
        self.assertTrue(verify_v1_fixture(self.db))

    def test_post_failure(self):
        with mock.patch.object(
            store, "connect", side_effect=ValueError("private canary")
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (
                    8,
                    "",
                    cli_store.POST_FAILURE + "\n",
                ),
            )

    def test_backup_failure_stops_migration(self):
        with (
            mock.patch.object(
                store_backup, "make_backup", side_effect=ValueError("private canary")
            ),
            mock.patch.object(store_migrate, "migrate_v1_to_v2") as migration,
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", "migrate: migration failed\n"),
            )
            migration.assert_not_called()
        self.assertTrue(verify_v1_fixture(self.db))

    def test_matching_digest_and_none(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            digest = store_migrate.snapshot_digest(store_migrate._snapshot(conn))
            backup = store_backup.make_backup(conn, self.backup)
            self.assertEqual(digest, backup["row_digests_sha256"])
            store_migrate.migrate_v1_to_v2(conn, expect_snapshot_sha256=digest)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 2)

    def test_stale_digest_never_writes(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            digest = store_migrate.snapshot_digest(store_migrate._snapshot(conn))
            with contextlib.closing(store.connect_for_migration(self.db)) as other:
                other.execute("INSERT INTO meta (key, value) VALUES ('new', 'x')")
            hook = mock.Mock()
            with self.assertRaises(store_migrate.MigrationRefused) as caught:
                store_migrate.migrate_v1_to_v2(
                    conn, expect_snapshot_sha256=digest, _after_statement=hook
                )
            self.assertEqual(str(caught.exception), store_migrate.MESSAGES["changed"])
            hook.assert_not_called()
        self.assertTrue(verify_v1_fixture(self.db))

    def test_export_comparison_failure(self):
        with mock.patch.object(cli_store, "_export_matches", return_value=False):
            code, out, err = self.run_command(
                "migrate", "--backup-dir", str(self.backup)
            )
        self.assertEqual(
            (code, out, err),
            (
                8,
                "",
                cli_store.POST_FAILURE + "\n",
            ),
        )

    def test_missing_store(self):
        self.db.unlink()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup)),
            (8, "", "migrate: migration failed\n"),
        )
        self.assertFalse(self.backup.exists())

    def test_tampered_schema(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            conn.execute("DROP TRIGGER events_no_update")
        before = self.db.read_bytes()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup))[0], 8
        )
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse(self.backup.exists())

    def test_unsupported_versions(self):
        for version in (0, 3):
            with self.subTest(version=version):
                with contextlib.closing(store.connect_for_migration(self.db)) as conn:
                    conn.execute(f"PRAGMA user_version = {version}")
                before = self.db.read_bytes()
                self.assertEqual(
                    self.run_command("migrate", "--backup-dir", str(self.backup))[0], 8
                )
                self.assertEqual(self.db.read_bytes(), before)
                self.assertFalse(self.backup.exists())

    def test_migration_failure_and_retry(self):
        real = store_migrate.migrate_v1_to_v2

        def fail(conn, **kwargs):
            def interrupt(index):
                if index == 2:
                    raise ValueError("private canary")

            return real(conn, **kwargs, _after_statement=interrupt)

        with mock.patch.object(store_migrate, "migrate_v1_to_v2", side_effect=fail):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup)),
                (8, "", store_migrate.MESSAGES["unexpected"] + "\n"),
            )
        self.assertTrue(verify_v1_fixture(self.db))
        self.assertTrue(self.backup.exists())
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.root / "retry"))[0], 0
        )

    def test_corrupted_backup_refuses(self):
        with mock.patch.object(
            store_backup, "_sync_dir", side_effect=ValueError("private")
        ):
            self.assertEqual(
                self.run_command("migrate", "--backup-dir", str(self.backup))[0], 8
            )
        self.assertFalse(self.backup.exists())
        self.assertTrue(verify_v1_fixture(self.db))

    def test_current_schema_refused(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            store_migrate.migrate_v1_to_v2(conn)
            store_migrate.migrate_v2_to_v3(conn)
            store_migrate.migrate_v3_to_v4(conn)
        before = self.db.read_bytes()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup)),
            (8, "", "store: schema is already current\n"),
        )
        self.assertEqual(self.db.read_bytes(), before)
        self.assertFalse(self.backup.exists())

    def test_existing_file_and_symlink(self):
        self.backup.touch()
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup))[0], 2
        )
        self.backup.unlink()
        self.backup.symlink_to(self.db)
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(self.backup))[0], 2
        )
        self.assertTrue(verify_v1_fixture(self.db))

    def test_unsafe_parent(self):
        parent = self.root / "unsafe"
        parent.mkdir(mode=0o777)
        parent.chmod(0o777)
        self.assertEqual(
            self.run_command("migrate", "--backup-dir", str(parent / "backup")),
            (2, "", store_backup.MESSAGES["parent"] + "\n"),
        )
        self.assertTrue(verify_v1_fixture(self.db))

    def test_lock_refusal(self):
        with contextlib.closing(store.connect_for_migration(self.db)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                with mock.patch.object(cli_store, "TIMEOUT", 0.05):
                    self.assertEqual(
                        self.run_command("migrate", "--backup-dir", str(self.backup))[
                            0
                        ],
                        8,
                    )
            finally:
                conn.execute("ROLLBACK")
        self.assertTrue(verify_v1_fixture(self.db))
