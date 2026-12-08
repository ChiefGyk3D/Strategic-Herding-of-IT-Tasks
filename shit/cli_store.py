"""Explicit, backed-up store migration."""

import os
import sys

from . import audit_export, store, store_backup, store_migrate
from .errors import FAILED_CLOSED, USAGE
from .privacy import repo_root_identity
from .project import Project

TIMEOUT = 5.0
POST_FAILURE = "migrate: post-migration verification failed; restore the verified backup at BACKUPDIR"
BACKUP_POST_FAILURE = "migrate: committed, but the backup could not be verified afterwards; copy the store now; restore the verified backup at BACKUPDIR"


def _export_matches(path, exported):
    with open(path, "rb") as stream:
        return exported == stream.read()


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if (
        len(args) != 3
        or args[0] != "migrate"
        or args[1] != "--backup-dir"
        or not args[2]
    ):
        print("shit: usage error", file=sys.stderr)
        return USAGE
    project = None
    conn = None
    committed = False
    write_attempted = False
    backup_check_failed = False
    path = None
    try:
        root, identity = repo_root_identity(None)
        project = Project.open(root, identity)
        path = os.path.join(project._root, store.DB_NAME)
        conn = store.connect_for_migration(path, timeout=TIMEOUT, readonly=True)
        version = store_migrate.schema_version(conn)
        store.close_database(conn)
        conn = None
        if version > store.SCHEMA_VERSION:
            print("store: schema is newer than supported", file=sys.stderr)
            return FAILED_CLOSED
        if version == store.SCHEMA_VERSION:
            print("store: schema is already current", file=sys.stderr)
            return FAILED_CLOSED
        if version < 1:
            print(store_migrate.MESSAGES["version"], file=sys.stderr)
            return FAILED_CLOSED
        write_attempted = True
        conn = store.connect_for_migration(path, timeout=TIMEOUT)
        backup = store_backup.make_backup(conn, args[2])

        def verify_before_commit():
            nonlocal backup_check_failed
            try:
                store_backup.verify_backup(backup)
            except BaseException:
                backup_check_failed = True
                raise

        migrations = (
            store_migrate.migrate_v1_to_v2,
            store_migrate.migrate_v2_to_v3,
            store_migrate.migrate_v3_to_v4,
        )
        for index in range(version - 1, store.SCHEMA_VERSION - 1):
            # The backup digest describes the original schema only. Later steps
            # take their own snapshot inside the migration transaction.
            digest = backup["row_digests_sha256"] if index == version - 1 else None
            migrations[index](
                conn,
                expect_snapshot_sha256=digest,
                before_commit=verify_before_commit,
            )
            committed = True
        store.close_database(conn)
        conn = store.connect(project)
        with store.read_snapshot(conn):
            if store.verify(conn, deep=True) or store.verify_tasks(conn):
                raise ValueError("verification")
            try:
                store_backup.verify_backup(backup)
            except BaseException:  # noqa: BLE001
                print(BACKUP_POST_FAILURE, file=sys.stderr)
                return FAILED_CLOSED
            exported = audit_export.render(store.audit_chains(conn))
            audit_export.verify_bytes(exported)
            if not _export_matches(backup["audit_export"], exported):
                raise ValueError("export")
        print(f"store migrated to schema {store.SCHEMA_VERSION}")
        print(
            "backup verified after commit, manifest sha256 " + backup["manifest_sha256"]
        )
        return 0
    except BaseException as exc:  # noqa: BLE001  # fixed messages, including interrupts
        if (
            write_attempted
            and not committed
            and not isinstance(exc, store_migrate.MigrationCommitted)
            and path is not None
        ):
            try:
                fresh = store.connect_for_migration(path, timeout=TIMEOUT)
                try:
                    committed = store_migrate.schema_version(fresh) > version
                finally:
                    store.close_database(fresh)
            except BaseException:  # noqa: BLE001, S110
                pass
        if committed or isinstance(
            exc, (store_migrate.MigrationCommitted, store.AmbiguousCommit)
        ):
            message, code = (
                (BACKUP_POST_FAILURE if backup_check_failed else POST_FAILURE),
                FAILED_CLOSED,
            )
        elif isinstance(exc, store_backup.BackupRefused) and str(exc) in (
            store_backup.MESSAGES["exists"],
            store_backup.MESSAGES["parent"],
        ):
            message, code = str(exc), USAGE
        elif (
            isinstance(exc, store_migrate.MigrationRefused)
            and str(exc) in store_migrate.MESSAGES.values()
        ):
            message, code = str(exc), FAILED_CLOSED
        else:
            message, code = "migrate: migration failed", FAILED_CLOSED
        print(message, file=sys.stderr)
        return code
    finally:
        if conn is not None:
            store.close_database(conn)
        if project is not None:
            project.close()
