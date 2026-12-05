"""Explicit, backed-up store migration."""

import os
import sys

from . import audit_export, store, store_backup, store_migrate
from .errors import FAILED_CLOSED, USAGE
from .privacy import repo_root_identity
from .project import Project

TIMEOUT = 5.0
POST_FAILURE = 'migrate: post-migration verification failed; restore the backup'


def _export_matches(path, exported):
    with open(path, 'rb') as stream:
        return exported == stream.read()


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 3 or args[0] != 'migrate' or args[1] != '--backup-dir' or not args[2]:
        print('shit: usage error', file=sys.stderr)
        return USAGE
    project = None
    conn = None
    committed = False
    try:
        root, identity = repo_root_identity(None)
        project = Project.open(root, identity)
        path = os.path.join(project._root, store.DB_NAME)
        conn = store.connect_for_migration(path, timeout=TIMEOUT)
        if conn.execute('PRAGMA user_version').fetchone()[0] == 2:
            print('store: schema is already current', file=sys.stderr)
            return FAILED_CLOSED
        backup = store_backup.make_backup(conn, args[2])
        store_migrate.migrate_v1_to_v2(conn, expect_snapshot_sha256=backup['row_digests_sha256'])
        committed = True
        conn.close()
        conn = store.connect(project)
        with store.read_snapshot(conn):
            if store.verify(conn, deep=True) or store.verify_tasks(conn):
                raise ValueError('verification')
            exported = audit_export.render(store.audit_chains(conn))
            audit_export.verify_bytes(exported)
            if not _export_matches(backup['audit_export'], exported):
                raise ValueError('export')
        print('store migrated to schema 2')
        print('backup manifest sha256 ' + backup['manifest_sha256'])
        return 0
    except BaseException as exc:  # noqa: BLE001  # fixed messages, including interrupts
        if committed:
            message, code = POST_FAILURE, FAILED_CLOSED
        elif isinstance(exc, store_backup.BackupRefused) and str(exc) in (
                store_backup.MESSAGES['exists'], store_backup.MESSAGES['parent']):
            message, code = str(exc), USAGE
        elif isinstance(exc, store_migrate.MigrationRefused) and str(exc) in store_migrate.MESSAGES.values():
            message, code = str(exc), FAILED_CLOSED
        else:
            message, code = 'migrate: migration failed', FAILED_CLOSED
        print(message, file=sys.stderr)
        return code
    finally:
        if conn is not None:
            conn.close()
        if project is not None:
            project.close()
