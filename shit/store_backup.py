"""Verified, private pre-migration SQLite backup."""

import hashlib
import json
import os
import stat

from . import audit_export, store, store_migrate

MESSAGES = {
    'exists': 'backup: destination already exists',
    'parent': 'backup: unsafe parent directory',
    'failure': 'backup: backup failed',
}


class BackupRefused(Exception):
    """A fixed, content-free backup refusal."""


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def make_backup(conn, backup_dir):
    """Create and verify a private backup; return its paths and manifest digest."""
    path = os.path.abspath(os.fspath(backup_dir))
    parent = os.path.dirname(path)
    if os.path.lexists(path):
        raise BackupRefused(MESSAGES['exists'])
    try:
        info = os.lstat(parent)
        if (os.path.realpath(parent) != parent or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022):
            raise BackupRefused(MESSAGES['parent'])
    except OSError:
        raise BackupRefused(MESSAGES['parent']) from None
    try:
        store_migrate.precheck_v1(conn)
    except BaseException:  # noqa: BLE001
        raise BackupRefused(MESSAGES['failure']) from None
    created = False
    names = ('store-v1.db', 'audit-export-v1', 'manifest.json.tmp', 'manifest.json')
    try:
        os.mkdir(path, 0o700)
        created = True
        if stat.S_IMODE(os.lstat(path).st_mode) != 0o700:
            raise BackupRefused(MESSAGES['failure'])
        db = os.path.join(path, names[0])
        export = os.path.join(path, names[1])
        _write(db, b'')
        dest = store.sqlite3.connect(db, isolation_level=None)
        try:
            conn.backup(dest)
        finally:
            dest.close()
        fd = os.open(db, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        _write(export, audit_export.render(store.audit_chains(conn)))
        copy = store.connect_for_migration(db)
        try:
            store_migrate.precheck_v1(copy)
            snapshot = store_migrate._snapshot(copy)
            if snapshot != store_migrate._snapshot(conn):
                raise BackupRefused(MESSAGES['failure'])
        finally:
            copy.close()
        with open(export, 'rb') as stream:
            audit_export.verify_bytes(stream.read())
        files = []
        for name in names[:2]:
            with open(os.path.join(path, name), 'rb') as stream:
                data = stream.read()
            files.append({'name': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        canonical = json.dumps(snapshot, sort_keys=True, separators=(',', ':')).encode()
        manifest = json.dumps({'manifest_version': 1, 'schema_version': 1, 'files': files,
                               'row_digests_sha256': hashlib.sha256(canonical).hexdigest()},
                              sort_keys=True, separators=(',', ':')).encode() + b'\n'
        _sync_dir(path)
        _write(os.path.join(path, names[2]), manifest)
        os.rename(os.path.join(path, names[2]), os.path.join(path, names[3]))
        _sync_dir(path)
        return {'manifest_sha256': hashlib.sha256(manifest).hexdigest(), 'directory': path,
                'database': db, 'audit_export': export, 'manifest': os.path.join(path, names[3])}
    except BaseException:  # noqa: BLE001
        if created:
            for name in (*names, 'store-v1.db-wal', 'store-v1.db-shm', 'store-v1.db-journal'):
                try:
                    os.unlink(os.path.join(path, name))
                except OSError:
                    pass
            try:
                os.rmdir(path)
            except OSError:
                pass
        raise BackupRefused(MESSAGES['failure']) from None
