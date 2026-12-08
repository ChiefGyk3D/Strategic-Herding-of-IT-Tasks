"""Verified, private pre-migration database backup."""

import hashlib
import json
import os
import stat

from . import audit_export, store, store_migrate

MESSAGES = {
    "exists": "backup: destination already exists",
    "parent": "backup: unsafe parent directory",
    "failure": "backup: backup failed",
}


class BackupRefused(Exception):
    """A fixed, content-free backup refusal."""


def _write(dir_fd, name, data):
    fd = os.open(
        name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd
    )
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _sync_dir(fd):
    os.fsync(fd)


def _read(dir_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        return stream.read()


def _same_file(path, expected):
    actual = os.stat(path, follow_symlinks=False)
    if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):
        raise BackupRefused(MESSAGES["failure"])


def _open_verified(path, expected):
    _same_file(path, expected)
    copy = store.connect_for_migration(path, readonly=True, immutable=True)
    try:
        _same_file(path, expected)
    except BaseException:
        store.close_database(copy)
        raise
    return copy


def _precheck(conn, expected_version=None):
    version = store_migrate.schema_version(conn)
    if expected_version is not None and version != expected_version:
        raise ValueError("version")
    if version == 1:
        store_migrate.precheck_v1(conn)
    elif version == 2:
        store_migrate.precheck_v2(conn)
    elif version in (3, 4):
        expected = (
            store.PINNED_FINGERPRINT_V3 if version == 3 else store.PINNED_FINGERPRINT
        )
        if (
            store.migration_application(conn) != store.APPLICATION_ID
            or store.fingerprint(conn) != expected
            or store.verify(conn)
            or store.verify_tasks(conn)
        ):
            raise ValueError("schema")
        store_migrate._chains(conn)
    else:
        raise ValueError("version")
    if store.migration_integrity_check(conn) != [
        ("ok",)
    ] or store.migration_foreign_key_check(conn):
        raise ValueError("integrity")
    return version


def verify_backup(result):
    """Revalidate the backup immediately before migration commits."""
    fd = None
    try:
        fd = os.open(result["directory"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        raw = _read(fd, "manifest.json")
        if hashlib.sha256(raw).hexdigest() != result["manifest_sha256"]:
            raise ValueError("manifest")
        manifest = json.loads(raw)
        for item in manifest["files"]:
            if item["name"] not in ("store-v1.db", "audit-export-v1"):
                raise ValueError("name")
            data = _read(fd, item["name"])
            if (
                len(data) != item["size"]
                or hashlib.sha256(data).hexdigest() != item["sha256"]
            ):
                raise ValueError("file")
        info = os.stat("store-v1.db", dir_fd=fd, follow_symlinks=False)
        copy = _open_verified(result["database"], info)
        try:
            _precheck(copy, manifest["schema_version"])
            snapshot = store_migrate._snapshot(copy)
            if {name: value[0] for name, value in snapshot.items()} != manifest[
                "row_counts"
            ]:
                raise ValueError("counts")
            if store_migrate.snapshot_digest(snapshot) != result["row_digests_sha256"]:
                raise ValueError("snapshot")
        finally:
            store.close_database(copy)
    except BaseException:  # noqa: BLE001
        raise BackupRefused(MESSAGES["failure"]) from None
    finally:
        if fd is not None:
            os.close(fd)


def make_backup(conn, backup_dir):
    """Create and verify a private backup; return its paths and manifest digest."""
    path = os.path.abspath(os.fspath(backup_dir))
    parent = os.path.dirname(path)
    if os.path.lexists(path):
        raise BackupRefused(MESSAGES["exists"])
    parent_fd = None
    backup_fd = None
    try:
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(parent_fd)
        if (
            os.path.realpath(parent) != parent
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o022
        ):
            raise BackupRefused(MESSAGES["parent"])
    except (OSError, BackupRefused):
        if parent_fd is not None:
            os.close(parent_fd)
        raise BackupRefused(MESSAGES["parent"]) from None
    try:
        version = _precheck(conn)
    except BaseException:  # noqa: BLE001
        os.close(parent_fd)
        raise BackupRefused(MESSAGES["failure"]) from None
    created = False
    names = ("store-v1.db", "audit-export-v1", "manifest.json.tmp", "manifest.json")
    try:
        name = os.path.split(path)[1]
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        created = True
        backup_fd = os.open(
            name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd
        )
        info = os.fstat(backup_fd)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise BackupRefused(MESSAGES["failure"])
        db = os.path.join(path, names[0])
        export = os.path.join(path, names[1])
        _write(backup_fd, names[0], store.database_image(conn))
        info = os.stat(names[0], dir_fd=backup_fd, follow_symlinks=False)
        _write(backup_fd, names[1], audit_export.render(store.audit_chains(conn)))
        copy = _open_verified(db, info)
        try:
            _precheck(copy, version)
            snapshot = store_migrate._snapshot(copy)
            if snapshot != store_migrate._snapshot(conn):
                raise BackupRefused(MESSAGES["failure"])
        finally:
            store.close_database(copy)
        audit_export.verify_bytes(_read(backup_fd, names[1]))
        files = []
        for name in names[:2]:
            data = _read(backup_fd, name)
            files.append(
                {
                    "name": name,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
        row_digest = store_migrate.snapshot_digest(snapshot)
        manifest = (
            json.dumps(
                {
                    "manifest_version": 1,
                    "schema_version": version,
                    "files": files,
                    "row_digests_sha256": row_digest,
                    "row_counts": {name: value[0] for name, value in snapshot.items()},
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            + b"\n"
        )
        _sync_dir(backup_fd)
        _write(backup_fd, names[2], manifest)
        os.rename(names[2], names[3], src_dir_fd=backup_fd, dst_dir_fd=backup_fd)
        _sync_dir(backup_fd)
        return {
            "row_digests_sha256": row_digest,
            "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "directory": path,
            "database": db,
            "audit_export": export,
            "manifest": os.path.join(path, names[3]),
        }
    except BaseException:  # noqa: BLE001
        if created and backup_fd is not None:
            for name in (
                *names,
                "store-v1.db-wal",
                "store-v1.db-shm",
                "store-v1.db-journal",
            ):
                try:
                    os.unlink(name, dir_fd=backup_fd)
                except OSError:
                    pass
            try:
                os.rmdir(os.path.split(path)[1], dir_fd=parent_fd)
            except OSError:
                pass
        raise BackupRefused(MESSAGES["failure"]) from None
    finally:
        if backup_fd is not None:
            os.close(backup_fd)
        os.close(parent_fd)
