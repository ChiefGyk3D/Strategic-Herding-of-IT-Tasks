"""Atomic migration of an already-open version 1 store."""

import hashlib
import json

from . import audit_export, store

MESSAGES = {
    key: "migration: " + message
    for key, message in {
        "transaction": "connection already in a transaction",
        "application": "invalid application",
        "version": "unsupported version",
        "schema": "invalid schema",
        "chains": "invalid chains",
        "reconciliation": "invalid reconciliation",
        "foreign_keys": "foreign key check failed",
        "integrity": "integrity check failed",
        "fingerprint": "schema check failed",
        "counts": "row count check failed",
        "digests": "row digest check failed",
        "committed": "committed; verify the store",
        "changed": "store changed since backup",
        "provider": "provider check failed",
        "unexpected": "unexpected failure",
    }.items()
}


class MigrationCommitted(Exception):
    """The migration committed but cleanup failed."""


class MigrationRefused(Exception):
    """A fixed, content-free migration refusal."""


def _require(condition, key):
    if not condition:
        raise MigrationRefused(MESSAGES[key])


def _chains(conn):
    try:
        audit_export.verify_bytes(audit_export.render(store.audit_chains(conn)))
    except Exception:  # noqa: BLE001
        raise MigrationRefused(MESSAGES["chains"]) from None


def schema_version(conn):
    return store.migration_version(conn)


def precheck_v1(conn):
    _require(store.migration_application(conn) == store.APPLICATION_ID, "application")
    _require(store.migration_version(conn) == 1, "version")
    _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V1, "schema")
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), "reconciliation")


def precheck_v2(conn):
    _require(store.migration_application(conn) == store.APPLICATION_ID, "application")
    _require(store.migration_version(conn) == 2, "version")
    _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V2, "schema")
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), "reconciliation")


_precheck = precheck_v1


def _snapshot(conn, columns=None):
    result = {}
    for name, (rows, names) in store.migration_snapshot(conn).items():
        digest = hashlib.sha256(
            repr([tuple(row) for row in rows]).encode("utf-8")
        ).hexdigest()
        result[name] = (len(rows), digest, names)
    return result


def snapshot_digest(snapshot):
    return hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _checks(conn, before):
    _require(not store.migration_foreign_key_check(conn), "foreign_keys")
    _require(store.migration_integrity_check(conn) == [("ok",)], "integrity")
    _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V2, "fingerprint")
    after = _snapshot(conn, {name: item[2] for name, item in before.items()})
    _require(
        {k: v[0] for k, v in before.items()} == {k: v[0] for k, v in after.items()},
        "counts",
    )
    _require(
        {k: v[1] for k, v in before.items()} == {k: v[1] for k, v in after.items()},
        "digests",
    )
    _require(
        store.migration_queue_providers(conn) == 0
        and store.migration_lease_providers(conn) == 0,
        "provider",
    )
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), "reconciliation")


def migrate_v1_to_v2(
    conn, *, expect_snapshot_sha256=None, before_commit=None, _after_statement=None
):
    """Rebuild changed tables and commit only after all invariants pass."""
    if conn.in_transaction:
        raise MigrationRefused(MESSAGES["transaction"])
    foreign_keys = None
    committed = False
    try:
        _precheck(conn)
        foreign_keys = store.migration_foreign_keys(conn)
        store.migration_foreign_keys(conn, False)
        store.migration_begin(conn)
        _precheck(conn)
        before = _snapshot(conn)
        if expect_snapshot_sha256 is not None:
            _require(snapshot_digest(before) == expect_snapshot_sha256, "changed")
        index = store.migration_rebuild(conn, _after_statement)
        _checks(conn, before)
        store.migration_set_version(conn, _after_statement, index)
        if before_commit is not None:
            try:
                before_commit()
            except BaseException:  # noqa: BLE001
                raise MigrationRefused(MESSAGES["unexpected"]) from None
        store.migration_commit(conn)
        committed = True
    except BaseException as exc:
        if conn.in_transaction:
            try:
                store.migration_rollback(conn)
            except BaseException:  # noqa: BLE001, S110
                pass
        if isinstance(exc, (MigrationRefused, store.AmbiguousCommit)):
            raise
        raise MigrationRefused(MESSAGES["unexpected"]) from None
    finally:
        if foreign_keys is not None:
            try:
                store.migration_foreign_keys(conn, bool(foreign_keys))
            except BaseException:
                if committed:
                    raise MigrationCommitted(MESSAGES["committed"]) from None
                raise


def migrate_v2_to_v3(
    conn, *, expect_snapshot_sha256=None, before_commit=None, _after_statement=None
):
    """Add approval bookkeeping atomically to a verified version 2 store."""
    if conn.in_transaction:
        raise MigrationRefused(MESSAGES["transaction"])

    try:
        precheck_v2(conn)
        store.migration_begin(conn)
        precheck_v2(conn)
        before = _snapshot(conn)
        if expect_snapshot_sha256 is not None:
            _require(snapshot_digest(before) == expect_snapshot_sha256, "changed")
        store.migration_add_gate_tables(conn, _after_statement)
        _require(not store.migration_foreign_key_check(conn), "foreign_keys")
        _require(store.migration_integrity_check(conn) == [("ok",)], "integrity")
        _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V3, "fingerprint")
        after = _snapshot(conn)
        _require(
            all(after.get(name) == value for name, value in before.items()), "digests"
        )
        _chains(conn)
        _require(
            not store.verify(conn) and not store.verify_tasks(conn), "reconciliation"
        )
        store.migration_set_v3(conn)
        if before_commit is not None:
            try:
                before_commit()
            except BaseException:  # noqa: BLE001
                raise MigrationRefused(MESSAGES["unexpected"]) from None
        store.migration_commit(conn)
    except BaseException as exc:
        if conn.in_transaction:
            try:
                store.migration_rollback(conn)
            except BaseException:  # noqa: BLE001, S110
                pass
        if isinstance(exc, (MigrationRefused, store.AmbiguousCommit)):
            raise
        raise MigrationRefused(MESSAGES["unexpected"]) from None


def migrate_v3_to_v4(conn, *, expect_snapshot_sha256=None, before_commit=None):
    """Add recovery bookkeeping to a verified v3 store atomically."""
    if conn.in_transaction:
        raise MigrationRefused(MESSAGES["transaction"])
    try:
        store.migration_begin(conn)
        _require(
            store.migration_application(conn) == store.APPLICATION_ID, "application"
        )
        _require(store.migration_version(conn) == 3, "version")
        _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V3, "schema")
        before = _snapshot(conn)
        if expect_snapshot_sha256 is not None:
            _require(snapshot_digest(before) == expect_snapshot_sha256, "changed")
        store.migration_add_gate_actions(conn)
        _require(not store.migration_foreign_key_check(conn), "foreign_keys")
        _require(store.migration_integrity_check(conn) == [("ok",)], "integrity")
        _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT, "fingerprint")
        _require(before == _snapshot(conn), "digests")
        _chains(conn)
        _require(
            not store.verify(conn) and not store.verify_tasks(conn), "reconciliation"
        )
        store.migration_set_v4(conn)
        if before_commit is not None:
            try:
                before_commit()
            except BaseException:  # noqa: BLE001
                raise MigrationRefused(MESSAGES["unexpected"]) from None
        store.migration_commit(conn)
    except BaseException as exc:
        if conn.in_transaction:
            try:
                store.migration_rollback(conn)
            except BaseException:  # noqa: BLE001, S110
                pass
        if isinstance(exc, (MigrationRefused, store.AmbiguousCommit)):
            raise
        raise MigrationRefused(MESSAGES["unexpected"]) from None
