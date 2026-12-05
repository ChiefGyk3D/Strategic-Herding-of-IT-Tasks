"""Atomic migration of an already-open version 1 store."""

import hashlib
import json

from . import audit_export, store

MESSAGES = {key: 'migration: ' + message for key, message in {
    'transaction': 'connection already in a transaction', 'application': 'invalid application',
    'version': 'unsupported version', 'schema': 'invalid schema', 'chains': 'invalid chains',
    'reconciliation': 'invalid reconciliation', 'foreign_keys': 'foreign key check failed',
    'integrity': 'integrity check failed', 'fingerprint': 'schema check failed',
    'counts': 'row count check failed', 'digests': 'row digest check failed',
    'changed': 'store changed since backup', 'provider': 'provider check failed', 'unexpected': 'unexpected failure',
}.items()}


class MigrationRefused(Exception):
    """A fixed, content-free migration refusal."""


def _require(condition, key):
    if not condition:
        raise MigrationRefused(MESSAGES[key])


def _chains(conn):
    try:
        audit_export.verify_bytes(audit_export.render(store.audit_chains(conn)))
    except Exception:  # noqa: BLE001
        raise MigrationRefused(MESSAGES['chains']) from None


def precheck_v1(conn):
    _require(conn.execute('PRAGMA application_id').fetchone()[0] == store.APPLICATION_ID, 'application')
    _require(conn.execute('PRAGMA user_version').fetchone()[0] == 1, 'version')
    _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V1, 'schema')
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), 'reconciliation')


_precheck = precheck_v1


def _snapshot(conn, columns=None):
    result = {}
    tables = conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
    for name, sql in tables:
        info = conn.execute('PRAGMA table_info("' + name + '")').fetchall()
        names = [row[1] for row in info] if columns is None else columns[name]
        quoted = ', '.join('"' + n.replace('"', '""') + '"' for n in names)
        if 'WITHOUT ROWID' in sql.upper():
            order = ', '.join('"' + row[1] + '"' for row in sorted(info, key=lambda r: r[5]) if row[5])
        else:
            order = 'rowid'
        rows = conn.execute('SELECT ' + quoted + ' FROM "' + name + '" ORDER BY ' + order).fetchall()
        digest = hashlib.sha256(repr([tuple(row) for row in rows]).encode('utf-8')).hexdigest()
        result[name] = (len(rows), digest, names)
    return result


def snapshot_digest(snapshot):
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _checks(conn, before):
    _require(not conn.execute('PRAGMA foreign_key_check').fetchall(), 'foreign_keys')
    _require(conn.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'integrity')
    _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT, 'fingerprint')
    after = _snapshot(conn, {name: item[2] for name, item in before.items()})
    _require({k: v[0] for k, v in before.items()} == {k: v[0] for k, v in after.items()}, 'counts')
    _require({k: v[1] for k, v in before.items()} == {k: v[1] for k, v in after.items()}, 'digests')
    _require(all(conn.execute('SELECT count(*) FROM ' + t + ' WHERE provider IS NOT NULL').fetchone()[0] == 0
                 for t in ('queue_entries', 'leases')), 'provider')
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), 'reconciliation')


def migrate_v1_to_v2(conn, *, expect_snapshot_sha256=None, _after_statement=None):
    """Rebuild changed tables and commit only after all invariants pass."""
    if conn.in_transaction:
        raise MigrationRefused(MESSAGES['transaction'])
    foreign_keys = None
    try:
        _precheck(conn)
        foreign_keys = conn.execute('PRAGMA foreign_keys').fetchone()[0]
        conn.execute('PRAGMA foreign_keys = OFF')
        conn.execute('BEGIN IMMEDIATE')
        _precheck(conn)
        before = _snapshot(conn)
        if expect_snapshot_sha256 is not None:
            _require(snapshot_digest(before) == expect_snapshot_sha256, 'changed')
        sequences = conn.execute('SELECT rowid, name, seq FROM sqlite_sequence ORDER BY rowid').fetchall()
        index = 0

        def write(sql, params=()):
            nonlocal index
            conn.execute(sql, params)
            index += 1
            if _after_statement is not None:
                _after_statement(index)

        ddl = store.schema_statements()
        for table in ('queue_entries', 'leases'):
            cols = ', '.join('"' + name + '"' for name in before[table][2])
            write('CREATE TABLE ' + table + '_v1save AS SELECT rowid AS _rid, * FROM ' + table + ' ORDER BY rowid')
            write('DROP TABLE ' + table)
            write(next(s for s in ddl if s.startswith('CREATE TABLE ' + table + ' (')))
            write('INSERT INTO ' + table + ' (rowid, ' + cols + ') SELECT _rid, ' + cols
                  + ' FROM ' + table + '_v1save ORDER BY _rid')
        for sql in ddl:
            if (sql.startswith(('CREATE TRIGGER ', 'CREATE INDEX '))
                    and any(' ON ' + t + ' ' in sql for t in ('queue_entries', 'leases'))):
                write(sql)
        for table in ('queue_entries', 'leases'):
            write('DROP TABLE ' + table + '_v1save')
        write('DELETE FROM sqlite_sequence')
        for row in sequences:
            write('INSERT INTO sqlite_sequence (rowid, name, seq) VALUES (?, ?, ?)', row)
        _checks(conn, before)
        write('PRAGMA user_version = 2')
        conn.execute('COMMIT')
    except BaseException as exc:
        if conn.in_transaction:
            try:
                conn.execute('ROLLBACK')
            except BaseException:  # noqa: BLE001, S110
                pass
        if isinstance(exc, MigrationRefused):
            raise
        raise MigrationRefused(MESSAGES['unexpected']) from None
    finally:
        if foreign_keys is not None:
            conn.execute('PRAGMA foreign_keys = ' + ('ON' if foreign_keys else 'OFF'))
