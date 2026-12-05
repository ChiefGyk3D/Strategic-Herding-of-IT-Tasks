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
    'committed': 'committed; verify the store', 'changed': 'store changed since backup', 'provider': 'provider check failed', 'unexpected': 'unexpected failure',
}.items()}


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
        raise MigrationRefused(MESSAGES['chains']) from None


def schema_version(conn):
    return conn.execute('PRAGMA user_version').fetchone()[0]


def precheck_v1(conn):
    _require(conn.execute('PRAGMA application_id').fetchone()[0] == store.APPLICATION_ID, 'application')
    _require(conn.execute('PRAGMA user_version').fetchone()[0] == 1, 'version')
    _require(store.fingerprint(conn) == store.PINNED_FINGERPRINT_V1, 'schema')
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), 'reconciliation')


_precheck = precheck_v1


SNAPSHOT_QUERIES = (
    ('apply_slots', 'SELECT target, task_id, lease_id, generation, acquired_at FROM apply_slots ORDER BY target'),
    ('edges', 'SELECT task_id, needs_id, type FROM edges ORDER BY task_id, needs_id, type'),
    ('events', 'SELECT seq, id, task_id, timestamp, actor, event, message, record_id, from_state, to_state, exit_code, prev_hash, hash FROM events ORDER BY rowid'),
    ('leases', 'SELECT task_id, lease_id, generation, step, worker, worker_kind, claimed_at, expires_at, renewals FROM leases ORDER BY rowid'),
    ('meta', 'SELECT key, value FROM meta ORDER BY key'),
    ('queue_entries', 'SELECT seq, id, task_id, timestamp, actor, kind, state_after, lease_id, generation, worker, worker_kind, step, hold_kind, not_before, attempt, expires_at, orphan_sha256, message, shards, prev_hash, hash FROM queue_entries ORDER BY rowid'),
    ('records', 'SELECT kind, record_id, task_id, sha256, size, created_at FROM records ORDER BY kind, record_id'),
    ('sqlite_sequence', 'SELECT name, seq FROM sqlite_sequence ORDER BY rowid'),
    ('task_history', 'SELECT id, task_id, from_state, to_state, actor, at, reason FROM task_history ORDER BY rowid'),
    ('tasks', 'SELECT id, state, owner, created_at, updated_at, blocked_reason, blocking_item FROM tasks ORDER BY rowid'),
)


def _snapshot(conn, columns=None):
    result = {}
    for name, sql in SNAPSHOT_QUERIES:
        cursor = conn.execute(sql)
        names = [item[0] for item in cursor.description]
        rows = cursor.fetchall()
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
    _require(conn.execute('SELECT count(*) FROM queue_entries WHERE provider IS NOT NULL').fetchone()[0] == 0
             and conn.execute('SELECT count(*) FROM leases WHERE provider IS NOT NULL').fetchone()[0] == 0, 'provider')
    _chains(conn)
    _require(not store.verify(conn) and not store.verify_tasks(conn), 'reconciliation')


def migrate_v1_to_v2(conn, *, expect_snapshot_sha256=None, _after_statement=None):
    """Rebuild changed tables and commit only after all invariants pass."""
    if conn.in_transaction:
        raise MigrationRefused(MESSAGES['transaction'])
    foreign_keys = None
    committed = False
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
        write('CREATE TABLE queue_entries_v1save AS SELECT rowid AS _rid, * FROM queue_entries ORDER BY rowid')
        write('DROP TABLE queue_entries')
        for sql in ddl:
            if sql.startswith('CREATE TABLE queue_entries ('):
                write(sql)
        write('INSERT INTO queue_entries (rowid, seq, id, task_id, timestamp, actor, kind, state_after, lease_id, generation, worker, worker_kind, step, hold_kind, not_before, attempt, expires_at, orphan_sha256, message, shards, prev_hash, hash) SELECT _rid, seq, id, task_id, timestamp, actor, kind, state_after, lease_id, generation, worker, worker_kind, step, hold_kind, not_before, attempt, expires_at, orphan_sha256, message, shards, prev_hash, hash FROM queue_entries_v1save ORDER BY _rid')
        write('CREATE TABLE leases_v1save AS SELECT rowid AS _rid, * FROM leases ORDER BY rowid')
        write('DROP TABLE leases')
        for sql in ddl:
            if sql.startswith('CREATE TABLE leases ('):
                write(sql)
        write('INSERT INTO leases (rowid, task_id, lease_id, generation, step, worker, worker_kind, claimed_at, expires_at, renewals) SELECT _rid, task_id, lease_id, generation, step, worker, worker_kind, claimed_at, expires_at, renewals FROM leases_v1save ORDER BY _rid')
        for sql in ddl:
            if (sql.startswith(('CREATE TRIGGER ', 'CREATE INDEX '))
                    and (' ON queue_entries ' in sql or ' ON leases ' in sql)):
                write(sql)
        write('DROP TABLE queue_entries_v1save')
        write('DROP TABLE leases_v1save')
        write('DELETE FROM sqlite_sequence')
        for row in sequences:
            write('INSERT INTO sqlite_sequence (rowid, name, seq) VALUES (?, ?, ?)', row)
        _checks(conn, before)
        write('PRAGMA user_version = 2')
        conn.execute('COMMIT')
        committed = True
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
            try:
                if foreign_keys:
                    conn.execute('PRAGMA foreign_keys = ON')
                else:
                    conn.execute('PRAGMA foreign_keys = OFF')
            except BaseException:
                if committed:
                    raise MigrationCommitted(MESSAGES['committed']) from None
                raise
