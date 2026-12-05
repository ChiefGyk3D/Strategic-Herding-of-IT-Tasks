"""Populated v1 database produced from the current store's real write paths."""

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import _bootstrap  # noqa: F401
from v1_schema import V1_DDL

from shit import audit_export, records, store
from shit.errors import ShitError

TABLES = ('meta', 'tasks', 'task_history', 'events', 'records', 'queue_entries', 'leases', 'edges', 'apply_slots')
BASE = datetime(2026, 1, 1, tzinfo=UTC)


def _stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')


def _present(lease):
    return {key: lease[key] for key in ('task_id', 'lease_id', 'generation')}


def _populate(conn):
    clock = 0

    def tick(seconds=1):
        nonlocal clock
        clock += seconds
        return _stamp(clock)

    def task(name):
        now = tick()
        row = {'schema': 'task', 'schema_version': 1, 'id': name, 'title': 'Title', 'summary': 'Summary',
               'state': 'open', 'owner': 'human', 'created_at': now, 'updated_at': now, 'history': []}
        data = records.dump_task(row)
        store.create_task(conn, row, 'human', hashlib.sha256(data).hexdigest(), len(data))
        store.queue_enqueue(conn, name, 'human', tick())

    def claim(name):
        return store.queue_claim(conn, {'task_id': name, 'step': 'draft', 'worker': 'worker',
                                        'worker_kind': 'ai'}, tick())

    for name in ('release', 'submit', 'fail', 'hold', 'expire', 'live-one', 'live-two'):
        task(name)
    expired = claim('expire')
    store.queue_maintain(conn, tick(4000))
    released = claim('release')
    store.queue_release(conn, _present(released), tick())
    live1 = claim('release')  # second generation
    store.queue_renew(conn, _present(live1), tick())
    store.queue_renew(conn, _present(live1), tick())
    submitted = claim('submit')
    store.queue_start(conn, _present(submitted), tick())
    store.queue_submit(conn, _present(submitted), tick())
    failed = claim('fail')
    store.queue_fail(conn, _present(failed), tick())
    held = claim('hold')
    store.queue_hold(conn, _present(held), 'owner', 'Waiting', 'Decision', tick())
    live2 = claim('live-one')
    live3 = claim('live-two')
    return [live1['lease_id'], live2['lease_id'], live3['lease_id']], [
        released['lease_id'], submitted['lease_id'], failed['lease_id'], expired['lease_id'], held['lease_id']]


def _rows(conn, table, columns):
    return conn.execute('SELECT ' + ', '.join(columns) + ' FROM ' + table + ' ORDER BY ' + ', '.join(columns)).fetchall()


def _convert(source, path):
    """Rebuild with frozen tables, copy rows and sequences, then install frozen triggers."""
    dest = sqlite3.connect(path, isolation_level=None)
    try:
        dest.execute('PRAGMA journal_mode = WAL')
        dest.execute('PRAGMA synchronous = FULL')
        dest.execute('PRAGMA trusted_schema = OFF')
        dest.execute('PRAGMA recursive_triggers = ON')
        for sql in V1_DDL:
            if not sql.startswith('CREATE TRIGGER'):
                dest.execute(sql)
        assert store.fingerprint(dest) != store.PINNED_FINGERPRINT_V1  # triggers installed after copying
        summaries = {}
        for table in TABLES:
            columns = [row[1] for row in dest.execute('PRAGMA table_info(' + table + ')')]
            sql = dest.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()[0]
            if 'WITHOUT ROWID' not in sql and not any(row[1] in ('seq', 'id') and row[2] == 'INTEGER'
                                                        and row[5] for row in dest.execute('PRAGMA table_info(' + table + ')')):
                columns.insert(0, 'rowid')
            rows = _rows(source, table, columns)
            dest.executemany('INSERT INTO ' + table + ' (' + ', '.join(columns) + ') VALUES ('
                             + ', '.join('?' for _ in columns) + ')', rows)
            assert _rows(dest, table, columns) == rows
            summaries[table] = {'count': len(rows), 'sha256': hashlib.sha256(
                json.dumps(rows, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()}
        dest.execute('DELETE FROM sqlite_sequence')
        sequences = source.execute('SELECT name, seq FROM sqlite_sequence ORDER BY name').fetchall()
        dest.executemany('INSERT INTO sqlite_sequence(name, seq) VALUES (?, ?)', sequences)
        assert dest.execute('SELECT name, seq FROM sqlite_sequence ORDER BY name').fetchall() == sequences
        for sql in V1_DDL:
            if sql.startswith('CREATE TRIGGER'):
                dest.execute(sql)
        assert store.fingerprint(dest) == store.PINNED_FINGERPRINT_V1
        assert store.audit_chains(dest) == store.audit_chains(source)
        return summaries
    finally:
        dest.close()


def build_v1_store(path):
    path = Path(path)
    if path.exists():
        raise FileExistsError(path)
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        source = sqlite3.connect(Path(folder) / 'source.db', isolation_level=None)
        try:
            source.execute('PRAGMA foreign_keys = ON')
            source.execute('PRAGMA trusted_schema = OFF')
            source.execute('PRAGMA recursive_triggers = ON')
            source.execute('PRAGMA journal_mode = WAL')
            source.execute('PRAGMA synchronous = FULL')
            for sql in store.schema_statements():
                source.execute(sql)
            live, ended = _populate(source)
            assert source.execute('SELECT count(*) FROM queue_entries WHERE provider IS NOT NULL').fetchone()[0] == 0
            assert source.execute('SELECT count(*) FROM leases WHERE provider IS NOT NULL').fetchone()[0] == 0
            summary = _convert(source, path)
        finally:
            source.close()
    os.chmod(path, 0o600)
    return {'tables': summary, 'live_leases': live, 'ended_leases': ended}


def verify_v1_fixture(path):
    try:
        with contextlib.closing(sqlite3.connect(f'file:{Path(path).resolve()}?mode=ro', uri=True)) as conn:
            if (store.fingerprint(conn) != store.PINNED_FINGERPRINT_V1
                    or conn.execute('PRAGMA application_id').fetchone()[0] != store.APPLICATION_ID
                    or conn.execute('PRAGMA user_version').fetchone()[0] != 1):
                return False
            chains = store.audit_chains(conn)
            audit_export.verify_bytes(audit_export.render(chains))
            return not store.verify(conn, deep=True) and not store.verify_tasks(conn)
    except (sqlite3.Error, ShitError, ValueError):
        return False
