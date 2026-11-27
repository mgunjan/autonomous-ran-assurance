"""Durable operation identity and uncertainty; no transport or authorization authority.

This trusted-host SQLite journal is deliberately separate from the current lab
workflow until an authenticated owning-controller protocol is available.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Iterator

from agent.lifecycle import (
    STATES,
    LifecycleError,
    canonical,
    digest,
    identifier,
    require,
    validate_receipt,
    validate_request,
)

APPLICATION_ID = 0x54414F50
DB_VERSION = 1
TERMINAL = frozenset({'applied', 'refused'})


class OperationJournal:
    """Transactional records, single dispatch claim and monotonic receipt intake.

    The parent directory must already exist and be private to the caller.
    Creation is exclusive; normal opening must never invent an empty history.
    """

    def __init__(self, path: str | Path, *, create: bool = False):
        self.path = Path(path).absolute()
        require(not self.path.is_symlink(), 'journal_symlink')
        if create:
            try:
                descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError as error:
                raise LifecycleError('journal_exists') from error
            os.close(descriptor)
            self._initialize()
        else:
            require(self.path.is_file(), 'journal_missing')
        with closing(self._connect()) as connection:
            try:
                result = connection.execute('PRAGMA quick_check').fetchall()
                require([tuple(row) for row in result] == [('ok',)], 'journal_integrity_failed')
            except sqlite3.DatabaseError as error:
                raise LifecycleError('journal_unreadable') from error

    def _connect(self, *, check: bool = True) -> sqlite3.Connection:
        # mode=rw is essential: after accidental deletion, never create history.
        require(self.path.is_file() and not self.path.is_symlink(), 'journal_missing')
        connection = None
        try:
            connection = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True,
                                         timeout=10, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute('PRAGMA foreign_keys=ON')
            connection.execute('PRAGMA synchronous=FULL')
            require(connection.execute('PRAGMA synchronous').fetchone()[0] == 2, 'journal_durability_unavailable')
            if check:
                require(connection.execute('PRAGMA application_id').fetchone()[0] == APPLICATION_ID
                        and connection.execute('PRAGMA user_version').fetchone()[0] == DB_VERSION,
                        'journal_schema_mismatch')
                require(connection.execute('PRAGMA journal_mode').fetchone()[0].lower() == 'wal',
                        'journal_durability_unavailable')
            return connection
        except (sqlite3.DatabaseError, LifecycleError) as error:
            if connection is not None:
                connection.close()
            if isinstance(error, LifecycleError):
                raise
            raise LifecycleError('journal_unreadable') from error

    def _initialize(self) -> None:
        with closing(self._connect(check=False)) as connection:
            require(connection.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() == 'wal',
                    'journal_durability_unavailable')
            # No executescript: its implicit commit would break this transaction.
            connection.execute('BEGIN IMMEDIATE')
            try:
                connection.execute('''CREATE TABLE operations (
                    operation_id TEXT PRIMARY KEY, request_json TEXT NOT NULL,
                    request_sha256 TEXT NOT NULL, state TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK(revision >= 0))''')
                connection.execute('''CREATE TABLE events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id TEXT NOT NULL REFERENCES operations(operation_id),
                    revision INTEGER NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL,
                    payload_json TEXT NOT NULL, recorded_wall_ns INTEGER NOT NULL,
                    UNIQUE(operation_id, revision))''')
                connection.execute('''CREATE TABLE receipts (
                    operation_id TEXT NOT NULL REFERENCES operations(operation_id),
                    receipt_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
                    outcome TEXT NOT NULL, effect_id TEXT, resource_version TEXT,
                    PRIMARY KEY(operation_id, receipt_id))''')
                connection.execute('''CREATE TABLE receipt_variants (
                    operation_id TEXT NOT NULL REFERENCES operations(operation_id),
                    receipt_sha256 TEXT NOT NULL, receipt_json TEXT NOT NULL,
                    PRIMARY KEY(operation_id, receipt_sha256))''')
                connection.execute(f'PRAGMA application_id={APPLICATION_ID}')
                connection.execute(f'PRAGMA user_version={DB_VERSION}')
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        # Persist the newly created directory entry under the declared local-FS assumption.
        descriptor = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(self._connect()) as connection:
            connection.execute('BEGIN IMMEDIATE')
            try:
                yield connection
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    @staticmethod
    def _row(connection: sqlite3.Connection, operation_id: str) -> sqlite3.Row:
        identifier(operation_id)
        row = connection.execute('SELECT * FROM operations WHERE operation_id=?', (operation_id,)).fetchone()
        require(row is not None, 'operation_missing')
        return row

    @staticmethod
    def _snapshot(connection: sqlite3.Connection, row: sqlite3.Row) -> dict:
        request = validate_request(json.loads(row['request_json']))
        require(request['operation_id'] == row['operation_id'] and digest(request) == row['request_sha256'],
                'journal_request_corrupt')
        require(row['state'] in STATES, 'journal_state_corrupt')
        last = connection.execute('SELECT revision,state FROM events WHERE operation_id=? '
                                  'ORDER BY revision DESC LIMIT 1', (row['operation_id'],)).fetchone()
        require(last is not None and last['revision'] == row['revision'] and last['state'] == row['state'],
                'journal_event_mismatch')
        return {'request': request, 'request_sha256': row['request_sha256'],
                'state': row['state'], 'revision': row['revision']}

    @staticmethod
    def _append(connection: sqlite3.Connection, row: sqlite3.Row, state: str, kind: str, payload: dict) -> None:
        require(state in STATES, 'invalid_state')
        revision = row['revision'] + 1
        updated = connection.execute('UPDATE operations SET state=?,revision=? WHERE operation_id=? AND revision=?',
                                     (state, revision, row['operation_id'], row['revision']))
        require(updated.rowcount == 1, 'journal_concurrent_change')
        connection.execute('INSERT INTO events(operation_id,revision,kind,state,payload_json,recorded_wall_ns) '
                           'VALUES(?,?,?,?,?,?)', (row['operation_id'], revision, kind, state,
                                                canonical(payload), time.time_ns()))

    def register(self, request: dict) -> dict:
        request = validate_request(request)
        body = canonical(request)
        with self._transaction() as connection:
            row = connection.execute('SELECT * FROM operations WHERE operation_id=?',
                                     (request['operation_id'],)).fetchone()
            if row is not None:
                require(row['request_json'] == body, 'operation_identity_conflict')
                return self._snapshot(connection, row)
            request_digest = digest(request)
            connection.execute('INSERT INTO operations VALUES(?,?,?,?,?)',
                               (request['operation_id'], body, request_digest, 'recorded', 0))
            connection.execute('INSERT INTO events(operation_id,revision,kind,state,payload_json,recorded_wall_ns) '
                               'VALUES(?,?,?,?,?,?)', (request['operation_id'], 0, 'request_recorded', 'recorded',
                                                    canonical({'request_sha256': request_digest}), time.time_ns()))
            return self._snapshot(connection, self._row(connection, request['operation_id']))

    def get(self, operation_id: str) -> dict:
        # A read transaction keeps the operation row and its last event coherent.
        with closing(self._connect()) as connection:
            connection.execute('BEGIN')
            return self._snapshot(connection, self._row(connection, operation_id))

    def begin_dispatch(self, operation_id: str) -> dict:
        """Commit intent before any transport call. This does NOT authorize a write."""
        with self._transaction() as connection:
            row = self._row(connection, operation_id)
            self._snapshot(connection, row)
            require(row['state'] == 'recorded', 'dispatch_already_claimed')
            self._append(connection, row, 'dispatch_pending', 'dispatch_claimed', {})
            return self._snapshot(connection, self._row(connection, operation_id))

    def record_unknown(self, operation_id: str, reason: str) -> dict:
        identifier(reason)
        with self._transaction() as connection:
            row = self._row(connection, operation_id)
            self._snapshot(connection, row)
            require(row['state'] in ('dispatch_pending', 'outcome_unknown'), 'unknown_transition_forbidden')
            self._append(connection, row, 'outcome_unknown', 'transport_unknown', {'reason': reason})
            return self._snapshot(connection, self._row(connection, operation_id))

    def record_receipt(self, operation_id: str, receipt: dict, *, source: str = 'reconcile') -> dict:
        """Record externally authenticated context; binding is not authentication.

        Conflicting receipts are committed as evidence before raising. The first
        receipt remains intact and the operation becomes blocked in receipt_conflict.
        """
        require(source in ('dispatch', 'reconcile'), 'invalid_receipt_source')
        conflict = False
        with self._transaction() as connection:
            row = self._row(connection, operation_id)
            before = self._snapshot(connection, row)
            require(row['state'] != 'recorded', 'receipt_before_dispatch')
            receipt = validate_receipt(receipt, before['request'])
            body = canonical(receipt)
            receipt_digest = digest(receipt)
            retained = connection.execute('SELECT receipt_json FROM receipt_variants '
                                          'WHERE operation_id=? AND receipt_sha256=?',
                                          (operation_id, receipt_digest)).fetchone()
            if retained is not None:
                require(retained['receipt_json'] == body, 'receipt_digest_collision')
                return before
            previous = connection.execute('SELECT receipt_json FROM receipts WHERE operation_id=? AND receipt_id=?',
                                          (operation_id, receipt['receipt_id'])).fetchone()
            connection.execute('INSERT INTO receipt_variants VALUES(?,?,?)',
                               (operation_id, receipt_digest, body))
            if previous is not None:
                conflict = True
            else:
                if receipt['outcome'] in TERMINAL:
                    terminals = connection.execute("SELECT outcome,effect_id,resource_version FROM receipts "
                                                   "WHERE operation_id=? AND outcome IN ('applied','refused')",
                                                   (operation_id,)).fetchall()
                    expected = (receipt['outcome'], receipt['effect_id'], receipt['resource_version'])
                    conflict = any(tuple(old) != expected for old in terminals)
                connection.execute('INSERT INTO receipts VALUES(?,?,?,?,?,?)',
                                   (operation_id, receipt['receipt_id'], body, receipt['outcome'],
                                    receipt['effect_id'], receipt['resource_version']))
            conflict = conflict or row['state'] == 'receipt_conflict'
            if conflict:
                state = 'receipt_conflict'
            elif row['state'] in TERMINAL:
                state = row['state']
            elif receipt['outcome'] in TERMINAL:
                state = receipt['outcome']
            else:
                state = 'outcome_unknown'
            self._append(connection, row, state, 'receipt_conflict' if conflict else 'receipt_recorded',
                         {'source': source, 'receipt': receipt})
            result = self._snapshot(connection, self._row(connection, operation_id))
        if conflict:
            raise LifecycleError('receipt_conflict')
        return result

    def pending(self, *, limit: int = 100, after_id: str = '') -> list[dict]:
        require(type(limit) is int and 1 <= limit <= 1000, 'invalid_page_limit')
        require(isinstance(after_id, str), 'invalid_page_cursor')
        if after_id:
            identifier(after_id)
        with closing(self._connect()) as connection:
            connection.execute('BEGIN')
            rows = connection.execute("SELECT * FROM operations WHERE state IN "
                                      "('dispatch_pending','outcome_unknown','receipt_conflict') "
                                      "AND operation_id>? ORDER BY operation_id LIMIT ?", (after_id, limit)).fetchall()
            return [self._snapshot(connection, row) for row in rows]

    def events(self, operation_id: str) -> list[dict]:
        with closing(self._connect()) as connection:
            connection.execute('BEGIN')
            self._snapshot(connection, self._row(connection, operation_id))
            return [{'revision': row['revision'], 'kind': row['kind'], 'state': row['state'],
                     'payload': json.loads(row['payload_json']), 'recorded_wall_ns': row['recorded_wall_ns']}
                    for row in connection.execute('SELECT * FROM events WHERE operation_id=? ORDER BY revision',
                                                  (operation_id,))]
