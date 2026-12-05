import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from .config import S
from .parser import fp

_lock = threading.RLock()
PUBLISHABLE = "enabled=1 AND state='online' AND ip IS NOT NULL AND latency IS NOT NULL AND success >= ?"


@contextmanager
def conn():
    with _lock:
        connection = sqlite3.connect(S.data_dir / 'pool.sqlite3', timeout=30)
        connection.row_factory = sqlite3.Row
        # WAL is enabled once during init; don't renegotiate journal mode on every query.
        connection.execute('PRAGMA synchronous=NORMAL')
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()


def init():
    with conn() as connection:
        connection.execute('PRAGMA journal_mode=WAL')
        connection.executescript('''
            CREATE TABLE IF NOT EXISTS sources(
                id INTEGER PRIMARY KEY,
                url TEXT UNIQUE NOT NULL,
                enabled INTEGER DEFAULT 1,
                last_fetch REAL,
                last_error TEXT,
                next_offset INTEGER NOT NULL DEFAULT 0,
                added REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nodes(
                id INTEGER PRIMARY KEY,
                fp TEXT UNIQUE NOT NULL,
                uri TEXT NOT NULL,
                protocol TEXT,
                label TEXT,
                source_ids TEXT DEFAULT '[]',
                enabled INTEGER DEFAULT 1,
                state TEXT DEFAULT 'pending',
                latency REAL,
                speed REAL,
                ip TEXT,
                country TEXT,
                cc TEXT,
                checked REAL,
                speed_checked REAL,
                success REAL,
                error TEXT,
                checks INTEGER DEFAULT 0,
                created REAL,
                updated REAL
            );
            CREATE INDEX IF NOT EXISTS node_scan ON nodes(state,checked);
            CREATE TABLE IF NOT EXISTS node_cooldowns(
                fp TEXT PRIMARY KEY,
                retry_at REAL NOT NULL
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS node_cooldown_expiry ON node_cooldowns(retry_at);
        ''')
        connection.execute('BEGIN IMMEDIATE')
        # Safe migration for an existing database created by the previous version.
        columns = {row['name'] for row in connection.execute('PRAGMA table_info(nodes)')}
        if 'speed_checked' not in columns:
            connection.execute('ALTER TABLE nodes ADD COLUMN speed_checked REAL')
        columns = {row['name'] for row in connection.execute('PRAGMA table_info(sources)')}
        if 'next_offset' not in columns:
            connection.execute('ALTER TABLE sources ADD COLUMN next_offset INTEGER NOT NULL DEFAULT 0')
        connection.execute('CREATE INDEX IF NOT EXISTS node_scan_due ON nodes(enabled,checked,speed_checked)')
        if connection.execute('PRAGMA user_version').fetchone()[0] == 0:
            _migrate_fingerprints(connection, time.time())
            connection.execute('PRAGMA user_version=1')


def source_ids(value):
    try:
        ids = json.loads(value or '[]')
    except (TypeError, ValueError):
        return set()
    return {source_id for source_id in ids if type(source_id) is int} if isinstance(ids, list) else set()


def quarantine(connection, fingerprint, retry_at):
    connection.execute('INSERT OR REPLACE INTO node_cooldowns VALUES(?,?)', (fingerprint, retry_at))


def prune_cooldowns(connection, now):
    connection.execute('DELETE FROM node_cooldowns WHERE retry_at <= ?', (now,))
    connection.execute(
        '''DELETE FROM node_cooldowns WHERE fp IN (
               SELECT fp FROM node_cooldowns ORDER BY retry_at DESC, fp LIMIT -1 OFFSET ?
           )''',
        (S.max_nodes,),
    )


def _migrate_fingerprints(connection, now):
    # Merge the old aliases before moving existing failures out of the active pool.
    legacy = connection.execute(
        '''SELECT id,uri,source_ids FROM nodes
           ORDER BY enabled DESC,
                    CASE WHEN state='online' AND ip IS NOT NULL AND latency IS NOT NULL
                                   AND COALESCE(success,checked) >= ? THEN 0
                         WHEN checked IS NOT NULL THEN 1 ELSE 2 END,
                    checked DESC, id''',
        (now - S.subscription_max_age,),
    ).fetchall()
    for node in legacy:
        try:
            fingerprint = fp(node['uri'])
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            connection.execute('DELETE FROM nodes WHERE id=?', (node['id'],))
            continue
        retained = connection.execute('SELECT id,source_ids FROM nodes WHERE fp=?', (fingerprint,)).fetchone()
        if not retained:
            connection.execute('UPDATE nodes SET fp=? WHERE id=?', (fingerprint, node['id']))
            continue
        ids = source_ids(retained['source_ids']) | source_ids(node['source_ids'])
        connection.execute('UPDATE nodes SET source_ids=? WHERE id=?', (json.dumps(sorted(ids)), retained['id']))
        connection.execute('DELETE FROM nodes WHERE id=?', (node['id'],))

    connection.execute("UPDATE nodes SET success=checked WHERE state='online' AND success IS NULL")
    connection.execute(
        '''INSERT OR REPLACE INTO node_cooldowns
           SELECT fp,checked+? FROM nodes WHERE enabled=1 AND state='offline' AND checked > ?''',
        (S.failure_cooldown, now - S.failure_cooldown),
    )
    connection.execute("DELETE FROM nodes WHERE enabled=1 AND state='offline'")
    prune_cooldowns(connection, now)


def rows(sql, args=()):
    with conn() as connection:
        return [dict(row) for row in connection.execute(sql, args).fetchall()]


def one(sql, args=()):
    with conn() as connection:
        row = connection.execute(sql, args).fetchone()
        return dict(row) if row else None
