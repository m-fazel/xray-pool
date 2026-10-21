import sqlite3
import threading
from contextlib import contextmanager
from .config import S

_lock = threading.RLock()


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
        ''')
        # Safe migration for an existing database created by the previous version.
        columns = {row['name'] for row in connection.execute('PRAGMA table_info(nodes)')}
        if 'speed_checked' not in columns:
            connection.execute('ALTER TABLE nodes ADD COLUMN speed_checked REAL')
        connection.execute('CREATE INDEX IF NOT EXISTS node_scan_due ON nodes(enabled,checked,speed_checked)')


def rows(sql, args=()):
    with conn() as connection:
        return [dict(row) for row in connection.execute(sql, args).fetchall()]


def one(sql, args=()):
    with conn() as connection:
        row = connection.execute(sql, args).fetchone()
        return dict(row) if row else None
