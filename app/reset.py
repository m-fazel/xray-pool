"""Back up and reset discovered nodes while the service is stopped."""

import argparse
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from pydantic import HttpUrl, ValidationError

from . import db
from .config import S


def reset_pool(backup, sources=()):
    database = S.data_dir / 'pool.sqlite3'
    if not database.is_file():
        raise FileNotFoundError(f'Pool database not found at {database}')
    with db.conn() as connection:
        registered = {row['url'] for row in connection.execute('SELECT url FROM sources')}
        new_sources = set(sources) - registered
        if new_sources and len(registered | new_sources) > S.max_sources:
            raise ValueError(f'Source limit reached (MAX_SOURCES={S.max_sources})')

        # Create an exclusive, private backup before changing live data.
        fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(backup)) as snapshot:
            connection.backup(snapshot)

        connection.execute('BEGIN IMMEDIATE')
        removed = connection.execute('DELETE FROM nodes').rowcount
        connection.execute('DELETE FROM node_cooldowns')
        connection.execute('UPDATE sources SET last_fetch=NULL, last_error=NULL, next_offset=0')
        connection.executemany(
            'INSERT INTO sources(url,added) VALUES(?,?)',
            [(url, time.time()) for url in sorted(new_sources)],
        )
    return removed, len(new_sources)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backup', required=True, type=Path, help='Path to a new SQLite backup file')
    parser.add_argument('--source', action='append', default=[], help='Also register this HTTP(S) subscription')
    args = parser.parse_args()
    try:
        sources = [str(HttpUrl(url)) for url in args.source]
    except ValidationError:
        parser.exit(1, 'Reset failed: each --source must be a valid HTTP(S) URL\n')
    try:
        removed, added = reset_pool(args.backup, sources)
    except (OSError, sqlite3.Error, ValueError) as exc:
        parser.exit(1, f'Reset failed: {exc}\n')
    print(f'Backed up SQLite to {args.backup}. Cleared {removed} nodes and added {added} sources.')


if __name__ == '__main__':
    main()
