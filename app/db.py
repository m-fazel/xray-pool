import sqlite3,threading
from contextlib import contextmanager
from .config import S
_lock=threading.RLock()
@contextmanager
def conn():
    with _lock:
        c=sqlite3.connect(S.data_dir/'pool.sqlite3',timeout=30); c.row_factory=sqlite3.Row
        c.execute('PRAGMA journal_mode=WAL')
        try:
            yield c; c.commit()
        finally: c.close()
def init():
    with conn() as c:
        c.executescript('CREATE TABLE IF NOT EXISTS sources(id INTEGER PRIMARY KEY,url TEXT UNIQUE NOT NULL,enabled INTEGER DEFAULT 1,last_fetch REAL,last_error TEXT,added REAL NOT NULL); CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY,fp TEXT UNIQUE NOT NULL,uri TEXT NOT NULL,protocol TEXT,label TEXT,source_ids TEXT DEFAULT \'[]\',enabled INTEGER DEFAULT 1,state TEXT DEFAULT \'pending\',latency REAL,speed REAL,ip TEXT,country TEXT,cc TEXT,checked REAL,success REAL,error TEXT,checks INTEGER DEFAULT 0,created REAL,updated REAL); CREATE INDEX IF NOT EXISTS node_scan ON nodes(state,checked);')
def rows(sql,args=()):
    with conn() as c: return [dict(r) for r in c.execute(sql,args).fetchall()]
def one(sql,args=()):
    with conn() as c:
        r=c.execute(sql,args).fetchone()
        return dict(r) if r else None
