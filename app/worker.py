import asyncio
import json
import logging
import time

import httpx

from . import db
from .config import S
from .parser import parse, fp, label
from .checker import check

log = logging.getLogger('xray-pool')
state = {
    'running': False, 'started': None, 'last_cycle': None,
    'last_refresh': None, 'current': None, 'error': None,
}
lock = asyncio.Lock()


async def refresh():
    for src in db.rows('SELECT * FROM sources WHERE enabled=1'):
        try:
            async with httpx.AsyncClient(timeout=25, follow_redirects=True, trust_env=False) as client:
                response = await client.get(src['url'], headers={'User-Agent': 'Xray-Pool/1.0'})
                response.raise_for_status()
            now = time.time()
            for uri in parse(response.text):
                fingerprint = fp(uri)
                old = db.one('SELECT id,source_ids FROM nodes WHERE fp=?', (fingerprint,))
                ids = set(json.loads(old['source_ids'])) if old else set()
                ids.add(src['id'])
                with db.conn() as conn:
                    if old:
                        conn.execute(
                            'UPDATE nodes SET source_ids=?,updated=? WHERE id=?',
                            (json.dumps(sorted(ids)), now, old['id']),
                        )
                    else:
                        conn.execute(
                            "INSERT OR IGNORE INTO nodes(fp,uri,protocol,label,source_ids,state,created,updated) "
                            "VALUES(?,?,?,?,?,'pending',?,?)",
                            (fingerprint, uri, uri.split('://')[0], label(uri),
                             json.dumps([src['id']]), now, now),
                        )
            with db.conn() as conn:
                conn.execute(
                    'UPDATE sources SET last_fetch=?,last_error=NULL WHERE id=?',
                    (now, src['id']),
                )
        except Exception as exc:
            with db.conn() as conn:
                conn.execute(
                    'UPDATE sources SET last_fetch=?,last_error=? WHERE id=?',
                    (time.time(), str(exc)[:400], src['id']),
                )
            log.warning('source %s: %s', src['id'], exc)
    state['last_refresh'] = time.time()


def _speed_due(node, now):
    if not S.speed_enabled or node['state'] != 'online':
        return False
    created = node.get('created') or now
    if now - created < S.speed_initial_delay:
        return False
    checked = node.get('speed_checked')
    return checked is None or now - checked >= S.speed_refresh


async def scan_cycle(force=False):
    if lock.locked():
        return

    async with lock:
        now = time.time()
        due_before = now - S.recheck
        speed_initial_before = now - S.speed_initial_delay
        speed_before = now - S.speed_refresh

        if force:
            sql = 'SELECT * FROM nodes WHERE enabled=1 ORDER BY COALESCE(checked,0),id LIMIT ?'
            params = (S.batch_size,)
        elif S.speed_enabled:
            sql = """SELECT * FROM nodes
                WHERE enabled=1 AND (
                    checked IS NULL OR checked <= ? OR
                    (state='online' AND (
                        (speed_checked IS NULL AND created <= ?) OR
                        (speed_checked IS NOT NULL AND speed_checked <= ?)
                    ))
                )
                ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END,
                         COALESCE(checked,0), id
                LIMIT ?"""
            params = (due_before, speed_initial_before, speed_before, S.batch_size)
        else:
            sql = """SELECT * FROM nodes WHERE enabled=1 AND (checked IS NULL OR checked <= ?)
                ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END, COALESCE(checked,0), id
                LIMIT ?"""
            params = (due_before, S.batch_size)

        nodes = db.rows(sql, params)
        # Only one speed test is allowed per cycle, even if several nodes are overdue.
        speed_target = next((node['id'] for node in nodes if _speed_due(node, now)), None)

        async def do(node):
            async with semaphore:
                if S.between:
                    await asyncio.sleep(S.between)
                state['current'] = {'id': node['id'], 'label': node['label']}
                do_speed = node['id'] == speed_target
                result = await check(
                    node['uri'], known_ip=node.get('ip'),
                    known_country=node.get('country'), known_cc=node.get('cc'),
                    do_speed=do_speed,
                )
                checked_at = time.time()
                with db.conn() as conn:
                    conn.execute(
                        """UPDATE nodes SET
                            state=?, latency=?,
                            speed=COALESCE(?,speed),
                            ip=?, country=?, cc=?, checked=?,
                            speed_checked=CASE WHEN ?=1 THEN ? ELSE speed_checked END,
                            success=CASE WHEN ?='online' THEN ? ELSE success END,
                            error=?, checks=checks+1, updated=?
                            WHERE id=?""",
                        (
                            result['state'], result['latency'], result['speed'],
                            result['ip'], result['country'], result['cc'], checked_at,
                            1 if result.get('speed_tested') else 0, checked_at,
                            result['state'], checked_at, result['error'], checked_at, node['id'],
                        ),
                    )

        semaphore = asyncio.Semaphore(S.concurrency)
        try:
            # The query is deliberately limited; avoid creating thousands of pending tasks.
            await asyncio.gather(*(do(node) for node in nodes))
            state['last_cycle'] = time.time()
            state['error'] = None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            state['error'] = str(exc)[:400]
            log.exception('scan cycle failed')
        finally:
            state['current'] = None


async def loop():
    state['running'] = True
    state['started'] = time.time()
    last_refresh = 0
    try:
        while True:
            try:
                if time.time() - last_refresh >= S.refresh:
                    await refresh()
                    last_refresh = time.time()
                await scan_cycle()
                await asyncio.sleep(S.pause)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                state['error'] = str(exc)[:400]
                log.exception('worker error')
                await asyncio.sleep(5)
    finally:
        state['running'] = False
