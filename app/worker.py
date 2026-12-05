import asyncio
import json
import logging
import time

import httpx

from . import db
from .config import S
from .parser import iter_configs, label
from .checker import check

log = logging.getLogger('xray-pool')
state = {
    'running': False, 'started': None, 'last_cycle': None,
    'last_refresh': None, 'current': None, 'error': None,
}
lock = asyncio.Lock()
scan_requested = False
scan_turn = 0
source_offset = 0


async def _fetch_limited(client, url):
    """Fetch one subscription without buffering an unbounded response."""
    chunks = []
    size = 0
    async with client.stream(
        "GET", url, headers={"User-Agent": "Xray-Pool/1.1"}
    ) as response:
        response.raise_for_status()
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > S.max_source_bytes:
                raise ValueError(f"Source exceeds MAX_SOURCE_BYTES ({S.max_source_bytes})")
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


async def refresh():
    global source_offset
    trim_node_pool()
    with db.conn() as conn:
        db.prune_cooldowns(conn, time.time())

    sources = db.rows(
        "SELECT * FROM sources WHERE enabled=1 "
        "ORDER BY COALESCE(last_fetch,0), id LIMIT ?",
        (S.max_sources,),
    )
    if sources:
        sources.sort(key=lambda source: source["id"])
        offset = source_offset % len(sources)
        sources = sources[offset:] + sources[:offset]
        source_offset = offset + 1
    timeout = httpx.Timeout(S.source_timeout, connect=min(5, S.source_timeout))
    limits = httpx.Limits(max_connections=1, max_keepalive_connections=1)

    # One client and one source at a time: bounded sockets and no fetch fan-out.
    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=True, trust_env=False, limits=limits
    ) as client:
        for src in sources:
            try:
                body = await asyncio.wait_for(_fetch_limited(client, src["url"]), timeout=S.source_timeout)
                now = time.time()

                with db.conn() as conn:
                    current = conn.execute(
                        "SELECT next_offset FROM sources WHERE id=? AND url=? AND enabled=1",
                        (src["id"], src["url"]),
                    ).fetchone()
                    if not current:
                        continue
                    node_count = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
                    added = 0
                    next_offset = current['next_offset']
                    for offset, fingerprint, uri in iter_configs(body, next_offset):
                        old = conn.execute(
                            "SELECT id,source_ids FROM nodes WHERE fp=?",
                            (fingerprint,),
                        ).fetchone()

                        if old:
                            ids = db.source_ids(old["source_ids"])
                            if src["id"] in ids:
                                continue
                            ids.add(src["id"])
                            conn.execute(
                                "UPDATE nodes SET source_ids=?,updated=? WHERE id=?",
                                (json.dumps(sorted(ids)), now, old["id"]),
                            )
                        elif node_count < S.max_nodes and added < S.max_nodes_per_source:
                            cooling = conn.execute(
                                "SELECT 1 FROM node_cooldowns WHERE fp=? AND retry_at>?",
                                (fingerprint, now),
                            ).fetchone()
                            if cooling:
                                continue
                            conn.execute(
                                """INSERT INTO nodes
                                   (fp,uri,protocol,label,source_ids,state,created,updated)
                                   VALUES(?,?,?,?,?,'pending',?,?)""",
                                (
                                    fingerprint, uri, uri.split("://", 1)[0].lower(),
                                    label(uri), json.dumps([src["id"]]), now, now,
                                ),
                            )
                            conn.execute("DELETE FROM node_cooldowns WHERE fp=?", (fingerprint,))
                            added += 1
                            node_count += 1
                            next_offset = offset

                    conn.execute(
                        "UPDATE sources SET last_fetch=?,last_error=NULL,next_offset=? WHERE id=?",
                        (now, next_offset, src["id"]),
                    )

            except Exception as exc:
                error = str(exc) or type(exc).__name__
                with db.conn() as conn:
                    conn.execute(
                        "UPDATE sources SET last_fetch=?,last_error=? WHERE id=? AND url=?",
                        (time.time(), error[:400], src["id"], src["url"]),
                    )
                log.warning("source %s: %s", src["id"], error)

    state["last_refresh"] = time.time()


def trim_node_pool():
    """Trim databases from older versions, preserving online/recent nodes first."""
    with db.conn() as conn:
        count = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        excess = count - S.max_nodes
        if excess > 0:
            conn.execute(
                """DELETE FROM nodes WHERE id IN (
                       SELECT id FROM nodes
                       ORDER BY
                           CASE WHEN enabled=0 THEN 0
                                WHEN state='offline' THEN 1
                                WHEN state='pending' THEN 2 ELSE 3 END,
                           COALESCE(checked,0) ASC,
                           COALESCE(created,0) ASC,
                           id ASC
                       LIMIT ?
                   )""",
                (excess,),
            )


def _speed_due(node, now):
    if not S.speed_enabled or node['state'] != 'online':
        return False
    created = node.get('created') or now
    if now - created < S.speed_initial_delay:
        return False
    checked = node.get('speed_checked')
    return checked is None or now - checked >= S.speed_refresh


async def scan_cycle(force=False):
    global scan_turn
    if lock.locked():
        return

    async with lock:
        now = time.time()
        # Refresh healthy nodes before they age out, with a slot for new nodes every fourth turn.
        due_before = now - min(S.recheck, S.subscription_max_age * 0.75)
        sql = """SELECT * FROM nodes WHERE enabled=1 AND (
                     state='pending' OR
                     (state='offline' AND checked <= ?) OR
                     (state='online' AND COALESCE(success,checked,0) <= ?)"""
        params = [now - S.failure_retry, due_before]
        if S.speed_enabled:
            sql += """ OR (state='online' AND created <= ? AND
                           (speed_checked IS NULL OR speed_checked <= ?))"""
            params.extend((now - S.speed_initial_delay, now - S.speed_refresh))
        sql += """) ORDER BY CASE WHEN state='pending' AND ? THEN 0 WHEN state='offline' THEN 1
                                   WHEN state='online' THEN 2 ELSE 3 END,
                              COALESCE(checked,created,0), id LIMIT ?"""
        prefer_new = scan_turn == 3
        nodes = db.rows(sql, (*params, prefer_new, S.batch_size))
        if not nodes and force:
            nodes = db.rows(
                """SELECT * FROM nodes WHERE enabled=1 AND state='online'
                   ORDER BY COALESCE(checked,0), id LIMIT ?""",
                (S.batch_size,),
            )
        if nodes:
            scan_turn = (scan_turn + 1) % 4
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
                    if result['state'] == 'offline' and node['state'] != 'online':
                        deleted = conn.execute(
                            "DELETE FROM nodes WHERE id=? AND fp=?",
                            (node['id'], node['fp']),
                        )
                        if deleted.rowcount:
                            db.quarantine(conn, node['fp'], checked_at + S.failure_cooldown)
                            db.prune_cooldowns(conn, checked_at)
                        return
                    conn.execute(
                        """UPDATE nodes SET
                            state=?, latency=?,
                            speed=COALESCE(?,speed),
                            ip=COALESCE(?,ip), country=COALESCE(?,country),
                            cc=COALESCE(?,cc), checked=?,
                            speed_checked=CASE WHEN ?=1 THEN ? ELSE speed_checked END,
                            success=CASE WHEN ?='online' THEN ? ELSE success END,
                            error=?, checks=checks+1, updated=?
                            WHERE id=? AND fp=?""",
                        (
                            result['state'], result['latency'], result['speed'],
                            result['ip'], result['country'], result['cc'], checked_at,
                            1 if result.get('speed_tested') else 0, checked_at,
                            result['state'], checked_at, result['error'], checked_at,
                            node['id'], node['fp'],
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
    global scan_requested
    state['running'] = True
    state['started'] = time.time()
    last_refresh = 0
    try:
        while True:
            try:
                if time.time() - last_refresh >= S.refresh:
                    await refresh()
                    last_refresh = time.time()
                force = scan_requested
                scan_requested = False
                await scan_cycle(force=force)
                await asyncio.sleep(S.pause)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                state['error'] = str(exc)[:400]
                log.exception('worker error')
                await asyncio.sleep(5)
    finally:
        state['running'] = False
