import base64
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from app import checker, db, parser, web, worker
from app.config import S

TOKEN = 'local-test-token'
GOOD = 'vless://working@proxy.example:443?type=ws&path=%2Fconnect#good'
GOOD_ALIAS = 'vless://working@PROXY.EXAMPLE:443?path=/connect&type=ws&encryption=none#renamed'
BAD = 'trojan://bad@bad.example:443#bad'
NEW = 'socks5://new:pass@new.example:1080#new'


def b64(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')


def result(online):
    return {
        'state': 'online' if online else 'offline',
        'ip': '1.1.1.1' if online else None,
        'cc': 'DE' if online else None,
        'country': 'Germany' if online else None,
        'latency': 100 if online else None,
        'speed': None,
        'error': None if online else 'timed out',
    }


class FingerprintTests(unittest.TestCase):
    def test_equivalent_links(self):
        vmess = {'add': 'proxy.example', 'port': '443', 'id': 'working', 'ps': 'first'}
        vmess_alias = {'v': '2', 'ps': 'second', 'aid': '0', 'id': 'working',
                       'port': 443, 'add': 'PROXY.EXAMPLE', 'net': 'tcp'}
        ss_legacy = b64('aes-128-gcm:p%40ss@proxy.example:8388')
        ss_credentials = b64('aes-128-gcm:p%40ss')
        pairs = [
            (GOOD, GOOD_ALIAS),
            ('vless://working@proxy.example:443', 'vless://working@proxy.example:443?type=raw&headerType=none'),
            ('vmess://' + b64(json.dumps(vmess)), 'vmess://' + b64(json.dumps(vmess_alias))),
            ('ss://' + ss_legacy, f'ss://{ss_credentials}@proxy.example:8388/#alias'),
            ('ss://' + ss_legacy, 'ss://aes-128-gcm:p%2540ss@proxy.example:8388'),
            (NEW, 'socks://new:pass@NEW.EXAMPLE:1080#alias'),
        ]
        for original, alias in pairs:
            with self.subTest(scheme=original.split(':', 1)[0]):
                self.assertEqual(parser.fp(original), parser.fp(alias))
                self.assertEqual(parser.parse(b64(original + '\n' + alias)), [original])

    def test_distinct_connection_options_and_malformed_links(self):
        for other in (
            GOOD.replace('working', 'different'),
            GOOD.replace('443', '8443'),
            GOOD.replace('%2Fconnect', '%2Fother'),
            GOOD.replace('#good', '&alpn=h2#good'),
            GOOD.replace('#good', '&path=/other#good'),
        ):
            self.assertNotEqual(parser.fp(GOOD), parser.fp(other))
        tls = GOOD.replace('#good', '&security=tls&alpn=h2&fp=chrome#good')
        tls_settings = parser.outbound(tls)['streamSettings']['tlsSettings']
        self.assertEqual(tls_settings['alpn'], ['h2'])
        self.assertEqual(tls_settings['fingerprint'], 'chrome')
        self.assertNotEqual(parser.fp(tls), parser.fp(tls.replace('alpn=h2', 'alpn=http%2F1.1')))
        invalid = ['vmess://invalid', 'vless://proxy.example:443',
                   'trojan://test@proxy.example:invalid', 'ss://invalid',
                   'vmess://' + b64('{"add":"proxy.example","port":1e999,"id":"working"}')]
        self.assertEqual(parser.parse('\n'.join(invalid + [GOOD])), [GOOD])


class LifecycleTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.now = time.time()
        self.enterContext(patch.multiple(
            S, data_dir=Path(tmp), token=TOKEN, subscription_token=TOKEN,
            max_nodes=2, max_nodes_per_source=2, between=0, speed_enabled=False,
            subscription_max_age=86400, recheck=86400,
        ))
        for module in (db, web, worker):
            self.enterContext(patch.object(module, 'time', SimpleNamespace(time=lambda: self.now)))
        self.enterContext(patch.multiple(worker, scan_turn=0, source_offset=0))
        db.init()
        self.api = httpx.AsyncClient(transport=httpx.ASGITransport(app=web.app), base_url='http://test')
        self.addAsyncCleanup(self.api.aclose)

    async def feed(self, name='all'):
        response = await self.api.get(f'/sub/{name}', params={'token': TOKEN})
        self.assertEqual(response.status_code, 200)
        return parser.parse(base64.b64decode(response.text).decode())

    def sources(self, *urls):
        with db.conn() as conn:
            conn.executemany('INSERT INTO sources(url,added) VALUES(?,?)', [(url, self.now) for url in urls])

    async def test_refresh_check_remove_and_rediscover_at_capacity(self):
        source_a = 'https://a.example/sub'
        source_b = 'https://b.example/sub'
        self.sources(source_a, source_b)
        contents = {source_a: GOOD + '\n' + BAD, source_b: b64(GOOD_ALIAS + '\n' + BAD + '\n' + NEW)}

        async def fetch(client, url):
            return contents[url]

        with patch.object(worker, '_fetch_limited', side_effect=fetch):
            await worker.refresh()
            self.assertEqual(await self.feed(), [])
            good_row = db.one('SELECT * FROM nodes WHERE fp=?', (parser.fp(GOOD),))
            self.assertEqual(json.loads(good_row['source_ids']), [1, 2])
            with patch.object(worker, 'check', new=AsyncMock(side_effect=[result(True), result(False)])) as probe:
                await worker.scan_cycle()
                await worker.scan_cycle()
            self.assertEqual(probe.await_count, 2)
            self.assertEqual([parser.fp(uri) for uri in await self.feed('de')], [parser.fp(GOOD)])
            self.assertEqual(await self.feed('us'), [])
            self.assertIsNone(db.one('SELECT * FROM nodes WHERE fp=?', (parser.fp(BAD),)))

            contents[source_a] = BAD
            contents[source_b] = b64(BAD + '\n' + NEW)
            await worker.refresh()
            self.assertEqual(db.one('SELECT state FROM nodes WHERE fp=?', (parser.fp(NEW),))['state'], 'pending')
            self.assertEqual([parser.fp(uri) for uri in await self.feed()], [parser.fp(GOOD)])
            with patch.object(worker, 'check', return_value=result(True)):
                await worker.scan_cycle()
            self.assertEqual({parser.fp(uri) for uri in await self.feed()}, {parser.fp(GOOD), parser.fp(NEW)})

            response = await self.api.get('/api/status', headers={'X-Admin-Token': TOKEN})
            counts = response.json()
            self.assertEqual((counts['published'], counts['total'], counts['cooling_down']), (2, 2, 1))

            self.now += int(S.subscription_max_age * 0.75)
            with patch.object(worker, 'check', new=AsyncMock(return_value=result(False))) as probe:
                await worker.scan_cycle()
                self.assertEqual(probe.await_args.args[0], GOOD)
                self.assertNotIn(parser.fp(GOOD), {parser.fp(uri) for uri in await self.feed()})
                self.assertEqual(db.one('SELECT state FROM nodes WHERE fp=?', (parser.fp(GOOD),))['state'], 'offline')
                self.now += S.failure_retry
                await worker.scan_cycle()
            self.assertIsNone(db.one('SELECT * FROM nodes WHERE fp=?', (parser.fp(GOOD),)))

            self.now += S.failure_cooldown
            await worker.refresh()
            self.assertEqual(db.one('SELECT state FROM nodes WHERE fp=?', (parser.fp(BAD),))['state'], 'pending')
            with patch.object(worker, 'check', return_value=result(True)):
                await worker.scan_cycle()
                await worker.scan_cycle()
            self.assertEqual({parser.fp(uri) for uri in await self.feed()}, {parser.fp(BAD), parser.fp(NEW)})

    async def test_legacy_db_migrates_once_with_successful_duplicate_and_cooldown(self):
        legacy = [
            ('old-fp-a', GOOD, '[1]', 'online', 100, '1.1.1.1', self.now - 100),
            ('old-fp-b', GOOD_ALIAS, '[2]', 'offline', None, None, self.now - 1),
            ('old-fp-c', BAD, '[1]', 'offline', None, None, self.now - 1),
            ('old-fp-d', 'vmess://bad', '[2]', 'pending', None, None, None),
        ]
        with db.conn() as conn:
            conn.execute('PRAGMA user_version=0')
            conn.execute('DROP INDEX node_scan_due')
            conn.execute('ALTER TABLE nodes DROP COLUMN speed_checked')
            conn.execute('ALTER TABLE sources DROP COLUMN next_offset')
            conn.executemany(
                'INSERT INTO nodes(fp,uri,source_ids,state,latency,ip,checked) VALUES(?,?,?,?,?,?,?)', legacy,
            )
        db.init()
        db.init()
        nodes = db.rows('SELECT fp,state,source_ids,success FROM nodes')
        self.assertEqual(nodes, [{'fp': parser.fp(GOOD), 'state': 'online',
                                  'source_ids': '[1, 2]', 'success': self.now - 100}])
        self.assertEqual(db.one('SELECT fp FROM node_cooldowns')['fp'], parser.fp(BAD))
        self.assertEqual([parser.fp(uri) for uri in await self.feed()], [parser.fp(GOOD)])
        self.now += S.subscription_max_age
        self.assertEqual(await self.feed(), [])

    async def test_source_cursor_reaches_tail_after_first_candidate_fails(self):
        url = 'https://a.example/sub'
        self.sources(url)
        self.now -= S.failure_cooldown
        with patch.object(S, 'max_nodes_per_source', 1), patch.object(
            worker, '_fetch_limited', return_value=BAD + '\n' + NEW
        ):
            await worker.refresh()
            with patch.object(worker, 'check', return_value=result(False)):
                await worker.scan_cycle()
            self.now += S.failure_cooldown
            await worker.refresh()
        self.assertEqual(db.one('SELECT uri FROM nodes')['uri'], NEW)

    async def test_unavailable_local_probe_does_not_evict_a_healthy_node(self):
        url = 'https://a.example/sub'
        self.sources(url)
        with patch.object(worker, '_fetch_limited', return_value=GOOD):
            await worker.refresh()
        with patch.object(worker, 'check', return_value=result(True)):
            await worker.scan_cycle()
        with patch.object(worker, 'check', side_effect=checker.ProbeUnavailable('xray unavailable')):
            with self.assertLogs('xray-pool', level='ERROR'):
                await worker.scan_cycle(force=True)
        self.assertEqual(db.one('SELECT state,checks FROM nodes'), {'state': 'online', 'checks': 1})
        self.assertEqual([parser.fp(uri) for uri in await self.feed()], [parser.fp(GOOD)])


class ProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_exit_ip_response_must_be_a_public_ip(self):
        for body in ('<html>blocked</html>', '127.0.0.1', '1' * 81, '1.1.1.1\n'):
            transport = httpx.MockTransport(lambda request: httpx.Response(200, text=body))
            async with httpx.AsyncClient(transport=transport) as client:
                if body == '1.1.1.1\n':
                    self.assertEqual(await checker._probe_ip(client), '1.1.1.1')
                else:
                    with self.assertRaises(ValueError):
                        await checker._probe_ip(client)


if __name__ == '__main__':
    unittest.main()
