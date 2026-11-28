import asyncio
import json
import socket
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

import httpx

from .config import S
from .parser import outbound


def freeport():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


async def check(uri, *, known_ip=None, known_country=None, known_cc=None, do_speed=False):
    """Run one bounded Xray probe. Speed and GeoIP requests are deliberately throttled."""
    port = freeport()
    proc = None
    temp_dir = None
    speed_tested = False

    try:
        cfg = {
            'log': {'loglevel': 'error'},
            'inbounds': [{
                'tag': 'inbound-0',
                'listen': '127.0.0.1',
                'port': port,
                'protocol': 'socks',
                'settings': {'udp': False},
            }],
            'outbounds': [outbound(uri), {'tag': 'direct', 'protocol': 'freedom'}],
            'routing': {'rules': [{
                'type': 'field',
                'inboundTag': ['inbound-0'],
                'outboundTag': 'proxy',
            }]},
        }

        # Keep the temporary configuration until the child process has exited.
        temp_dir = tempfile.TemporaryDirectory(prefix='xpool-')
        path = Path(temp_dir.name) / 'config.json'
        path.write_text(json.dumps(cfg), encoding='utf-8')
        proc = await asyncio.create_subprocess_exec(
            S.xray_bin, 'run', '-c', str(path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )

        end = time.monotonic() + S.timeout
        while time.monotonic() < end:
            if proc.returncode is not None:
                raise RuntimeError(f'Xray exited with code {proc.returncode}')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                    break
            except OSError:
                await asyncio.sleep(0.1)
        else:
            raise TimeoutError('Xray startup timeout')

        async with httpx.AsyncClient(
            proxy=f'socks5://127.0.0.1:{port}',
            timeout=httpx.Timeout(S.timeout, connect=min(5, S.timeout)),
            trust_env=False,
        ) as client:
            started = time.monotonic()
            response = await client.get(S.ip_url)
            response.raise_for_status()
            ip = response.text.strip()[:80]
            latency = round((time.monotonic() - started) * 1000, 1)

            country = known_country or ''
            cc = known_cc or ''
            # GeoIP is only useful when an exit IP is first seen or has changed.
            if ip and (ip != known_ip or not known_country or not known_cc):
                country = ''
                cc = ''
                try:
                    geo_response = await client.get(
                        S.geo_url.format(ip=quote(ip, safe='')),
                        timeout=httpx.Timeout(3.0, connect=2.0),
                    )
                    geo_response.raise_for_status()
                    geo = geo_response.json()
                    geo_ok = geo.get('success') is True or geo.get('status') == 'success'
                    if geo_ok:
                        country = geo.get('country', '') or ''
                        cc = geo.get('country_code') or geo.get('countryCode') or ''
                except Exception:
                    # GeoIP failure must not mark a working proxy as offline.
                    pass

            speed = None
            if do_speed and S.speed_enabled:
                try:
                    speed_tested = True
                    started = time.monotonic()
                    total = 0
                    timeout = httpx.Timeout(S.speed_seconds, connect=min(5, S.timeout))
                    async with client.stream('GET', S.speed_url, timeout=timeout) as response:
                        response.raise_for_status()
                        async for chunk in response.aiter_bytes():
                            remaining = S.speed_max_bytes - total
                            if remaining <= 0:
                                break
                            total += min(len(chunk), remaining)
                            elapsed = time.monotonic() - started
                            if total >= S.speed_max_bytes or elapsed >= S.speed_seconds:
                                break
                    elapsed = max(0.1, time.monotonic() - started)
                    if total:
                        speed = round(total * 8 / elapsed / 1e6, 2)
                except Exception:
                    # An unsuccessful speed test should not mark a working proxy as offline.
                    pass

            return {
                'state': 'online', 'latency': latency, 'speed': speed,
                'ip': ip, 'country': country, 'cc': cc, 'error': None,
                'speed_tested': speed_tested,
            }

    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return {
            'state': 'offline', 'latency': None, 'speed': None,
            'ip': None, 'country': None, 'cc': None,
            'error': str(exc)[:400], 'speed_tested': False,
        }
    finally:
        if proc is not None:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2)
                except asyncio.TimeoutError:
                    proc.kill()
                    try:
                        await proc.wait()
                    except Exception:
                        pass
            else:
                try:
                    await proc.wait()
                except Exception:
                    pass
        if temp_dir is not None:
            temp_dir.cleanup()
