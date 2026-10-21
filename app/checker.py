import asyncio,json,socket,tempfile,time
from pathlib import Path
from urllib.parse import quote
import httpx
from .config import S
from .parser import outbound
def freeport():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
async def check(uri):
    port=freeport(); proc=None
    try:
        cfg={'log':{'loglevel':'error'},'inbounds':[{'tag':'inbound-0','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'udp':False}}],'outbounds':[outbound(uri),{'tag':'direct','protocol':'freedom'}],'routing':{'rules':[{'type':'field','inboundTag':['inbound-0'],'outboundTag':'proxy'}]}}
        with tempfile.TemporaryDirectory(prefix='xpool-') as td:
            path=Path(td)/'config.json'; path.write_text(json.dumps(cfg))
            proc=await asyncio.create_subprocess_exec(S.xray_bin,'run','-c',str(path),stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.PIPE)
            end=time.monotonic()+S.timeout
            while time.monotonic()<end:
                if proc.returncode is not None: raise RuntimeError('Xray exited: '+(await proc.stderr.read()).decode(errors='ignore')[-300:])
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.2): break
                except OSError: await asyncio.sleep(.1)
            else: raise TimeoutError('Xray startup timeout')
            async with httpx.AsyncClient(proxy=f'socks5://127.0.0.1:{port}',timeout=httpx.Timeout(S.timeout,connect=5),trust_env=False) as c:
                t=time.monotonic(); r=await c.get(S.ip_url); r.raise_for_status(); ip=r.text.strip()[:80]; latency=round((time.monotonic()-t)*1000,1)
                country=cc=''
                try:
                    g=(await c.get(S.geo_url.format(ip=quote(ip,safe='')))).json()
                    if g.get('status')=='success': country=g.get('country',''); cc=g.get('countryCode','')
                except Exception: pass
                speed=None
                try:
                    start=time.monotonic(); total=0
                    async with c.stream('GET',S.speed_url,timeout=httpx.Timeout(S.speed_seconds,connect=5)) as resp:
                        resp.raise_for_status()
                        async for chunk in resp.aiter_bytes():
                            total+=len(chunk)
                            if time.monotonic()-start>=S.speed_seconds: break
                    if total: speed=round(total*8/max(.1,time.monotonic()-start)/1e6,2)
                except Exception: pass
                return {'state':'online','latency':latency,'speed':speed,'ip':ip,'country':country,'cc':cc,'error':None}
    except Exception as e: return {'state':'offline','latency':None,'speed':None,'ip':None,'country':None,'cc':None,'error':str(e)[:400]}
    finally:
        if proc:
            proc.terminate()
            try: await asyncio.wait_for(proc.wait(),2)
            except Exception: proc.kill()
