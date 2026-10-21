import asyncio,json,logging,time
import httpx
from . import db
from .config import S
from .parser import parse,fp,label
from .checker import check
log=logging.getLogger('xray-pool')
state={'running':False,'started':None,'last_cycle':None,'last_refresh':None,'current':None,'error':None}
lock=asyncio.Lock()
async def refresh():
    for src in db.rows('SELECT * FROM sources WHERE enabled=1'):
        try:
            async with httpx.AsyncClient(timeout=25,follow_redirects=True,trust_env=False) as client:
                r=await client.get(src['url'],headers={'User-Agent':'Xray-Pool/1.0'}); r.raise_for_status()
            now=time.time()
            for uri in parse(r.text):
                f=fp(uri); old=db.one('SELECT id,source_ids FROM nodes WHERE fp=?',(f,))
                ids=set(json.loads(old['source_ids'])) if old else set(); ids.add(src['id'])
                with db.conn() as c:
                    if old: c.execute('UPDATE nodes SET source_ids=?,updated=? WHERE id=?',(json.dumps(sorted(ids)),now,old['id']))
                    else: c.execute("INSERT OR IGNORE INTO nodes(fp,uri,protocol,label,source_ids,state,created,updated) VALUES(?,?,?,?,?,'pending',?,?)",(f,uri,uri.split('://')[0],label(uri),json.dumps([src['id']]),now,now))
            with db.conn() as c: c.execute('UPDATE sources SET last_fetch=?,last_error=NULL WHERE id=?',(now,src['id']))
        except Exception as e:
            with db.conn() as c: c.execute('UPDATE sources SET last_fetch=?,last_error=? WHERE id=?',(time.time(),str(e)[:400],src['id']))
            log.warning('source %s: %s',src['id'],e)
    state['last_refresh']=time.time()
async def scan_cycle():
    if lock.locked(): return
    async with lock:
        nodes=db.rows("SELECT * FROM nodes WHERE enabled=1 ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END,COALESCE(checked,0)")
        sem=asyncio.Semaphore(S.concurrency)
        async def do(n):
            async with sem:
                await asyncio.sleep(S.between)
                state['current']={'id':n['id'],'label':n['label']}; result=await check(n['uri']); now=time.time()
                with db.conn() as c:
                    c.execute("UPDATE nodes SET state=?,latency=?,speed=?,ip=?,country=?,cc=?,checked=?,success=CASE WHEN ?='online' THEN ? ELSE success END,error=?,checks=checks+1,updated=? WHERE id=?",(result['state'],result['latency'],result['speed'],result['ip'],result['country'],result['cc'],now,result['state'],now,result['error'],now,n['id']))
        await asyncio.gather(*(do(n) for n in nodes))
        state['last_cycle']=time.time(); state['current']=None
async def loop():
    state['running']=True; state['started']=time.time(); last=0
    while True:
        try:
            if time.time()-last>=S.refresh: await refresh(); last=time.time()
            await scan_cycle(); await asyncio.sleep(S.pause)
        except asyncio.CancelledError: raise
        except Exception as e: state['error']=str(e)[:400]; log.exception('worker error'); await asyncio.sleep(5)
