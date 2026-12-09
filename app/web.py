import asyncio,json,secrets,time,base64
from contextlib import asynccontextmanager
from urllib.parse import quote
from fastapi import FastAPI,HTTPException,Header
from fastapi.responses import HTMLResponse,JSONResponse,PlainTextResponse
from pydantic import BaseModel,HttpUrl
from . import db,worker
from .config import S
from .regions import REGIONS

COUNTRY_CODE = "UPPER(TRIM(cc))"
COUNTRY_BUCKET = f"CASE WHEN {COUNTRY_CODE} GLOB '[A-Z][A-Z]' AND {COUNTRY_CODE} NOT IN ('XX','ZZ') THEN {COUNTRY_CODE} END"
@asynccontextmanager
async def lifespan(app):
    db.init(); worker.trim_node_pool(); task=asyncio.create_task(worker.loop()); yield; task.cancel()
    try: await task
    except asyncio.CancelledError: pass
app=FastAPI(title='Xray Pool',lifespan=lifespan)
def auth(token):
    if not S.token or S.token == "change-me":
        raise HTTPException(503, "Set a secure ADMIN_TOKEN in .env")
    if not token or not secrets.compare_digest(token, S.token):
        raise HTTPException(401, "Invalid admin token")


def subscription_auth(token):
    if not S.subscription_token or S.subscription_token == "change-me":
        raise HTTPException(503, "Set a secure SUBSCRIPTION_TOKEN in .env")
    if not token or not secrets.compare_digest(token, S.subscription_token):
        raise HTTPException(401, "Invalid subscription token")
class Source(BaseModel): url:HttpUrl
@app.get('/healthz')
def health(): return {'ok':True}
@app.get('/api/status')
def status(x_admin_token: str|None=Header(default=None)):
    auth(x_admin_token)
    now = time.time()
    counts = db.one(f"""SELECT COUNT(*) total,
        COUNT(CASE WHEN state='online' THEN 1 END) online,
        COUNT(CASE WHEN state='offline' THEN 1 END) offline,
        COUNT(CASE WHEN state='pending' THEN 1 END) pending,
        MIN(COUNT(CASE WHEN {db.PUBLISHABLE} THEN 1 END), ?) published,
        (SELECT COUNT(*) FROM node_cooldowns WHERE retry_at > ?) cooling_down,
        (SELECT COUNT(*) FROM sources WHERE enabled=1) sources
        FROM nodes""", (now - S.subscription_max_age, S.subscription_max_nodes, now))
    return {'worker': worker.state, **counts}
@app.get('/api/nodes')
def nodes(x_admin_token: str|None=Header(default=None)):
    auth(x_admin_token)
    return db.rows("SELECT id,protocol,label,state,latency,speed,ip,country,cc,checked,error,checks FROM nodes ORDER BY CASE state WHEN 'online' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END,latency IS NULL,latency")
@app.get('/api/sources')
def sources(x_admin_token: str|None=Header(default=None)):
    auth(x_admin_token)
    return db.rows('SELECT id,url,enabled,last_fetch,last_error,added FROM sources ORDER BY id DESC')
@app.post('/api/sources')
def add_source(data:Source,x_admin_token:str|None=Header(default=None)):
    auth(x_admin_token)
    if db.one('SELECT COUNT(*) n FROM sources')['n'] >= S.max_sources:
        raise HTTPException(409, f'Source limit reached (MAX_SOURCES={S.max_sources})')
    try:
        with db.conn() as c: c.execute('INSERT INTO sources(url,added) VALUES(?,?)',(str(data.url),time.time()))
    except Exception: raise HTTPException(409,'Source already exists')
    return {'ok':True}
@app.delete('/api/sources/{sid}')
def delete_source(sid:int,x_admin_token:str|None=Header(default=None)):
    auth(x_admin_token)
    with db.conn() as c:
        c.execute('DELETE FROM sources WHERE id=?',(sid,))
        for n in c.execute('SELECT id,source_ids FROM nodes').fetchall():
            ids=db.source_ids(n['source_ids']); ids.discard(sid); c.execute('UPDATE nodes SET source_ids=? WHERE id=?',(json.dumps(sorted(ids)),n['id']))
    return {'ok':True}
@app.post('/api/scan')
async def scan(x_admin_token:str|None=Header(default=None)):
    auth(x_admin_token)
    worker.scan_requested = True
    return {'ok':True, 'queued':True}
def build_subscription(token: str|None, scope='all'):
    subscription_auth(token)
    cutoff = time.time() - S.subscription_max_age
    sql = f"SELECT id,uri,{COUNTRY_BUCKET} AS cc,ip,latency,speed FROM nodes WHERE {db.PUBLISHABLE}"
    params = [cutoff]
    if scope in REGIONS:
        codes = sorted(REGIONS[scope])
        sql += f" AND {COUNTRY_CODE} IN ({','.join('?' for _ in codes)})"
        params.extend(codes)
    elif scope != 'all':
        sql += f" AND {COUNTRY_CODE}=?"
        params.append(scope.upper())

    if scope == 'all' or scope in REGIONS:
        # Give each verified country a turn before taking more from the same one.
        sql = f"""SELECT * FROM (
                     SELECT * FROM ({sql})
                     ORDER BY cc IS NULL, ROW_NUMBER() OVER (PARTITION BY cc ORDER BY latency, id),
                              latency, id LIMIT ?
                 ) ORDER BY latency, id"""
    else:
        sql += " ORDER BY latency, id LIMIT ?"
    params.append(S.subscription_max_nodes)

    links=[]
    for n in db.rows(sql, tuple(params)):
        cc=(n['cc'] or 'XX').upper()
        flag=''.join(chr(ord(ch)+127397) for ch in cc) if len(cc)==2 and cc.isalpha() else '🏳️'
        ping=f"{n['latency']:.0f}ms" if n['latency'] is not None else 'na'
        speed=f"{n['speed']:.1f}Mbps" if n['speed'] is not None else 'na'
        links.append(n['uri'].split('#',1)[0]+'#'+quote(f'{flag} {cc} | {n["ip"]} | {ping} | {speed}',safe=''))

    title = 'Xray Pool' if scope == 'all' else f"Xray Pool {scope.replace('-', ' ').upper()}"
    return PlainTextResponse(
        base64.b64encode('\n'.join(links).encode()).decode(),
        headers={'Cache-Control':'no-store','profile-title':title},
    )


@app.get('/sub/all')
def sub(token:str|None=None):
    return build_subscription(token)


@app.get('/sub/locations')
def sub_locations(token: str|None=None):
    subscription_auth(token)
    grouped = db.rows(
        f"""SELECT {COUNTRY_BUCKET} AS code, COUNT(*) AS nodes
            FROM nodes WHERE {db.PUBLISHABLE} GROUP BY code ORDER BY code""",
        (time.time() - S.subscription_max_age,),
    )
    counts = {row['code']: row['nodes'] for row in grouped}
    limit = S.subscription_max_nodes
    regions = {
        name: min(limit, sum(counts.get(code, 0) for code in codes))
        for name, codes in REGIONS.items()
    }
    return JSONResponse({
        'all': min(limit, sum(counts.values())),
        'countries': {code: min(limit, count) for code, count in counts.items() if code},
        'regions': regions,
        'unclassified': counts.get(None, 0),
    }, headers={'Cache-Control': 'no-store'})


@app.get('/sub/{scope}')
def sub_scope(scope: str, token: str|None=None):
    scope = scope.lower()
    if scope not in REGIONS and (len(scope) != 2 or not scope.isascii() or not scope.isalpha()):
        raise HTTPException(404, 'Use a region or a two-letter country code, e.g. /sub/europe or /sub/de')
    return build_subscription(token, scope)
@app.get('/',response_class=HTMLResponse)
def dashboard(): return HTML
HTML=r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Xray Pool</title><style>
body{margin:0;background:#0b1020;color:#e7edf7;font:14px system-ui}main{max-width:1250px;margin:auto;padding:22px}section,.card{background:#131b2e;border:1px solid #293650;border-radius:12px;padding:15px;margin-bottom:14px}h1{margin:0}p,small{color:#9aa9c2}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:18px 0}.num{font-size:27px;font-weight:bold}input,button{background:#0c1426;color:#e7edf7;border:1px solid #293650;border-radius:7px;padding:10px}button{cursor:pointer;background:#164e63}form,.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between}input[type=url]{width:min(600px,90%)}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;min-width:760px}td,th{text-align:left;padding:9px;border-bottom:1px solid #293650;white-space:nowrap}th{color:#9aa9c2}.online{color:#86efac}.offline{color:#fca5a5}a{color:#7dd3fc}@media(max-width:600px){main{padding:12px}.cards{grid-template-columns:repeat(2,1fr)}}</style></head><body><main>
<div class="bar"><div><h1>⚡ Xray Pool</h1><p>Continuous collection · deduplication · latency and speed checks</p></div><button onclick="load()">Refresh</button></div>
<div class="cards"><div class="card">Unique nodes<div class="num" id="total">—</div></div><div class="card">Online<div class="num online" id="online">—</div></div><div class="card">Offline<div class="num" id="offline">—</div></div><div class="card">Sources<div class="num" id="sourcesN">—</div></div></div>
<section><h2>Add source subscription</h2><form id="form"><input id="token" type="password" placeholder="Admin token" required><input id="url" type="url" placeholder="https://example.com/sub" required><button>Add source</button></form><p id="msg"></p><div id="sources"></div></section>
<section><div class="bar"><h2>Nodes</h2><div><a href="/sub/all" target="_blank">Subscription output</a> <button onclick="scan()">Scan now</button></div></div><p id="meta"></p><div class="scroll"><table><thead><tr><th>Status</th><th>Protocol</th><th>Country</th><th>Exit IP</th><th>Latency</th><th>Speed</th><th>Label / error</th><th>Checked</th></tr></thead><tbody id="nodes"></tbody></table></div></section></main>
<script>
const $=x=>document.getElementById(x);$('token').value=sessionStorage.token||'';$('token').onchange=()=>sessionStorage.token=$('token').value;
function esc(x){return String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}function dt(x){return x?new Date(x*1000).toLocaleString():'—'}
async function api(url,opt={}){opt.headers={...(opt.headers||{}),'X-Admin-Token':$('token').value};let r=await fetch(url,opt),j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.detail||r.statusText);return j}
async function load(){try{let [s,n,src]=await Promise.all([api('/api/status'),api('/api/nodes'),api('/api/sources')]);$('total').textContent=s.total;$('online').textContent=s.online;$('offline').textContent=s.offline;$('sourcesN').textContent=s.sources;$('meta').textContent=`Worker: ${s.worker.running?'running':'stopped'} · Published ${s.published} · Pending ${s.pending} · Cooling down ${s.cooling_down} · Current ${s.worker.current?.label||'idle'} · Last cycle ${dt(s.worker.last_cycle)}`;$('nodes').innerHTML=n.map(x=>`<tr><td class="${x.state}">${x.state}</td><td>${esc(x.protocol)}</td><td>${esc(x.cc||'—')} ${esc(x.country||'')}</td><td>${esc(x.ip||'—')}</td><td>${x.latency==null?'—':x.latency+' ms'}</td><td>${x.speed==null?'—':x.speed+' Mbps'}</td><td title="${esc(x.error||'')}">${esc(x.label||x.error||'—')}</td><td>${dt(x.checked)}</td></tr>`).join('');$('sources').innerHTML=src.map(x=>`<p>${esc(x.url)} <small>${x.last_fetch?dt(x.last_fetch):'not fetched'} ${x.last_error?' · '+esc(x.last_error):''}</small> <button onclick="removeSource(${x.id})">Remove</button></p>`).join('')||'No sources added'}catch(e){$('msg').textContent=e.message}}
$('form').onsubmit=async e=>{e.preventDefault();try{await api('/api/sources',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:$('url').value})});$('url').value='';$('msg').textContent='Source added';load()}catch(e){$('msg').textContent=e.message}};
async function removeSource(id){if(confirm('Remove source? Already discovered nodes are kept.'))try{await api('/api/sources/'+id,{method:'DELETE'});load()}catch(e){alert(e.message)}}
async function scan(){try{await api('/api/scan',{method:'POST'});$('msg').textContent='Scan queued'}catch(e){alert(e.message)}}load();setInterval(load,5000)
</script></body></html>'''
