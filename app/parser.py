import base64,hashlib,json
from urllib.parse import urlsplit,parse_qsl,urlencode,unquote
SCHEMES=('vless://','vmess://','trojan://','ss://','socks://','socks5://')
def dec(s):
    s=s.strip(); s+='='*((4-len(s)%4)%4)
    try: return base64.urlsafe_b64decode(s).decode('utf-8','ignore')
    except Exception: return ''
def parse(body):
    body=body.strip().lstrip('\ufeff'); found=[]
    for text in (body,dec(body)):
        found.extend(x.strip() for x in text.splitlines() if x.strip().lower().startswith(SCHEMES))
    result={}
    for u in found: result.setdefault(fp(u),u)
    return list(result.values())
def fp(uri):
    b=uri.split('#',1)[0].strip()
    if '?' in b:
        p,q=b.split('?',1); b=p+'?'+urlencode(sorted(parse_qsl(q,keep_blank_values=True)))
    return hashlib.sha256(b.encode()).hexdigest()
def label(uri):
    try:
        if uri.startswith('vmess://'): return str(json.loads(dec(uri[8:].split('#')[0])).get('ps') or 'VMess')
        return unquote(uri.split('#',1)[1]) if '#' in uri else (urlsplit(uri).hostname or 'Xray node')
    except Exception: return 'Xray node'
def outbound(uri):
    scheme,rest=uri.split('://',1)
    if scheme=='vmess':
        o=json.loads(dec(rest.split('#',1)[0])); host=o['add']; port=int(o['port']); net=o.get('net','tcp')
        stream={'network':net}
        if o.get('tls','').lower()=='tls': stream.update(security='tls',tlsSettings={'serverName':o.get('sni') or o.get('host') or host})
        if net=='ws': stream['wsSettings']={'path':o.get('path') or '/','headers':{'Host':o.get('host') or host}}
        elif net=='grpc': stream['grpcSettings']={'serviceName':o.get('path','')}
        user={'id':o['id'],'alterId':int(o.get('aid',0)),'security':o.get('scy','auto')}
        return {'tag':'proxy','protocol':'vmess','settings':{'vnext':[{'address':host,'port':port,'users':[user]}]},'streamSettings':stream}
    if scheme=='ss':
        raw=rest.split('#')[0].split('?')[0]
        if '@' not in raw: raw=dec(raw)
        else:
            a,b=raw.rsplit('@',1); raw=dec(a)+'@'+b
        creds,server=raw.rsplit('@',1); method,password=creds.split(':',1); host,port=server.rsplit(':',1)
        return {'tag':'proxy','protocol':'shadowsocks','settings':{'servers':[{'address':host.strip('[]'),'port':int(port),'method':method,'password':password}]}}
    p=urlsplit(uri); q=dict(parse_qsl(p.query,keep_blank_values=True))
    if not p.hostname or not p.port: raise ValueError('Missing host or port')
    stream={'network':q.get('type','tcp')}; sec=q.get('security','none')
    if sec in ('tls','reality'):
        stream['security']=sec
        if sec=='tls': stream['tlsSettings']={'serverName':q.get('sni') or q.get('serverName') or p.hostname,'allowInsecure':q.get('allowInsecure') in ('1','true')}
        else: stream['realitySettings']={'serverName':q.get('sni') or p.hostname,'fingerprint':q.get('fp','chrome'),'publicKey':q.get('pbk',''),'shortId':q.get('sid',''),'spiderX':q.get('spx','/')}
    net=stream['network']
    if net=='ws': stream['wsSettings']={'path':q.get('path') or '/','headers':{'Host':q.get('host') or p.hostname}}
    elif net=='grpc': stream['grpcSettings']={'serviceName':q.get('serviceName') or q.get('path','')}
    elif net=='http': stream['httpSettings']={'path':q.get('path') or '/','host':[q.get('host') or p.hostname]}
    elif net=='xhttp': stream.update(network='xhttp',xhttpSettings={'path':q.get('path') or '/','host':q.get('host','')})
    if scheme=='vless':
        user={'id':unquote(p.username or ''),'encryption':q.get('encryption','none')}
        if q.get('flow'): user['flow']=q['flow']
        return {'tag':'proxy','protocol':'vless','settings':{'vnext':[{'address':p.hostname,'port':p.port,'users':[user]}]},'streamSettings':stream}
    if scheme=='trojan': return {'tag':'proxy','protocol':'trojan','settings':{'servers':[{'address':p.hostname,'port':p.port,'password':unquote(p.username or '')}]},'streamSettings':stream}
    if scheme in ('socks','socks5'):
        server={'address':p.hostname,'port':p.port}
        if p.username: server['users']=[{'user':unquote(p.username),'pass':unquote(p.password or '')}]
        return {'tag':'proxy','protocol':'socks','settings':{'servers':[server]}}
    raise ValueError('Unsupported protocol '+scheme)
