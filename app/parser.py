import base64
import hashlib
import ipaddress
import json
from itertools import chain
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID

SCHEMES = ('vless://', 'vmess://', 'trojan://', 'ss://', 'socks://', 'socks5://')
_DISPLAY_FIELDS = {'ps', 'name', 'remark', 'remarks'}


def dec(value):
    value = ''.join(value.split())
    value += '=' * (-len(value) % 4)
    try:
        return base64.b64decode(value, altchars=b'-_', validate=True).decode('utf-8')
    except ValueError:
        return ''


def iter_configs(body, start=0):
    body = body.strip().lstrip('\ufeff')
    text = body if '://' in body else dec(body).lstrip('\ufeff')
    lines = text.splitlines()
    if not lines:
        return
    start %= len(lines)
    for index in chain(range(start, len(lines)), range(start)):
        uri = lines[index].strip()
        if not uri.lower().startswith(SCHEMES):
            continue
        try:
            fingerprint = fp(uri)
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            continue
        yield index + 1, fingerprint, uri


def parse(body):
    result = {}
    for _, fingerprint, uri in iter_configs(body):
        result.setdefault(fingerprint, uri)
    return list(result.values())


def fp(uri):
    config, extras = _parse_config(uri)
    canonical = json.dumps([config, extras], sort_keys=True, separators=(',', ':'))
    return 'v2:' + hashlib.sha256(canonical.encode()).hexdigest()


def label(uri):
    try:
        if uri.lower().startswith('vmess://'):
            return str(json.loads(dec(uri[8:].split('#', 1)[0])).get('ps') or 'VMess')
        return unquote(uri.split('#', 1)[1]) if '#' in uri else (urlsplit(uri).hostname or 'Xray node')
    except (AttributeError, TypeError, ValueError, RecursionError):
        return 'Xray node'


def _host(host):
    if not isinstance(host, str) or not host:
        raise ValueError('Missing host')
    host = host.strip('[]')
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.lower()


def _endpoint(host, port):
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError('Invalid port')
    return {'address': _host(host), 'port': port}


def _user_id(value):
    if not isinstance(value, str) or not value:
        raise ValueError('Missing proxy ID')
    try:
        canonical = str(UUID(value))
    except ValueError:
        return value
    return canonical if value.lower() == canonical else value


def _config(protocol, server, stream=None):
    server_key = 'vnext' if protocol in ('vless', 'vmess') else 'servers'
    result = {'tag': 'proxy', 'protocol': protocol, 'settings': {server_key: [server]}}
    if stream is not None:
        result['streamSettings'] = stream
    return result


def _tls_options(settings, fields):
    alpn = fields.get('alpn')
    if isinstance(alpn, str) and alpn:
        settings['alpn'] = fields.pop('alpn').split(',')
    fingerprint = fields.get('fp')
    if isinstance(fingerprint, str) and fingerprint:
        settings['fingerprint'] = fields.pop('fp')


def _vmess(payload):
    fields = json.loads(dec(payload))
    if not isinstance(fields, dict):
        raise ValueError('Invalid VMess payload')
    server = _endpoint(fields.pop('add'), fields.pop('port'))
    host = server['address']
    net = fields.pop('net', 'tcp')
    if net == 'raw':
        net = 'tcp'
    stream = {'network': net}
    if fields.get('type') in ('', 'none'):
        fields.pop('type')
    tls = fields.get('tls', '')
    if not isinstance(tls, str):
        raise ValueError('Invalid VMess TLS setting')
    tls = tls.lower()
    if tls in ('', 'none', 'tls'):
        fields.pop('tls', None)
    if tls == 'tls':
        stream.update(security='tls', tlsSettings={
            'serverName': fields.pop('sni', '') or fields.get('host') or host,
        })
        _tls_options(stream['tlsSettings'], fields)
    if net == 'ws':
        stream['wsSettings'] = {
            'path': fields.pop('path', '') or '/',
            'headers': {'Host': fields.pop('host', '') or host},
        }
    elif net == 'grpc':
        stream['grpcSettings'] = {'serviceName': fields.pop('path', '')}
    server['users'] = [{
        'id': _user_id(fields.pop('id')),
        'alterId': int(fields.pop('aid', 0)), 'security': fields.pop('scy', 'auto'),
    }]
    if str(fields.get('v')) == '2':
        fields.pop('v')
    return _config('vmess', server, stream), {
        key: value for key, value in fields.items()
        if key not in _DISPLAY_FIELDS and value != ''
    }


def _parse_config(uri):
    scheme, payload = uri.strip().split('://', 1)
    scheme = scheme.lower()
    payload, _, _ = payload.partition('#')
    if scheme == 'vmess':
        return _vmess(payload)

    settings, _, query = payload.partition('?')
    values = {}
    repeated = {}
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key in _DISPLAY_FIELDS:
            continue
        if key in values:
            repeated.setdefault(key, [values[key]]).append(value)
        values[key] = value

    if scheme == 'ss':
        legacy = '@' not in settings
        credentials, address = (dec(settings) if legacy else settings).rsplit('@', 1)
        if legacy:
            method, password = credentials.split(':', 1)
        elif ':' in credentials:
            method, password = (unquote(part) for part in credentials.split(':', 1))
        else:
            encoded = unquote(credentials)
            method, password = (encoded if ':' in encoded else dec(encoded)).split(':', 1)
        if not method or not password:
            raise ValueError('Missing Shadowsocks credentials')
        parsed = urlsplit('//' + address)
        server = _endpoint(parsed.hostname, parsed.port)
        server.update(method=method, password=password)
        config = _config('shadowsocks', server)
    else:
        parsed = urlsplit('//' + settings)
        server = _endpoint(parsed.hostname, parsed.port)
        if scheme in ('socks', 'socks5'):
            if parsed.username:
                server['users'] = [{
                    'user': unquote(parsed.username), 'pass': unquote(parsed.password or ''),
                }]
            config = _config('socks', server)
        else:
            config = _stream_config(scheme, parsed, server, values)

    # Retain options the checker doesn't interpret. A client may still use them.
    extras = {'query': values, 'repeated': repeated, 'path': parsed.path.removeprefix('/')}
    if scheme in ('trojan', 'vless') and parsed.password is not None:
        extras['userinfo_password'] = unquote(parsed.password)
    return config, extras


def _stream_config(scheme, parsed, server, options):
    host = server['address']
    net = options.pop('type', 'tcp')
    if net == 'raw':
        net = 'tcp'
    if options.get('headerType') in ('', 'none'):
        options.pop('headerType')
    stream = {'network': net}
    security = options.get('security', 'none')
    if security in ('', 'none', 'tls', 'reality'):
        options.pop('security', None)
    if security == 'tls':
        name = options.pop('sni', '')
        alternate_name = options.pop('serverName', '')
        if name and alternate_name and name != alternate_name:
            options['serverName'] = alternate_name
        stream.update(security='tls', tlsSettings={
            'serverName': name or alternate_name or host,
            'allowInsecure': options.pop('allowInsecure', '') in ('1', 'true'),
        })
        _tls_options(stream['tlsSettings'], options)
    elif security == 'reality':
        stream.update(security='reality', realitySettings={
            'serverName': options.pop('sni', '') or host,
            'fingerprint': options.pop('fp', 'chrome'),
            'publicKey': options.pop('pbk', ''),
            'shortId': options.pop('sid', ''),
            'spiderX': options.pop('spx', '/'),
        })
    if net == 'ws':
        stream['wsSettings'] = {
            'path': options.pop('path', '') or '/',
            'headers': {'Host': options.pop('host', '') or host},
        }
    elif net == 'grpc':
        name = options.pop('serviceName', '')
        path = options.pop('path', '')
        if name and path and name != path:
            options['path'] = path
        grpc = {'serviceName': name or path}
        authority = options.pop('authority', '')
        if authority:
            grpc['authority'] = authority
        mode = options.get('mode', 'gun')
        if mode in ('gun', 'multi'):
            options.pop('mode', None)
            if mode == 'multi':
                grpc['multiMode'] = True
        stream['grpcSettings'] = grpc
    elif net == 'http':
        stream['httpSettings'] = {
            'path': options.pop('path', '') or '/',
            'host': [options.pop('host', '') or host],
        }
    elif net == 'xhttp':
        stream['xhttpSettings'] = {
            'path': options.pop('path', '') or '/',
            'host': options.pop('host', ''),
        }
        mode = options.pop('mode', 'auto')
        if mode and mode != 'auto':
            stream['xhttpSettings']['mode'] = mode

    credential = unquote(parsed.username or '')
    if not credential:
        raise ValueError('Missing proxy credential')
    if scheme == 'vless':
        user = {'id': _user_id(credential), 'encryption': options.pop('encryption', 'none')}
        flow = options.pop('flow', '')
        if flow:
            user['flow'] = flow
        server['users'] = [user]
    elif scheme == 'trojan':
        server['password'] = credential
    else:
        raise ValueError('Unsupported protocol ' + scheme)
    return _config(scheme, server, stream)


def outbound(uri):
    return _parse_config(uri)[0]
