"""Host-only first administrator admission; no saved invitations or E2EE keys."""
import ipaddress
import json
import re
from urllib.parse import urlsplit, parse_qs


def inspect_status(command):
    try:
        raw = command('status')
    except RuntimeError:
        return None
    if len(raw) > 4096:
        raise ValueError('Invalid Server status')
    value = json.loads(raw)
    if (not isinstance(value, dict) or set(value) != {'apiProtocolVersion', 'dataSchema', 'serverId', 'initialized'}
            or type(value['apiProtocolVersion']) is not int or type(value['dataSchema']) is not int
            or (value['apiProtocolVersion'], value['dataSchema']) not in ((2, 2), (3, 5))
            or type(value['initialized']) is not bool
            or not re.fullmatch(r'[a-f0-9]{32}', value['serverId'])):
        raise ValueError('Unsupported Server admission status')
    return value


def status(command):
    value = inspect_status(command)
    return None if value is None else value['initialized']


def initial_invitation(command):
    server = inspect_status(command)
    if server is None:
        raise RuntimeError('Server status unavailable; start a compatible server first')
    if server['initialized']:
        return None
    protocol = server['apiProtocolVersion']
    raw = command('initial-admin')
    if len(raw) > 14000:
        raise ValueError('Invalid administrator invitation')
    address = raw.decode('utf-8').strip()
    url = urlsplit(address)
    if (url.scheme != 'pawtalk' or url.username or url.password or url.query
            or not url.port or not 1024 <= url.port <= 65532
            or not re.fullmatch(r'/[a-f0-9]{64}' + ('/v3' if protocol == 3 else ''), url.path)):
        raise ValueError('Invalid administrator invitation')
    ipaddress.ip_address(url.hostname)
    values = parse_qs(url.fragment, keep_blank_values=True, strict_parsing=True)
    fields = {'v', 'server', 'token', 'setup'}
    if protocol == 2:
        fields.add('invite')
    if (set(values) != fields or any(len(value) != 1 for value in values.values())
            or values['v'] != [str(protocol)] or values['setup'] != ['1'] or values['server'] != [server['serverId']]
            or (protocol == 2 and not re.fullmatch(r'[a-f0-9]{32}', values['invite'][0]))
            or not re.fullmatch(r'[a-f0-9]{64}' if protocol == 3 else r'[A-Za-z0-9_-]{43}', values['token'][0])):
        raise ValueError('Invalid administrator invitation')
    return {'url': address}
