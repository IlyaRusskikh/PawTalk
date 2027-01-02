"""One-shot authenticated wire for the stopped F7 lease-marker transition."""

import hmac
import re
import secrets

from .controller import (_relay_authority_head, _relay_host_binding_scope, _relay_host_mac,
                         _require_relay_host_secret)


FRAME_LIMIT = 4096
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_PREFIX = 'pawtalk-relay-f7-lease-marker-'


def _fields(request, successor=None):
    binding = _relay_host_binding_scope(request['binding'], 'F7 lease marker')
    head = _relay_authority_head(request['head'])
    operation = request['operation']
    nonce = request['nonce']
    if (type(operation) is not str or _HEX64.fullmatch(operation) is None or
            operation == head['operation'] or type(nonce) is not str or
            _HEX64.fullmatch(nonce) is None):
        raise ValueError('Invalid F7 stopped transition scope')
    fields = (*binding, nonce, '1', str(head['revision']), head['operation'], head['digest'],
              operation)
    if successor is not None:
        result = _relay_authority_head(successor)
        if result['revision'] != head['revision'] + 1 or result['operation'] != operation:
            raise ValueError('Invalid F7 stopped transition successor')
        fields += (str(result['revision']), result['operation'], result['digest'])
    return fields


def _request(binding, head, operation, secret, kind, *, successor=None, nonce=None):
    _require_relay_host_secret(secret, 'F7 lease marker')
    request = {'version': 1, 'binding': dict(binding),
               'head': dict(_relay_authority_head(head)), 'operation': operation,
               'nonce': nonce or secrets.token_hex(32), 'key': secret.hex()}
    if successor is not None:
        request['successor'] = dict(_relay_authority_head(successor))
    request['mac'] = _relay_host_mac(secret, _PREFIX + kind + '-request-v1',
                                     _fields(request, successor))
    return request


def _response(request, reply, secret, kind):
    _require_relay_host_secret(secret, 'F7 lease marker')
    expected = {'version', 'binding', 'head', 'operation', 'nonce', 'mac'}
    if kind != 'verify-head' or 'successor' in request:
        expected.add('successor')
    if (type(reply) is not dict or set(reply) != expected or
            type(reply['version']) is not int or reply['version'] != 1 or
            any(reply.get(name) != request[name] for name in
                ('binding', 'head', 'operation', 'nonce')) or
            type(reply['mac']) is not str or _HEX64.fullmatch(reply['mac']) is None):
        raise ValueError('F7 stopped transition response changed')
    successor = reply.get('successor')
    if kind == 'commit' and successor != request.get('successor'):
        raise ValueError('F7 stopped commit successor changed')
    if kind == 'verify-head' and request['operation'] != request['head']['operation']:
        raise ValueError('F7 stopped head request changed')
    fields = _fields(request, successor) if kind != 'verify-head' else _head_fields(request)
    expected_mac = _relay_host_mac(secret, _PREFIX + kind + '-response-v1', fields)
    if not hmac.compare_digest(reply['mac'], expected_mac):
        raise ValueError('F7 stopped transition MAC changed')
    return (_relay_authority_head(successor) if successor is not None else
            _relay_authority_head(reply['head']))


def _head_fields(request):
    binding = _relay_host_binding_scope(request['binding'], 'F7 lease marker head')
    head = _relay_authority_head(request['head'])
    nonce = request['nonce']
    if type(nonce) is not str or _HEX64.fullmatch(nonce) is None:
        raise ValueError('Invalid F7 stopped head nonce')
    return (*binding, nonce, '1', str(head['revision']), head['operation'], head['digest'],
            head['operation'])


def make_plan_request(binding, predecessor, operation, secret):
    return _request(binding, predecessor, operation, secret, 'plan')


def verify_plan_response(request, reply, secret):
    return _response(request, reply, secret, 'plan')


def make_commit_request(binding, predecessor, successor, secret):
    return _request(binding, predecessor, successor['operation'], secret, 'commit', successor=successor)


def verify_commit_response(request, reply, secret):
    return _response(request, reply, secret, 'commit')


def make_verify_head_request(binding, head, secret):
    _require_relay_host_secret(secret, 'F7 lease marker head')
    request = {'version': 1, 'binding': dict(binding), 'head': dict(_relay_authority_head(head)),
               'operation': head['operation'], 'nonce': secrets.token_hex(32), 'key': secret.hex()}
    request['mac'] = _relay_host_mac(secret, _PREFIX + 'verify-head-request-v1',
                                     _head_fields(request))
    return request


def verify_head_response(request, reply, secret):
    return _response(request, reply, secret, 'verify-head')
