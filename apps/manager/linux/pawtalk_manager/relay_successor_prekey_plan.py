"""Authenticated read-only F5-to-F6 plan from the exact stopped Server."""

import hmac
import re
import secrets

from .controller import (_relay_authority_head, _relay_host_binding_scope, _relay_host_mac,
                         _require_relay_host_secret)


FRAME_LIMIT = 4096
_REQUEST_DOMAIN = 'pawtalk-relay-successor-prekey-plan-request-v1'
_RESPONSE_DOMAIN = 'pawtalk-relay-successor-prekey-plan-response-v1'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')


def _fields(binding, head, operation, nonce):
    scope = _relay_host_binding_scope(binding, 'successor-prekey plan')
    checked = _relay_authority_head(head)
    if not isinstance(operation, str) or not _HEX64.fullmatch(operation) or operation == checked['operation']:
        raise ValueError('Invalid Relay successor-prekey migration operation')
    if not isinstance(nonce, str) or not _HEX64.fullmatch(nonce):
        raise ValueError('Invalid Relay successor-prekey plan nonce')
    return (*scope, nonce, '1', str(checked['revision']), checked['operation'], checked['digest'], operation)


def make_request(binding, head, operation, secret, *, nonce=None):
    _require_relay_host_secret(secret, 'successor-prekey plan')
    nonce = nonce or secrets.token_hex(32)
    fields = _fields(binding, head, operation, nonce)
    return {'version': 1, 'binding': dict(binding), 'head': dict(_relay_authority_head(head)),
            'operation': operation, 'nonce': nonce, 'key': secret.hex(),
            'mac': _relay_host_mac(secret, _REQUEST_DOMAIN, fields)}


def verify_response(request, response, secret):
    _require_relay_host_secret(secret, 'successor-prekey plan')
    if (type(response) is not dict or set(response) !=
            {'version', 'binding', 'head', 'operation', 'nonce', 'successor', 'mac'}
            or type(response['version']) is not int or response['version'] != 1
            or response['binding'] != request['binding'] or response['head'] != request['head']
            or response['operation'] != request['operation'] or response['nonce'] != request['nonce']):
        raise ValueError('Relay successor-prekey stopped plan scope changed')
    prior = _relay_authority_head(request['head'])
    successor = _relay_authority_head(response['successor'])
    if (successor['revision'] != prior['revision'] + 1 or successor['operation'] != request['operation']
            or not isinstance(response['mac'], str) or not _HEX64.fullmatch(response['mac'])):
        raise ValueError('Relay successor-prekey stopped plan successor changed')
    fields = (*_fields(request['binding'], prior, request['operation'], request['nonce']),
              str(successor['revision']), successor['operation'], successor['digest'])
    if not hmac.compare_digest(response['mac'], _relay_host_mac(secret, _RESPONSE_DOMAIN, fields)):
        raise ValueError('Relay successor-prekey stopped plan proof changed')
    return successor


def _commit_fields(request):
    prior = _relay_authority_head(request['head'])
    successor = _relay_authority_head(request['successor'])
    if successor['revision'] != prior['revision'] + 1 or successor['operation'] != request['operation']:
        raise ValueError('Relay successor-prekey commit successor changed')
    return (*_fields(request['binding'], prior, request['operation'], request['nonce']),
            str(successor['revision']), successor['operation'], successor['digest'])


def make_commit_request(binding, predecessor, successor, secret, *, nonce=None):
    _require_relay_host_secret(secret, 'successor-prekey commit')
    nonce = nonce or secrets.token_hex(32)
    request = {'version': 1, 'binding': dict(binding), 'head': dict(_relay_authority_head(predecessor)),
               'operation': successor['operation'], 'nonce': nonce, 'key': secret.hex(),
               'successor': dict(_relay_authority_head(successor))}
    request['mac'] = _relay_host_mac(secret, 'pawtalk-relay-successor-prekey-commit-request-v1',
                                     _commit_fields(request))
    return request


def verify_commit_response(request, response, secret):
    _require_relay_host_secret(secret, 'successor-prekey commit')
    if (type(response) is not dict or set(response) !=
            {'version', 'binding', 'head', 'operation', 'nonce', 'successor', 'mac'}
            or type(response['version']) is not int or response['version'] != 1
            or any(response[key] != request[key] for key in ('binding', 'head', 'operation', 'nonce', 'successor'))
            or not isinstance(response['mac'], str) or not _HEX64.fullmatch(response['mac'])):
        raise ValueError('Relay successor-prekey stopped commit receipt changed')
    fields = _commit_fields(request)
    want = _relay_host_mac(secret, 'pawtalk-relay-successor-prekey-commit-response-v1', fields)
    if not hmac.compare_digest(response['mac'], want):
        raise ValueError('Relay successor-prekey stopped commit proof changed')
    return _relay_authority_head(response['successor'])
