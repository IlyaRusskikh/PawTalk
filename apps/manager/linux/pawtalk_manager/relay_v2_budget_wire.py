"""Ephemeral MAC for the exact stopped F6→F7 Server budget workers."""

import hmac
import re
import secrets

from .controller import (_relay_authority_head, _relay_host_binding_scope, _relay_host_mac,
                         _require_relay_host_secret)
from .relay_v2_budget_policy import split_digest


FRAME_LIMIT = 8192
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')


def _fields(request, successor=None):
    binding = _relay_host_binding_scope(request['binding'], 'v2 budget')
    head = _relay_authority_head(request['head'])
    operation, nonce, policy_digest = (request[name] for name in ('operation', 'nonce', 'policyDigest'))
    if (not all(type(value) is str and _HEX64.fullmatch(value)
                for value in (operation, nonce, policy_digest)) or operation == head['operation']):
        raise ValueError('Invalid stopped F7 budget request')
    fields = (*binding, nonce, '1', str(head['revision']), head['operation'], head['digest'],
              operation, policy_digest)
    if successor is not None:
        next_head = _relay_authority_head(successor)
        if next_head['revision'] != head['revision'] + 1 or next_head['operation'] != operation:
            raise ValueError('Invalid stopped F7 successor')
        fields += (str(next_head['revision']), next_head['operation'], next_head['digest'])
    return fields


def make_request(binding, head, operation, policy, secret, *, nonce=None, successor=None):
    _require_relay_host_secret(secret, 'v2 budget')
    digest = split_digest({'relayId': binding['relayId'], 'generation': binding['generation']}, policy)
    request = {'version': 1, 'binding': dict(binding), 'head': dict(_relay_authority_head(head)),
               'operation': operation, 'nonce': nonce or secrets.token_hex(32),
               'key': secret.hex(), 'policy': policy, 'policyDigest': digest}
    if successor is not None:
        request['successor'] = dict(_relay_authority_head(successor))
    domain = 'pawtalk-relay-v2-budget-commit-request-v1' if successor else 'pawtalk-relay-v2-budget-plan-request-v1'
    request['mac'] = _relay_host_mac(secret, domain, _fields(request, successor))
    return request


def verify_response(request, response, secret, *, commit=False):
    _require_relay_host_secret(secret, 'v2 budget')
    expected = {'version', 'binding', 'head', 'operation', 'nonce', 'policyDigest', 'successor', 'mac'}
    if (type(response) is not dict or set(response) != expected or
            type(response['version']) is not int or response['version'] != 1 or
            any(response[name] != request[name] for name in
                ('binding', 'head', 'operation', 'nonce', 'policyDigest')) or
            type(response['mac']) is not str or not _HEX64.fullmatch(response['mac'])):
        raise ValueError('Stopped F7 worker response changed')
    if commit != ('successor' in request):
        raise ValueError('Stopped F7 worker phase changed')
    successor = _relay_authority_head(response['successor'])
    if commit and successor != request['successor']:
        raise ValueError('Stopped F7 commit successor changed')
    fields = _fields(request, successor)
    domain = 'pawtalk-relay-v2-budget-commit-response-v1' if commit else 'pawtalk-relay-v2-budget-plan-response-v1'
    if not hmac.compare_digest(response['mac'], _relay_host_mac(secret, domain, fields)):
        raise ValueError('Stopped F7 worker MAC changed')
    return successor


def make_verify_head_request(binding, head, secret, *, nonce=None):
    _require_relay_host_secret(secret, 'v2 budget head')
    scope = _relay_host_binding_scope(binding, 'v2 budget head')
    head = _relay_authority_head(head)
    nonce = nonce or secrets.token_hex(32)
    if not _HEX64.fullmatch(nonce):
        raise ValueError('Invalid stopped F7 head nonce')
    request = {'version': 1, 'binding': dict(binding), 'head': dict(head),
               'operation': head['operation'], 'nonce': nonce, 'key': secret.hex()}
    fields = (*scope, nonce, '1', str(head['revision']), head['operation'], head['digest'], head['operation'])
    request['mac'] = _relay_host_mac(secret, 'pawtalk-relay-v2-budget-verify-head-request-v1', fields)
    return request


def verify_head_response(request, response, secret):
    _require_relay_host_secret(secret, 'v2 budget head')
    if (type(response) is not dict or set(response) !=
            {'version', 'binding', 'head', 'operation', 'nonce', 'mac'} or
            type(response['version']) is not int or response['version'] != 1 or
            any(response[name] != request[name] for name in
                ('binding', 'head', 'operation', 'nonce')) or
            type(response['mac']) is not str or not _HEX64.fullmatch(response['mac'])):
        raise ValueError('Stopped F7 head receipt changed')
    head = _relay_authority_head(request['head'])
    scope = _relay_host_binding_scope(request['binding'], 'v2 budget head')
    fields = (*scope, request['nonce'], '1', str(head['revision']), head['operation'],
              head['digest'], head['operation'])
    if not hmac.compare_digest(response['mac'], _relay_host_mac(secret,
            'pawtalk-relay-v2-budget-verify-head-response-v1', fields)):
        raise ValueError('Stopped F7 head proof changed')
    return head


def make_broker_request(binding, head, operation, policy, successor, max_envelope_bytes,
                        secret, *, nonce=None):
    if (type(max_envelope_bytes) is not str or not re.fullmatch(r'[1-9][0-9]*', max_envelope_bytes)
            or int(max_envelope_bytes) > 256 * 1024):
        raise ValueError('Invalid stopped F7 broker envelope budget')
    request = make_request(binding, head, operation, policy, secret,
                           nonce=nonce, successor=successor)
    request['maxEnvelopeBytes'] = max_envelope_bytes
    fields = (*_fields(request, successor), max_envelope_bytes)
    request['mac'] = _relay_host_mac(secret, 'pawtalk-relay-v2-budget-broker-request-v1', fields)
    return request


def verify_broker_response(request, response, secret):
    _require_relay_host_secret(secret, 'v2 budget broker')
    expected = {'version', 'binding', 'head', 'operation', 'nonce', 'policyDigest',
                'successor', 'maxEnvelopeBytes', 'mac'}
    if (type(response) is not dict or set(response) != expected or
            type(response['version']) is not int or response['version'] != 1 or
            any(response[name] != request[name] for name in expected - {'mac'}) or
            type(response['mac']) is not str or not _HEX64.fullmatch(response['mac'])):
        raise ValueError('Stopped F7 broker receipt changed')
    fields = (*_fields(request, request['successor']), request['maxEnvelopeBytes'])
    if not hmac.compare_digest(response['mac'], _relay_host_mac(secret,
            'pawtalk-relay-v2-budget-broker-response-v1', fields)):
        raise ValueError('Stopped F7 broker proof changed')
    return request['successor']


def _broker_verify_fields(request):
    scope = _relay_host_binding_scope(request['binding'], 'v2 broker verify')
    head = _relay_authority_head(request['head'])
    if (type(request['nonce']) is not str or not _HEX64.fullmatch(request['nonce']) or
            type(request['policyDigest']) is not str or not _HEX64.fullmatch(request['policyDigest']) or
            type(request['expectedPhysicalDigest']) is not str or
            not _HEX64.fullmatch(request['expectedPhysicalDigest'])):
        raise ValueError('Invalid stopped F7 broker verify scope')
    return (*scope, str(head['revision']), head['operation'], head['digest'], request['nonce'],
            request['policyDigest'], request['maxEnvelopeBytes'], request['expectedPhysicalDigest'])


def make_broker_verify_request(binding, head, policy, max_envelope_bytes, physical_digest,
                               secret, *, nonce=None, protocol=7):
    from .relay_v2_budget_broker_checkpoint import physical_digest as expected_digest
    _require_relay_host_secret(secret, 'v2 broker verify')
    digest = split_digest({'relayId': binding['relayId'], 'generation': binding['generation']}, policy)
    if physical_digest != expected_digest(digest, max_envelope_bytes):
        raise ValueError('Stopped F7 broker physical digest changed')
    request = {'version': 1, 'binding': dict(binding), 'head': dict(_relay_authority_head(head)),
               'nonce': nonce or secrets.token_hex(32), 'key': secret.hex(), 'policy': policy,
               'policyDigest': digest, 'maxEnvelopeBytes': max_envelope_bytes,
               'expectedPhysicalDigest': physical_digest}
    if protocol not in (7, 8):
        raise ValueError('Unsupported stopped broker verification protocol')
    domain = ('pawtalk-relay-v2-broker-verify-request-v1' if protocol == 7 else
              'pawtalk-relay-f7-lease-marker-broker-verify-request-v1')
    request['mac'] = _relay_host_mac(secret, domain,
                                    _broker_verify_fields(request))
    return request


def verify_broker_verify_response(request, response, secret, *, protocol=7):
    _require_relay_host_secret(secret, 'v2 broker verify')
    expected = {'version', 'binding', 'head', 'nonce', 'policyDigest', 'maxEnvelopeBytes',
                'physicalDigest', 'manifestDigest', 'brokerReady', 'mac'}
    if (type(response) is not dict or set(response) != expected or
            type(response['version']) is not int or response['version'] != 1 or
            any(response[name] != request[name] for name in
                ('binding', 'head', 'nonce', 'policyDigest', 'maxEnvelopeBytes')) or
            response['physicalDigest'] != request['expectedPhysicalDigest'] or
            response['brokerReady'] is not True or type(response['manifestDigest']) is not str or
            not _HEX64.fullmatch(response['manifestDigest']) or type(response['mac']) is not str or
            not _HEX64.fullmatch(response['mac'])):
        raise ValueError('Stopped F7 broker verify receipt changed')
    fields = (*_broker_verify_fields(request), response['manifestDigest'], '1')
    if protocol not in (7, 8):
        raise ValueError('Unsupported stopped broker verification protocol')
    domain = ('pawtalk-relay-v2-broker-verify-response-v1' if protocol == 7 else
              'pawtalk-relay-f7-lease-marker-broker-verify-response-v1')
    if not hmac.compare_digest(response['mac'], _relay_host_mac(secret, domain, fields)):
        raise ValueError('Stopped F7 broker verify MAC changed')
    return response['manifestDigest']
