"""Authenticated clean-v5 Host observation for one exact pending friend request."""

import hmac
import re

from .controller import (_relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _require_relay_host_secret)
from .relay_community_disclosure_attestation import _scope


REQUEST_DOMAIN = 'pawtalk-relay-friend-decision-host-observe-request-v1'
RESPONSE_DOMAIN = 'pawtalk-relay-friend-decision-host-observe-response-v1'
REQUEST_DOMAIN_V2 = 'pawtalk-relay-friend-decision-host-observe-request-v2'
RESPONSE_DOMAIN_V2 = 'pawtalk-relay-friend-decision-host-observe-response-v2'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_REQUEST_FIELDS = {'version', 'binding', 'scope', 'head', 'requesterId', 'requestId',
                   'friendRequestDigest', 'clientNonce', 'nonce', 'issuedAtMs',
                   'expiresAtMs', 'mac'}


def request_fields(binding, request, secret, now_ms):
    _require_relay_host_secret(secret, 'friend decision observe')
    expected = _relay_host_binding_scope(binding, 'friend decision observe')
    if (type(request) is not dict or set(request) != _REQUEST_FIELDS or
            type(request['version']) is not int or request['version'] not in (1, 2) or
            type(request['binding']) is not dict or request['binding'] != binding):
        raise ValueError('Invalid friend decision Host request')
    scope = _scope(request['scope'])
    head = _relay_authority_head(request['head'])
    if (scope['project'] != expected[0] or scope['relayId'] != expected[1] or
            scope['generationId'] != expected[2] or
            any(type(request[key]) is not str or _HEX64.fullmatch(request[key]) is None
                for key in ('requesterId', 'requestId', 'friendRequestDigest', 'clientNonce', 'nonce')) or
            type(now_ms) is not int or type(request['issuedAtMs']) is not int or
            type(request['expiresAtMs']) is not int or
            not request['issuedAtMs'] <= now_ms < request['expiresAtMs'] <= request['issuedAtMs'] + 5000 or
            type(request['mac']) is not str or _HEX64.fullmatch(request['mac']) is None):
        raise ValueError('Invalid friend decision Host request scope')
    fields = (*expected, scope['serverId'], scope['cutoverDigest'], str(head['revision']),
              head['operation'], head['digest'], request['requesterId'], request['requestId'],
              request['friendRequestDigest'], request['clientNonce'], request['nonce'],
              str(request['issuedAtMs']), str(request['expiresAtMs']))
    domain = REQUEST_DOMAIN if request['version'] == 1 else REQUEST_DOMAIN_V2
    wanted = _relay_host_mac(secret, domain, fields)
    if not hmac.compare_digest(wanted, request['mac']):
        raise ValueError('Invalid friend decision Host request MAC')
    return scope, head, fields


def response(request, fields, secret, attestation):
    if (type(attestation) is not dict or set(attestation) !=
            {'schema', 'scope', 'head', 'decision', 'clientNonce', 'expiresAtMs',
             'issuerKeyId', 'signature'} or
            attestation['scope'] != request['scope'] or
            attestation['head'] != request['head'] or
            attestation['clientNonce'] != request['clientNonce'] or
            attestation['expiresAtMs'] != request['expiresAtMs'] or
            type(attestation['signature']) is not str or len(attestation['signature']) != 86):
        raise ValueError('Friend decision Host signature changed')
    version = request['version']
    if attestation['schema'] != version:
        raise ValueError('Friend decision Host signature version changed')
    return {'version': version, 'nonce': request['nonce'], 'attestation': attestation,
            'mac': _relay_host_mac(secret, RESPONSE_DOMAIN if version == 1 else RESPONSE_DOMAIN_V2,
                                   (*fields, attestation['signature']))}


__all__ = ['REQUEST_DOMAIN', 'RESPONSE_DOMAIN', 'request_fields', 'response']
