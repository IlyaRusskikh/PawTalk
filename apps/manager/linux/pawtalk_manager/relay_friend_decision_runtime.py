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
REQUEST_DOMAIN_V3 = 'pawtalk-relay-friend-decision-host-observe-request-v3'
RESPONSE_DOMAIN_V3 = 'pawtalk-relay-friend-decision-host-observe-response-v3'
REQUEST_DOMAIN_V4 = 'pawtalk-relay-friend-decision-host-observe-request-v4'
RESPONSE_DOMAIN_V4 = 'pawtalk-relay-friend-decision-host-observe-response-v4'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_REQUEST_FIELDS = {'version', 'binding', 'scope', 'head', 'requesterId', 'requestId',
                   'friendRequestDigest', 'clientNonce', 'nonce', 'issuedAtMs',
                   'expiresAtMs', 'mac'}


def lineage_fields(value, current):
    if type(value) is not dict or set(value) != {'predecessorHead', 'transitionHead', 'approvalDigest'}:
        raise ValueError('Invalid friend decision Host lineage')
    prior = _relay_authority_head(value['predecessorHead'])
    transition = _relay_authority_head(value['transitionHead'])
    if (transition['revision'] != prior['revision'] + 1 or
            current['revision'] < transition['revision'] or
            transition['operation'] == prior['operation'] or
            type(value['approvalDigest']) is not str or
            _HEX64.fullmatch(value['approvalDigest']) is None):
        raise ValueError('Invalid friend decision Host transition')
    return (str(prior['revision']), prior['operation'], prior['digest'],
            str(transition['revision']), transition['operation'], transition['digest'],
            value['approvalDigest'])


def request_fields(binding, request, secret, now_ms):
    _require_relay_host_secret(secret, 'friend decision observe')
    expected = _relay_host_binding_scope(binding, 'friend decision observe')
    if (type(request) is not dict or
            type(request.get('version')) is not int or request['version'] not in (1, 2, 3, 4) or
            set(request) != (_REQUEST_FIELDS | ({'lineage'} if 'lineage' in request else set())) or
            (request['version'] < 3 and 'lineage' in request) or
            (request['version'] == 4 and 'lineage' not in request) or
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
              head['operation'], head['digest'])
    if request['version'] in (3, 4) and 'lineage' in request:
        fields += lineage_fields(request['lineage'], head)
    fields += (request['requesterId'], request['requestId'],
              request['friendRequestDigest'], request['clientNonce'], request['nonce'],
              str(request['issuedAtMs']), str(request['expiresAtMs']))
    domain = (REQUEST_DOMAIN if request['version'] == 1 else
              REQUEST_DOMAIN_V2 if request['version'] == 2 else
              REQUEST_DOMAIN_V3 if request['version'] == 3 else REQUEST_DOMAIN_V4)
    wanted = _relay_host_mac(secret, domain, fields)
    if not hmac.compare_digest(wanted, request['mac']):
        raise ValueError('Invalid friend decision Host request MAC')
    return scope, head, fields


def response(request, fields, secret, attestation):
    expected = {'schema', 'scope', 'head', 'decision', 'clientNonce', 'expiresAtMs',
                'issuerKeyId', 'signature'}
    if request['version'] in (3, 4):
        expected.add('lineage')
    if (type(attestation) is not dict or set(attestation) != expected or
            attestation['scope'] != request['scope'] or
            attestation['head'] != request['head'] or
            attestation['clientNonce'] != request['clientNonce'] or
            attestation['expiresAtMs'] != request['expiresAtMs'] or
            type(attestation['signature']) is not str or len(attestation['signature']) != 86):
        raise ValueError('Friend decision Host signature changed')
    version = request['version']
    if attestation['schema'] != version:
        raise ValueError('Friend decision Host signature version changed')
    if version in (3, 4):
        lineage_fields(attestation['lineage'], _relay_authority_head(request['head']))
        if 'lineage' in request and attestation['lineage'] != request['lineage']:
            raise ValueError('Friend decision Host lineage changed')
    return {'version': version, 'nonce': request['nonce'], 'attestation': attestation,
            'mac': _relay_host_mac(secret, RESPONSE_DOMAIN if version == 1 else
                                   RESPONSE_DOMAIN_V2 if version == 2 else
                                   RESPONSE_DOMAIN_V3 if version == 3 else RESPONSE_DOMAIN_V4,
                                   (*fields, attestation['signature']))}


__all__ = ['REQUEST_DOMAIN', 'RESPONSE_DOMAIN', 'request_fields', 'response']
