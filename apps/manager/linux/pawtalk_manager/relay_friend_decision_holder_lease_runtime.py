"""Bounded, authenticated F7 Host lease request and response framing.

No live operation is exported from this module. The Manager must independently
verify the current Host floor and the exact installed Server holder receipt.
"""

import base64
import binascii
import hmac
import re

from .controller import (_relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _require_relay_host_secret)
from .relay_community_disclosure_attestation import _scope


REQUEST_DOMAIN = 'pawtalk-relay-friend-decision-holder-lease-request-v1'
RESPONSE_DOMAIN = 'pawtalk-relay-friend-decision-holder-lease-response-v1'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_FIELDS = {'version', 'binding', 'scope', 'head', 'requesterId', 'requestId',
           'friendRequestDigest', 'genesisBytes', 'holderDeviceId',
           'capabilityDigest', 'clientNonce', 'nonce', 'issuedAtMs',
           'expiresAtMs', 'mac'}


def _genesis_bytes(value):
    if type(value) is not str or len(value) > 2732:
        raise ValueError('Invalid F7 genesis bytes')
    try:
        decoded = base64.urlsafe_b64decode(value + '=' * ((-len(value)) % 4))
    except (ValueError, TypeError, binascii.Error) as error:
        raise ValueError('Invalid F7 genesis bytes') from error
    if (len(decoded) < 2 or len(decoded) > 2048 or
            base64.urlsafe_b64encode(decoded).rstrip(b'=').decode('ascii') != value):
        raise ValueError('Invalid F7 genesis bytes')
    return decoded


def request_fields(binding, request, secret, now_ms):
    _require_relay_host_secret(secret, 'friend decision holder lease')
    expected = _relay_host_binding_scope(binding, 'friend decision holder lease')
    if (type(request) is not dict or set(request) != _FIELDS or
            type(request['version']) is not int or request['version'] != 1 or
            request['binding'] != binding):
        raise ValueError('Invalid F7 holder lease request')
    scope, head = _scope(request['scope']), _relay_authority_head(request['head'])
    if (scope['project'] != expected[0] or scope['relayId'] != expected[1] or
            scope['generationId'] != expected[2] or
            any(type(request[key]) is not str or _HEX64.fullmatch(request[key]) is None
                for key in ('requesterId', 'requestId', 'friendRequestDigest',
                            'holderDeviceId', 'capabilityDigest', 'clientNonce', 'nonce', 'mac')) or
            type(now_ms) is not int or type(request['issuedAtMs']) is not int or
            type(request['expiresAtMs']) is not int or
            not request['issuedAtMs'] <= now_ms < request['expiresAtMs'] <= request['issuedAtMs'] + 5000):
        raise ValueError('Invalid F7 holder lease scope or lifetime')
    _genesis_bytes(request['genesisBytes'])
    fields = (*expected, scope['serverId'], scope['cutoverDigest'], str(head['revision']),
              head['operation'], head['digest'], request['requesterId'], request['requestId'],
              request['friendRequestDigest'], request['genesisBytes'], request['holderDeviceId'],
              request['capabilityDigest'], request['clientNonce'], request['nonce'],
              str(request['issuedAtMs']), str(request['expiresAtMs']))
    if not hmac.compare_digest(_relay_host_mac(secret, REQUEST_DOMAIN, fields), request['mac']):
        raise ValueError('Invalid F7 holder lease MAC')
    return scope, head, fields


def response(request, fields, secret, artifact):
    from .relay_friend_decision_holder_lease import lease_frame
    if (type(artifact) is not dict or set(artifact) != {
            'schema', 'scope', 'head', 'lineage', 'decision', 'holder', 'budget',
            'capabilityDigest', 'clientNonce', 'issuedAtMs', 'expiresAtMs',
            'issuerKeyId', 'signature'} or
            artifact['scope'] != request['scope'] or artifact['head'] != request['head'] or
            artifact['decision']['requesterId'] != request['requesterId'] or
            artifact['decision']['requestId'] != request['requestId'] or
            artifact['decision']['friendRequestDigest'] != request['friendRequestDigest'] or
            artifact['holder']['deviceId'] != request['holderDeviceId'] or
            artifact['capabilityDigest'] != request['capabilityDigest'] or
            artifact['clientNonce'] != request['clientNonce'] or
            type(artifact['signature']) is not str or len(artifact['signature']) != 86):
        raise ValueError('F7 holder lease response changed')
    lease_frame({key: value for key, value in artifact.items() if key != 'signature'})
    return {'version': 1, 'nonce': request['nonce'], 'lease': artifact,
            'mac': _relay_host_mac(secret, RESPONSE_DOMAIN, (*fields, artifact['signature']))}


__all__ = ['REQUEST_DOMAIN', 'RESPONSE_DOMAIN', 'request_fields', 'response']
