"""Type-neutral F7 holder lease frame and protected Host signer.

This module does not issue a capability. A live Host operation must first
independently verify the exact holder, current authority and approved budget.
"""

import base64
import binascii
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from .controller import _relay_authority_head
from .relay_community_disclosure_attestation import (
    PUBLIC_DER_PREFIX, _frame, _host_private_key, _openssl, _scope)
from .relay_friend_decision_runtime import lineage_fields
from .relay_friend_decision_verify import _hex, decision_head


DOMAIN = 'pawtalk-friend-decision-holder-lease-v1'
_SCOPE = ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')
_DECISION = ('requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
             'currentDeviceId', 'epoch', 'headDigest', 'phase', 'pendingDigest',
             'ackDigest', 'closedAtMs')
_HOLDER = ('deviceId', 'deviceKey', 'rosterHead', 'signalPublicKey', 'grantCommitment')
_BUDGET = ('audienceCount', 'maxCapabilitiesPerRequest', 'maxEventsPerCapability',
           'maxEnvelopeBytes', 'maxReservedBytes', 'maxCapabilityLifetimeMs')


def budget_fields(value):
    if type(value) is not dict or set(value) != set(_BUDGET) or any(type(value[key]) is not int for key in _BUDGET):
        raise ValueError('Invalid F7 Host lease budget')
    audience = value['audienceCount']
    if (not 1 <= audience <= 17 or value['maxCapabilitiesPerRequest'] != 3 + 2 * audience or
            not 16 <= value['maxEventsPerCapability'] <= 64 or
            not 3072 <= value['maxEnvelopeBytes'] <= 65536 or
            not value['maxCapabilitiesPerRequest'] * value['maxEnvelopeBytes'] *
                value['maxEventsPerCapability'] <= value['maxReservedBytes'] <= 1 << 30 or
            not 1 <= value['maxCapabilityLifetimeMs'] <= 900000):
        raise ValueError('F7 Host lease budget is not bounded')
    return tuple(str(value[name]) for name in _BUDGET)


def _key(encoded, length):
    if type(encoded) is not str:
        raise ValueError('Invalid F7 holder key')
    try:
        raw = base64.urlsafe_b64decode(encoded + '=' * ((-len(encoded)) % 4))
    except (ValueError, TypeError, binascii.Error) as error:
        raise ValueError('Invalid F7 holder key') from error
    if len(raw) != length or base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii') != encoded:
        raise ValueError('Invalid F7 holder key')
    return raw


def lease_frame(artifact):
    required = {'schema', 'scope', 'head', 'lineage', 'decision', 'holder', 'budget',
                'capabilityDigest', 'clientNonce', 'issuedAtMs', 'expiresAtMs', 'issuerKeyId'}
    if (type(artifact) is not dict or set(artifact) != required or
            type(artifact['schema']) is not int or artifact['schema'] != 1 or
            any(not _hex(artifact[name]) for name in
                ('capabilityDigest', 'clientNonce', 'issuerKeyId')) or
            type(artifact['issuedAtMs']) is not int or type(artifact['expiresAtMs']) is not int or
            not 0 < artifact['issuedAtMs'] < artifact['expiresAtMs'] <= 2**53 - 1 or
            artifact['expiresAtMs'] - artifact['issuedAtMs'] > 30000):
        raise ValueError('Invalid F7 holder lease')
    scope = _scope(artifact['scope'])
    head = _relay_authority_head(artifact['head'])
    lineage = lineage_fields(artifact['lineage'], head)
    decision = decision_head(artifact['decision'])
    if decision['phase'] != 'ACTIVE' or decision['epoch'] < 1:
        raise ValueError('F7 holder decision is not active')
    holder = artifact['holder']
    if (type(holder) is not dict or set(holder) != set(_HOLDER) or
            any(not _hex(holder[name]) for name in ('deviceId', 'rosterHead', 'grantCommitment'))):
        raise ValueError('Invalid F7 holder identity')
    device = _key(holder['deviceKey'], 32)
    signal = _key(holder['signalPublicKey'], 33)
    if hashlib.sha256(device).hexdigest() != holder['deviceId'] or signal[0] != 0x05:
        raise ValueError('F7 holder identity changed')
    budget = budget_fields(artifact['budget'])
    return _frame((DOMAIN, *(scope[name] for name in _SCOPE), str(head['revision']),
                   head['operation'], head['digest'], *lineage,
                   *(str(decision[name]) if name in ('epoch', 'closedAtMs') else decision[name]
                   for name in _DECISION), *(holder[name] for name in _HOLDER), *budget,
                   artifact['capabilityDigest'], artifact['clientNonce'],
                   str(artifact['issuedAtMs']), str(artifact['expiresAtMs']),
                   artifact['issuerKeyId']))


def sign_holder_lease(directory, scope, head, lineage, decision, holder, budget,
                      capability_digest, client_nonce, issued_at_ms, expires_at_ms, *, now_ms=None):
    current = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    if type(current) is not int or not issued_at_ms <= current < expires_at_ms:
        raise ValueError('F7 holder lease expired')
    key = _host_private_key(directory, 'relay-community-disclosure-key.pem')
    public = _openssl(['pkey', '-in', str(key), '-pubout', '-outform', 'DER'])
    if len(public) != 44 or not public.startswith(PUBLIC_DER_PREFIX):
        raise ValueError('Invalid F7 holder issuer')
    artifact = {'schema': 1, 'scope': scope, 'head': head, 'lineage': lineage,
                'decision': decision, 'holder': holder, 'budget': budget,
                'capabilityDigest': capability_digest, 'clientNonce': client_nonce,
                'issuedAtMs': issued_at_ms, 'expiresAtMs': expires_at_ms,
                'issuerKeyId': hashlib.sha256(public[len(PUBLIC_DER_PREFIX):]).hexdigest()}
    artifact['signature'] = _sign_frame(directory, key, lease_frame(artifact))
    if now_ms is None and time.time_ns() // 1_000_000 >= expires_at_ms:
        raise ValueError('F7 holder lease expired')
    return artifact


def _sign_frame(directory, key, frame):
    with TemporaryDirectory(prefix='.friend-holder-lease-', dir=directory) as temporary:
        frame_path = Path(temporary) / 'frame'
        descriptor = os.open(frame_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(frame)
        signature = _openssl(['pkeyutl', '-sign', '-inkey', str(key), '-rawin', '-in', str(frame_path)])
    if len(signature) != 64:
        raise ValueError('Invalid F7 holder signature')
    return base64.urlsafe_b64encode(signature).rstrip(b'=').decode('ascii')


def committed_batch_frame(artifact):
    """The authenticated receipt binds the entire set, never the event type."""
    required = {'schema', 'scope', 'head', 'requesterId', 'requestId', 'requestDigest',
                'clientNonce', 'markerDigest', 'audienceCount', 'expiresAtMs', 'issuerKeyId'}
    if (type(artifact) is not dict or artifact.keys() != required or
            type(artifact['schema']) is not int or artifact['schema'] != 1 or
            any(not _hex(artifact[name]) for name in ('requesterId', 'requestId', 'requestDigest',
                                                       'clientNonce', 'markerDigest', 'issuerKeyId')) or
            type(artifact['audienceCount']) is not int or not 1 <= artifact['audienceCount'] <= 17 or
            type(artifact['expiresAtMs']) is not int or not 0 < artifact['expiresAtMs'] <= 2**53 - 1):
        raise ValueError('Invalid F8 holder batch receipt')
    scope = _scope(artifact['scope'])
    head = _relay_authority_head(artifact['head'])
    return _frame(('pawtalk-friend-decision-holder-batch-committed-v1',
                   *(scope[name] for name in _SCOPE), str(head['revision']), head['operation'], head['digest'],
                   artifact['requesterId'], artifact['requestId'], artifact['requestDigest'],
                   artifact['clientNonce'], artifact['markerDigest'], str(artifact['audienceCount']),
                   str(artifact['expiresAtMs']), artifact['issuerKeyId']))


def sign_committed_batch(directory, identity, scope, head, requester_id, request_id, request_digest,
                         client_nonce, marker_digest, audience_count, expires_at_ms):
    from .relay_community_disclosure_attestation import read_host_key_identity

    now = time.time_ns() // 1_000_000
    if not now < expires_at_ms <= now + 5000 or read_host_key_identity(directory) != identity:
        raise ValueError('F8 holder batch issuer or validity changed')
    artifact = {'schema': 1, 'scope': scope, 'head': head, 'requesterId': requester_id,
                'requestId': request_id, 'requestDigest': request_digest, 'clientNonce': client_nonce,
                'markerDigest': marker_digest, 'audienceCount': audience_count,
                'expiresAtMs': expires_at_ms, 'issuerKeyId': identity['issuerKeyId']}
    key = _host_private_key(directory, 'relay-community-disclosure-key.pem')
    artifact['signature'] = _sign_frame(directory, key, committed_batch_frame(artifact))
    if time.time_ns() // 1_000_000 >= expires_at_ms or read_host_key_identity(directory) != identity:
        raise ValueError('F8 holder batch expired or issuer changed')
    return artifact


__all__ = ['budget_fields', 'lease_frame', 'sign_holder_lease', 'committed_batch_frame',
           'sign_committed_batch']
