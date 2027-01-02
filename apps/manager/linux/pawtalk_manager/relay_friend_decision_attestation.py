"""Sign a verified v5 friend decision with the existing protected Host issuer."""

import base64
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from .controller import _relay_authority_head
from .relay_community_disclosure_attestation import (
    PUBLIC_DER_PREFIX, _frame, _host_private_key, _openssl, _scope)
from .relay_friend_decision_verify import _hex, decision_head
from .relay_friend_decision_runtime import lineage_fields


DOMAIN = 'pawtalk-friend-decision-host-attestation-v1'
DOMAIN_V2 = 'pawtalk-friend-decision-host-attestation-v2'
DOMAIN_V3 = 'pawtalk-friend-decision-host-attestation-v3'
DOMAIN_V4 = 'pawtalk-friend-decision-host-attestation-v4'
_SCOPE = ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')
_DECISION = ('requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
             'currentDeviceId', 'epoch', 'headDigest', 'phase', 'pendingDigest',
             'ackDigest', 'closedAtMs')


def attestation_frame(artifact):
    expected = {'schema', 'scope', 'head', 'decision', 'clientNonce', 'expiresAtMs', 'issuerKeyId'}
    if type(artifact) is dict and artifact.get('schema') in (3, 4):
        expected.add('lineage')
    if (type(artifact) is not dict or set(artifact) != expected
            or type(artifact['schema']) is not int or artifact['schema'] not in (1, 2, 3, 4)
            or not _hex(artifact['clientNonce']) or not _hex(artifact['issuerKeyId'])
            or type(artifact['expiresAtMs']) is not int
            or not 1 <= artifact['expiresAtMs'] <= 2**53 - 1):
        raise ValueError('Invalid friend decision Host attestation')
    scope = _scope(artifact['scope'])
    head = _relay_authority_head(artifact['head'])
    decision = decision_head(artifact['decision'])
    lineage = lineage_fields(artifact['lineage'], head) if artifact['schema'] in (3, 4) else ()
    return _frame((DOMAIN if artifact['schema'] == 1 else
                   DOMAIN_V2 if artifact['schema'] == 2 else
                   DOMAIN_V3 if artifact['schema'] == 3 else DOMAIN_V4,
                   *(scope[key] for key in _SCOPE), str(head['revision']),
                   head['operation'], head['digest'], *lineage,
                   *(str(decision[key]) if key in ('epoch', 'closedAtMs') else decision[key]
                     for key in _DECISION), artifact['clientNonce'],
                   str(artifact['expiresAtMs']), artifact['issuerKeyId']))


def sign_attestation(directory, scope, head, decision, client_nonce, expires_at_ms, *,
                     now_ms=None, schema=1, lineage=None):
    current = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    if (type(current) is not int or type(expires_at_ms) is not int or
            not current < expires_at_ms <= current + 5000):
        raise ValueError('Friend decision Host proof expired')
    key = _host_private_key(directory, 'relay-community-disclosure-key.pem')
    public = _openssl(['pkey', '-in', str(key), '-pubout', '-outform', 'DER'])
    if len(public) != 44 or not public.startswith(PUBLIC_DER_PREFIX):
        raise ValueError('Invalid friend decision Host issuer')
    issuer = hashlib.sha256(public[len(PUBLIC_DER_PREFIX):]).hexdigest()
    artifact = {'schema': schema, 'scope': scope, 'head': head, 'decision': decision,
                'clientNonce': client_nonce, 'expiresAtMs': expires_at_ms,
                'issuerKeyId': issuer}
    if schema in (3, 4):
        artifact['lineage'] = lineage
    framed = attestation_frame(artifact)
    with TemporaryDirectory(prefix='.friend-decision-sign-', dir=directory) as temporary:
        frame_path = Path(temporary) / 'frame'
        descriptor = os.open(frame_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(framed)
        signature = _openssl(['pkeyutl', '-sign', '-inkey', str(key), '-rawin', '-in', str(frame_path)])
    if len(signature) != 64:
        raise ValueError('Invalid friend decision Host signature')
    if now_ms is None and time.time_ns() // 1_000_000 >= expires_at_ms:
        raise ValueError('Friend decision Host proof expired')
    artifact['signature'] = base64.urlsafe_b64encode(signature).rstrip(b'=').decode('ascii')
    return artifact


__all__ = ['attestation_frame', 'sign_attestation']
