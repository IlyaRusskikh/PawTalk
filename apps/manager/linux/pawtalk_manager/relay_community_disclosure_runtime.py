"""Bounded Linux Host exchange for Community disclosure transitions.

This module does not publish Client proof or grant Community access. The
caller must pin the live Server process and independently verify the supplied
SQLite projection under its writer fence before begin/observe/finalize/end.
"""

import base64
import hashlib
import hmac
import re
import time

from .relay_community_disclosure_authority import CommunityDisclosureAuthority, _head
from .relay_community_disclosure_attestation import attestation_frame


_ACTIONS = {
    'activate': ('head',),
    'beginRuntime': ('head',),
    'beginMigration': ('head', 'operationId'),
    'observe': ('head', 'requestDigest', 'proofNonce'),
    'prepare': ('predecessor', 'nextSequence', 'operationId'),
    'finalize': ('predecessor', 'successor'),
    'endRuntime': ('committed',),
}
_COMMON = {'schema', 'action', 'scope', 'runtimeId', 'nonce', 'issuedAtMs', 'expiresAtMs', 'mac'}
_SCOPE = ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')
_HEX32 = re.compile(r'[a-f0-9]{32}\Z')
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}\Z')


def _matches(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _frame(fields):
    frame = bytearray()
    for field in fields:
        value = field.encode('utf-8')
        if len(value) > 4096:
            raise ValueError('Community disclosure Host field too large')
        frame.extend(len(value).to_bytes(4, 'big'))
        frame.extend(value)
    return frame


def _mac(secret, action, fields, response=False):
    suffix = 'response' if response else 'request'
    domain = f'pawtalk-community-disclosure-host-{action}-{suffix}-v1'
    return hmac.digest(secret, _frame((domain, action, *fields)), 'sha256').hex()


def _observe_response_mac(secret, fields, attestation_digest):
    domain = 'pawtalk-community-disclosure-host-observe-response-v2'
    return hmac.digest(secret, _frame((domain, 'observe', *fields, attestation_digest)), 'sha256').hex()


def _attestation_digest(artifact, request):
    if type(artifact) is not dict or set(artifact) != {
            'schema', 'scope', 'head', 'requestDigest', 'proofNonce',
            'expiresAtMs', 'issuerKeyId', 'signature'}:
        raise ValueError('Invalid Community disclosure Host attestation')
    if (artifact['scope'] != request['scope'] or artifact['head'] != request['head']
            or artifact['requestDigest'] != request['requestDigest']
            or artifact['proofNonce'] != request['proofNonce']
            or artifact['expiresAtMs'] != request['expiresAtMs']):
        raise ValueError('Community disclosure Host attestation scope changed')
    signature_text = artifact['signature']
    if type(signature_text) is not str or len(signature_text) != 86:
        raise ValueError('Invalid Community disclosure Host attestation signature')
    try:
        signature = base64.b64decode(signature_text + '==', altchars=b'-_', validate=True)
    except (ValueError, base64.binascii.Error):
        raise ValueError('Invalid Community disclosure Host attestation signature') from None
    if (len(signature) != 64 or base64.urlsafe_b64encode(signature).rstrip(b'=').decode('ascii')
            != signature_text):
        raise ValueError('Invalid Community disclosure Host attestation signature')
    framed = attestation_frame({key: value for key, value in artifact.items() if key != 'signature'})
    return hashlib.sha256(framed + signature).hexdigest()


def _head_fields(value):
    head = _head(value)
    return (str(head['sequence']), head['operationId'], head['authorityDigest'])


def _request_fields(request, binding, secret, now_ms):
    if (type(request) is not dict or type(request.get('action')) is not str
            or request['action'] not in _ACTIONS):
        raise ValueError('Invalid Community disclosure Host action')
    action = request['action']
    if (set(request) != _COMMON | set(_ACTIONS[action]) or type(request['schema']) is not int
            or request['schema'] != 2 or type(request['scope']) is not dict
            or set(request['scope']) != set(_SCOPE) or type(binding) is not dict
            or set(binding) != {'project', 'relayId', 'generation', 'runtimeId'}
            or not _matches(request['scope']['project'], _PROJECT)
            or not _matches(request['scope']['serverId'], _HEX32)
            or any(not _matches(request['scope'][key], _HEX64)
                   for key in ('cutoverDigest', 'relayId', 'generationId'))
            or request['scope']['project'] != binding['project']
            or request['scope']['relayId'] != binding['relayId']
            or request['scope']['generationId'] != binding['generation']
            or not _matches(request['runtimeId'], _HEX32)
            or request['runtimeId'] != binding['runtimeId']
            or not _matches(request['nonce'], _HEX64)
            or not _matches(request['mac'], _HEX64)
            or type(secret) is not bytes or len(secret) != 32 or secret == bytes(32)):
        raise ValueError('Invalid Community disclosure Host request')
    issued, expires = request['issuedAtMs'], request['expiresAtMs']
    if (type(now_ms) is not int or type(issued) is not int or type(expires) is not int
            or not 1 <= issued <= now_ms < expires <= 2**53 - 1 or expires - issued > 5000):
        raise ValueError('Expired Community disclosure Host request')
    extra = []
    if action in ('activate', 'beginRuntime', 'beginMigration', 'observe'):
        extra.extend(_head_fields(request['head']))
    if action == 'beginMigration':
        if not _matches(request['operationId'], _HEX64):
            raise ValueError('Invalid Community disclosure migration operation')
        extra.append(request['operationId'])
    if action == 'observe':
        if not _matches(request['requestDigest'], _HEX64) or not _matches(request['proofNonce'], _HEX64):
            raise ValueError('Invalid Community disclosure proof scope')
        extra.extend((request['requestDigest'], request['proofNonce']))
    if action in ('prepare', 'finalize'):
        extra.extend(_head_fields(request['predecessor']))
    if action == 'prepare':
        next_sequence = request['nextSequence']
        if (type(next_sequence) is not int or not 2 <= next_sequence <= 2**53 - 1
                or next_sequence != request['predecessor']['sequence'] + 1
                or not _matches(request['operationId'], _HEX64)
                or request['operationId'] == request['predecessor']['operationId']):
            raise ValueError('Invalid Community disclosure successor')
        extra.extend((str(next_sequence), request['operationId']))
    if action == 'finalize':
        if (request['successor']['sequence'] != request['predecessor']['sequence'] + 1
                or request['successor']['operationId'] == request['predecessor']['operationId']):
            raise ValueError('Invalid Community disclosure successor')
        extra.extend(_head_fields(request['successor']))
    if action == 'endRuntime':
        extra.extend(_head_fields(request['committed']))
    fields = (*[request['scope'][key] for key in _SCOPE], request['runtimeId'], request['nonce'],
              *extra, str(issued), str(expires))
    if not hmac.compare_digest(request['mac'], _mac(secret, action, fields)):
        raise ValueError('Invalid Community disclosure Host MAC')
    return action, fields


def handle_disclosure_runtime(directory, binding, request, secret, now_ms, verify_projection,
                              require_live, sign_attestation=None):
    """Handle one authenticated request; no reply on any failed verification.

    verify_projection(head, action) must return literal True after reading the
    current SQLite projection from the pinned live Server under its writer
    fence. The default production caller supplies no verifier and fails closed.
    """
    action, fields = _request_fields(request, binding, secret, now_ms)
    if not callable(require_live):
        raise ValueError('Missing Community disclosure runtime identity check')
    require_live()
    if action != 'prepare' and not callable(verify_projection):
        raise ValueError('Missing independent Community disclosure projection')
    scope = request['scope']
    authority = CommunityDisclosureAuthority(directory, *[scope[key] for key in _SCOPE])
    runtime = request['runtimeId']
    def verified(head):
        require_live()
        return verify_projection(head, action) is True
    if action == 'activate':
        if not verified(request['head']):
            raise ValueError('Community disclosure genesis projection unverified')
        authority.finish_initialization(runtime, request['head'], verified)
    elif action == 'beginRuntime':
        if not verified(request['head']):
            raise ValueError('Community disclosure projection unverified')
        authority.begin_runtime(runtime, request['head'])
    elif action == 'beginMigration':
        if not verified(request['head']):
            raise ValueError('Community disclosure legacy projection unverified')
        authority.begin_migration(runtime, request['head'], request['operationId'])
    elif action == 'observe':
        if authority.current(runtime) != _head(request['head']) or not verified(request['head']):
            raise ValueError('Community disclosure observation unverified')
    elif action == 'prepare':
        authority.prepare(runtime, request['predecessor'], request['nextSequence'], request['operationId'])
    elif action == 'finalize':
        authority.finalize(runtime, request['predecessor'], request['successor'], verified)
    elif action == 'endRuntime':
        authority.end_runtime(runtime, request['committed'], verified)
    require_live()
    if time.time_ns() // 1_000_000 >= request['expiresAtMs']:
        raise ValueError('Community disclosure Host response expired')
    response = {'schema': 2, 'action': action, 'nonce': request['nonce'],
                'mac': _mac(secret, action, fields, response=True)}
    if action == 'observe' and sign_attestation is not None:
        if not callable(sign_attestation):
            raise ValueError('Community disclosure Host signer unavailable')
        require_live()
        response['attestation'] = sign_attestation(scope, request['head'],
            request['requestDigest'], request['proofNonce'], request['expiresAtMs'])
        artifact_digest = _attestation_digest(response['attestation'], request)
        # A signed artifact is not released if the exact registered Server
        # guard disappeared or changed while the Host signer was active.
        if authority.current(runtime) != _head(request['head']) or not verified(request['head']):
            raise ValueError('Community disclosure authority or guard changed while signing')
        require_live()
        if time.time_ns() // 1_000_000 >= request['expiresAtMs']:
            raise ValueError('Community disclosure Host response expired')
        response['schema'] = 3
        response['mac'] = _observe_response_mac(secret, fields, artifact_digest)
    return response


__all__ = ['handle_disclosure_runtime']
