"""Read an exact v5 friend decision from the pinned live Server image.

This process verifies the selected room and worker receipt; the Host caller
must also hold its independent clean v5 authority lock before signing.
"""

import json
import re
import secrets

from .controller import _relay_authority_head
from .relay_community_disclosure_attestation import _scope
from .relay_community_disclosure_verify import _IMAGE, _unique_pairs
from .runtime import _docker_run


_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_DECISION_FIELDS = {'requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
                    'currentDeviceId', 'epoch', 'headDigest', 'phase', 'pendingDigest',
                    'ackDigest', 'closedAtMs'}


def _hex(value):
    return type(value) is str and _HEX64.fullmatch(value) is not None


def decision_head(value):
    if (type(value) is not dict or set(value) != _DECISION_FIELDS
            or any(not _hex(value[key]) for key in ('requesterId', 'requestId', 'friendRequestDigest',
                                                    'recipientId', 'currentDeviceId', 'headDigest'))
            or value['requesterId'] == value['recipientId']
            or type(value['epoch']) is not int or not 0 <= value['epoch'] <= 17
            or type(value['closedAtMs']) is not int or not 0 <= value['closedAtMs'] <= 2**53 - 1):
        raise ValueError('Invalid friend decision Host row')
    phase = value['phase']
    if (phase == 'PENDING' and (value['epoch'] != 0 or value['pendingDigest'] != ''
                                or value['ackDigest'] != '' or value['closedAtMs'] != 0)
            or phase == 'ACTIVE' and (value['epoch'] < 1 or value['pendingDigest'] != ''
                                      or value['ackDigest'] != '' or value['closedAtMs'] != 0)
            or phase == 'TRANSFERRING' and (value['epoch'] < 1 or not _hex(value['pendingDigest'])
                                            or value['ackDigest'] != '' and not _hex(value['ackDigest'])
                                            or value['closedAtMs'] != 0)
            or phase == 'CLOSED' and (value['epoch'] < 1 or value['pendingDigest'] != ''
                                      or value['ackDigest'] != '' or value['closedAtMs'] == 0)
            or phase not in ('PENDING', 'ACTIVE', 'TRANSFERRING', 'CLOSED')):
        raise ValueError('Invalid friend decision Host phase')
    return dict(value)


def verify_live_friend_decision(runtime, state, config, process, binding, scope, head,
                                requester_id, request_id, request_digest, client_nonce, *, version=1):
    scope, head = _scope(scope), _relay_authority_head(head)
    if (type(binding) is not dict or set(binding) != {'project', 'relayId', 'generation', 'runtimeId'}
            or scope['project'] != binding['project'] or scope['relayId'] != binding['relayId']
            or scope['generationId'] != binding['generation']
            or type(state) is not dict or state.get('project') != binding['project']
            or type(state.get('volume')) is not str or not state['volume']
            or process is None or not callable(getattr(process, 'require_live', None))
            or any(not _hex(item) for item in (requester_id, request_id, request_digest, client_nonce))):
        raise ValueError('Friend decision verifier scope changed')
    process.require_live()
    runtime.check_volume(state)
    image = runtime.pinned_image(state)
    image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image,
                           timeout=3).decode('ascii').strip()
    epoch = getattr(process, 'compose_epoch', None)

    def require_exact_container():
        info = runtime.container(state, config)
        running = info.get('State') or {}
        mounts = [entry for entry in info.get('Mounts') or []
                  if entry.get('Destination') == '/data']
        if (not _IMAGE.fullmatch(image_id) or type(epoch) is not tuple or len(epoch) != 3
                or info.get('Id') != epoch[0] or running.get('Pid') != epoch[1]
                or running.get('StartedAt') != epoch[2] or info.get('Image') != image_id
                or running.get('Running') is not True or running.get('Restarting') is not False
                or running.get('Paused') is not False or len(mounts) != 1
                or mounts[0].get('Type') != 'volume' or mounts[0].get('Name') != state['volume']):
            raise ValueError('Friend decision verifier process changed')

    require_exact_container()
    process.require_live()
    nonce = secrets.token_hex(32)
    request = json.dumps({'scope': scope, 'head': head, 'requesterId': requester_id,
                          'requestId': request_id, 'friendRequestDigest': request_digest,
                          'clientNonce': client_nonce, 'nonce': nonce},
                         separators=(',', ':'), sort_keys=True).encode('ascii')
    if type(version) is not int or version not in (1, 2, 3, 4):
        raise ValueError('Friend decision verifier protocol changed')
    command = ('relay-friend-decision-verify' if version == 1 else
               'relay-friend-decision-verify-v6' if version == 2 else
               'relay-friend-decision-verify-v7' if version == 3 else
               'relay-friend-decision-verify-v8')
    result = _docker_run('exec', '-i', epoch[0], '/pawtalk', 'serve',
                         command, input=request, timeout=4)
    if len(result) > 4096:
        raise ValueError('Friend decision verifier response too large')
    response = json.loads(result, object_pairs_hook=_unique_pairs)
    process.require_live()
    runtime.check_volume(state)
    require_exact_container()
    process.require_live()
    if (type(response) is not dict or set(response) != {'schema', 'nonce', 'clientNonce', 'head', 'decision'}
            or type(response['schema']) is not int or response['schema'] != version
            or response['nonce'] != nonce or response['clientNonce'] != client_nonce
            or response['head'] != head):
        raise ValueError('Friend decision verifier response changed')
    decision = decision_head(response['decision'])
    if (decision['requesterId'] != requester_id or decision['requestId'] != request_id
            or decision['friendRequestDigest'] != request_digest):
        raise ValueError('Friend decision verifier request changed')
    return decision


__all__ = ['decision_head', 'verify_live_friend_decision']
