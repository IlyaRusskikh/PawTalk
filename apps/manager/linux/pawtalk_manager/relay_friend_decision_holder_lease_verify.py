"""Read exact current F7 holder basis from the pinned installed Server image."""

import base64
import json
import re
import secrets

from .controller import _relay_authority_head
from .relay_community_disclosure_attestation import _scope
from .relay_community_disclosure_verify import _IMAGE, _unique_pairs
from .relay_friend_decision_holder_lease import _key
from .relay_friend_decision_verify import decision_head
from .runtime import _docker_run


_HEX64 = re.compile(r'[a-f0-9]{64}\Z')


def verify_live_friend_decision_holder(runtime, state, config, process, binding, scope, head,
                                       requester_id, request_id, request_digest, genesis_bytes,
                                       holder_device_id, client_nonce, now_ms):
    scope, head = _scope(scope), _relay_authority_head(head)
    if (type(binding) is not dict or set(binding) != {'project', 'relayId', 'generation', 'runtimeId'} or
            scope['project'] != binding['project'] or scope['relayId'] != binding['relayId'] or
            scope['generationId'] != binding['generation'] or
            type(state) is not dict or state.get('project') != binding['project'] or
            type(state.get('volume')) is not str or not state['volume'] or
            process is None or not callable(getattr(process, 'require_live', None)) or
            type(now_ms) is not int or now_ms <= 0 or
            any(type(value) is not str or _HEX64.fullmatch(value) is None for value in
                (requester_id, request_id, request_digest, holder_device_id, client_nonce)) or
            type(genesis_bytes) is not bytes or not 2 <= len(genesis_bytes) <= 2048):
        raise ValueError('F7 holder verifier scope changed')
    genesis = json.loads(genesis_bytes, object_pairs_hook=_unique_pairs)
    if type(genesis) is not dict:
        raise ValueError('F7 holder genesis changed')
    nonce = secrets.token_hex(32)
    worker = {'scope': scope, 'head': head, 'requesterId': requester_id,
              'requestId': request_id, 'friendRequestDigest': request_digest,
              'genesis': genesis, 'holderDeviceId': holder_device_id,
              'clientNonce': client_nonce, 'nonce': nonce}
    receipt = _read_installed_worker(runtime, state, config, process,
                                     'relay-friend-decision-holder-verify-v7', worker, 4096)
    return _verified_holder(receipt, nonce, client_nonce, head, now_ms, requester_id,
                            request_id, request_digest, holder_device_id)


def _read_installed_worker(runtime, state, config, process, command, worker, maximum):
    """Keep the live process, image and exact data volume pinned across the read."""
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
        if (not _IMAGE.fullmatch(image_id) or type(epoch) is not tuple or len(epoch) != 3 or
                info.get('Id') != epoch[0] or running.get('Pid') != epoch[1] or
                running.get('StartedAt') != epoch[2] or info.get('Image') != image_id or
                running.get('Running') is not True or running.get('Restarting') is not False or
                running.get('Paused') is not False or len(mounts) != 1 or
                mounts[0].get('Type') != 'volume' or mounts[0].get('Name') != state['volume']):
            raise ValueError('F7 holder verifier process changed')

    require_exact_container()
    process.require_live()
    raw = json.dumps(worker, separators=(',', ':'), sort_keys=True).encode('ascii')
    if len(raw) > maximum:
        raise ValueError('F7 holder verifier request too large')
    result = _docker_run('exec', '-i', epoch[0], '/pawtalk', 'serve',
                         command, input=raw, timeout=4)
    if len(result) > 4096:
        raise ValueError('F7 holder verifier response too large')
    receipt = json.loads(result, object_pairs_hook=_unique_pairs)
    process.require_live()
    runtime.check_volume(state)
    require_exact_container()
    process.require_live()
    return receipt


def _verified_holder(receipt, nonce, client_nonce, head, now_ms, requester_id, request_id,
                     request_digest, holder_device_id):
    if (type(receipt) is not dict or set(receipt) != {'schema', 'nonce', 'clientNonce',
            'head', 'decision', 'holder', 'audienceCount', 'expiresAtMs'} or
            type(receipt['schema']) is not int or receipt['schema'] != 1 or
            receipt['nonce'] != nonce or receipt['clientNonce'] != client_nonce or
            receipt['head'] != head or type(receipt['expiresAtMs']) is not int or
            type(receipt['audienceCount']) is not int or not 1 <= receipt['audienceCount'] <= 17 or
            receipt['expiresAtMs'] <= now_ms or receipt['expiresAtMs'] > 2**53-1):
        raise ValueError('F7 holder verifier receipt changed')
    decision = decision_head(receipt['decision'])
    if (decision['phase'] != 'ACTIVE' or decision['requesterId'] != requester_id or
            decision['requestId'] != request_id or
            decision['friendRequestDigest'] != request_digest):
        raise ValueError('F7 holder decision changed')
    holder = receipt['holder']
    if (type(holder) is not dict or set(holder) != {'deviceId', 'deviceKey', 'rosterHead',
            'signalPublicKey', 'grantCommitment'} or holder['deviceId'] != holder_device_id or
            any(type(holder[name]) is not str or _HEX64.fullmatch(holder[name]) is None
                for name in ('deviceId', 'rosterHead', 'grantCommitment'))):
        raise ValueError('F7 holder identity changed')
    import hashlib
    device = _key(holder['deviceKey'], 32)
    signal = _key(holder['signalPublicKey'], 33)
    if hashlib.sha256(device).hexdigest() != holder_device_id or signal[0] != 5:
        raise ValueError('F7 holder Signal identity changed')
    return decision, holder, receipt['audienceCount'], receipt['expiresAtMs']


def verify_live_friend_decision_batch(runtime, state, config, process, binding, scope, head,
                                      issuer_key, requester_id, request_id, request_digest,
                                      genesis_bytes, client_nonce, expires_at_ms, holders, now_ms):
    """Verify exact committed markers without passing a bearer to the Host worker."""
    scope, head = _scope(scope), _relay_authority_head(head)
    if (type(binding) is not dict or set(binding) != {'project', 'relayId', 'generation', 'runtimeId'} or
            scope['project'] != binding['project'] or scope['relayId'] != binding['relayId'] or
            scope['generationId'] != binding['generation'] or type(state) is not dict or
            state.get('project') != binding['project'] or type(state.get('volume')) is not str or
            not state['volume'] or not callable(getattr(process, 'require_live', None)) or
            type(now_ms) is not int or type(expires_at_ms) is not int or
            not 0 < now_ms < expires_at_ms <= 2**53 - 1 or
            any(type(value) is not str or not _HEX64.fullmatch(value)
                for value in (requester_id, request_id, request_digest, client_nonce)) or
            type(genesis_bytes) is not bytes or not 2 <= len(genesis_bytes) <= 2048 or
            type(holders) is not list or not 1 <= len(holders) <= 17):
        raise ValueError('F8 holder batch scope changed')
    _key(issuer_key, 32)
    genesis = genesis_bytes.decode('ascii')
    if type(json.loads(genesis, object_pairs_hook=_unique_pairs)) is not dict:
        raise ValueError('F8 holder batch genesis changed')
    fields = {'recipientDeviceId', 'capabilityDigest', 'clientNonce'}
    if any(type(holder) is not dict or holder.keys() != fields or
           any(type(value) is not str or not _HEX64.fullmatch(value) for value in holder.values())
           for holder in holders):
        raise ValueError('F8 holder batch address changed')
    devices = [holder['recipientDeviceId'] for holder in holders]
    if devices != sorted(set(devices)) or any(
            len({holder[field] for holder in holders}) != len(holders)
            for field in ('capabilityDigest', 'clientNonce')):
        raise ValueError('F8 holder batch is not an exact ordered audience')
    nonce = secrets.token_hex(32)
    worker = {'scope': scope, 'expectedSuccessor': head, 'issuerPublicKey': issuer_key,
              'requesterId': requester_id, 'requestId': request_id, 'requestDigest': request_digest,
              'genesisRaw': genesis, 'requestClientNonce': client_nonce, 'workerNonce': nonce,
              'expiresAtMs': expires_at_ms, 'holders': holders}
    receipt = _read_installed_worker(runtime, state, config, process,
                                     'relay-friend-decision-holder-batch-verify-v8', worker, 8192)
    if (type(receipt) is not dict or receipt.keys() != {'verified', 'successor', 'requestClientNonce',
            'workerNonce', 'audienceCount', 'markerDigest'} or receipt['verified'] is not True or
            _relay_authority_head(receipt['successor']) != head or receipt['workerNonce'] != nonce or
            receipt['requestClientNonce'] != client_nonce or type(receipt['audienceCount']) is not int or
            receipt['audienceCount'] != len(holders) or type(receipt['markerDigest']) is not str or
            not _HEX64.fullmatch(receipt['markerDigest'])):
        raise ValueError('F8 holder batch receipt changed')
    return receipt['markerDigest']


__all__ = ['verify_live_friend_decision_holder', 'verify_live_friend_decision_batch']
