"""Isolated Host GET_CAPACITY producer. No production OPEN caller.

The caller supplies the current process predicate and a qualified recovery
floor. Every proof is built while holding the same Host operation lock as the
F, A and P/M/H journals; no Host MAC key is exported to Server.
"""

from time import time_ns

from .config import lock
from .relay_capacity_anchor import CapacityAnchorJournal, verify_anchor
from .relay_capacity_records import (CapacityRecordError, canonical_bytes, decimal,
                                     hex_id, head_digest, verify_head, verify_witness,
                                     witness_digest)
from .relay_capacity_store import CapacityQuarantined, CapacityStore
from .relay_capacity_wire import CapacityWireError, command_bytes, command_digest


def make_capacity_proof(store, anchors, floor, project, command, request_nonce, peer,
                        current_runtime, verified_live_server_f, host_identity, *, clock_ms=None):
    """Produce one bounded exact proof after checking current Host state.

    All predicates are nonblocking checks of independently sourced Host
    identity, preobserved exact Compose process/session and live Server F.
    None may perform Server IPC or wait while operation.lock is held.
    """
    if (not isinstance(store, CapacityStore) or not isinstance(anchors, CapacityAnchorJournal)
            or store.control_root != anchors.control_root or floor.directory != store.control_root
            or store.witness_root != store.control_root.parent / 'pawtalk-relay-capacity-witness'
            or not callable(current_runtime) or not callable(verified_live_server_f)
            or not callable(host_identity)
            or not isinstance(project, str) or not project):
        raise CapacityWireError('Unqualified capacity proof source')
    command_bytes(command)
    hex_id(request_nonce)
    if command['desiredState'] != 'OPEN':
        raise CapacityWireError('Capacity proof requires an OPEN command')
    with lock(store.control_root / 'operation.lock', timeout=5):
        identity = host_identity()
        if (type(identity) is not dict or identity.keys() != {'hostAuthorityID', 'authorityEpoch'}
                or any(identity[name] != command[name] or not hex_id(identity[name]) for name in identity)):
            raise CapacityWireError('Independent Host authority identity is unavailable')
        if current_runtime(command, peer) is not True:
            raise CapacityWireError('Stale Community runtime')
        floor_record = floor._read(project, command['relayGeneration'], require_artifact=True,
                                   relay_id=command['relayID'])
        authority = floor_record['authority']
        if (authority['pending'] is not None or authority.get('genesisAvailable') is True
                or authority.get('quarantined') or 'reset' in authority
                or not floor._lineage_available()):
            raise CapacityQuarantined('Core Host authority is not clean and witnessed')
        current_f = authority['committed']
        if (current_f['digest'] != command['hostAuthorityHead']
                or verified_live_server_f(command, current_f, peer) is not True):
            raise CapacityQuarantined('OPEN command pins another current F head')
        state = store._state_locked()
        anchor_records = anchors._read_locked()
        if (state['status'] != 'ready' or len(anchor_records) != state['revision']
                or state['policy'] is None):
            raise CapacityQuarantined('Current capacity policy is incomplete')
        policy, head, witness, anchor = (state['policy'], state['head'], state['witness'], anchor_records[-1])
        verify_anchor(anchor, store.key, policy)
        verify_head(head, policy, store.key)
        verify_witness(witness, policy, head, store.key)
        for field in ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                      'capacityRevision', 'policyDigest'):
            if policy[field] != command[field]:
                raise CapacityQuarantined('OPEN command pins another capacity policy')
        if (head_digest(head) != witness['capacityHeadDigest']
                or current_f['digest'] != command['hostAuthorityHead']):
            raise CapacityQuarantined('Current Host or capacity head changed')
        anchored_f = {'revision': decimal(anchor['anchorFRevision'], positive=True),
                      'operation': anchor['anchorFOperation'], 'digest': anchor['anchorFHead']}
        floor.lineage.prove_ancestor(anchored_f, current_f, project=project,
                                    relay_id=command['relayID'], generation=command['relayGeneration'])
        now = time_ns() // 1_000_000 if clock_ms is None else clock_ms()
        if type(now) is not int or not 1 <= now <= 2**53 - 1 or now > 2**53 - 5001:
            raise CapacityWireError('Invalid Host proof clock')
        proof = {'wireVersion': '1', 'kind': 'CAPACITY_PROOF', 'requestNonce': request_nonce,
                 'runtimeInstanceID': command['runtimeInstanceID'], 'sessionNonce': command['sessionNonce'],
                 'commandRevision': command['commandRevision'], 'operationID': command['operationID'],
                 'commandDigest': command_digest(command), 'hostAuthorityID': policy['hostAuthorityID'],
                 'authorityEpoch': policy['authorityEpoch'], 'relayID': policy['relayID'],
                 'relayGeneration': policy['relayGeneration'], 'capacityRevision': policy['capacityRevision'],
                 'policyDigest': policy['policyDigest'], 'capacityHeadDigest': head_digest(head),
                 'previousHeadDigest': policy['previousHeadDigest'], 'witnessDigest': witness_digest(witness),
                 'minimumRelayCapacityProtocol': policy['minimumRelayCapacityProtocol'],
                 'anchorFRevision': anchor['anchorFRevision'], 'anchorFOperation': anchor['anchorFOperation'],
                 'anchorFHead': anchor['anchorFHead'], 'currentFRevision': str(current_f['revision']),
                 'currentFOperation': current_f['operation'], 'currentFHead': current_f['digest'],
                 'limits': dict(policy['limits']), 'issuedAtMS': str(now), 'expiresAtMS': str(now + 5000)}
        if len(canonical_bytes(proof)) > 4096:
            raise CapacityWireError('Capacity proof exceeds content limit')
        if (current_runtime(command, peer) is not True
                or verified_live_server_f(command, current_f, peer) is not True
                or host_identity() != identity):
            raise CapacityWireError('Community runtime or Server F changed during proof')
        return proof
