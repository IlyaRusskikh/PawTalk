"""Stopped F7→F8 Host transition; ambiguity retains PREPARED and closes Relay."""

import json
import secrets
import sys

from .config import atomic, lock, lock_held_by_current_thread
from .relay_capacity_records import canonical_bytes
from .relay_capacity_store import CapacityStore
from .relay_f7_lease_marker_record import make_marker, read_marker
from .relay_f7_lease_marker_wire import (make_commit_request, make_plan_request,
    make_verify_head_request, verify_commit_response, verify_head_response,
    verify_plan_response)
from .relay_v2_budget_approval import verify_approval
from .relay_v2_budget_broker_checkpoint import require_checkpoint
from .relay_v2_budget_migration import (_marker as v2_marker, _retained_envelope,
    verify_stopped_broker_checkpoint)
from .relay_v2_budget_wire import (make_broker_verify_request,
    verify_broker_verify_response)
from .release import (RELAY_F7_LEASE_MARKER, RELAY_F7_LEASE_PROTOCOL,
    RELAY_V2_BUDGET_APPROVAL, RELAY_V2_BUDGET_PROTOCOL, _read_relay_file,
    read_relay_installation, read_relay_recovery_floor, require_relay_recovery_artifact)


def _source(directory, state, floor):
    """Recheck the retained F7 approval/checkpoint outside the Server volume."""
    capacity = CapacityStore.open(directory,
                                  directory.parent / 'pawtalk-relay-capacity-witness')
    active = (capacity._state_locked() if lock_held_by_current_thread(directory / 'operation.lock')
              else capacity.read())
    authority = floor['authority']
    if (active['status'] != 'ready' or active['policy']['relayID'] != authority['relayId'] or
            active['policy']['relayGeneration'] != authority['generation']):
        raise ValueError('F7 stopped source capacity changed')
    old = v2_marker(directory, state, floor)
    if old is None:
        raise ValueError('F7 stopped source marker is missing')
    raw = _read_relay_file(directory / RELAY_V2_BUDGET_APPROVAL, 8192,
                           'Relay v2 budget approval')
    if raw is None:
        raise ValueError('F7 stopped source approval is missing')
    approved = verify_approval(raw, authority['relayId'], authority['generation'],
                               old['predecessor'], capacity.key)
    if (approved['splitDigest'] != old['splitDigest'] or
            approved['approvalDigest'] != old['approvalDigest'] or
            approved['operationID'] != old['successor']['operation']):
        raise ValueError('F7 stopped source approval changed')
    max_envelope = _retained_envelope(active, approved['policy'])
    checkpoint = require_checkpoint(directory, capacity.key, old, max_envelope)
    return old, approved, capacity.key, max_envelope, checkpoint


def qualified_host_marker(directory, state, floor, *, live=False):
    if floor['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL or \
            floor['authority']['pending'] is not None:
        raise ValueError('F8 Host marker requires clean protocol-8 floor')
    old, approved, key, max_envelope, checkpoint = _source(directory, state, floor)
    marker = read_marker(directory, state, floor, key)
    if (marker is None or marker['predecessor'] != old['successor'] or
            marker['brokerPhysicalDigest'] != checkpoint['physicalDigest']):
        raise ValueError('F8 Host migration marker changed')
    authority = floor['authority']
    if marker['successor'] != authority['committed']:
        if not live or not lock_held_by_current_thread(directory / 'operation.lock'):
            raise ValueError('F8 Host migration marker changed')
        # A stopped migration still requires its exact successor. A live read
        # can advance only along the independent, authenticated Host journal.
        from .relay_authority_lineage import AuthorityLineage
        lineage = AuthorityLineage(directory)
        if not lineage.required() or not lineage.prove_ancestor(
                marker['successor'], authority['committed'], project=state['project'],
                relay_id=authority['relayId'], generation=authority['generation']):
            raise ValueError('F8 Host migration lineage unavailable')
    return marker, approved, key, max_envelope, checkpoint


def _binding(state, authority):
    return {'project': state['project'], 'relayId': authority['relayId'],
            'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}


def verify_stopped_f8_broker(manager, state, floor, marker, approved, max_envelope, checkpoint):
    head = floor['authority']['committed']
    if head != marker['successor']:
        verified = qualified_host_marker(manager.directory, state, floor, live=True)
        if (verified[0] != marker or verified[1] != approved or
                verified[3] != max_envelope or verified[4] != checkpoint):
            raise ValueError('F8 stopped broker evidence changed')
    secret = secrets.token_bytes(32)
    request = make_broker_verify_request(_binding(state, floor['authority']),
        head, approved['policy'], max_envelope,
        checkpoint['physicalDigest'], secret, protocol=8)
    worker = getattr(manager.runtime, 'run_relay_f7_lease_marker_broker_verify_worker', None)
    if not callable(worker):
        raise ValueError('F8 stopped broker verification is unavailable')
    manifest = verify_broker_verify_response(request, worker(state, request), secret, protocol=8)
    if manifest != marker['brokerManifestDigest'] or \
            checkpoint['physicalDigest'] != marker['brokerPhysicalDigest']:
        raise ValueError('F8 stopped broker continuity changed')
    return manifest


def establish(manager, operation=None):
    """No live Server traffic is allowed until every Host and physical proof agrees."""
    from . import controller
    from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
    from .relay_deny_policy_bootstrap import read_key

    recovery = manager.relay_recovery
    recovery._require_admin()
    if sys.platform != 'linux' or not controller.admin():
        raise PermissionError('F8 migration requires the Linux Manager administrator')
    if operation is not None and (type(operation) is not str or len(operation) != 64 or
                                  any(ch not in '0123456789abcdef' for ch in operation)):
        raise ValueError('Invalid F8 migration operation')
    with (recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=5):
            state = read_relay_installation(manager.directory)
            retained = read_relay_recovery_floor(manager.directory)
            if state is None or retained is None or retained['schema'] != 2:
                raise ValueError('F8 migration requires retained F7 Host authority')
            authority = retained['authority']
            floor = recovery._read(state['project'], authority.get('generation'),
                                   require_artifact=True, relay_id=authority.get('relayId'))
            authority = floor['authority']
            if (floor['minimumProtocol'] not in (RELAY_V2_BUDGET_PROTOCOL, RELAY_F7_LEASE_PROTOCOL) or
                    authority.get('quarantined') is True or 'reset' in authority or
                    authority.get('genesisAvailable') is True or manager.journal.exists() or
                    manager.relay_reset_journal.exists()):
                raise ValueError('F8 migration requires clean F7/F8 Host authority')
            require_relay_recovery_artifact({'schema': 1, 'project': state['project'],
                'minimumProtocol': RELAY_F7_LEASE_PROTOCOL}, state, windows=False)
            config = manager.config()
        old, approved, key, max_envelope, checkpoint = _source(manager.directory, state, floor)
        if floor['minimumProtocol'] == RELAY_V2_BUDGET_PROTOCOL and \
                old['successor'] != authority['committed']:
            raise ValueError('F8 migration source head changed')
        deny_key = read_key(manager.directory)
        if deny_key is None:
            raise ValueError('F8 migration requires retained deny policy')
        deny = RelayDenyPolicy(manager.directory, state['project'], authority['relayId'],
                              deny_key, max_rows=_MAX_ROWS)
        marker = read_marker(manager.directory, state, floor, key)
        if marker is None:
            if floor['minimumProtocol'] != RELAY_V2_BUDGET_PROTOCOL or authority['pending'] is not None:
                raise ValueError('F8 migration intent is missing')
            before_manifest = verify_stopped_broker_checkpoint(manager, state, old,
                approved, key, max_envelope)
            prior = dict(authority['committed'])
            projection = deny.current(authority['generation'], prior)
            secret = secrets.token_bytes(32)
            request = make_plan_request(_binding(state, authority), prior,
                                        operation or secrets.token_hex(32), secret)
            successor = verify_plan_response(request,
                manager.runtime.run_relay_f7_lease_marker_plan_worker(state, request), secret)
            marker = make_marker(state, authority, prior, successor,
                projection['policyDigest'], checkpoint['physicalDigest'], before_manifest, key)
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], authority['generation'],
                    require_artifact=True, relay_id=authority['relayId'])
                if (current != floor or read_relay_installation(manager.directory) != state or
                        manager.config() != config or
                        read_marker(manager.directory, state, current, key) is not None):
                    raise ValueError('F8 stopped plan became stale')
                atomic(manager.directory / RELAY_F7_LEASE_MARKER, canonical_bytes(marker))
        prior, successor = marker['predecessor'], marker['successor']
        if (operation is not None and operation != successor['operation'] or
                marker['brokerPhysicalDigest'] != checkpoint['physicalDigest'] or
                old['successor'] != prior or
                (floor['minimumProtocol'] == RELAY_V2_BUDGET_PROTOCOL and
                 (authority['committed'] != prior or authority['pending'] not in (None, successor))) or
                (floor['minimumProtocol'] == RELAY_F7_LEASE_PROTOCOL and
                 (authority['committed'] != successor or authority['pending'] is not None))):
            raise ValueError('F8 migration Host lineage changed')
        if floor['minimumProtocol'] == RELAY_V2_BUDGET_PROTOCOL:
            deny.prepare(authority['generation'], prior, successor, marker['denyPolicyDigest'])
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], authority['generation'],
                    require_artifact=True, relay_id=authority['relayId'])
                if (read_marker(manager.directory, state, current, key) != marker or
                        current['authority']['committed'] != prior or
                        current['authority']['pending'] not in (None, successor) or
                        read_relay_installation(manager.directory) != state or
                        manager.config() != config):
                    raise ValueError('F8 Host PREPARE evidence changed')
                if current['authority']['pending'] is None:
                    current['authority']['pending'] = successor
                    recovery._save_floor(current)
            secret = secrets.token_bytes(32)
            request = make_commit_request(_binding(state, authority), prior, successor, secret)
            verify_commit_response(request,
                manager.runtime.run_relay_f7_lease_marker_commit_worker(state, request), secret)
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], authority['generation'],
                    require_artifact=True, relay_id=authority['relayId'], allow_edge_ahead=True)
                if (read_marker(manager.directory, state, current, key) != marker or
                        current['minimumProtocol'] != RELAY_V2_BUDGET_PROTOCOL or
                        current['authority']['committed'] != prior or
                        current['authority']['pending'] != successor or
                        read_relay_installation(manager.directory) != state or
                        manager.config() != config):
                    raise ValueError('F8 FINALIZE evidence changed')
                before = json.loads(json.dumps(current))
                current['minimumProtocol'] = RELAY_F7_LEASE_PROTOCOL
                current['authority'].update(committed=successor, pending=None)
                recovery._lineage_commit(before, current, 'ADVANCE')
                recovery._save_floor(current)
            floor = current
        deny.reconcile_committed(authority['generation'], successor)
        secret = secrets.token_bytes(32)
        request = make_verify_head_request(_binding(state, authority), successor, secret)
        verify_head_response(request,
            manager.runtime.run_relay_f7_lease_marker_verify_head_worker(state, request), secret)
        verify_stopped_f8_broker(manager, state, floor, marker, approved, max_envelope, checkpoint)
        return {'status': 'migrated-closed', 'generation': authority['generation'], 'head': successor}
