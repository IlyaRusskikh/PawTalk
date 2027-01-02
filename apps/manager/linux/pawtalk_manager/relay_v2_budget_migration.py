"""Stopped F6→F7 transition; a missing physical broker proof keeps Host PREPARED."""

import json
import secrets
import sys

from .config import atomic, lock, lock_held_by_current_thread, save
from .controller import _relay_authority_head, _require_relay_successor
from .relay_capacity_records import canonical_bytes
from .relay_capacity_store import CapacityStore
from .relay_v2_budget_approval import make_approval, verify_approval
from .relay_v2_budget_broker_checkpoint import (make_checkpoint, retain_checkpoint,
                                                require_checkpoint)
from .relay_v2_budget_wire import (make_request, verify_response, make_verify_head_request,
                                   verify_head_response, make_broker_request,
                                   verify_broker_response, make_broker_verify_request,
                                   verify_broker_verify_response)
from .release import (RELAY_SUCCESSOR_PREKEY_PROTOCOL, RELAY_V2_BUDGET_PROTOCOL,
                      RELAY_V2_BUDGET_MARKER, RELAY_V2_BUDGET_APPROVAL, _read_relay_record,
                      _read_relay_file,
                      has_relay_successor_prekey_evidence, read_relay_installation,
                      read_relay_recovery_floor, require_relay_recovery_artifact)


def _marker(directory, state, floor):
    marker = _read_relay_record(directory / RELAY_V2_BUDGET_MARKER, 4096, 'Relay v2 budget migration')
    if marker is None:
        return None
    keys = {'schema', 'project', 'relayId', 'generation', 'image', 'predecessor',
            'successor', 'denyPolicyDigest', 'splitDigest', 'approvalDigest'}
    if (set(marker) != keys or type(marker['schema']) is not int or marker['schema'] != 1 or
            marker['project'] != state['project'] or marker['image'] != state['image'] or
            marker['relayId'] != floor['authority']['relayId'] or
            marker['generation'] != floor['authority']['generation']):
        raise ValueError('Relay v2 budget intent changed')
    prior = _relay_authority_head(marker['predecessor'])
    successor = _relay_authority_head(marker['successor'])
    _require_relay_successor(prior, successor)
    for name in ('denyPolicyDigest', 'splitDigest', 'approvalDigest'):
        value = marker[name]
        if type(value) is not str or len(value) != 64 or any(ch not in '0123456789abcdef' for ch in value):
            raise ValueError('Relay v2 budget intent digest changed')
    return marker


def _retained_envelope(active, policy):
    """Reproduce the F6 signed operator-plan envelope for the unchanged v1 stream."""
    from .relay_capacity_records import decimal, validate_limits
    from .relay_capacity_operator_plan import validate_operator_plan

    retained = active['policy']
    limits, operator = retained['limits'], retained['operatorPlan']
    validate_limits(limits)
    validate_operator_plan(operator, limits)
    queue = decimal(limits['maxQueuedBytes'], positive=True) - decimal(
        operator['friendRequest']['maxReservedBytes'], positive=True)
    v1 = policy['previousV1']
    available = decimal(v1['maxBytes'], positive=True) - decimal(
        v1['payloadOverheadBytes'], positive=True)
    envelope = min(256 * 1024, queue, available)
    if envelope <= 0:
        raise ValueError('Relay v2 budget has no retained message envelope')
    return str(envelope)


def verify_stopped_broker_checkpoint(manager, state, marker, approved, key, max_envelope):
    """Reopen SQL and both broker streams under the exact stopped Host scope."""
    checkpoint = require_checkpoint(manager.directory, key, marker, max_envelope)
    binding = {'project': state['project'], 'relayId': marker['relayId'],
               'generation': marker['generation'], 'runtimeId': secrets.token_hex(16)}
    secret = secrets.token_bytes(32)
    request = make_broker_verify_request(binding, marker['successor'], approved['policy'],
                                         max_envelope, checkpoint['physicalDigest'], secret)
    if request['policyDigest'] != checkpoint['splitDigest']:
        raise ValueError('Relay v2 broker checkpoint policy changed')
    worker = getattr(manager.runtime, 'run_relay_v2_budget_broker_verify_worker', None)
    if not callable(worker):
        raise ValueError('Relay v2 stopped broker verification is unavailable')
    response = worker(state, request)
    return verify_broker_verify_response(request, response, secret)


def qualified_host_checkpoint(directory, state, floor):
    """Check retained F7 Host records without trusting the Server backup."""
    if floor['minimumProtocol'] != RELAY_V2_BUDGET_PROTOCOL or floor['authority']['pending'] is not None:
        raise ValueError('Relay v2 broker checkpoint requires a clean F7 floor')
    marker = _marker(directory, state, floor)
    if marker is None or marker['successor'] != floor['authority']['committed']:
        raise ValueError('Relay v2 broker checkpoint lineage changed')
    capacity = CapacityStore.open(directory, directory.parent / 'pawtalk-relay-capacity-witness')
    # Startup already holds operation.lock through the Compose launch. Reopening
    # that lock from CapacityStore.read would deadlock on a second descriptor.
    active = (capacity._state_locked() if lock_held_by_current_thread(directory / 'operation.lock')
              else capacity.read())
    if (active['status'] != 'ready' or active['policy']['relayID'] != marker['relayId'] or
            active['policy']['relayGeneration'] != marker['generation']):
        raise ValueError('Relay v2 broker checkpoint capacity authority changed')
    approval_path = directory / RELAY_V2_BUDGET_APPROVAL
    approval_raw = _read_relay_file(approval_path, 8192, 'Relay v2 budget approval')
    if approval_raw is None:
        raise ValueError('Relay v2 broker checkpoint approval is missing')
    approved = verify_approval(approval_raw, marker['relayId'], marker['generation'],
                               marker['predecessor'], capacity.key)
    if (approved['splitDigest'] != marker['splitDigest'] or
            approved['approvalDigest'] != marker['approvalDigest'] or
            approved['operationID'] != marker['successor']['operation']):
        raise ValueError('Relay v2 broker checkpoint approval changed')
    max_envelope = _retained_envelope(active, approved['policy'])
    checkpoint = require_checkpoint(directory, capacity.key, marker, max_envelope)
    return marker, approved, capacity.key, max_envelope, checkpoint


def establish(manager, policy=None, operation=None):
    """Keep Relay closed across intent, Host PREPARE, SQL, broker and FINALIZE."""
    from . import controller
    from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
    from .relay_deny_policy_bootstrap import read_key

    recovery = manager.relay_recovery
    recovery._require_admin()
    if sys.platform != 'linux' or not controller.admin():
        raise PermissionError('Relay v2 budget migration requires the Linux Manager administrator')
    if operation is not None and (type(operation) is not str or len(operation) != 64 or
                                  any(ch not in '0123456789abcdef' for ch in operation)):
        raise ValueError('Invalid Relay v2 budget operation')
    with (recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=5):
            state = read_relay_installation(manager.directory)
            retained = read_relay_recovery_floor(manager.directory)
            if state is None or retained is None or retained['schema'] != 2:
                raise ValueError('Missing registered F6 Relay for v2 budget migration')
            authority = retained['authority']
            floor = recovery._read(state['project'], authority.get('generation'),
                                   require_artifact=True, relay_id=authority.get('relayId'))
            authority = floor['authority']
            if (floor['minimumProtocol'] not in (RELAY_SUCCESSOR_PREKEY_PROTOCOL, RELAY_V2_BUDGET_PROTOCOL) or
                    not has_relay_successor_prekey_evidence(manager.directory) or
                    authority.get('quarantined') is True or 'reset' in authority or
                    authority.get('genesisAvailable') is True or manager.journal.exists() or
                    manager.relay_reset_journal.exists()):
                raise ValueError('Relay v2 budget migration requires a clean F6/F7 Host')
            require_relay_recovery_artifact({'schema': 1, 'project': state['project'],
                                             'minimumProtocol': RELAY_V2_BUDGET_PROTOCOL},
                                            state, windows=False)
            config = manager.config()
            marker = _marker(manager.directory, state, floor)
            if marker is None:
                if floor['minimumProtocol'] != RELAY_SUCCESSOR_PREKEY_PROTOCOL or authority['pending'] is not None:
                    raise ValueError('Relay v2 budget intent is missing')
                prior = dict(authority['committed'])
            else:
                prior, successor = marker['predecessor'], marker['successor']
                if (floor['minimumProtocol'] == RELAY_SUCCESSOR_PREKEY_PROTOCOL and
                    (authority['committed'] != prior or authority['pending'] not in (None, successor)) or
                    floor['minimumProtocol'] == RELAY_V2_BUDGET_PROTOCOL and
                    (authority['committed'] != successor or authority['pending'] is not None)):
                    raise ValueError('Relay v2 budget Host head diverged')
        capacity = CapacityStore.open(manager.directory,
                                      manager.directory.parent / 'pawtalk-relay-capacity-witness')
        active = capacity.read()
        if (active['status'] != 'ready' or active['policy']['relayID'] != authority['relayId'] or
                active['policy']['relayGeneration'] != authority['generation']):
            raise ValueError('Relay v2 budget requires current Host capacity authority')
        key = capacity.key
        approval_path = manager.directory / RELAY_V2_BUDGET_APPROVAL
        if approval_path.exists() or approval_path.is_symlink():
            approved = verify_approval(approval_path.read_bytes(), authority['relayId'],
                                       authority['generation'], prior, key)
            if (operation is not None and operation != approved['operationID'] or
                    policy is not None and policy != approved['policy']):
                raise ValueError('A different Relay v2 budget choice is already pending')
        else:
            if marker is not None or policy is None:
                raise ValueError('Relay v2 budget approval is missing')
            approved = make_approval(authority['relayId'], authority['generation'], prior,
                                     operation or secrets.token_hex(32), policy, key)
            atomic(approval_path, canonical_bytes(approved))
        max_envelope = _retained_envelope(active, approved['policy'])
        deny_key = read_key(manager.directory)
        if deny_key is None:
            raise ValueError('Relay v2 budget requires retained deny policy')
        deny = RelayDenyPolicy(manager.directory, state['project'], authority['relayId'],
                              deny_key, max_rows=_MAX_ROWS)
        if marker is None:
            projection = deny.current(authority['generation'], prior)
            binding = {'project': state['project'], 'relayId': authority['relayId'],
                       'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
            secret = secrets.token_bytes(32)
            request = make_request(binding, prior, approved['operationID'], approved['policy'], secret)
            if request['policyDigest'] != approved['splitDigest']:
                raise ValueError('Relay v2 budget approval changed before planning')
            successor = verify_response(request, manager.runtime.run_relay_v2_budget_plan_worker(state, request), secret)
            marker = {'schema': 1, 'project': state['project'], 'relayId': authority['relayId'],
                      'generation': authority['generation'], 'image': state['image'],
                      'predecessor': prior, 'successor': successor,
                      'denyPolicyDigest': projection['policyDigest'],
                      'splitDigest': approved['splitDigest'],
                      'approvalDigest': approved['approvalDigest']}
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], authority['generation'],
                                         require_artifact=True, relay_id=authority['relayId'])
                if (current != floor or read_relay_installation(manager.directory) != state or
                        manager.config() != config or
                        _marker(manager.directory, state, current) is not None or
                        verify_approval(approval_path.read_bytes(), authority['relayId'],
                                        authority['generation'], prior, key) != approved):
                    raise ValueError('Relay v2 budget stopped plan became stale')
                save(manager.directory / RELAY_V2_BUDGET_MARKER, marker)
        else:
            if (marker['splitDigest'] != approved['splitDigest'] or
                    marker['approvalDigest'] != approved['approvalDigest'] or
                    marker['successor']['operation'] != approved['operationID']):
                raise ValueError('Relay v2 budget retained approval changed')
        if floor['minimumProtocol'] == RELAY_V2_BUDGET_PROTOCOL:
            verify_stopped_broker_checkpoint(manager, state, marker, approved, key, max_envelope)
            deny.reconcile_committed(authority['generation'], successor)
            return {'status': 'migrated-closed', 'generation': authority['generation'], 'head': successor}
        deny.prepare(authority['generation'], prior, successor, marker['denyPolicyDigest'])
        with lock(recovery.lock_file, timeout=5):
            current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                     relay_id=authority['relayId'])
            if (read_relay_installation(manager.directory) != state or manager.config() != config or
                    _marker(manager.directory, state, current) != marker or
                    current['authority']['committed'] != prior or
                    current['authority']['pending'] not in (None, successor)):
                raise ValueError('Relay v2 budget Host PREPARE evidence changed')
            if current['authority']['pending'] is None:
                current['authority']['pending'] = successor
                recovery._save_floor(current)
        binding = {'project': state['project'], 'relayId': authority['relayId'],
                   'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
        secret = secrets.token_bytes(32)
        request = make_request(binding, prior, approved['operationID'], approved['policy'], secret,
                               successor=successor)
        verify_response(request, manager.runtime.run_relay_v2_budget_commit_worker(state, request), secret, commit=True)
        # A failed or ambiguous physical step leaves Host PREPARED. The worker
        # holds the generation lease and reopens both streams before its receipt.
        broker = getattr(manager.runtime, 'run_relay_v2_budget_broker_prepare_worker', None)
        if not callable(broker):
            raise ValueError('Relay v2 broker checkpoint is unavailable')
        broker_binding = {**binding, 'runtimeId': secrets.token_hex(16)}
        broker_secret = secrets.token_bytes(32)
        broker_request = make_broker_request(broker_binding, prior, approved['operationID'],
                                             approved['policy'], successor, max_envelope,
                                             broker_secret)
        broker_receipt = broker(state, broker_request)
        verify_broker_response(broker_request, broker_receipt, broker_secret)
        retain_checkpoint(manager.directory, key,
                          make_checkpoint(marker, max_envelope, broker_receipt, key))
        with lock(recovery.lock_file, timeout=5):
            current = recovery._read(state['project'], authority['generation'],
                                     require_artifact=True, relay_id=authority['relayId'], allow_edge_ahead=True)
            staged = deny._read()
            expected = {'generation': authority['generation'], 'head': successor,
                        'policyDigest': marker['denyPolicyDigest'], 'change': None}
            if (read_relay_installation(manager.directory) != state or manager.config() != config or
                    _marker(manager.directory, state, current) != marker or
                    current['minimumProtocol'] != RELAY_SUCCESSOR_PREKEY_PROTOCOL or
                    current['authority']['committed'] != prior or
                    current['authority']['pending'] != successor or staged['pending'] != expected or
                    staged['head'] != prior):
                raise ValueError('Relay v2 budget FINALIZE evidence changed')
            require_checkpoint(manager.directory, key, marker, max_envelope)
            before = json.loads(json.dumps(current))
            current['minimumProtocol'] = RELAY_V2_BUDGET_PROTOCOL
            current['authority'].update(committed=successor, pending=None)
            recovery._lineage_commit(before, current, 'ADVANCE')
            recovery._save_floor(current)
        deny.reconcile_committed(authority['generation'], successor)
        check_binding = {**binding, 'runtimeId': secrets.token_hex(16)}
        check_secret = secrets.token_bytes(32)
        check = make_verify_head_request(check_binding, successor, check_secret)
        verify_head_response(check, manager.runtime.run_relay_v2_budget_verify_head_worker(state, check), check_secret)
        verify_stopped_broker_checkpoint(manager, state, marker, approved, key, max_envelope)
        return {'status': 'migrated-closed', 'generation': authority['generation'], 'head': successor}
