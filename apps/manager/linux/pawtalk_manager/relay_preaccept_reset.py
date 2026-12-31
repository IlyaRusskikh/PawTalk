"""Explicit stopped v4 reset staging; an incomplete plan never opens Relay."""

import secrets
import sys
import time

from .config import lock, remove, save
from .controller import (_relay_authority_head, _relay_authority_quarantined, _relay_reset_head,
                         _relay_reset_intent, record_relay_reset_result)
from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS, deny_policy_digest
from .relay_deny_policy_bootstrap import read_key
from .relay_deny_policy_commit import drive_relay_deny_policy_reset
from .relay_deny_policy_reset import RelayDenyPolicyResetPlan
from .release import (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                      has_relay_preaccept_evidence, has_relay_decision_evidence,
                      has_relay_successor_prekey_evidence,
                      read_relay_installation, read_relay_recovery_floor)


def require_restore_ready(manager, backup_state, floor):
    """Check retained protected authority before importing a managed old payload.

    The caller owns operation.lock and reset lease. A restore may quarantine
    the old generation, but cannot erase an issued reset or its Host policy.
    """
    recovery = manager.relay_recovery
    installed = read_relay_installation(manager.directory)
    if (installed is None or backup_state.get('project') != installed['project'] or
            floor['schema'] != 2 or floor['minimumProtocol'] not in
            (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL) or
            floor['project'] != installed['project'] or
            not has_relay_preaccept_evidence(manager.directory) or
            floor['minimumProtocol'] >= RELAY_DECISION_PROTOCOL and
            not has_relay_decision_evidence(manager.directory) or
            floor['minimumProtocol'] == RELAY_SUCCESSOR_PREKEY_PROTOCOL and
            not has_relay_successor_prekey_evidence(manager.directory) or
            manager.relay_reset_journal.exists()):
        raise ValueError('Managed Relay v4 restore requires a qualified installation')
    authority = floor['authority']
    if (authority.get('pending') is not None or authority.get('reset') is not None or
            authority.get('genesisAvailable') is not None):
        raise ValueError('Complete the pending Relay v4 authority transition before restore')
    verified = recovery._read_scoped(installed['project'], authority['generation'], require_artifact=True,
                                     relay_id=authority['relayId'])
    if verified != floor:
        raise ValueError('Relay v4 Host floor changed before restore')
    recovery._lineage_check(verified)
    key = read_key(manager.directory)
    if key is None:
        raise ValueError('Managed Relay v4 restore requires retained deny policy key')
    policy = RelayDenyPolicy(manager.directory, installed['project'], authority['relayId'], key, max_rows=_MAX_ROWS)
    protected = policy._read()
    if (protected['generation'] != authority['generation'] or
            protected['head'] != _relay_authority_head(authority['committed']) or
            protected['pending'] is not None):
        raise ValueError('Managed Relay v4 restore policy differs from Host head')
    return True


def stage(manager):
    """Retain one exact Host/policy reset intent after a read-only Server plan.

    Only an explicitly stopped Linux installation may enter this route. The
    caller must later run the isolated protected worker and reconcile its
    result; this function never returns authorization to restart Relay.
    """
    from . import controller

    recovery = manager.relay_recovery
    recovery._require_admin()
    if sys.platform != 'linux' or not controller.admin():
        raise PermissionError('Relay pre-accept reset requires the Linux Manager administrator')
    with (recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=5):
            state = read_relay_installation(manager.directory)
            floor = read_relay_recovery_floor(manager.directory)
            if (state is None or floor is None or floor['schema'] != 2 or
                    floor['minimumProtocol'] not in (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                                                     RELAY_SUCCESSOR_PREKEY_PROTOCOL) or
                    not has_relay_preaccept_evidence(manager.directory) or
                    floor['minimumProtocol'] >= RELAY_DECISION_PROTOCOL and
                    not has_relay_decision_evidence(manager.directory) or
                    floor['minimumProtocol'] == RELAY_SUCCESSOR_PREKEY_PROTOCOL and
                    not has_relay_successor_prekey_evidence(manager.directory) or
                    floor['project'] != state['project'] or manager.journal.exists()):
                raise ValueError('Missing qualified stopped v4 Relay')
            authority = floor['authority']
            relay_id, previous = authority.get('relayId'), authority.get('generation')
            verified = recovery._read_scoped(state['project'], previous, require_artifact=True,
                                             relay_id=relay_id)
            if verified != floor:
                raise ValueError('Relay Host floor changed during reset staging')
            recovery._lineage_check(verified, allow_edge_ahead=True)
            if (not _relay_authority_quarantined(authority) or authority.get('pending') is not None or
                    authority.get('genesisAvailable') is not None or not isinstance(relay_id, str) or
                    not isinstance(previous, str)):
                raise ValueError('Relay pre-accept reset requires a quarantined Host')
            predecessor = _relay_authority_head(authority['committed'])
            protocol = floor['minimumProtocol']
            operation = manager._read_relay_reset_operation()
            receipt = manager._relay_restore_for_reset(state, relay_id, previous, operation)
            if receipt is not None and receipt['phase'] != 'complete':
                raise ValueError('Incomplete selected Relay restore')
            key = read_key(manager.directory)
            if key is None:
                raise ValueError('Missing retained Relay deny policy key')
            policy = RelayDenyPolicy(manager.directory, state['project'], relay_id, key, max_rows=_MAX_ROWS)
            protected = policy._read()
            if (protected['generation'] != previous or protected['head'] != predecessor or
                    protected['project'] != state['project'] or protected['relayId'] != relay_id):
                raise ValueError('Retained Relay deny policy differs from Host head')
            rows = protected['rows']
            policy_digest = deny_policy_digest(rows)
            if operation is None:
                if authority.get('reset') is not None or protected['pending'] is not None:
                    raise ValueError('Unjournaled Relay reset state')
                generation, operation_id = secrets.token_hex(32), secrets.token_hex(32)
            else:
                head = _relay_reset_head(operation['head'])
                generation, operation_id = operation.get('generation'), head['operation']
                expected = {'schema': 2 if protocol >= RELAY_DECISION_PROTOCOL else 1,
                            'project': state['project'], 'image': state['image'],
                            'volume': state['volume'], 'previousRelayId': relay_id,
                            'previousGeneration': previous, 'relayId': relay_id, 'generation': generation,
                            'head': head, 'resume': False}
                if protocol >= RELAY_DECISION_PROTOCOL:
                    expected.update(resetProtocol=protocol, previousHead=predecessor)
                if receipt is not None:
                    expected['restoreOperation'] = receipt['restoreOperation']
                if operation != expected:
                    raise ValueError('Relay pre-accept reset journal changed')
                pending = {'generation': generation, 'head': head, 'policyDigest': policy_digest, 'change': None}
                if protected['pending'] not in (None, pending):
                    raise ValueError('Relay pre-accept reset policy changed')
                intent = _relay_reset_intent(authority) if 'reset' in authority else None
                if intent is not None and intent not in (
                    {'relayId': relay_id, 'generation': generation, 'head': head, 'phase': 'ready'},
                    {'relayId': relay_id, 'generation': generation, 'head': head, 'phase': 'issued'},
                ):
                    raise ValueError('Relay pre-accept reset intent changed')
            config = manager.config()
        if manager.runtime.relay_reset_room(state, config):
            raise ValueError('Stop Community before protected Relay reset')
        manager.runtime.assert_no_reset_worker(state)
        projection = {'rows': rows, 'policyDigest': policy_digest}
        proposed = manager.runtime.relay_preaccept_reset_plan(state, relay_id, generation, operation_id, projection)
        proposed = _relay_reset_head(proposed)
        if operation is not None and proposed != operation['head']:
            raise ValueError('Relay pre-accept reset head changed')
        with lock(recovery.lock_file, timeout=5):
            current = read_relay_recovery_floor(manager.directory)
            if (current != floor or read_relay_installation(manager.directory) != state or
                    manager.config() != config or policy._read() != protected):
                raise ValueError('Relay pre-accept reset evidence changed during planning')
            if operation is None:
                operation = {'schema': 2 if protocol >= RELAY_DECISION_PROTOCOL else 1,
                             'project': state['project'], 'image': state['image'],
                             'volume': state['volume'], 'previousRelayId': relay_id,
                             'previousGeneration': previous, 'relayId': relay_id,
                             'generation': generation, 'head': proposed, 'resume': False}
                if protocol >= RELAY_DECISION_PROTOCOL:
                    operation.update(resetProtocol=protocol, previousHead=predecessor)
                if receipt is not None:
                    operation['restoreOperation'] = receipt['restoreOperation']
                save(manager.relay_reset_journal, operation)
        policy.prepare_reset(previous, predecessor, generation, proposed, policy_digest)
        with lock(recovery.lock_file, timeout=5):
            current = read_relay_recovery_floor(manager.directory)
            if (current != floor or read_relay_installation(manager.directory) != state or
                    manager._read_relay_reset_operation() != operation or manager.config() != config):
                raise ValueError('Relay pre-accept reset evidence changed before Host intent')
            intent = {'relayId': relay_id, 'generation': generation, 'head': proposed, 'phase': 'ready'}
            if current['authority'].get('reset') is None:
                current['authority']['reset'] = intent
                recovery._save_floor(current)
            elif current['authority']['reset'] not in (intent, dict(intent, phase='issued')):
                raise ValueError('Relay pre-accept reset Host intent changed')
        return {'generation': generation, 'head': proposed, 'policyDigest': policy_digest,
                'restoreOperation': receipt['restoreOperation'] if receipt is not None else None}


def _finish_committed(manager, operation):
    recovery = manager.relay_recovery
    with lock(recovery.lock_file, timeout=5):
        state = read_relay_installation(manager.directory)
        if state is None:
            return None
        candidate = read_relay_recovery_floor(manager.directory)
        protocol = operation.get('resetProtocol', RELAY_PREACCEPT_PROTOCOL)
        if (candidate is None or candidate['minimumProtocol'] != protocol or
                candidate['authority'].get('generation') != operation['generation'] or
                candidate['authority'].get('relayId') != operation['relayId'] or
                candidate['authority'].get('committed') != operation['head'] or
                candidate['authority'].get('pending') is not None or
                _relay_authority_quarantined(candidate['authority'])):
            return None
        floor = recovery._read(state['project'], operation['generation'], require_artifact=True,
                               relay_id=operation['relayId'])
    key = read_key(manager.directory)
    if key is None:
        raise ValueError('Missing retained Relay deny policy key after reset')
    policy = RelayDenyPolicy(manager.directory, state['project'], operation['relayId'], key, max_rows=_MAX_ROWS)
    policy.reconcile_committed(operation['generation'], operation['head'])
    with lock(recovery.lock_file, timeout=5):
        if read_relay_installation(manager.directory) != state:
            raise ValueError('Relay installation changed after reset reconciliation')
        current = recovery._read(state['project'], operation['generation'], require_artifact=True,
                                 relay_id=operation['relayId'])
        if (current != floor or manager._read_relay_reset_operation() != operation or
                policy._read()['head'] != operation['head']):
            raise ValueError('Relay reset evidence changed after reconciliation')
        receipt = manager._relay_restore_for_reset(state, operation['previousRelayId'],
                                                   operation['previousGeneration'], operation)
        record_relay_reset_result(manager.directory, state['project'], operation['relayId'],
                                  operation['generation'], operation['head']['operation'])
        if receipt is not None:
            save(manager.relay_restore_receipt, {**receipt, 'phase': 'consumed'})
        remove(manager.relay_reset_journal)
    return {'status': 'reset-closed', 'generation': operation['generation'], 'head': operation['head']}


def complete(manager):
    """Run the exact protected worker; Relay startup remains separately fenced."""
    recovery = manager.relay_recovery
    recovery._require_admin()
    if sys.platform != 'linux':
        raise PermissionError('Relay pre-accept reset requires Linux Manager')
    with (recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=5):
            operation = manager._read_relay_reset_operation()
        if operation is not None:
            finished = _finish_committed(manager, operation)
            if finished is not None:
                return finished
    staged = stage(manager)
    with (recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=5):
            state = read_relay_installation(manager.directory)
            floor = read_relay_recovery_floor(manager.directory)
            operation = manager._read_relay_reset_operation()
            if (state is None or floor is None or operation is None or
                    floor['minimumProtocol'] not in (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                                                     RELAY_SUCCESSOR_PREKEY_PROTOCOL) or
                    floor['authority'].get('quarantined') is not True or
                    floor['authority'].get('relayId') != operation['previousRelayId'] or
                    floor['authority'].get('generation') != operation['previousGeneration'] or
                    floor['authority'].get('committed') != _relay_authority_head(floor['authority']['committed']) or
                    _relay_reset_intent(floor['authority']) not in (
                        {'relayId': operation['relayId'], 'generation': operation['generation'],
                         'head': operation['head'], 'phase': 'ready'},
                        {'relayId': operation['relayId'], 'generation': operation['generation'],
                         'head': operation['head'], 'phase': 'issued'}) or
                    operation['generation'] != staged['generation'] or operation['head'] != staged['head'] or
                    operation.get('restoreOperation') != staged['restoreOperation']):
                raise ValueError('Relay pre-accept reset staging changed')
            previous_head = dict(floor['authority']['committed'])
            protocol = floor['minimumProtocol']
            if (operation.get('resetProtocol', RELAY_PREACCEPT_PROTOCOL) != protocol or
                    protocol >= RELAY_DECISION_PROTOCOL and
                    (operation.get('schema') != 2 or operation.get('previousHead') != previous_head)):
                raise ValueError('Relay pre-accept reset protocol or predecessor changed')
            key = read_key(manager.directory)
            if key is None:
                raise ValueError('Missing Relay deny policy key')
            policy = RelayDenyPolicy(manager.directory, state['project'], operation['relayId'], key, max_rows=_MAX_ROWS)
        manager.runtime.recover_relay_reset_worker(state, operation['head'])
        manager.runtime.assert_no_reset_worker(state)
        if manager.runtime.relay_reset_room(state, manager.config()):
            raise ValueError('Community restarted during protected Relay reset')
        binding = {'project': state['project'], 'relayId': operation['relayId'],
                   'generation': operation['generation'], 'runtimeId': secrets.token_hex(16)}
        secret, nonce = secrets.token_bytes(32), secrets.token_hex(32)
        plan = RelayDenyPolicyResetPlan(operation['previousGeneration'], previous_head,
                                        operation['head'], staged['policyDigest'], nonce,
                                        restore_operation=staged['restoreOperation'], protocol=protocol)
        bootstrap = {'binding': binding, 'previousRelayId': operation['previousRelayId'],
                     'previousGeneration': operation['previousGeneration'], 'head': operation['head'],
                     'nonce': nonce, 'key': secret.hex(),
                     'denyPolicy': {'protocol': protocol, 'previousHead': previous_head,
                                    'policyDigest': staged['policyDigest']}}
        if staged['restoreOperation'] is not None:
            bootstrap['restoreOperation'] = staged['restoreOperation']

        def drive(read_frame, write_frame, require_live, verify_isolation):
            drive_relay_deny_policy_reset(manager, policy, binding, plan, secret, read_frame, write_frame,
                                          deadline=time.monotonic() + 45, require_live=require_live,
                                          verify_isolation=verify_isolation)

        manager.runtime.run_relay_reset_worker(state, bootstrap, drive)
        finished = _finish_committed(manager, operation)
        if finished is None:
            raise ValueError('Relay pre-accept reset worker did not commit the exact Host head')
        return finished
