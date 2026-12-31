"""Stopped, resumable F5-to-F6 Host/SQLite transition; launch remains fenced."""

import json
import secrets
import sys

from .config import lock, save
from .controller import _relay_authority_head, _require_relay_successor
from .relay_successor_prekey_plan import (make_request, verify_response, make_commit_request,
                                          verify_commit_response)
from .release import (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_MARKER,
                      RELAY_SUCCESSOR_PREKEY_PROTOCOL, _read_relay_record,
                      has_relay_decision_evidence, has_relay_successor_prekey_evidence, read_relay_installation,
                      read_relay_recovery_floor, require_relay_recovery_artifact)


def _intent(directory, state, floor):
    marker = _read_relay_record(directory / RELAY_SUCCESSOR_PREKEY_MARKER, 4096, 'Relay successor-prekey migration')
    if marker is None:
        return None
    keys = {'schema', 'project', 'relayId', 'generation', 'image',
            'predecessor', 'successor', 'policyDigest'}
    if (set(marker) != keys or type(marker['schema']) is not int or marker['schema'] != 1
            or marker['project'] != state['project'] or marker['image'] != state['image']
            or marker['relayId'] != floor['authority']['relayId']
            or marker['generation'] != floor['authority']['generation']):
        raise ValueError('Relay successor-prekey migration intent changed')
    prior = _relay_authority_head(marker['predecessor'])
    successor = _relay_authority_head(marker['successor'])
    _require_relay_successor(prior, successor)
    if (type(marker['policyDigest']) is not str or len(marker['policyDigest']) != 64
            or any(c not in '0123456789abcdef' for c in marker['policyDigest'])):
        raise ValueError('Relay successor-prekey migration policy digest changed')
    return marker


def establish(manager, operation=None):
    """Advance only an exact stopped room, retaining a recovery fence at every cut."""
    from . import controller
    from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
    from .relay_deny_policy_bootstrap import read_key

    recovery = manager.relay_recovery
    recovery._require_admin()
    if sys.platform != 'linux' or not controller.admin():
        raise PermissionError('Relay successor-prekey migration requires the Linux Manager administrator')
    if operation is not None and (type(operation) is not str or len(operation) != 64
                                  or any(c not in '0123456789abcdef' for c in operation)):
        raise ValueError('Invalid Relay successor-prekey migration operation')
    with (recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=5):
            state = read_relay_installation(manager.directory)
            if state is None:
                raise ValueError('Missing installed Relay for successor-prekey migration')
            # The retained floor may be F5 PREPARED or F6 CLEAN. The marker is
            # a negative fence until the exact stopped operation is reconciled.
            retained = read_relay_recovery_floor(manager.directory)
            if retained is None or retained['schema'] != 2 or type(retained['authority']) is not dict:
                raise ValueError('Missing registered Relay successor-prekey Host')
            floor = recovery._read(state['project'], retained['authority'].get('generation'),
                                   require_artifact=True, relay_id=retained['authority'].get('relayId'))
            authority = floor['authority']
            if (floor['schema'] != 2 or floor['minimumProtocol'] not in (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL)
                    or not has_relay_decision_evidence(manager.directory)
                    or authority.get('quarantined') is True or 'reset' in authority
                    or authority.get('genesisAvailable') is True
                    or manager.journal.exists() or manager.relay_reset_journal.exists()):
                raise ValueError('Relay successor-prekey migration requires a clean F5/F6 Host')
            require_relay_recovery_artifact({'schema': 1, 'project': state['project'],
                                             'minimumProtocol': RELAY_SUCCESSOR_PREKEY_PROTOCOL},
                                            state, windows=False)
            config = manager.config()
            marker = _intent(manager.directory, state, floor)
            if marker is None:
                if floor['minimumProtocol'] != RELAY_DECISION_PROTOCOL or authority['pending'] is not None:
                    raise ValueError('Relay successor-prekey migration intent is missing')
                prior = dict(authority['committed'])
            else:
                prior = marker['predecessor']
                successor = marker['successor']
                if (floor['minimumProtocol'] == RELAY_DECISION_PROTOCOL and
                    (authority['committed'] != prior or authority['pending'] not in (None, successor))
                    or floor['minimumProtocol'] == RELAY_SUCCESSOR_PREKEY_PROTOCOL and
                    (authority['committed'] != successor or authority['pending'] is not None)):
                    raise ValueError('Relay successor-prekey migration Host head diverged')
        key = read_key(manager.directory)
        if key is None:
            raise ValueError('Relay successor-prekey migration requires retained deny policy')
        policy = RelayDenyPolicy(manager.directory, state['project'], authority['relayId'], key, max_rows=_MAX_ROWS)
        if marker is None:
            projection = policy.current(authority['generation'], prior)
            binding = {'project': state['project'], 'relayId': authority['relayId'],
                       'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
            secret = secrets.token_bytes(32)
            request = make_request(binding, prior, operation or secrets.token_hex(32), secret)
            successor = verify_response(request, manager.runtime.run_relay_successor_prekey_plan_worker(state, request), secret)
            marker = {'schema': 1, 'project': state['project'], 'relayId': authority['relayId'],
                      'generation': authority['generation'], 'image': state['image'],
                      'predecessor': prior, 'successor': successor, 'policyDigest': projection['policyDigest']}
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                         relay_id=authority['relayId'])
                if (current != floor or read_relay_installation(manager.directory) != state
                        or manager.config() != config or has_relay_successor_prekey_evidence(manager.directory)):
                    raise ValueError('Relay successor-prekey plan became stale before intent')
                save(manager.directory / RELAY_SUCCESSOR_PREKEY_MARKER, marker)
        else:
            if operation is not None and operation != successor['operation']:
                raise ValueError('A different Relay successor-prekey migration is pending')
        if floor['minimumProtocol'] == RELAY_SUCCESSOR_PREKEY_PROTOCOL:
            policy.reconcile_committed(authority['generation'], successor)
            return {'status': 'migrated-closed', 'generation': authority['generation'], 'head': successor}
        # A marker may exist before the policy or Host PREPARE. Both records
        # are idempotent for this exact successor and remain closed on crash.
        policy.prepare(authority['generation'], prior, successor, marker['policyDigest'])
        with lock(recovery.lock_file, timeout=5):
            current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                     relay_id=authority['relayId'])
            if (read_relay_installation(manager.directory) != state or manager.config() != config
                    or _intent(manager.directory, state, current) != marker
                    or current['authority']['committed'] != prior
                    or current['authority']['pending'] not in (None, successor)):
                raise ValueError('Relay successor-prekey Host PREPARE evidence changed')
            if current['authority']['pending'] is None:
                current['authority']['pending'] = successor
                recovery._save_floor(current)
        binding = {'project': state['project'], 'relayId': authority['relayId'],
                   'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
        secret = secrets.token_bytes(32)
        request = make_commit_request(binding, prior, successor, secret)
        verify_commit_response(request, manager.runtime.run_relay_successor_prekey_commit_worker(state, request), secret)
        with lock(recovery.lock_file, timeout=5):
            current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                     relay_id=authority['relayId'], allow_edge_ahead=True)
            staged = policy._read()
            expected = {'generation': authority['generation'], 'head': successor,
                        'policyDigest': marker['policyDigest'], 'change': None}
            if (read_relay_installation(manager.directory) != state or manager.config() != config
                    or _intent(manager.directory, state, current) != marker
                    or current['minimumProtocol'] != RELAY_DECISION_PROTOCOL or current['authority']['committed'] != prior
                    or current['authority']['pending'] != successor or staged['pending'] != expected
                    or staged['head'] != prior):
                raise ValueError('Relay successor-prekey FINALIZE evidence changed')
            before = json.loads(json.dumps(current))
            current['minimumProtocol'] = RELAY_SUCCESSOR_PREKEY_PROTOCOL
            current['authority'].update(committed=successor, pending=None)
            recovery._lineage_commit(before, current, 'ADVANCE')
            recovery._save_floor(current)
        policy.reconcile_committed(authority['generation'], successor)
        return {'status': 'migrated-closed', 'generation': authority['generation'], 'head': successor}
