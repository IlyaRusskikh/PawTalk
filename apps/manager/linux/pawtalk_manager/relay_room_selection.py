"""Select an exact prepared room volume without opening the retired Relay."""

from contextlib import contextmanager
import hashlib
import json
import sys
import time

from .config import lock, remove, save
from .controller import _relay_authority_head, _relay_authority_quarantined, _remaining_relay_host_window
from .relay_checkpoint import _hex
from .relay_checkpoint_archive import (
    _candidate_receipt_scope, _candidate_state, _read_room_candidate, _verify_room_candidate_membership,
    room_candidate_fingerprint, verify_relay_process_recovery_pair,
)
from .release import _read_relay_file, _read_relay_record, loads, read_relay_recovery_floor


_KIND = 'relay-room-selection'
_STATE_LIMIT = 4 * 1024 * 1024
_JOURNAL_LIMIT = _STATE_LIMIT + 8192
_LIMIT_KEYS = ('attachment_limit', 'byte_limit', 'room_byte_limit')


@contextmanager
def _selection_leases(controller):
    # The caller holds the ordinary Manager operation lock. Never wait for a
    # lifecycle process that might need this lock to finish its own work.
    with (controller.relay_recovery.reset_runtime_lease(),
          lock(controller.directory / 'relay-supervisor.lock', timeout=0)):
        yield


def _require_candidate_fingerprint(receipt, expected):
    if expected is not None and room_candidate_fingerprint(receipt) != expected:
        raise ValueError('The confirmed Community candidate changed')


def _prepared_candidate(controller, relay, previous, deadline, *, expected=None, expected_candidate=None):
    receipt = _read_room_candidate(controller)
    if receipt is None or receipt['phase'] != 'prepared' or (expected is not None and receipt != expected):
        raise ValueError('Select an exact prepared Relay room candidate')
    _require_candidate_fingerprint(receipt, expected_candidate)
    controller.runtime.names(previous)
    selected = _candidate_state(previous, _candidate_receipt_scope(relay, previous), receipt)
    _verify_room_candidate_membership(controller, relay, selected, receipt['restoreOperation'], deadline)
    return receipt, {**selected, 'relayRoomRestoreOperation': receipt['restoreOperation']}


def _check_selection_scope_locked(controller, request, previous, selected, selected_already):
    project, relay_id, generation, _ = request.binding
    record = controller.relay_recovery._read_scoped(project, generation, require_artifact=True, relay_id=relay_id)
    authority = record['authority']
    head = _relay_authority_head(authority['committed'])
    if (project != previous['project'] or authority.get('relayId') != relay_id or authority.get('pending') is not None
            or 'reset' in authority or 'genesisAvailable' in authority or controller._read_relay_reset_operation() is not None
            or (head['revision'], head['operation'], head['digest']) != request.head):
        raise ValueError('Relay room selection does not match the retired Host Anchor')
    state = _read_relay_file(controller.state_file, _STATE_LIMIT, 'installed Server state')
    if state is None:
        raise ValueError('Relay room selection has no installed Server state')
    if state == (json.dumps(selected, sort_keys=True) + '\n').encode():
        if selected_already and _relay_authority_quarantined(authority):
            return
    if hashlib.sha256(state).hexdigest() != request.state_binding or loads(state.decode('utf-8')) != previous:
        raise ValueError('Relay room selection does not match the installed Server state')


def _complete_selection_locked(controller, relay, receipt, selected, deadline):
    _remaining_relay_host_window(deadline, 'Community volume selection')
    controller.relay_recovery._quarantine_restore_locked()
    project, relay_id, generation, _ = relay.checkpoint.request.binding
    restore = {'schema': 1, 'phase': 'complete', 'project': project, 'image': selected['image'], 'volume': selected['volume'],
               'archiveSha256': receipt['roomSHA256'], 'previousRelayId': relay_id, 'previousGeneration': generation,
               'restoreOperation': receipt['restoreOperation']}
    # A complete import receipt only authorizes reset when installed.json
    # selects this volume and the selection journal is gone.
    save(controller.relay_restore_receipt, restore)
    save(controller.state_file, selected)
    remove(controller.journal)


def _selection_journal(controller):
    entry = _read_relay_record(controller.journal, _JOURNAL_LIMIT, 'Relay room selection')
    if entry is None:
        return None
    if (entry.keys() != {'schema', 'kind', 'phase', 'previous', 'candidate', 'limits'} or type(entry['schema']) is not int
            or entry['schema'] != 1 or entry['kind'] != _KIND or entry['phase'] != 'prepared'
            or not isinstance(entry['previous'], dict) or not isinstance(entry['candidate'], dict)
            or not _hex(entry['candidate'].get('checkpointOperation'), 32) or not isinstance(entry['limits'], dict)
            or entry['limits'].keys() != set(_LIMIT_KEYS)):
        raise ValueError('Unexpected Manager transaction during Relay room selection')
    return entry


def _resume_selection(controller, entry, deadline):
    previous = entry['previous']
    receipt = entry['candidate']
    expected = _read_room_candidate(controller)
    if expected is None or expected != receipt or expected['phase'] != 'prepared':
        raise ValueError('Pending Relay room selection has different candidate evidence')
    controller.runtime.names(previous)
    selected = _candidate_state(previous, {'sourceVolume': previous['volume'], 'image': previous['image'],
                                           'project': previous['project']}, receipt)
    selected['relayRoomRestoreOperation'] = receipt['restoreOperation']

    def check_scope(request):
        _check_selection_scope_locked(controller, request, previous, selected, selected_already=True)

    with verify_relay_process_recovery_pair(controller, receipt['checkpointOperation'], deadline=deadline,
                                           _check_scope=check_scope, _operation_locked=True, **entry['limits']) as (relay, _):
        _prepared_candidate(controller, relay, previous, deadline, expected=receipt)
        controller.runtime.require_retired_room_for_selection(previous, controller.config(), deadline=deadline)
        _complete_selection_locked(controller, relay, receipt, selected, deadline)
    return receipt


def _already_selected(controller, operation, deadline, expected_candidate):
    receipt = _read_room_candidate(controller)
    current = controller.state()
    if (receipt is None or receipt['phase'] != 'prepared' or receipt['checkpointOperation'] != operation
            or any(receipt[key] != current.get(key) for key in ('project', 'image', 'volume'))):
        return None
    floor = read_relay_recovery_floor(controller.directory)
    if floor is None or floor['schema'] != 2 or not _relay_authority_quarantined(floor['authority']):
        return None
    authority = floor['authority']
    restore = controller._relay_restore_for_reset(current, authority.get('relayId'), authority.get('generation'), None)
    if restore and restore['archiveSha256'] == receipt['roomSHA256'] and restore['restoreOperation'] == receipt['restoreOperation']:
        _require_candidate_fingerprint(receipt, expected_candidate)
        controller.runtime.verify_restored_volume(current, receipt['restoreOperation'], deadline=deadline)
        return receipt
    return None


def select_relay_recovery_community(controller, operation, *, deadline, expected_candidate=None, **limits):
    if sys.platform != 'linux':
        raise PermissionError('Relay room selection requires a local Linux Manager')
    controller.relay_recovery._require_admin()
    if (not _hex(operation, 32) or limits.keys() != set(_LIMIT_KEYS)
            or expected_candidate is not None and not _hex(expected_candidate, 64)):
        raise ValueError('Invalid Relay room selection arguments')
    with lock(controller.relay_recovery.lock_file, timeout=0), _selection_leases(controller):
        from .relay_checkpoint_storage import require_no_pending_wipe
        require_no_pending_wipe(controller.directory)
        entry = _selection_journal(controller)
        if entry is not None:
            if entry['candidate']['checkpointOperation'] != operation:
                raise ValueError('Complete the pending Relay room selection first')
            _require_candidate_fingerprint(entry['candidate'], expected_candidate)
            return _resume_selection(controller, entry, deadline)
        _remaining_relay_host_window(deadline, 'Community selection')
        completed = _already_selected(controller, operation, deadline, expected_candidate)
        if completed is not None:
            return completed
        with verify_relay_process_recovery_pair(controller, operation, deadline=deadline,
                                               _operation_locked=True, **limits) as (relay, _):
            previous = controller.state()
            receipt, selected = _prepared_candidate(controller, relay, previous, deadline, expected_candidate=expected_candidate)
            controller.runtime.require_retired_room_for_selection(previous, controller.config(), deadline=deadline)
            _remaining_relay_host_window(deadline, 'Community selection preparation')
            save(controller.journal, {'schema': 1, 'kind': _KIND, 'phase': 'prepared', 'previous': previous,
                                      'candidate': receipt, 'limits': limits})
            _complete_selection_locked(controller, relay, receipt, selected, deadline)
            return receipt


def recover_relay_room_selection(controller):
    """Resume a previously confirmed selection with the Manager operation lock held."""
    if sys.platform != 'linux':
        raise PermissionError('Relay room selection requires a local Linux Manager')
    controller.relay_recovery._require_admin()
    with _selection_leases(controller):
        entry = _selection_journal(controller)
        if entry is None:
            raise ValueError('Missing pending Relay room selection')
        return _resume_selection(controller, entry, time.monotonic() + 300)
