"""Admit a protected Windows Relay recovery pair and import its detached room."""

from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import replace
import secrets
import sqlite3
import sys
import tempfile

from .config import lock, remove, save
from .controller import _relay_authority_quarantined, _relay_observation_integer, _remaining_relay_host_window
from .native import _pin_candidate_directory
from .relay_checkpoint import _check_host_checkpoint_scope_locked, _hex
from .relay_checkpoint_archive import (
    _ArchiveReader, _candidate_receipt_scope, _candidate_state, _parse_relay_checkpoint_archive_stream,
    _read_recovery_pair, _valid_archive_deadline, _valid_archive_limits, _verify_room_archive_members,
)
from .relay_final_checkpoint import _LOCK_FILE, _STATE_FILE, _read_record
from .relay_room_selection import _LIMIT_KEYS, _STATE_LIMIT, _check_selection_scope_locked
from .release import FLOOR_FILE, RELAY_PROVISIONED_FILE, _read_relay_record, read_relay_recovery_floor
from .windows_relay_archive_handles import open_windows_relay_evidence


WINDOWS_SELECTION_KIND = 'windows-relay-room-selection'
_RUNTIME_LIMIT = _STATE_LIMIT + 65536


def _read_windows_checkpoint_locked(control):
    # A retired publication is complete. Replaying SQLite's rollback journal
    # here would change the evidence that the Manager is trying to authenticate.
    for suffix in ('-journal', '-wal', '-shm'):
        try:
            (control / (_STATE_FILE + suffix)).lstat()
        except FileNotFoundError:
            continue
        raise ValueError('Unexpected Windows Relay checkpoint journal')
    path = control / _STATE_FILE
    with (open_windows_relay_evidence(control, (_STATE_FILE,)),
          closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as database):
        database.execute('PRAGMA trusted_schema=OFF')
        return _read_record(database)


@contextmanager
def verify_windows_relay_recovery_pair(controller, operation_id, *, deadline, attachment_limit, byte_limit, room_byte_limit,
                                       _check_scope=None, _operation_locked=False):
    """Hold an exact retired pair for a qualified local Manager installation.

    The trusted caller already owns the Manager root from which lock files
    can be opened. The paired archive does not authorize volume selection.
    """
    if sys.platform != 'win32':
        raise PermissionError('Relay recovery pair verification requires Windows Manager')
    controller.relay_recovery._require_admin()
    if (not _hex(operation_id, 32) or not _valid_archive_deadline(deadline)
            or not _valid_archive_limits(attachment_limit, byte_limit) or not _relay_observation_integer(room_byte_limit)):
        raise ValueError('Invalid Windows Relay recovery pair limits or operation')
    control = controller.directory
    pair = ('relay-exports', 'relay-room-' + operation_id)
    window = _remaining_relay_host_window(deadline, 'Windows recovery pair verification')
    operation_lock = nullcontext() if _operation_locked else lock(controller.relay_recovery.lock_file, timeout=0)
    with (lock(control / _LOCK_FILE, timeout=0 if _operation_locked else window),
          operation_lock, ExitStack() as resources, ExitStack() as pinned):
        if controller._read_relay_reset_operation() is not None:
            raise ValueError('Complete the pending Relay generation reset before recovery')
        for name in (controller.state_file.name, FLOOR_FILE, RELAY_PROVISIONED_FILE):
            pinned.enter_context(open_windows_relay_evidence(control, (name,)))
        with open_windows_relay_evidence(control, (*pair, 'pair.json')) as manifest:
            receipt = _read_recovery_pair(manifest, operation_id, room_byte_limit)
        staged_relay = resources.enter_context(tempfile.TemporaryFile(dir=control))
        archive = ('relay-exports', 'relay-checkpoint-' + operation_id + '.tar')
        with open_windows_relay_evidence(control, archive) as stream:
            relay = _parse_relay_checkpoint_archive_stream(stream, staged_relay, deadline=deadline,
                                                           attachment_limit=attachment_limit, byte_limit=byte_limit)
        expected = replace(relay.checkpoint, phase='retired', revision=relay.checkpoint.revision + 1)
        if (expected.request.operation_id != operation_id or relay.archive_sha256 != receipt['relaySHA256']
                or expected.revision != receipt['checkpointRevision'] or _read_windows_checkpoint_locked(control) != expected):
            raise ValueError('Windows Relay archive does not match the exact retired checkpoint')
        if _check_scope is None:
            _check_host_checkpoint_scope_locked(controller, expected.request)
        else:
            _check_scope(expected.request)

        room = resources.enter_context(tempfile.TemporaryFile(dir=control))
        with open_windows_relay_evidence(control, (*pair, 'room.tar')) as source:
            reader = _ArchiveReader(source, deadline)
            while reader.position < receipt['roomBytes']:
                chunk = reader.read(min(64 * 1024, receipt['roomBytes'] - reader.position))
                if room.write(chunk) != len(chunk):
                    raise OSError('Incomplete private Windows Community archive stage')
            if source.read(1) or reader.digest.hexdigest() != receipt['roomSHA256']:
                raise ValueError('Windows Community archive does not match its recovery pair')
        room.flush()
        _verify_room_archive_members(room, deadline, windows=True)
        room.seek(0)
        # NTFS read-only directory pins can block atomic publication of a
        # candidate record in this control directory. Import uses only the
        # private stages, with both Manager locks still held.
        pinned.close()
        yield replace(relay, room_sha256=receipt['roomSHA256']), room


def import_windows_relay_recovery_candidate(controller, operation_id, *, deadline, **limits):
    """Publish an imported candidate for subsequent detached native verification."""
    with verify_windows_relay_recovery_pair(controller, operation_id, deadline=deadline, **limits) as (relay, room):
        current = controller.state()
        controller.runtime.names(current)
        scope = _candidate_receipt_scope(relay, current)
        path = _candidate_path(controller, operation_id)
        receipt = _read_relay_record(path, 4096, 'Windows Relay room candidate record')
        if receipt is None:
            receipt = {**scope, 'phase': 'importing', 'restoreOperation': secrets.token_hex(32),
                       'volume': current['project'] + '-restore-' + secrets.token_hex(6)}
            save(path, receipt)
        elif (receipt.keys() != {*scope, 'phase', 'restoreOperation', 'volume'}
              or receipt['phase'] not in ('importing', 'imported')
              or not _hex(receipt['restoreOperation'], 64) or not isinstance(receipt['volume'], str)
              or any(receipt[key] != value for key, value in scope.items())):
            raise ValueError('Windows Relay candidate belongs to different recovery evidence')
        candidate = _candidate_state(current, scope, receipt)
        token = receipt['restoreOperation']
        if receipt['phase'] == 'imported':
            controller.runtime.verify_restored_volume(candidate, token)
            return receipt

        directory = controller.runtime.data(candidate)
        try:
            directory.lstat()
        except FileNotFoundError:
            controller.runtime.import_backup(candidate, room, restore_operation=token, deadline=deadline)
        controller.runtime.verify_restored_volume(candidate, token)
        _remaining_relay_host_window(deadline, 'Windows Relay candidate record publication')
        receipt = {**receipt, 'phase': 'imported'}
        save(path, receipt)
        return receipt


def _candidate_path(controller, operation_id):
    return controller.directory / ('relay-windows-room-candidate-' + operation_id + '.json')


def select_windows_relay_recovery_community(controller, operation_id, *, stopped_window, verify_candidate, deadline, **limits):
    """Select under the caller's native stopped-service and exclusive fence lease.

    The native owner must authenticate the protected Manager root, hold writer
    exclusion for the entire context, and verify using the qualified Server.
    This function is private to that owner and cannot open or start a service.
    """
    if sys.platform != 'win32':
        raise PermissionError('Relay room selection requires Windows Manager')
    controller.relay_recovery._require_admin()
    if not _hex(operation_id, 32) or limits.keys() != set(_LIMIT_KEYS) or not _valid_archive_deadline(deadline):
        raise ValueError('Invalid Windows Relay room selection arguments')
    with stopped_window(), lock(controller.relay_recovery.lock_file, timeout=0):
        return _select_windows_room_locked(controller, operation_id, verify_candidate, deadline, limits)


def _select_windows_room_locked(controller, operation_id, verify_candidate, deadline, limits):
    journal = _read_relay_record(controller.journal, _RUNTIME_LIMIT + 8192, 'Windows Relay room selection')
    receipt = _read_relay_record(_candidate_path(controller, operation_id), 4096, 'Windows Relay room candidate record')
    if (receipt is None or receipt.get('phase') != 'imported' or receipt.get('checkpointOperation') != operation_id
            or not _hex(receipt.get('restoreOperation'), 64) or not isinstance(receipt.get('volume'), str)):
        raise ValueError('Select an exact imported Windows Relay room candidate')
    current = controller.state()
    runtime_path = controller.directory / 'runtime.json'
    runtime = _read_relay_record(runtime_path, _RUNTIME_LIMIT, 'Windows Community runtime')
    config = controller.config()
    existing_restore = _read_relay_record(controller.relay_restore_receipt, 4096, 'Windows Relay restore receipt')
    completed = journal is None and current.get('volume') == receipt['volume']
    if journal is None:
        previous = current
        if completed:
            previous = {**current, 'volume': receipt.get('sourceVolume')}
    else:
        if (journal.keys() != {'schema', 'kind', 'phase', 'previous', 'candidate', 'limits', 'config', 'previousRestore'}
                or type(journal['schema']) is not int or journal['schema'] != 1 or journal['kind'] != WINDOWS_SELECTION_KIND
                or journal['phase'] != 'prepared' or not isinstance(journal['previous'], dict)
                or journal['candidate'] != receipt or journal['limits'] != limits or journal['config'] != config):
            raise ValueError('Pending Manager transaction does not match Windows Relay room selection')
        previous = journal['previous']
    controller.runtime.names(previous)
    selected = _candidate_state(previous, {'sourceVolume': previous['volume'], 'image': previous['image'],
                                           'project': previous['project']}, receipt)
    selected['relayRoomRestoreOperation'] = receipt['restoreOperation']
    old_runtime = {'state': previous, 'config': config}
    new_runtime = {'state': selected, 'config': config}
    allowed_runtime = (new_runtime,) if current == selected else (old_runtime, new_runtime) if journal else (old_runtime,)
    if runtime not in allowed_runtime or (completed and current != selected):
        raise ValueError('Windows Community runtime does not match the selection transaction')

    def check_scope(request):
        _check_selection_scope_locked(controller, request, previous, selected, selected_already=True)
        if runtime == new_runtime and not _relay_authority_quarantined(read_relay_recovery_floor(controller.directory)['authority']):
            raise ValueError('Windows Community runtime advanced without Relay quarantine')

    with verify_windows_relay_recovery_pair(controller, operation_id, deadline=deadline, _operation_locked=True,
                                            _check_scope=check_scope if journal is not None or completed else None,
                                            **limits) as (relay, _):
        scope = _candidate_receipt_scope(relay, previous)
        if receipt.keys() != {*scope, 'phase', 'restoreOperation', 'volume'}:
            raise ValueError('Windows Relay candidate belongs to different recovery evidence')
        _candidate_state(previous, scope, receipt)
        project, relay_id, generation, _ = relay.checkpoint.request.binding
        restore = {'schema': 1, 'phase': 'complete', 'project': project, 'image': selected['image'], 'volume': selected['volume'],
                   'archiveSha256': receipt['roomSHA256'], 'previousRelayId': relay_id, 'previousGeneration': generation,
                   'restoreOperation': receipt['restoreOperation']}
        if (completed or runtime == new_runtime) and existing_restore != restore:
            raise ValueError('Missing exact Windows Relay restore receipt for the selected runtime')
        if journal is not None and existing_restore not in (journal['previousRestore'], restore):
            raise ValueError('Windows Relay restore receipt diverged during selection')
        with _pin_candidate_directory(controller.runtime.data(selected)):
            controller.runtime.verify_restored_volume(selected, receipt['restoreOperation'])
            verify_candidate(relay, selected, receipt['restoreOperation'], deadline)
            controller.runtime.relay_launch_files(selected)
            _remaining_relay_host_window(deadline, 'Windows Community volume selection')
            if completed:
                return receipt
            if journal is None:
                save(controller.journal, {'schema': 1, 'kind': WINDOWS_SELECTION_KIND, 'phase': 'prepared', 'previous': previous,
                                          'candidate': receipt, 'limits': limits, 'config': config, 'previousRestore': existing_restore})
            controller.relay_recovery._quarantine_restore_locked()
            save(controller.relay_restore_receipt, restore)
            save(runtime_path, new_runtime)
            save(controller.state_file, selected)
            remove(controller.journal)
    return receipt
