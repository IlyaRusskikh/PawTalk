"""Admit a protected Windows Relay recovery pair and import its detached room."""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
import secrets
import sqlite3
import sys
import tempfile

from .config import lock, save
from .controller import _relay_observation_integer, _remaining_relay_host_window
from .relay_checkpoint import _check_host_checkpoint_scope_locked, _hex
from .relay_checkpoint_archive import (
    _ArchiveReader, _candidate_receipt_scope, _candidate_state, _parse_relay_checkpoint_archive_stream,
    _read_recovery_pair, _valid_archive_deadline, _valid_archive_limits, _verify_room_archive_members,
)
from .relay_final_checkpoint import _LOCK_FILE, _STATE_FILE, _read_record
from .release import FLOOR_FILE, RELAY_PROVISIONED_FILE, _read_relay_record
from .windows_relay_archive_handles import open_windows_relay_evidence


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
def verify_windows_relay_recovery_pair(controller, operation_id, *, deadline, attachment_limit, byte_limit, room_byte_limit):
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
    with (lock(control / _LOCK_FILE, timeout=window),
          lock(controller.relay_recovery.lock_file, timeout=0), ExitStack() as resources, ExitStack() as pinned):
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
        _check_host_checkpoint_scope_locked(controller, expected.request)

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
        path = controller.directory / ('relay-windows-room-candidate-' + operation_id + '.json')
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
