"""Publish a protected Windows recovery pair for the exact retired writer."""

from contextlib import ExitStack
from dataclasses import replace
from io import BytesIO
import os
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

from .config import lock
from .controller import _relay_observation_integer, _remaining_relay_host_window
from .platforms import secure
from .relay_checkpoint import _check_host_checkpoint_scope_locked, _hex
from .relay_checkpoint_archive import (
    _ArchiveReader, _BoundedRoomArchiveOutput, _PAIR_FORMAT, _archive_component_name, _archive_entry, _archive_metadata,
    _encode_recovery_pair, _manifest_limit, _parse_manifest, _relay_archive_size_limit, _valid_archive_deadline, _valid_archive_limits,
    _verify_room_archive_members,
)
from .relay_final_checkpoint import _LOCK_FILE
from .release import FLOOR_FILE, RELAY_PROVISIONED_FILE
from .windows_relay_archive_handles import (
    _evidence_path, _kernel, _open_pinned, _ordinary_component, _read_windows_pinned_file, open_windows_relay_evidence,
)
from .windows_relay_recovery import _read_windows_checkpoint_locked, verify_windows_relay_recovery_pair


def _write_relay_archive(controller, target, checkpoint, deadline, attachment_limit, byte_limit):
    control = controller.directory
    prefix = ('relay-checkpoints', 'checkpoint-' + checkpoint.request.operation_id)
    with open_windows_relay_evidence(control, (*prefix, 'manifest.json')) as source:
        manifest = source.read(_manifest_limit(attachment_limit) + 1)
    components = _parse_manifest(manifest, checkpoint, attachment_limit, byte_limit)
    # The reader budgets the complete archive in addition to component bytes.
    with target.open('x+b') as stream:
        with tarfile.open(fileobj=_BoundedRoomArchiveOutput(stream, _relay_archive_size_limit(attachment_limit, byte_limit), deadline), mode='w|',
                          format=tarfile.USTAR_FORMAT, copybufsize=64 * 1024) as archive:
            metadata = _archive_metadata(checkpoint)
            _archive_entry(archive, 'checkpoint.json', len(metadata), BytesIO(metadata))
            _archive_entry(archive, 'manifest.json', len(manifest), BytesIO(manifest))
            for component in components:
                with open_windows_relay_evidence(control, (*prefix, *component.path[1:])) as source:
                    reader = _ArchiveReader(source, deadline)
                    _archive_entry(archive, _archive_component_name(component.path), component.size, reader)
                    if source.read(1) or reader.digest.hexdigest() != component.digest:
                        raise ValueError('Retained Windows Relay checkpoint component changed')
        return _sync_archive(stream, deadline)


def _sync_archive(stream, deadline):
    stream.flush()
    os.fsync(stream.fileno())
    size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    return size, _digest_archive(stream, size, deadline)


def _digest_archive(stream, size, deadline):
    reader = _ArchiveReader(stream, deadline)
    while reader.position < size:
        reader.read(min(64 * 1024, size - reader.position))
    return reader.digest.hexdigest()


def _archive_room_entries(api, path, prefix, archive, deadline):
    # The stopped-service lease excludes ordinary writers. These per-object
    # pins also reject aliases, hard links and reparse points in room data.
    with os.scandir('\\\\?\\' + str(path)) as entries:
        for item in entries:
            _remaining_relay_host_window(deadline, 'Windows retired Community room export')
            if not _ordinary_component(item.name) or len(prefix) >= 64:
                raise ValueError('Unsafe Windows Community export path')
            relative = (*prefix, item.name)
            if not prefix and item.name.casefold().startswith('relay-payload-') and item.name != item.name.lower():
                raise ValueError('Noncanonical Windows Relay payload directory')
            member = tarfile.TarInfo('/'.join(relative))
            child = path / item.name
            info = item.stat(follow_symlinks=False)
            if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError('Windows Community room contains a link')
            if stat.S_ISDIR(info.st_mode):
                handle = _open_pinned(api, child, directory=True, require_acl=False)
                try:
                    member.type, member.mode = tarfile.DIRTYPE, 0o700
                    archive.addfile(member)
                    _archive_room_entries(api, child, relative, archive, deadline)
                finally:
                    api.CloseHandle(handle)
            elif stat.S_ISREG(info.st_mode):
                with _read_windows_pinned_file(api, child, require_acl=False) as source:
                    member.mode = 0o600
                    member.size = os.fstat(source.fileno()).st_size
                    archive.addfile(member, _ArchiveReader(source, deadline))
            else:
                raise ValueError('Windows Community room contains an unsupported object')


def _write_room_archive(controller, target, checkpoint, deadline, byte_limit):
    state = controller.state()
    controller.runtime.check_relay_candidate_selection(state)
    directory = controller.runtime.data(state)
    api = _kernel()
    with target.open('x+b') as stream, ExitStack() as pins:
        for ancestor in (*reversed(directory.parents), directory):
            handle = _open_pinned(api, ancestor, directory=True, require_acl=False, data_owner=ancestor in (directory, directory.parent))
            pins.callback(api.CloseHandle, handle)
        with _read_windows_pinned_file(api, directory.with_name(directory.name + '.owner'), require_acl=False, data_owner=True) as owner:
            if owner.read(64) != state['project'].encode('ascii'):
                raise ValueError('Windows Community volume owner does not match installed state')
        _, relay_id, generation, _ = checkpoint.request.binding
        payload = directory / ('relay-payload-' + relay_id + '-' + generation)
        api.CloseHandle(_open_pinned(api, payload, directory=True, require_acl=False, data_owner=True))
        for suffix in ('-journal', '-wal', '-shm'):
            try:
                (directory / ('membership-v2.sqlite' + suffix)).lstat()
            except FileNotFoundError:
                continue
            raise ValueError('Windows Community membership database has an unresolved journal')
        with tarfile.open(fileobj=_BoundedRoomArchiveOutput(stream, byte_limit, deadline), mode='w|',
                          format=tarfile.PAX_FORMAT, copybufsize=64 * 1024) as archive:
            _archive_room_entries(api, directory, (), archive, deadline)
        stream.flush()
        _verify_room_archive_members(stream, deadline, windows=True)
        return _sync_archive(stream, deadline)


def publish_windows_relay_recovery_pair(controller, operation, *, stopped_window, deadline, attachment_limit, byte_limit, room_byte_limit):
    """Publish only from a durable retired checkpoint and the fenced installed room.

    The caller is the native Manager owner. It authenticates the protected
    root and keeps the exclusive enrolled service lease for the full call.
    """
    if sys.platform != 'win32':
        raise PermissionError('Windows Relay recovery export requires Windows Manager')
    controller.relay_recovery._require_admin()
    if (not _hex(operation, 32) or not _valid_archive_deadline(deadline) or not _valid_archive_limits(attachment_limit, byte_limit)
            or not _relay_observation_integer(room_byte_limit)):
        raise ValueError('Invalid Windows Relay recovery export scope')
    control = controller.directory
    exports = control / 'relay-exports'
    pair = exports / ('relay-room-' + operation)
    relay_target = exports / ('relay-checkpoint-' + operation + '.tar')
    with stopped_window():
        if pair.exists():
            with verify_windows_relay_recovery_pair(controller, operation, deadline=deadline, attachment_limit=attachment_limit,
                                                    byte_limit=byte_limit, room_byte_limit=room_byte_limit):
                return pair / 'pair.json'
        with (lock(control / _LOCK_FILE, timeout=_remaining_relay_host_window(deadline, 'Windows recovery export')),
              lock(controller.relay_recovery.lock_file, timeout=0)):
            retired = _read_windows_checkpoint_locked(control)
            if (retired.phase != 'retired' or retired.revision <= 1 or retired.request.operation_id != operation
                    or controller._read_relay_reset_operation() is not None):
                raise ValueError('Windows Relay checkpoint is not the exact retired operation')
            for name in (controller.state_file.name, FLOOR_FILE, RELAY_PROVISIONED_FILE):
                with open_windows_relay_evidence(control, (name,)):
                    pass
            _check_host_checkpoint_scope_locked(controller, retired.request)
            try:
                exports.mkdir()
            except FileExistsError:
                pass
            else:
                secure(exports)
            _, destination = _evidence_path(control, ('relay-exports',))
            api = _kernel()
            api.CloseHandle(_open_pinned(api, destination, directory=True, require_acl=True))
            with tempfile.TemporaryDirectory(prefix='.relay-export-', dir=exports) as temporary:
                stage = Path(temporary)
                room = stage / 'room'
                room.mkdir()
                checkpoint = replace(retired, phase='final', revision=retired.revision - 1)
                relay_size, relay_hash = _write_relay_archive(controller, stage/'relay.tar', checkpoint, deadline, attachment_limit, byte_limit)
                room_size, room_hash = _write_room_archive(controller, room/'room.tar', retired, deadline, room_byte_limit)
                receipt = {'format': _PAIR_FORMAT, 'checkpointOperation': operation, 'checkpointRevision': retired.revision,
                           'roomBytes': room_size, 'roomSHA256': room_hash, 'relaySHA256': relay_hash}
                with (room/'pair.json').open('xb') as stream:
                    stream.write(_encode_recovery_pair(receipt))
                    stream.flush()
                    os.fsync(stream.fileno())
                secure(stage)
                if _read_windows_checkpoint_locked(control) != retired:
                    raise ValueError('Windows Relay checkpoint changed during export')
                _check_host_checkpoint_scope_locked(controller, retired.request)
                _remaining_relay_host_window(deadline, 'Windows recovery pair publication')
                try:
                    (stage/'relay.tar').rename(relay_target)
                except FileExistsError:
                    # A prior attempt may have installed only the Relay half.
                    with open_windows_relay_evidence(control, ('relay-exports', relay_target.name)) as stream:
                        if os.fstat(stream.fileno()).st_size != relay_size or _digest_archive(stream, relay_size, deadline) != relay_hash:
                            raise ValueError('Existing Windows Relay archive has different checkpoint bytes')
                room.rename(pair)
        return pair / 'pair.json'
