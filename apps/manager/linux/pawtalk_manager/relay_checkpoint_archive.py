"""Export one verified Relay checkpoint from private Manager storage."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import hashlib
from io import BufferedReader, BytesIO, RawIOBase
import json
import math
import os
import secrets
import stat
import sys
import tarfile
import tempfile
from types import MappingProxyType
from typing import BinaryIO, Mapping

from .config import lock
from .controller import _relay_observation_integer, _remaining_relay_host_window
from .relay_checkpoint import (
    RelayCheckpointComponent, _check_host, _check_host_checkpoint_scope_locked, _check_host_locked, _check_owner, _hex,
)
from .relay_checkpoint_storage import _mount_identity, _open_directory, _valid_component
from .relay_checkpoint_wire import _CONTROL_LIMIT, _MAC_SIZE, _WIRE_FRAME_LIMIT, with_relay_process_checkpoint
from .relay_final_checkpoint import (
    _CheckpointRecord, _LOCK_FILE, _STATE_LIMIT, _manifest_bytes, _parse_checkpoint_record, _read_durable_checkpoint_record,
)
from .release import loads


_ARCHIVE_FORMAT = 'pawtalk-relay-recovery-evidence-v2'
_METADATA_LIMIT = _STATE_LIMIT + 128


class RelayCheckpointExportResumeUnknown(RuntimeError):
    """The archive is durable, but resumption did not complete as confirmed."""

    def __init__(self, archive_path):
        super().__init__('Relay checkpoint archive saved with no confirmed write resumption')
        self.archive_path = archive_path


class RelayCheckpointExportRetirementUnknown(RuntimeError):
    def __init__(self, archive_path):
        super().__init__('Relay checkpoint archive saved with no confirmed writer retirement')
        self.archive_path = archive_path


class RelayCheckpointRoomExportFailed(RuntimeError):
    def __init__(self, archive_path):
        super().__init__('Relay checkpoint saved without its paired Community backup')
        self.archive_path = archive_path


def _open_retained_file(parent, name, mount):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _mount_identity(fd) != mount
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o600)):
            raise ValueError('Unqualified retained Relay archive file')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def _manifest_limit(attachment_limit):
    return 4096 + 256 * attachment_limit


def _read_manifest(source, mount, checkpoint, attachment_limit, byte_limit):
    limit = _manifest_limit(attachment_limit)
    with _open_retained_file(source, 'manifest.json', mount) as stream:
        raw = stream.read(limit + 1)
    return raw, _parse_manifest(raw, checkpoint, attachment_limit, byte_limit)


def _parse_manifest(raw, checkpoint, attachment_limit, byte_limit):
    if len(raw) > _manifest_limit(attachment_limit) or hashlib.sha256(raw).hexdigest() != checkpoint.manifest_digest:
        raise ValueError('Retained Relay archive manifest does not match the committed record')
    entries = json.loads(raw.decode('ascii'))
    if type(entries) is not list or not 2 <= len(entries) <= attachment_limit + 2:
        raise ValueError('Invalid retained Relay archive manifest')
    files, paths, total = [], set(), 0
    for entry in entries:
        if type(entry) is not list or len(entry) != 3:
            raise ValueError('Invalid retained Relay archive component')
        path, size, digest = entry
        if type(path) is not list or not _relay_observation_integer(size) or not _hex(digest, 64):
            raise ValueError('Invalid retained Relay archive component')
        path = tuple(path)
        if _valid_component(path) != checkpoint.request.operation_id or path in paths:
            raise ValueError('Mixed or duplicate retained Relay archive component')
        total += size
        if total > byte_limit:
            raise ValueError('Retained Relay archive exceeds the export byte limit')
        paths.add(path)
        files.append(RelayCheckpointComponent(path, size, digest))
    operation = checkpoint.request.operation_id
    root = 'checkpoint-' + operation
    if (raw != _manifest_bytes(files) or (root, operation, 'membership.sqlite') not in paths
            or (root, 'broker.snapshot') not in paths):
        raise ValueError('Incomplete retained Relay archive manifest')
    return tuple(files)


def _archive_header(name, size):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.mode = 0o600
    return entry


def _archive_entry(archive, name, size, stream):
    archive.addfile(_archive_header(name, size), stream)


def _archive_metadata(checkpoint):
    return json.dumps({'format': _ARCHIVE_FORMAT, 'checkpoint': json.loads(checkpoint.encode())},
                      separators=(',', ':'), sort_keys=True).encode('ascii')


def _archive_component_name(path):
    return '/'.join(('data', *path[1:]))


def _valid_archive_limits(attachment_limit, byte_limit):
    return (_relay_observation_integer(byte_limit) and type(attachment_limit) is int
            and 0 < attachment_limit <= (_WIRE_FRAME_LIMIT - _CONTROL_LIMIT - _MAC_SIZE) // 192)


def _valid_archive_deadline(deadline):
    return type(deadline) in (int, float) and math.isfinite(deadline)


class _VerifiedArchiveInput:
    def __init__(self, stream, require_current, deadline):
        self.stream = stream
        self.require_current = require_current
        self.deadline = deadline
        self.digest = hashlib.sha256()

    def read(self, count):
        _check_owner(self.require_current, self.deadline)
        data = self.stream.read(count)
        self.digest.update(data)
        return data


def _copy_component(archive, source, mount, component, require_current, deadline):
    with ExitStack() as resources:
        parent = source
        if len(component.path) == 3:
            parent = _open_directory(component.path[1], source, 0, mount)
            resources.callback(os.close, parent)
        stream = resources.enter_context(_open_retained_file(parent, component.path[-1], mount))
        if os.fstat(stream.fileno()).st_size != component.size:
            raise ValueError('Retained Relay archive component changed size')
        verified = _VerifiedArchiveInput(stream, require_current, deadline)
        _archive_entry(archive, _archive_component_name(component.path), component.size, verified)
        if verified.read(1) or verified.digest.hexdigest() != component.digest:
            raise ValueError('Retained Relay archive component changed bytes')


def export_relay_checkpoint(controller, checkpoint, require_current, *, deadline, attachment_limit, byte_limit):
    """Publish an archive while the matching final checkpoint is held live.

    This is Relay recovery evidence. The archive does not carry the Host
    Anchor, private runtime keys or permission to reopen an old generation.
    """
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise PermissionError('Relay checkpoint export requires Linux host Manager')
    controller.relay_recovery._require_admin()
    if (not isinstance(checkpoint, _CheckpointRecord) or checkpoint.phase != 'final'
            or not callable(require_current) or not _valid_archive_deadline(deadline)
            or not _valid_archive_limits(attachment_limit, byte_limit)):
        raise ValueError('Invalid Relay checkpoint export scope')

    def check_state():
        _check_owner(require_current, deadline)
        if _read_durable_checkpoint_record(controller, deadline) != checkpoint:
            raise ValueError('Relay checkpoint is no longer the exact durable final record')

    with lock(controller.directory / _LOCK_FILE, timeout=_remaining_relay_host_window(deadline, 'archive')), ExitStack() as resources:
        check_state()
        _check_host(controller, checkpoint.request, require_current, deadline)
        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        info = os.fstat(manager)
        if (info.st_uid, info.st_gid) != (0, 0) or info.st_mode & 0o022:
            raise ValueError('Unqualified Relay checkpoint Manager directory')
        mount = _mount_identity(manager)
        retained = _open_directory('relay-checkpoints', manager, 0, mount)
        resources.callback(os.close, retained)
        operation = checkpoint.request.operation_id
        source = _open_directory('checkpoint-' + operation, retained, 0, mount)
        resources.callback(os.close, source)
        raw, components = _read_manifest(source, mount, checkpoint, attachment_limit, byte_limit)
        try:
            os.mkdir('relay-exports', 0o700, dir_fd=manager)
        except FileExistsError:
            pass
        destination = _open_directory('relay-exports', manager, 0, mount)
        resources.callback(os.close, destination)
        os.fsync(manager)
        temporary = '.archive-' + secrets.token_hex(16)
        final = 'relay-checkpoint-' + operation + '.tar'
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=destination)
        linked = False
        pending = True
        try:
            with os.fdopen(fd, 'wb') as stream:
                with tarfile.open(fileobj=stream, mode='w|', format=tarfile.USTAR_FORMAT, copybufsize=64 * 1024) as archive:
                    envelope = _archive_metadata(checkpoint)
                    _archive_entry(archive, 'checkpoint.json', len(envelope), BytesIO(envelope))
                    _archive_entry(archive, 'manifest.json', len(raw), BytesIO(raw))
                    for component in components:
                        _copy_component(archive, source, mount, component, require_current, deadline)
                stream.flush()
                os.fsync(stream.fileno())
            with lock(controller.relay_recovery.lock_file, timeout=_remaining_relay_host_window(deadline, 'archive')):
                check_state()
                _check_host_locked(controller, checkpoint.request, require_current, deadline)
                os.link(temporary, final, src_dir_fd=destination, dst_dir_fd=destination, follow_symlinks=False)
                linked = True
                os.unlink(temporary, dir_fd=destination)
                pending = False
                os.fsync(destination)
                _check_owner(require_current, deadline)
        except BaseException:
            if linked:
                os.unlink(final, dir_fd=destination)
                os.fsync(destination)
            raise
        finally:
            if pending:
                os.unlink(temporary, dir_fd=destination)
                os.fsync(destination)
        return controller.directory / 'relay-exports' / final


def export_relay_process_checkpoint(controller, listener, process, *, binding, head, state_binding, secret,
                                    attachment_limit, byte_limit, broker_limit, deadline, require_paused,
                                    staging_fd=None, retire_writer=False):
    """Run the archive operation for an explicitly started checkpoint job."""
    archive = None
    try:
        with with_relay_process_checkpoint(
                controller, listener, process, binding=binding, head=head, state_binding=state_binding, secret=secret,
                attachment_limit=attachment_limit, total_limit=byte_limit, broker_limit=broker_limit,
                deadline=deadline, require_paused=require_paused, staging_fd=staging_fd,
                retire_writer=retire_writer) as (checkpoint, require_current):
            archive = export_relay_checkpoint(controller, checkpoint, require_current, deadline=deadline,
                                              attachment_limit=attachment_limit, byte_limit=byte_limit)
    except Exception as error:
        if archive is not None:
            failure = RelayCheckpointExportRetirementUnknown if retire_writer else RelayCheckpointExportResumeUnknown
            raise failure(archive) from error
        raise
    return archive


def export_relay_process_recovery_pair(controller, listener, process, *, deadline, attachment_limit, byte_limit,
                                       room_byte_limit, **capture):
    """Publish a Relay archive and its stopped Community volume as one recovery pair."""
    if not _relay_observation_integer(room_byte_limit):
        raise ValueError('Invalid retired Relay room archive byte limit')
    archive = export_relay_process_checkpoint(controller, listener, process, deadline=deadline,
                                              attachment_limit=attachment_limit, byte_limit=byte_limit,
                                              retire_writer=True, **capture)
    try:
        return _export_retired_relay_room_pair(controller, archive, process, deadline=deadline,
                                              attachment_limit=attachment_limit, byte_limit=byte_limit,
                                              room_byte_limit=room_byte_limit)
    except Exception as error:
        raise RelayCheckpointRoomExportFailed(archive) from error


def _export_retired_relay_room_pair(controller, archive, process, *, deadline, attachment_limit, byte_limit, room_byte_limit):
    with (_with_current_relay_checkpoint_archive(controller, archive, deadline=deadline,
                                                 attachment_limit=attachment_limit, byte_limit=byte_limit,
                                                 require_retired=True) as verified, ExitStack() as resources):
        installed = controller.state()
        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        mount = _mount_identity(manager)
        exports = _open_directory('relay-exports', manager, 0, mount)
        resources.callback(os.close, exports)
        leaf = 'relay-room-' + verified.checkpoint.request.operation_id
        os.mkdir(leaf, 0o700, dir_fd=exports)
        pair = None
        try:
            pair = _open_directory(leaf, exports, 0, mount)
            flags = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR
            with os.fdopen(os.open('room.tar', flags, 0o600, dir_fd=pair), 'w+b') as room:
                controller.runtime.export_retired_relay_volume(installed, room, process=process, deadline=deadline,
                                                               byte_limit=room_byte_limit)
                room.flush()
                size = os.fstat(room.fileno()).st_size
                if not 0 < size <= room_byte_limit:
                    raise ValueError('Retired Relay Community volume archive size is invalid')
                room.seek(0)
                digest = _ArchiveReader(room, deadline)
                remaining = size
                while remaining:
                    remaining -= len(digest.read(min(64 * 1024, remaining)))
                os.fsync(room.fileno())
            receipt = {'format': 'pawtalk-relay-room-recovery-pair-v1', 'roomSHA256': digest.digest.hexdigest(),
                       'relaySHA256': verified.archive_sha256, 'roomBytes': size,
                       'checkpointRevision': verified.checkpoint.revision + 1,
                       'checkpointOperation': verified.checkpoint.request.operation_id}
            with os.fdopen(os.open('.pair.json', flags, 0o600, dir_fd=pair), 'wb') as stream:
                stream.write(json.dumps(receipt, separators=(',', ':'), sort_keys=True).encode('ascii'))
                stream.flush()
                os.fsync(stream.fileno())
            _remaining_relay_host_window(deadline, 'retired Relay room export')
            os.rename('.pair.json', 'pair.json', src_dir_fd=pair, dst_dir_fd=pair)
            os.fsync(pair)
            os.fsync(exports)
        except BaseException:
            if pair is not None:
                for name in ('.pair.json', 'pair.json', 'room.tar'):
                    try:
                        os.unlink(name, dir_fd=pair)
                    except FileNotFoundError:
                        pass
            os.rmdir(leaf, dir_fd=exports)
            os.fsync(exports)
            raise
        finally:
            if pair is not None:
                os.close(pair)
        return controller.directory / 'relay-exports' / leaf / 'pair.json'


class _ArchiveReader:
    def __init__(self, stream, deadline):
        self.stream = stream
        self.deadline = deadline
        self.position = 0
        self.digest = hashlib.sha256()

    def read(self, count):
        _remaining_relay_host_window(self.deadline, 'archive verification')
        data = self.stream.read(count)
        if len(data) != count:
            raise ValueError('Truncated Relay checkpoint archive')
        self.position += len(data)
        self.digest.update(data)
        return data

    def member(self, expected, maximum, size=None):
        raw = self.read(tarfile.BLOCKSIZE)
        try:
            info = tarfile.TarInfo.frombuf(raw, 'ascii', 'strict')
        except (tarfile.HeaderError, UnicodeError) as error:
            raise ValueError('Invalid Relay checkpoint archive header') from error
        if (info.name != expected or not info.isreg() or not 0 < info.size <= maximum
                or (size is not None and info.size != size)
                or raw != _archive_header(expected, info.size).tobuf(tarfile.USTAR_FORMAT, 'ascii', 'strict')):
            raise ValueError('Unexpected or noncanonical Relay checkpoint archive member')
        return info.size

    def end_member(self, size):
        padding = (-size) % tarfile.BLOCKSIZE
        if self.read(padding) != bytes(padding):
            raise ValueError('Invalid Relay checkpoint archive padding')

    def finish(self):
        minimum = 2 * tarfile.BLOCKSIZE
        padding = minimum + (-(self.position + minimum)) % tarfile.RECORDSIZE
        if self.read(padding) != bytes(padding) or self.stream.read(1):
            raise ValueError('Unexpected data after Relay checkpoint archive')
        return self.digest.hexdigest()


class _StagedComponentReader(RawIOBase):
    def __init__(self, staged, offset, size):
        self._staged = staged
        self._offset = offset
        self._remaining = size

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.closed or self._staged.closed:
            raise ValueError('Private Relay checkpoint stage is closed')
        count = min(self._remaining, 64 * 1024, len(buffer))
        if count == 0:
            return 0
        data = os.pread(self._staged.fileno(), count, self._offset)
        if len(data) != count:
            raise ValueError('Truncated private Relay checkpoint stage')
        buffer[:count] = data
        self._offset += count
        self._remaining -= count
        return count


@dataclass(frozen=True)
class _VerifiedRelayCheckpointArchive:
    checkpoint: _CheckpointRecord
    components: tuple[RelayCheckpointComponent, ...]
    archive_sha256: str
    _staged: BinaryIO
    _offsets: Mapping[tuple[str, ...], tuple[int, int]]

    @contextmanager
    def open_component(self, path):
        if self._staged.closed or path not in self._offsets:
            raise ValueError('No such staged Relay checkpoint component')
        offset, size = self._offsets[path]
        with BufferedReader(_StagedComponentReader(self._staged, offset, size)) as stream:
            yield stream


@contextmanager
def verify_relay_checkpoint_archive(controller, path, *, deadline, attachment_limit, byte_limit):
    """Stage the exact bounded archive bytes as historical recovery evidence.

    The returned component streams refer only to the unnamed private stage.
    Archive integrity cannot authenticate its origin or authorize restore.
    """
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise PermissionError('Relay checkpoint archive verification requires Linux host Manager')
    controller.relay_recovery._require_admin()
    if not _valid_archive_deadline(deadline) or not _valid_archive_limits(attachment_limit, byte_limit):
        raise ValueError('Invalid Relay checkpoint archive limits')
    _remaining_relay_host_window(deadline, 'archive verification')
    with ExitStack() as resources:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stream = resources.enter_context(os.fdopen(fd, 'rb'))
        original = os.fstat(fd)
        overhead = _METADATA_LIMIT + _manifest_limit(attachment_limit) + (attachment_limit + 4) * 1024 + 2 * tarfile.RECORDSIZE
        if (not stat.S_ISREG(original.st_mode) or original.st_nlink != 1 or not 0 < original.st_size <= byte_limit + overhead):
            raise ValueError('Unqualified or oversized Relay checkpoint archive')
        reader = _ArchiveReader(stream, deadline)
        size = reader.member('checkpoint.json', _METADATA_LIMIT)
        envelope = reader.read(size)
        reader.end_member(size)
        metadata = loads(envelope.decode('ascii'))
        if type(metadata) is not dict or metadata.keys() != {'format', 'checkpoint'} or metadata['format'] != _ARCHIVE_FORMAT:
            raise ValueError('Invalid Relay checkpoint archive metadata')
        checkpoint = _parse_checkpoint_record(metadata['checkpoint'])
        if checkpoint.phase != 'final' or envelope != _archive_metadata(checkpoint):
            raise ValueError('Invalid historical Relay checkpoint record')
        size = reader.member('manifest.json', _manifest_limit(attachment_limit))
        components = _parse_manifest(reader.read(size), checkpoint, attachment_limit, byte_limit)
        reader.end_member(size)

        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        current = os.fstat(manager)
        if (current.st_uid, current.st_gid) != (0, 0) or current.st_mode & 0o022:
            raise ValueError('Unqualified Relay checkpoint Manager directory')
        staged = resources.enter_context(tempfile.TemporaryFile(dir=f'/proc/self/fd/{manager}'))
        offsets = {}
        for component in components:
            reader.member(_archive_component_name(component.path), component.size, component.size)
            offsets[component.path] = (staged.tell(), component.size)
            remaining = component.size
            digest = hashlib.sha256()
            while remaining:
                data = reader.read(min(64 * 1024, remaining))
                if staged.write(data) != len(data):
                    raise OSError('Incomplete private Relay checkpoint stage')
                digest.update(data)
                remaining -= len(data)
            if digest.hexdigest() != component.digest:
                raise ValueError('Relay checkpoint archive component digest mismatch')
            reader.end_member(component.size)
        archive_sha256 = reader.finish()
        observed = os.fstat(fd)
        if (reader.position != original.st_size or original.st_size != observed.st_size
                or original.st_mtime_ns != observed.st_mtime_ns or original.st_ctime_ns != observed.st_ctime_ns):
            raise ValueError('Relay checkpoint archive changed during verification')
        staged.flush()
        _remaining_relay_host_window(deadline, 'archive verification')
        yield _VerifiedRelayCheckpointArchive(checkpoint, components, archive_sha256, staged, MappingProxyType(offsets))


@contextmanager
def _with_current_relay_checkpoint_archive(controller, path, *, deadline, attachment_limit, byte_limit,
                                          require_retired=False):
    """Hold a match to the local final record for private restore preparation.

    Call without either Manager lock held. Only use the staged streams within
    this scope, and do not start or wait on Server. A match does not establish
    writer continuity or authorize opening a Relay.
    """
    with verify_relay_checkpoint_archive(controller, path, deadline=deadline, attachment_limit=attachment_limit,
                                         byte_limit=byte_limit) as archive:
        with (lock(controller.directory / _LOCK_FILE,
                   timeout=_remaining_relay_host_window(deadline, 'checkpoint restore')),
              lock(controller.relay_recovery.lock_file,
                   timeout=_remaining_relay_host_window(deadline, 'checkpoint restore'))):
            expected = archive.checkpoint
            if require_retired:
                expected = replace(expected, phase='retired', revision=expected.revision + 1)
            if _read_durable_checkpoint_record(controller, deadline) != expected:
                raise ValueError('Relay archive does not match the exact durable final checkpoint')
            _check_host_checkpoint_scope_locked(controller, archive.checkpoint.request)
            _remaining_relay_host_window(deadline, 'checkpoint restore')
            yield archive
