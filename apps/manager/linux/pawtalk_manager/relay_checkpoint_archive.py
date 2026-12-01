"""Export one verified Relay checkpoint from private Manager storage."""

from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
import hashlib
from io import BufferedReader, BytesIO, RawIOBase
import json
import math
import os
import re
import secrets
import stat
import sys
import tarfile
import tempfile
from threading import Lock
from types import MappingProxyType
from typing import BinaryIO, ContextManager, Mapping

from .config import lock, save
from .controller import _MAX_SAFE_INTEGER, _relay_observation_integer, _remaining_relay_host_window
from .relay_checkpoint import (
    RelayCheckpointComponent, _check_host, _check_host_checkpoint_scope_locked, _check_host_locked, _check_owner, _hex,
)
from .relay_checkpoint_storage import _mount_identity, _open_directory, _valid_component
from .relay_checkpoint_wire import _CONTROL_LIMIT, _MAC_SIZE, _WIRE_FRAME_LIMIT, with_relay_process_checkpoint
from .relay_final_checkpoint import (
    _CheckpointRecord, _LOCK_FILE, _STATE_LIMIT, _manifest_bytes, _parse_checkpoint_record, _read_durable_checkpoint_record,
)
from .release import loads
from .runtime import RetiredRelayWriter


_ARCHIVE_FORMAT = 'pawtalk-relay-recovery-evidence-v2'
_METADATA_LIMIT = _STATE_LIMIT + 128
_PAIR_FORMAT = 'pawtalk-relay-room-recovery-pair-v1'
_PAIR_LIMIT = 1024
_ROOM_CANDIDATE_FILE = 'relay-room-candidate.json'
_ROOM_CANDIDATE_LIMIT = 4096
_WINDOWS_PAYLOAD_PREFIX = 'relay-payload-'
_WINDOWS_RESERVED_CHARS = re.compile(r'[\x00-\x1f"*/:<>?\\|]')
_WINDOWS_RESERVED_DEVICE = re.compile(r'(?:CON(?:IN\$|OUT\$)?|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³])')
_RETIRED_WRITER_FILE = 'relay-retired-writer.json'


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


def _relay_archive_size_limit(attachment_limit, byte_limit):
    return byte_limit + _METADATA_LIMIT + _manifest_limit(attachment_limit) + (attachment_limit + 4) * 1024 + 2 * tarfile.RECORDSIZE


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


def _encode_recovery_pair(receipt):
    return json.dumps(receipt, separators=(',', ':'), sort_keys=True).encode('ascii')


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
                                    staging_fd=None, retire_writer=False, record_stopped_writer=None):
    """Run the archive operation for an explicitly started checkpoint job."""
    archive = None
    try:
        with with_relay_process_checkpoint(
                controller, listener, process, binding=binding, head=head, state_binding=state_binding, secret=secret,
                attachment_limit=attachment_limit, total_limit=byte_limit, broker_limit=broker_limit,
                deadline=deadline, require_paused=require_paused, staging_fd=staging_fd,
                retire_writer=retire_writer, record_stopped_writer=record_stopped_writer) as (checkpoint, require_current):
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

    def record_stopped_writer(retired, stop_deadline):
        volume = controller.state()['volume']
        container, pid, started_at = process.stopped_checkpoint_epoch(volume, stop_deadline)
        save(controller.directory / 'relay-exports' / _RETIRED_WRITER_FILE,
             {**_retired_writer_scope(retired, volume), 'containerId': container, 'writerPid': pid, 'startedAt': started_at})

    archive = export_relay_process_checkpoint(controller, listener, process, deadline=deadline,
                                              attachment_limit=attachment_limit, byte_limit=byte_limit,
                                              retire_writer=True, record_stopped_writer=record_stopped_writer, **capture)
    try:
        return _export_retired_relay_room_pair(controller, archive, process, deadline=deadline,
                                              attachment_limit=attachment_limit, byte_limit=byte_limit,
                                              room_byte_limit=room_byte_limit)
    except Exception as error:
        raise RelayCheckpointRoomExportFailed(archive) from error


def _retired_writer_scope(retired, volume):
    return {'schema': 1, 'checkpointOperation': retired.request.operation_id, 'checkpointRevision': retired.revision,
            'checkpointRecordSHA256': hashlib.sha256(retired.encode().encode('utf-8')).hexdigest(), 'volume': volume}


def _retired_relay_writer(retired, installed, exports, mount):
    record = _retired_writer_scope(retired, installed['volume'])
    with _open_retained_file(exports, _RETIRED_WRITER_FILE, mount) as source:
        raw = source.read(_PAIR_LIMIT + 1)
    if len(raw) > _PAIR_LIMIT:
        raise ValueError('Oversized stopped Relay writer witness')
    witness = loads(raw)
    if (type(witness) is not dict or set(witness) != record.keys() | {'containerId', 'writerPid', 'startedAt'}
            or type(witness['schema']) is not int or type(witness['checkpointRevision']) is not int
            or any(witness[field] != value for field, value in record.items())
            or not _hex(witness['containerId'], 64)
            or type(witness['writerPid']) is not int or not 1 < witness['writerPid'] < 2**31
            or not isinstance(witness['startedAt'], str)
            or not re.fullmatch(r'[0-9][0-9TZ:+.\-]{1,79}', witness['startedAt'])):
        raise ValueError('No exact stopped Relay writer witness for this archive')
    epoch = witness['containerId'], witness['writerPid'], witness['startedAt']
    return RetiredRelayWriter(epoch, installed['volume'])


def observe_retired_relay_room(controller, deadline):
    """Read the current stopped operation and bounded candidate metadata."""
    controller.relay_recovery._require_admin()
    with (lock(controller.directory / 'relay-supervisor.lock', timeout=0),
          lock(controller.directory / _LOCK_FILE, timeout=0),
          lock(controller.relay_recovery.lock_file, timeout=0), ExitStack() as resources):
        retired = _read_durable_checkpoint_record(controller, deadline, read_only=True)
        if retired.phase != 'retired':
            return None, None
        _check_host_checkpoint_scope_locked(controller, retired.request)
        installed = controller.state()
        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        info = os.fstat(manager)
        if (info.st_uid, info.st_gid) != (0, 0) or info.st_mode & 0o022:
            raise ValueError('Unqualified Relay checkpoint Manager directory')
        mount = _mount_identity(manager)
        exports = _open_directory('relay-exports', manager, 0, mount)
        resources.callback(os.close, exports)
        operation = retired.request.operation_id
        with _open_retained_file(exports, 'relay-checkpoint-' + operation + '.tar', mount):
            writer = _retired_relay_writer(retired, installed, exports, mount)
            writer.require_stopped_checkpoint_writer(installed['volume'], deadline)
        try:
            candidate = _observe_room_candidate(controller, retired, installed, exports, mount)
        except (OSError, ValueError, RecursionError):
            candidate = None
        return operation, candidate


def _observe_room_candidate(controller, retired, installed, exports, mount):
    operation = retired.request.operation_id
    try:
        pair = _open_directory('relay-room-' + operation, exports, 0, mount)
    except FileNotFoundError:
        return None
    with ExitStack() as resources:
        resources.callback(os.close, pair)
        with _open_retained_file(pair, 'pair.json', mount) as stream:
            publication = _read_recovery_pair(stream, operation, _MAX_SAFE_INTEGER)
        with _open_retained_file(pair, 'room.tar', mount) as room:
            if (os.fstat(room.fileno()).st_size != publication['roomBytes']
                    or publication['checkpointRevision'] != retired.revision):
                raise ValueError('Published Relay room metadata changed')
    candidate = _read_room_candidate(controller)
    if candidate is None or candidate['checkpointOperation'] != operation:
        return {'phase': 'unprepared', 'receipt': None}
    scope = {'checkpointRevision': retired.revision, 'installedSHA256': retired.request.state_binding,
             'project': installed['project'], 'image': installed['image'], 'sourceVolume': installed['volume'],
             'roomSHA256': publication['roomSHA256'], 'relaySHA256': publication['relaySHA256']}
    _candidate_state(installed, scope, candidate)
    return {'phase': candidate['phase'], 'receipt': room_candidate_fingerprint(candidate)}


def _remove_pending_relay_room(exports, pending, mount):
    try:
        directory = _open_directory(pending, exports, 0, mount)
    except FileNotFoundError:
        return
    try:
        for name in os.listdir(directory):
            if name not in ('pair.json', 'room.tar'):
                raise ValueError('Unexpected file in incomplete Relay room publication')
            with _open_retained_file(directory, name, mount):
                pass
            os.unlink(name, dir_fd=directory)
    finally:
        os.close(directory)
    os.rmdir(pending, dir_fd=exports)
    os.fsync(exports)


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
        if process is None:
            retired = replace(verified.checkpoint, phase='retired', revision=verified.checkpoint.revision + 1)
            process = _retired_relay_writer(retired, installed, exports, mount)
        leaf = 'relay-room-' + verified.checkpoint.request.operation_id
        try:
            os.stat(leaf, dir_fd=exports, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError('Relay recovery pair was already published')
        pending = '.' + leaf + '.pending'
        _remove_pending_relay_room(exports, pending, mount)
        os.mkdir(pending, 0o700, dir_fd=exports)
        pair = None
        published = False
        try:
            pair = _open_directory(pending, exports, 0, mount)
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
                _verify_room_archive_members(room, deadline)
                os.fsync(room.fileno())
            receipt = {'format': _PAIR_FORMAT, 'roomSHA256': digest.digest.hexdigest(),
                       'relaySHA256': verified.archive_sha256, 'roomBytes': size,
                       'checkpointRevision': verified.checkpoint.revision + 1,
                       'checkpointOperation': verified.checkpoint.request.operation_id}
            with os.fdopen(os.open('pair.json', flags, 0o600, dir_fd=pair), 'wb') as stream:
                stream.write(_encode_recovery_pair(receipt))
                stream.flush()
                os.fsync(stream.fileno())
            _remaining_relay_host_window(deadline, 'retired Relay room export')
            os.fsync(pair)
            os.rename(pending, leaf, src_dir_fd=exports, dst_dir_fd=exports)
            published = True
            os.fsync(exports)
        except BaseException:
            if not published:
                _remove_pending_relay_room(exports, pending, mount)
            raise
        finally:
            if pair is not None:
                os.close(pair)
        return controller.directory / 'relay-exports' / leaf / 'pair.json'


def publish_retired_relay_room(controller, operation_id, *, deadline, attachment_limit, byte_limit, room_byte_limit):
    """Resume publication for the exact retired operation while the supervisor is stopped."""
    if (sys.platform != 'linux' or os.geteuid() != 0 or not _hex(operation_id, 32)
            or not _relay_observation_integer(room_byte_limit)):
        raise ValueError('Invalid retired Relay room publication scope')
    controller.relay_recovery._require_admin()
    exports = controller.directory / 'relay-exports'
    leaf = exports / ('relay-room-' + operation_id)
    options = dict(deadline=deadline, attachment_limit=attachment_limit, byte_limit=byte_limit,
                   room_byte_limit=room_byte_limit)
    with lock(controller.directory / 'relay-supervisor.lock', timeout=0):
        try:
            leaf.lstat()
        except FileNotFoundError:
            archive = exports / ('relay-checkpoint-' + operation_id + '.tar')
            return _export_retired_relay_room_pair(controller, archive, None, **options)
        with verify_relay_process_recovery_pair(controller, operation_id, **options) as (verified, _):
            installed = controller.state()
            with ExitStack() as resources:
                manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                resources.callback(os.close, manager)
                mount = _mount_identity(manager)
                directory = _open_directory('relay-exports', manager, 0, mount)
                resources.callback(os.close, directory)
                retired = replace(verified.checkpoint, phase='retired', revision=verified.checkpoint.revision + 1)
                writer = _retired_relay_writer(retired, installed, directory, mount)
                writer.require_stopped_checkpoint_writer(installed['volume'], deadline)
                pair = _open_directory(leaf.name, directory, 0, mount)
                resources.callback(os.close, pair)
                os.fsync(pair)
                os.fsync(directory)
        return leaf / 'pair.json'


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
    def __init__(self, staged, offset, size, stage_lock):
        self._staged = staged
        self._offset = offset
        self._remaining = size
        self._stage_lock = stage_lock

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.closed or self._staged.closed:
            raise ValueError('Private Relay checkpoint stage is closed')
        count = min(self._remaining, 64 * 1024, len(buffer))
        if count == 0:
            return 0
        if hasattr(os, 'pread'):
            data = os.pread(self._staged.fileno(), count, self._offset)
        else:
            # Windows duplicates share one file cursor. Serialize positioned
            # reads and leave the caller's private stage cursor undisturbed.
            with self._stage_lock:
                position = self._staged.tell()
                try:
                    self._staged.seek(self._offset)
                    data = self._staged.read(count)
                finally:
                    self._staged.seek(position)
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
    room_sha256: str | None = None
    _stage_lock: ContextManager[bool] = field(default_factory=Lock, compare=False, repr=False)

    @contextmanager
    def open_component(self, path):
        if self._staged.closed or path not in self._offsets:
            raise ValueError('No such staged Relay checkpoint component')
        offset, size = self._offsets[path]
        with BufferedReader(_StagedComponentReader(self._staged, offset, size, self._stage_lock)) as stream:
            yield stream


def _parse_relay_checkpoint_archive_stream(stream, staged, *, deadline, attachment_limit, byte_limit):
    """Parse caller-pinned archive bytes into a fresh, private caller-owned stage.

    Path, ownership and restore authorization belong to the caller. The source
    may be closed after parsing. Keep the stage open through all component reads.
    """
    if not _valid_archive_deadline(deadline) or not _valid_archive_limits(attachment_limit, byte_limit):
        raise ValueError('Invalid Relay checkpoint archive limits')
    _remaining_relay_host_window(deadline, 'archive verification')
    fd = stream.fileno()
    original = os.fstat(fd)
    if (not stat.S_ISREG(original.st_mode) or original.st_nlink != 1
            or not 0 < original.st_size <= _relay_archive_size_limit(attachment_limit, byte_limit)
            or getattr(original, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT or stream.tell() != 0):
        raise ValueError('Unqualified or oversized Relay checkpoint archive')
    destination = os.fstat(staged.fileno())
    if (not stat.S_ISREG(destination.st_mode) or os.path.samestat(original, destination)
            or destination.st_size or staged.tell()):
        raise ValueError('Private Relay checkpoint stage must be a distinct empty file')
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
    return _VerifiedRelayCheckpointArchive(checkpoint, components, archive_sha256, staged, MappingProxyType(offsets))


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

        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        current = os.fstat(manager)
        if (current.st_uid, current.st_gid) != (0, 0) or current.st_mode & 0o022:
            raise ValueError('Unqualified Relay checkpoint Manager directory')
        staged = resources.enter_context(tempfile.TemporaryFile(dir=f'/proc/self/fd/{manager}'))
        yield _parse_relay_checkpoint_archive_stream(stream, staged, deadline=deadline,
                                                     attachment_limit=attachment_limit, byte_limit=byte_limit)


@contextmanager
def _with_current_relay_checkpoint_archive(controller, path, *, deadline, attachment_limit, byte_limit,
                                          require_retired=False, _check_scope=None, _operation_locked=False):
    """Hold a match to the local final record for private restore preparation.

    Selection may supply an already held operation lock. Only use the staged streams within
    this scope, and do not start or wait on Server. A match does not establish
    writer continuity or authorize opening a Relay.
    """
    with verify_relay_checkpoint_archive(controller, path, deadline=deadline, attachment_limit=attachment_limit,
                                         byte_limit=byte_limit) as archive:
        window = _remaining_relay_host_window(deadline, 'checkpoint restore')
        # Export takes the checkpoint lock first. A caller already holding
        # the operation lock cannot wait for an export expecting that lock.
        with (lock(controller.directory / _LOCK_FILE, timeout=0 if _operation_locked else window),
              nullcontext() if _operation_locked else lock(controller.relay_recovery.lock_file,
                  timeout=_remaining_relay_host_window(deadline, 'checkpoint restore'))):
            expected = archive.checkpoint
            if require_retired:
                expected = replace(expected, phase='retired', revision=expected.revision + 1)
            if _read_durable_checkpoint_record(controller, deadline) != expected:
                raise ValueError('Relay archive does not match the exact durable final checkpoint')
            if _check_scope is None:
                _check_host_checkpoint_scope_locked(controller, archive.checkpoint.request)
            else:
                _check_scope(archive.checkpoint.request)
            _remaining_relay_host_window(deadline, 'checkpoint restore')
            yield archive


def _read_recovery_pair(stream, operation_id, room_byte_limit):
    raw = stream.read(_PAIR_LIMIT + 1)
    if len(raw) > _PAIR_LIMIT:
        raise ValueError('Oversized Relay recovery pair manifest')
    receipt = loads(raw.decode('ascii'))
    if (type(receipt) is not dict or receipt.keys() != {'format', 'roomSHA256', 'relaySHA256', 'roomBytes',
                                                       'checkpointRevision', 'checkpointOperation'}
            or receipt['format'] != _PAIR_FORMAT or receipt['checkpointOperation'] != operation_id
            or not _hex(receipt['roomSHA256'], 64) or not _hex(receipt['relaySHA256'], 64)
            or not _relay_observation_integer(receipt['checkpointRevision'])
            or not _relay_observation_integer(receipt['roomBytes']) or receipt['roomBytes'] > room_byte_limit
            or raw != _encode_recovery_pair(receipt)):
        raise ValueError('Invalid Relay recovery pair manifest')
    return receipt


def _reserved_windows_archive_component(name):
    # Validate a single component rather than splitting a Windows root or
    # drive. The Manager also verifies Windows archives on Python before 3.13.
    stem = name.partition('.')[0].rstrip(' ').upper()
    return (name.endswith(('.', ' ')) or _WINDOWS_RESERVED_CHARS.search(name) is not None
            or _WINDOWS_RESERVED_DEVICE.fullmatch(stem) is not None)


def _verify_room_archive_members(stream, deadline, *, addfile=None, windows=False):
    """Check the inventory and optionally copy regular entries to a new archive."""
    stream.seek(0)
    members = set()
    files = set()
    parents = set()
    required = {'state.json', 'membership-v2.sqlite'}
    windows_paths = {}
    end = 0
    with tarfile.open(fileobj=stream, mode='r:') as archive:
        for member in archive:
            _remaining_relay_host_window(deadline, 'Community archive verification')
            name = member.name.removeprefix('./')
            if name == '.' and member.isdir():
                name = ''  # The exporter includes the root directory.
            parts = name.split('/')
            if ((name and any(part in ('', '.', '..') for part in parts)) or not (member.isfile() or member.isdir())
                    or member.issparse() or name in members or (not name and not member.isdir())
                    or '\0' in name or member.size < 0 or (member.isdir() and member.size != 0)):
                raise ValueError('Unsafe paired Community archive member')
            members.add(name)
            if windows and name:
                if any(_reserved_windows_archive_component(part) for part in parts):
                    raise ValueError('Unsafe Windows paired Community archive name')
                if parts[0].casefold().startswith(_WINDOWS_PAYLOAD_PREFIX) and parts[0] != parts[0].lower():
                    raise ValueError('Noncanonical Windows Relay payload directory')
                for index in range(1, len(parts) + 1):
                    path = '/'.join(parts[:index])
                    if windows_paths.setdefault(path.casefold(), path) != path:
                        raise ValueError('Conflicting Windows paired Community archive names')
            for index in range(1, len(parts)):
                parent = '/'.join(parts[:index])
                if parent in files:
                    raise ValueError('Conflicting paired Community archive paths')
                parents.add(parent)
            if member.isfile():
                if name in parents:
                    raise ValueError('Conflicting paired Community archive paths')
                files.add(name)
                required.discard(name)
            if addfile is not None and name:
                # Only the normalized path, type, file data and ordinary mode
                # reach the extractor. Drop all upstream archive metadata.
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.DIRTYPE if member.isdir() else tarfile.REGTYPE
                entry.mode = member.mode & 0o777
                entry.size = member.size
                if member.isfile():
                    with archive.extractfile(member) as content:
                        addfile(entry, content)
                else:
                    addfile(entry)
            end = member.offset_data + (member.size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE * tarfile.BLOCKSIZE
    if required:
        raise ValueError('Paired Community archive lacks room identity or membership data')
    stream.seek(end)
    footer = 0
    while True:
        _remaining_relay_host_window(deadline, 'Community archive verification')
        block = stream.read(64 * 1024)
        if not block:
            break
        if block != bytes(len(block)):
            raise ValueError('Invalid paired Community archive footer')
        footer += len(block)
    if footer < 2 * tarfile.BLOCKSIZE or footer % tarfile.BLOCKSIZE:
        raise ValueError('Invalid paired Community archive footer')


@contextmanager
def verify_relay_process_recovery_pair(controller, operation_id, *, deadline, attachment_limit, byte_limit, room_byte_limit,
                                       _check_scope=None, _operation_locked=False):
    """Read a locally published pair from pinned bytes under the current Host Anchor.

    The room stream is read-only and is valid
    only inside this scope. SQLite reconciliation and restore admission are separate.
    """
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise PermissionError('Relay recovery pair verification requires Linux host Manager')
    controller.relay_recovery._require_admin()
    if (not _hex(operation_id, 32) or not _valid_archive_deadline(deadline)
            or not _valid_archive_limits(attachment_limit, byte_limit) or not _relay_observation_integer(room_byte_limit)):
        raise ValueError('Invalid Relay recovery pair limits or operation')
    _remaining_relay_host_window(deadline, 'recovery pair verification')
    with ExitStack() as resources:
        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        current = os.fstat(manager)
        if (current.st_uid, current.st_gid) != (0, 0) or current.st_mode & 0o022:
            raise ValueError('Unqualified Relay checkpoint Manager directory')
        mount = _mount_identity(manager)
        exports = _open_directory('relay-exports', manager, 0, mount)
        resources.callback(os.close, exports)
        pair = _open_directory('relay-room-' + operation_id, exports, 0, mount)
        resources.callback(os.close, pair)
        with _open_retained_file(pair, 'pair.json', mount) as stream:
            receipt = _read_recovery_pair(stream, operation_id, room_byte_limit)
        staged = resources.enter_context(tempfile.TemporaryFile(dir=f'/proc/self/fd/{manager}'))
        with _open_retained_file(pair, 'room.tar', mount) as room:
            original = os.fstat(room.fileno())
            if original.st_size != receipt['roomBytes']:
                raise ValueError('Paired Community archive size changed')
            reader = _ArchiveReader(room, deadline)
            while reader.position < original.st_size:
                chunk = reader.read(min(64 * 1024, original.st_size - reader.position))
                if staged.write(chunk) != len(chunk):
                    raise OSError('Incomplete private Community archive stage')
            observed = os.fstat(room.fileno())
            if ((original.st_size, original.st_mtime_ns, original.st_ctime_ns) !=
                    (observed.st_size, observed.st_mtime_ns, observed.st_ctime_ns)
                    or reader.digest.hexdigest() != receipt['roomSHA256']):
                raise ValueError('Paired Community archive digest changed')
        staged.flush()
        _verify_room_archive_members(staged, deadline)
        archive = f'/proc/self/fd/{exports}/relay-checkpoint-{operation_id}.tar'
        with _with_current_relay_checkpoint_archive(controller, archive, deadline=deadline,
                                                    attachment_limit=attachment_limit, byte_limit=byte_limit,
                                                    require_retired=True, _check_scope=_check_scope,
                                                    _operation_locked=_operation_locked) as relay:
            if (relay.checkpoint.request.operation_id != operation_id or relay.archive_sha256 != receipt['relaySHA256']
                    or relay.checkpoint.revision + 1 != receipt['checkpointRevision']):
                raise ValueError('Relay archive does not match its recovery pair')
            with open(f'/proc/self/fd/{staged.fileno()}', 'rb') as room:
                yield replace(relay, room_sha256=receipt['roomSHA256']), room


class _BoundedRoomArchiveOutput:
    def __init__(self, stream, limit, deadline):
        self.stream = stream
        self.remaining = limit
        self.deadline = deadline

    def write(self, data):
        _remaining_relay_host_window(self.deadline, 'Community recovery archive preparation')
        if len(data) > self.remaining:
            raise ValueError('Normalized Community archive exceeds its byte limit')
        if self.stream.write(data) != len(data):
            raise OSError('Incomplete normalized Community archive write')
        self.remaining -= len(data)


def stage_relay_recovery_room(controller, operation_id, *, deadline, attachment_limit, byte_limit, room_byte_limit):
    """Extract only normalized Community data into an unselected restore volume.

    Hold the existing pair/Host locks through extraction. No broker snapshot,
    installed configuration or active recovery receipt is applied here.
    """
    receipt = prepare_relay_recovery_room(controller, operation_id, deadline=deadline, attachment_limit=attachment_limit,
                                          byte_limit=byte_limit, room_byte_limit=room_byte_limit)
    return receipt['volume'], receipt['restoreOperation']


def _candidate_receipt_scope(relay, state):
    return {'format': 'pawtalk-relay-room-candidate-v1', 'checkpointOperation': relay.checkpoint.request.operation_id,
            'checkpointRevision': relay.checkpoint.revision + 1, 'installedSHA256': relay.checkpoint.request.state_binding,
            'project': state['project'], 'image': state['image'], 'sourceVolume': state['volume'],
            'roomSHA256': relay.room_sha256, 'relaySHA256': relay.archive_sha256}


def _read_room_candidate(controller):
    manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            stream = _open_retained_file(manager, _ROOM_CANDIDATE_FILE, _mount_identity(manager))
        except FileNotFoundError:
            return None
        with stream:
            raw = stream.read(_ROOM_CANDIDATE_LIMIT + 1)
            if len(raw) > _ROOM_CANDIDATE_LIMIT:
                raise ValueError('Oversized Relay room candidate record')
            receipt = loads(raw.decode('utf-8'))
    finally:
        os.close(manager)
    if (type(receipt) is not dict or receipt.keys() != {'format', 'phase', 'checkpointOperation', 'checkpointRevision', 'installedSHA256',
            'project', 'image', 'sourceVolume', 'roomSHA256', 'relaySHA256', 'volume', 'restoreOperation'}
            or receipt['format'] != 'pawtalk-relay-room-candidate-v1'
            or receipt['phase'] not in ('importing', 'prepared')
            or not _hex(receipt['checkpointOperation'], 32)
            or any(not _hex(receipt[name], 64) for name in ('installedSHA256', 'roomSHA256', 'relaySHA256', 'restoreOperation'))
            or not _relay_observation_integer(receipt['checkpointRevision'])
            or not all(isinstance(receipt[name], str) for name in ('project', 'image', 'sourceVolume', 'volume'))):
        raise ValueError('Invalid Relay room candidate record')
    return receipt


def room_candidate_fingerprint(receipt):
    return hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _verify_room_candidate_membership(controller, relay, candidate, restore_operation, deadline):
    request = relay.checkpoint.request
    operation = request.operation_id
    path = ('checkpoint-' + operation, operation, 'membership.sqlite')
    component = next(item for item in relay.components if item.path == path)
    attachments = [{'ID': item.path[-1], 'Size': item.size, 'SHA256': item.digest}
                   for item in relay.components if len(item.path) == 3 and item.path[1] == 'attachments-' + operation]
    with tempfile.TemporaryDirectory(dir=controller.directory) as directory, relay.open_component(path) as source:
        snapshot = os.path.join(directory, 'membership.sqlite')
        with open(snapshot, 'xb') as destination:
            while chunk := source.read(64 * 1024):
                _remaining_relay_host_window(deadline, 'Community membership verification')
                if destination.write(chunk) != len(chunk):
                    raise OSError('Incomplete Community membership verification snapshot')
        os.chmod(snapshot, 0o444)
        controller.runtime.verify_recovered_relay_membership(candidate, snapshot, restore_operation=restore_operation,
                                                            request=request, digest=component.digest,
                                                            attachments=attachments, deadline=deadline)


def _candidate_state(state, scope, receipt):
    volume = receipt['volume']
    prefix = state['project'] + '-restore-'
    if (any(receipt[key] != value for key, value in scope.items()) or volume == state['volume']
            or not volume.startswith(prefix) or not _hex(volume[len(prefix):], 12)):
        raise ValueError('Relay room candidate does not match the retired checkpoint')
    return {**state, 'volume': volume}


def prepare_relay_recovery_room(controller, operation_id, *, deadline, attachment_limit, byte_limit, room_byte_limit, verify_only=False):
    """Prepare or recheck one private Community volume for the exact retired checkpoint."""
    if type(verify_only) is not bool:
        raise ValueError('Invalid Relay candidate operation')
    with verify_relay_process_recovery_pair(controller, operation_id, deadline=deadline, attachment_limit=attachment_limit,
                                           byte_limit=byte_limit, room_byte_limit=room_byte_limit) as (relay, room):
        state = controller.state()
        controller.runtime.names(state)
        scope = _candidate_receipt_scope(relay, state)
        previous = _read_room_candidate(controller)
        path = controller.directory / _ROOM_CANDIDATE_FILE
        if previous is not None and previous['checkpointOperation'] == operation_id:
            token = previous['restoreOperation']
            candidate = _candidate_state(state, scope, previous)
            if previous['phase'] == 'prepared':
                _verify_room_candidate_membership(controller, relay, candidate, token, deadline)
                return previous
            if verify_only:
                raise ValueError('No prepared room candidate for this Relay checkpoint')
            try:
                _verify_room_candidate_membership(controller, relay, candidate, token, deadline)
            except (OSError, RuntimeError, ValueError):
                # Import can only create a fresh volume at this exact reservation.
                # A partial, attached, or foreign volume must never be overwritten.
                pass
            else:
                receipt = {**previous, 'phase': 'prepared'}
                _remaining_relay_host_window(deadline, 'Community candidate receipt publication')
                save(path, receipt)
                return receipt
            restore_operation = token
        else:
            if verify_only:
                raise ValueError('No prepared room candidate for this Relay checkpoint')
            volume = state['project'] + '-restore-' + secrets.token_hex(6)
            restore_operation = secrets.token_hex(32)
            candidate = {**state, 'volume': volume}
            previous = {**scope, 'phase': 'importing', 'volume': volume, 'restoreOperation': restore_operation}
            save(path, previous)
        with tempfile.TemporaryFile(dir=controller.directory) as normalized:
            # A USTAR prefix may expand to a GNU long-name record. Account for
            # that expansion and the final block of archive padding.
            limit = 3 * os.fstat(room.fileno()).st_size + tarfile.RECORDSIZE
            output = _BoundedRoomArchiveOutput(normalized, limit, deadline)
            with tarfile.open(fileobj=output, mode='w|', format=tarfile.GNU_FORMAT, copybufsize=64 * 1024) as archive:
                _verify_room_archive_members(room, deadline, addfile=archive.addfile)
            normalized.seek(0)
            _remaining_relay_host_window(deadline, 'Community candidate import')
            controller.runtime.import_backup(candidate, normalized, restore_operation=restore_operation, deadline=deadline)
            _verify_room_candidate_membership(controller, relay, candidate, restore_operation, deadline)
            _remaining_relay_host_window(deadline, 'Community candidate receipt publication')
            receipt = {**previous, 'phase': 'prepared'}
            save(path, receipt)
            return receipt
