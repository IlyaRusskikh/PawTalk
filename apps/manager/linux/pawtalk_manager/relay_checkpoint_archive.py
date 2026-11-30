"""Export one verified Relay checkpoint from private Manager storage."""

from contextlib import ExitStack
import hashlib
from io import BytesIO
import json
import os
import secrets
import stat
import sys
import tarfile

from .config import lock
from .controller import _relay_observation_integer, _remaining_relay_host_window
from .relay_checkpoint import RelayCheckpointComponent, _check_host, _check_host_locked, _check_owner, _hex
from .relay_checkpoint_storage import _mount_identity, _open_directory, _valid_component
from .relay_checkpoint_wire import _CONTROL_LIMIT, _MAC_SIZE, _WIRE_FRAME_LIMIT, with_relay_process_checkpoint
from .relay_final_checkpoint import _CheckpointRecord, _LOCK_FILE, _manifest_bytes, _read_durable_checkpoint_record


class RelayCheckpointExportResumeUnknown(RuntimeError):
    """The archive is durable, but resumption did not complete as confirmed."""

    def __init__(self, archive_path):
        super().__init__('Relay checkpoint archive saved with no confirmed write resumption')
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


def _read_manifest(source, mount, checkpoint, attachment_limit, byte_limit):
    limit = 4096 + 256 * attachment_limit
    with _open_retained_file(source, 'manifest.json', mount) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != checkpoint.manifest_digest:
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
    return raw, files


def _archive_entry(archive, name, size, stream):
    entry = tarfile.TarInfo(name)
    entry.size = size
    entry.mode = 0o600
    archive.addfile(entry, stream)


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
        _archive_entry(archive, '/'.join(('data', *component.path[1:])), component.size, verified)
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
            or not callable(require_current) or not _relay_observation_integer(byte_limit)
            or type(attachment_limit) is not int
            or not 0 < attachment_limit <= (_WIRE_FRAME_LIMIT - _CONTROL_LIMIT - _MAC_SIZE) // 192):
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
                with tarfile.open(fileobj=stream, mode='w|', copybufsize=64 * 1024) as archive:
                    envelope = json.dumps({'format': 'pawtalk-relay-recovery-evidence-v1',
                                           'checkpoint': json.loads(checkpoint.encode())},
                                          separators=(',', ':'), sort_keys=True).encode('ascii')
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
                                    staging_fd=None):
    """Run the archive operation for an explicitly started checkpoint job."""
    archive = None
    try:
        with with_relay_process_checkpoint(
                controller, listener, process, binding=binding, head=head, state_binding=state_binding, secret=secret,
                attachment_limit=attachment_limit, total_limit=byte_limit, broker_limit=broker_limit,
                deadline=deadline, require_paused=require_paused, staging_fd=staging_fd) as (checkpoint, require_current):
            archive = export_relay_checkpoint(controller, checkpoint, require_current, deadline=deadline,
                                              attachment_limit=attachment_limit, byte_limit=byte_limit)
    except Exception as error:
        if archive is not None:
            raise RelayCheckpointExportResumeUnknown(archive) from error
        raise
    return archive
