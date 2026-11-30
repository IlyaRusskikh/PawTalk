"""Retain verified Relay checkpoint bytes outside the writable Server mount."""

from contextlib import ExitStack, contextmanager
import hashlib
import os
import shutil
import stat
import sys

from .controller import _remaining_relay_host_window
from .relay_checkpoint import RelayCheckpointComponent, _hex
from .relay_final_checkpoint import _manifest_bytes


_SERVER_ID = 65532


def _mount_identity(fd):
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as descriptor:
        for line in descriptor:
            key, _, value = line.partition(b':')
            if key == b'mnt_id' and value.strip().isdigit():
                return os.fstat(fd).st_dev, int(value)
    raise ValueError('Unqualified Relay checkpoint mount')


def _private_directory(fd, owner, mount=None):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (owner, owner)
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError('Unqualified Relay checkpoint directory')
    current = _mount_identity(fd)
    if mount is not None and current != mount:
        raise ValueError('Unqualified Relay checkpoint mount')
    return current


def _open_directory(name, parent, owner, mount=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        _private_directory(fd, owner, mount)
        return fd
    except (OSError, ValueError):
        os.close(fd)
        raise


def _valid_component(path):
    if type(path) is not tuple or len(path) not in (2, 3) or not all(type(name) is str for name in path):
        raise ValueError('Invalid Relay checkpoint component path')
    operation = path[0].removeprefix('checkpoint-')
    if path[0] != 'checkpoint-' + operation or not _hex(operation, 32) or operation == '0' * 32:
        raise ValueError('Invalid Relay checkpoint component operation')
    expected = path[1:] in (('broker.snapshot',), (operation, 'membership.sqlite'))
    attachment = (len(path) == 3 and path[1] == 'attachments-' + operation and _hex(path[2], 64)
                  and path[2] != '0' * 64)
    if not (expected or attachment):
        raise ValueError('Invalid Relay checkpoint component name')
    return operation


@contextmanager
def retain_relay_checkpoint(controller, staging_fd):
    """Copy the exact verified streams from a pinned, Server-owned stage.

    The caller owns the process pause and staging descriptor. A new private
    target is created inside the pinned Manager state directory. It is never
    mounted into Server or used as an ordinary room backup directory.
    """
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise PermissionError('Relay checkpoint retention requires Linux host Manager')
    controller.relay_recovery._require_admin()
    with ExitStack() as resources:
        source = os.dup(staging_fd)
        resources.callback(os.close, source)
        source_mount = _private_directory(source, _SERVER_ID)
        manager = os.open(controller.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        resources.callback(os.close, manager)
        info = os.fstat(manager)
        if (info.st_uid, info.st_gid) != (0, 0) or info.st_mode & 0o022:
            raise ValueError('Unqualified Relay checkpoint Manager directory')
        try:
            os.mkdir('relay-checkpoints', 0o700, dir_fd=manager)
        except FileExistsError:
            pass
        target_mount = _mount_identity(manager)
        target = _open_directory('relay-checkpoints', manager, 0, target_mount)
        resources.callback(os.close, target)
        os.fsync(manager)
        copy = _RetainedCheckpointFiles(source, source_mount, target, target_mount)
        resources.callback(copy.close)
        yield copy


class _CopyingCheckpointStream:
    def __init__(self, source, destination, deadline):
        self.source = source
        self.destination = destination
        self.deadline = deadline
        self.size = 0
        self.digest = hashlib.sha256()

    def read(self, size):
        _remaining_relay_host_window(self.deadline, 'retention')
        if type(size) is not int or not 1 <= size <= 64 * 1024:
            raise ValueError('Unbounded Relay checkpoint component read')
        data = self.source.read(size)
        if self.destination.write(data) != len(data):
            raise OSError('Incomplete retained Relay checkpoint write')
        self.size += len(data)
        self.digest.update(data)
        return data


class _RetainedCheckpointFiles:
    def __init__(self, source, source_mount, target, target_mount):
        self._source = source
        self._source_mount = source_mount
        self._target = target
        self._target_mount = target_mount
        self._operation = None
        self._name = None
        self._pending = None
        self._source_operation = None
        self._copied = []
        self._failed = False
        self._published = False
        self._publication_started = False

    def _begin(self, operation):
        if self._operation is not None:
            if self._operation != operation:
                raise ValueError('Mixed retained Relay checkpoint operations')
            return
        self._operation = operation
        self._source_operation = _open_directory('checkpoint-' + operation, self._source, _SERVER_ID,
                                                 self._source_mount)
        name = '.pending-' + operation
        os.mkdir(name, 0o700, dir_fd=self._target)
        self._name = name
        self._pending = _open_directory(name, self._target, 0, self._target_mount)

    @contextmanager
    def open_component(self, path, deadline):
        if self._failed or self._published:
            raise ValueError('Retained Relay checkpoint is closed')
        try:
            _remaining_relay_host_window(deadline, 'retention')
            operation = _valid_component(path)
            if any(file.path == path for file in self._copied):
                raise ValueError('Duplicate retained Relay checkpoint component')
            self._begin(operation)
            with ExitStack() as files:
                source_parent, target_parent = self._source_operation, self._pending
                if len(path) == 3:
                    source_parent = _open_directory(path[1], source_parent, _SERVER_ID, self._source_mount)
                    files.callback(os.close, source_parent)
                    try:
                        os.mkdir(path[1], 0o700, dir_fd=target_parent)
                    except FileExistsError:
                        pass
                    target_parent = _open_directory(path[1], target_parent, 0, self._target_mount)
                    files.callback(os.close, target_parent)
                source = os.open(path[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_parent)
                files.callback(os.close, source)
                info = os.fstat(source)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _mount_identity(source) != self._source_mount
                        or (info.st_uid, info.st_gid) != (_SERVER_ID, _SERVER_ID) or info.st_mode & 0o022):
                    raise ValueError('Unqualified Relay checkpoint source file')
                source_stream = files.enter_context(os.fdopen(source, 'rb', closefd=False))
                destination = os.open(path[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                                      dir_fd=target_parent)
                target_stream = files.enter_context(os.fdopen(destination, 'wb'))
                copied = _CopyingCheckpointStream(source_stream, target_stream, deadline)
                yield copied
                target_stream.flush()
                os.fsync(target_stream.fileno())
                os.fsync(target_parent)
                _remaining_relay_host_window(deadline, 'retention')
                self._copied.append(RelayCheckpointComponent(path, copied.size, copied.digest.hexdigest()))
        except BaseException:
            self._failed = True
            raise

    def require_durable_components(self, request, files, deadline):
        if (self._failed or self._published or self._pending is None or self._operation != request.operation_id
                or not files or tuple(self._copied) != files):
            raise ValueError('Retained Relay checkpoint manifest did not match verified bytes')
        _remaining_relay_host_window(deadline, 'retention')
        manifest = os.open('manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                           dir_fd=self._pending)
        with os.fdopen(manifest, 'wb') as output:
            output.write(_manifest_bytes(files))
            output.flush()
            os.fsync(output.fileno())
        os.fsync(self._pending)
        _remaining_relay_host_window(deadline, 'retention')
        final = 'checkpoint-' + self._operation
        try:
            os.stat(final, dir_fd=self._target, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError('Retained Relay checkpoint already exists')
        os.rename(self._name, final, src_dir_fd=self._target, dst_dir_fd=self._target)
        self._name = final
        os.fsync(self._target)
        _remaining_relay_host_window(deadline, 'retention')
        self._published = True

    def protect_publication(self, request):
        if self._failed or not self._published or request.operation_id != self._operation:
            raise ValueError('Relay checkpoint publication has no retained files')
        # From the first attempt to write the final record, a failure may
        # mean an uncertain SQLite commit. Keep its exact bytes for recovery.
        self._publication_started = True

    def close(self):
        self._failed = True
        if self._pending is not None:
            os.close(self._pending)
        if self._source_operation is not None:
            os.close(self._source_operation)
        if self._name is not None and not self._publication_started:
            shutil.rmtree(self._name, dir_fd=self._target)
