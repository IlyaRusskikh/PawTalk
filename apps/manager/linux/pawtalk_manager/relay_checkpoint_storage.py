"""Retain verified Relay checkpoint bytes outside the writable Server mount."""

from contextlib import ExitStack, contextmanager
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import sys

from .config import lock, save
from .controller import _remaining_relay_host_window
from .relay_checkpoint import RelayCheckpointComponent, _hex
from .relay_final_checkpoint import _manifest_bytes
from .release import (DIGEST, read_relay_installation, read_relay_recovery_floor, require_legacy_relay_authority,
                      require_relay_recovery_artifact)
from .runtime import _docker_run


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


def _wipe_hex(value, size=64):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{' + str(size) + r'}', value) is not None


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def read_wipe(authority):
    """An invalid present marker must also be treated as a blocked Relay."""
    if 'wipe' not in authority:
        return None
    marker = authority['wipe']
    if (type(marker) is not dict or set(marker) != {'phase', 'operation', 'volume', 'stateDigest', 'volumeDigest'}
            or marker['phase'] not in ('cleaning', 'disabled') or authority.get('quarantined') is not True
            or type(authority.get('committed')) is not dict or authority.get('pending') is not None
            or 'genesisAvailable' in authority or 'reset' in authority
            or any(not _wipe_hex(marker[key]) for key in ('operation', 'stateDigest', 'volumeDigest'))
            or any(not _wipe_hex(authority.get(key)) for key in ('relayId', 'generation'))
            or not isinstance(marker['volume'], str) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}(?:-restore-[a-f0-9]{12})?', marker['volume'])):
        raise ValueError('Invalid Relay wipe evidence')
    return marker


def require_no_pending_wipe(directory):
    floor = read_relay_recovery_floor(directory)
    if floor is not None and floor['schema'] == 2:
        marker = read_wipe(floor['authority'])
        if marker is not None and marker['phase'] == 'cleaning':
            raise ValueError('Complete the confirmed Relay wipe before changing the installed room')


def wipe_proposal(state, floor, stopped, volume):
    """Bind confirmation to the installed room, authority and stopped witness."""
    if (floor.get('schema') != 2 or floor.get('project') != state.get('project')
            or not isinstance(stopped, dict) or not stopped or not isinstance(volume, dict) or not volume):
        raise ValueError('Relay wipe cannot verify the stopped installation')
    authority = floor['authority']
    marker = read_wipe(authority)
    if (not _wipe_hex(authority.get('relayId')) or not _wipe_hex(authority.get('generation')) or type(authority.get('committed')) is not dict
            or authority.get('pending') is not None or 'genesisAvailable' in authority or 'reset' in authority
            or not isinstance(state.get('volume'), str) or not re.fullmatch(re.escape(state['project']) + r'(?:-restore-[a-f0-9]{12})?', state['volume'])):
        raise ValueError('Relay wipe cannot verify the current generation')
    if marker is not None and (marker['phase'] != 'cleaning' or marker['stateDigest'] != _digest(state)
                               or marker['volume'] != state['volume'] or marker['volumeDigest'] != _digest(volume)):
        raise ValueError('Relay wipe does not match the original stopped room')
    return {'proposal': _digest({'installed': state, 'floor': floor, 'stopped': stopped, 'volume': volume}),
            'mode': 'resume' if marker is not None else 'new', 'generation': authority['generation']}


def prepare_wipe(path, expected, state, floor, stopped, volume, operation):
    """Caller holds the operation and runtime leases and has rechecked all witnesses."""
    if not _wipe_hex(expected) or not _wipe_hex(operation) or wipe_proposal(state, floor, stopped, volume)['proposal'] != expected:
        raise ValueError('Relay wipe conditions changed before confirmation')
    if read_relay_recovery_floor(path.parent) != floor:
        raise ValueError('Relay Host authority changed before confirmation')
    prepared = copy.deepcopy(floor)
    authority = prepared['authority']
    marker = read_wipe(authority)
    if marker is not None:
        return prepared
    authority['quarantined'] = True
    authority['wipe'] = {'phase': 'cleaning', 'operation': operation, 'volume': state['volume'],
                         'stateDigest': _digest(state), 'volumeDigest': _digest(volume)}
    save(path, prepared)
    return prepared


def finish_wipe(path, prepared, operation):
    """Record completion after the exact offline worker verifies both stores."""
    authority = prepared['authority']
    marker = read_wipe(authority)
    if marker is None or marker['phase'] != 'cleaning' or marker['operation'] != operation:
        raise ValueError('Invalid Relay wipe confirmation')
    if read_relay_recovery_floor(path.parent) != prepared:
        raise ValueError('Relay Host authority changed during cleanup')
    done = copy.deepcopy(prepared)
    done['authority']['wipe']['phase'] = 'disabled'
    save(path, done)
    return done


def _named_worker(state, marker):
    raw = _docker_run('ps', '--all', '--quiet', '--no-trunc', '--filter', 'name=^/' + state['project'] + '-relay-wipe$')
    ids = raw.decode('ascii').split()
    if not ids:
        return None
    if marker is None or len(ids) != 1 or not _wipe_hex(ids[0]):
        raise ValueError('An unexpected Relay wipe worker exists')
    entries = json.loads(_docker_run('container', 'inspect', ids[0]))
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError('Unable to verify the exact Relay wipe worker')
    item = entries[0]
    label = {'io.pawtalk.relay-wipe': marker['operation'], 'io.pawtalk.project': state['project']}
    image = _docker_run('image', 'inspect', '--format', '{{.Id}}', state['image']).decode('ascii').strip()
    mounts = item.get('Mounts') or []
    if (item.get('Id') != ids[0] or item.get('Image') != image or not DIGEST.fullmatch(image)
            or item.get('Path') != '/pawtalk' or item.get('Args') != ['serve', 'relay-wipe-worker']
            or any((item.get('Config', {}).get('Labels') or {}).get(key) != value for key, value in label.items())
            or item.get('HostConfig', {}).get('Privileged') is not False or item.get('HostConfig', {}).get('NetworkMode') != 'none'
            or len(mounts) != 1 or any(mounts[0].get(key) != value for key, value in
                                       {'Type': 'volume', 'Name': state['volume'], 'Destination': '/data'}.items())):
        raise ValueError('Unable to verify the exact Relay wipe worker')
    return ids[0]


def _read_stopped_wipe(manager, stopped, *, verify_protocol=True):
    from .controller import _relay_authority_head

    if manager.journal.exists() or manager.relay_reset_journal.exists():
        raise ValueError('Finish the existing Manager operation before wiping Relay')
    floor = read_relay_recovery_floor(manager.directory)
    state = read_relay_installation(manager.directory)
    if floor is None or state is None or floor['schema'] != 2:
        raise ValueError('Relay recovery authority is unavailable')
    require_legacy_relay_authority(manager.directory, floor)
    require_relay_recovery_artifact(floor, state, windows=False)
    _relay_authority_head(floor['authority']['committed'])
    marker = read_wipe(floor['authority'])
    # Treat a known committed marker as disabled even if a newer Community
    # volume was subsequently restored. There is no second wipe by replay.
    if marker is not None and marker['phase'] == 'disabled':
        raise ValueError('Relay is already disabled')
    supervisor = stopped()
    image, _ = manager.runtime._relay_reset_image(state)
    if verify_protocol:
        capability = _docker_run('run', '--rm', *manager.runtime._relay_reset_container_options(),
                                 image, 'serve', 'relay-wipe-protocol', timeout=5)
        if capability != b'pawtalk-relay-wipe-v1\n':
            raise ValueError('The installed Server does not support Relay wipe')
    restore_operation = state.get('relayRoomRestoreOperation')
    if restore_operation is None:
        manager.runtime.check_volume(state)
    else:
        manager.runtime.verify_restored_volume(state, restore_operation)
    raw = json.loads(_docker_run('volume', 'inspect', state['volume']))
    if not isinstance(raw, list) or len(raw) != 1:
        raise ValueError('Unable to verify the selected Relay room volume')
    item = raw[0]
    volume = {key: item.get(key) for key in ('Name', 'CreatedAt', 'Driver', 'Mountpoint', 'Labels')}
    if (volume['Name'] != state['volume'] or volume['Driver'] != 'local'
            or any(not isinstance(volume[key], str) or not volume[key] for key in ('CreatedAt', 'Mountpoint'))
            or not isinstance(volume['Labels'], dict) or volume['Labels'].get('io.pawtalk.project') != state['project']):
        raise ValueError('Unable to verify the selected Relay room volume')
    stale_worker = _named_worker(state, marker)
    running = _docker_run('ps', '--quiet', '--no-trunc', '--filter', 'volume=' + state['volume']).decode('ascii').split()
    if any(value != stale_worker for value in running):
        raise ValueError('Stop the qualified Server room before wiping Relay')
    return state, floor, supervisor, volume, stale_worker


def preview_linux_wipe(manager, stopped):
    manager.relay_recovery._require_admin()
    if sys.platform != 'linux':
        raise ValueError('Relay wipe requires the local Linux Host Manager')
    with (manager.relay_recovery.reset_runtime_lease(), lock(manager.directory / 'relay-supervisor.lock', timeout=0),
          manager.runtime.relay_reset_daemon(), lock(manager.relay_recovery.lock_file, timeout=0)):
        state, floor, supervisor, volume, _ = _read_stopped_wipe(manager, stopped)
        return wipe_proposal(state, floor, supervisor, volume)


def confirm_linux_wipe(manager, expected, stopped):
    manager.relay_recovery._require_admin()
    if sys.platform != 'linux':
        raise ValueError('Relay wipe requires the local Linux Host Manager')
    recovery = manager.relay_recovery
    with (lock(manager.directory / 'relay-registration.lock', timeout=0), recovery.reset_runtime_lease(),
          lock(manager.directory / 'relay-supervisor.lock', timeout=0), manager.runtime.relay_reset_daemon()):
        with lock(recovery.lock_file, timeout=0):
            state, floor, supervisor, volume, worker = _read_stopped_wipe(manager, stopped)
            prepared = prepare_wipe(recovery.path, expected, state, floor, supervisor, volume, secrets.token_hex(32))
            marker = prepared['authority']['wipe']
            if worker is not None:
                # Only the exact previously journaled image/volume/worker.
                manager.runtime._remove_relay_reset_worker(worker)
            manager.runtime._require_relay_reset_volume_offline(state, state.get('relayRoomRestoreOperation'))
            _run_linux_wipe_worker(manager, state, prepared, stopped, supervisor, volume)
            finish_wipe(recovery.path, prepared, marker['operation'])
            return {'status': 'disabled', 'operation': marker['operation'], 'generation': prepared['authority']['generation']}


def _run_linux_wipe_worker(manager, state, prepared, stopped, supervisor, volume):
    from .controller import _relay_host_mac

    authority = prepared['authority']
    marker = read_wipe(authority)
    image, _ = manager.runtime._relay_reset_image(state)
    binding = {'project': state['project'], 'relayId': authority['relayId'], 'generation': authority['generation'],
               'runtimeId': secrets.token_hex(16)}
    committed = authority['committed']
    head = {key: committed[key] for key in ('revision', 'operation', 'digest')}
    secret, nonce = secrets.token_bytes(32), secrets.token_hex(32)
    operation = marker['operation']
    bootstrap = {'binding': binding, 'head': head, 'operation': operation, 'nonce': nonce, 'key': secret.hex()}
    fields = (*binding.values(), nonce, operation, str(head['revision']), head['operation'], head['digest'])

    def frame(action):
        return {'operation': action, 'mac': _relay_host_mac(secret, 'pawtalk-relay-wipe-' + action + '-v1', fields)}

    def expect_frame(read_frame, action):
        reply = read_frame()
        expected = frame(action)
        if (type(reply) is not dict or set(reply) != set(expected) or reply['operation'] != action
                or not _wipe_hex(reply['mac']) or not hmac.compare_digest(reply['mac'], expected['mac'])):
            raise ValueError('Unable to authenticate the exact Relay wipe worker')

    def drive(read_frame, write_frame):
        expect_frame(read_frame, 'ready')
        current, floor, stopped_now, volume_now, exact_worker = _read_stopped_wipe(manager, stopped, verify_protocol=False)
        if ((current, floor, stopped_now, volume_now, exact_worker) != (state, prepared, supervisor, volume, container_id)):
            raise ValueError('Relay wipe stopped evidence changed before deletion')
        write_frame(frame('permit'))
        expect_frame(read_frame, 'complete')

    name = state['project'] + '-relay-wipe'
    allowed = manager.runtime._relay_reset_container_options()
    mount = 'type=volume,source=' + state['volume'] + ',target=/data,volume-nocopy'
    container_id = _docker_run('create', '--name', name, '-i', *allowed, '--label', 'io.pawtalk.relay-wipe=' + operation,
                               '--label', 'io.pawtalk.project=' + state['project'], '--mount', mount,
                               image, 'serve', 'relay-wipe-worker').decode('ascii').strip()
    if not _wipe_hex(container_id):
        raise ValueError('Unable to identify the created Relay wipe worker')
    try:
        manager.runtime._require_relay_reset_volume_offline(state, state.get('relayRoomRestoreOperation'))
        manager.runtime._drive_relay_reset_worker(container_id, bootstrap, drive)
    finally:
        manager.runtime._remove_relay_reset_worker(container_id)
