"""Compose adapter. Only the recorded PawTalk project/labelled volume is managed."""
import base64
import hashlib
import json
import logging
import os
import re
import select
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from .config import lock, lock_held_by_current_thread
from .release import (DIGEST, IMAGE, RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL,
                      RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                      community_start_mode, record_community_only_bridge,
                      loads, read_relay_installation,
                      read_relay_recovery_floor, require_compatible_relay_server, require_legacy_relay_authority,
                      require_relay_recovery_artifact)


def run(args, *, input=None, stdin=None, timeout=180, output=None, env=None):
    options = {} if env is None else {'env': env}
    result = subprocess.run(args,input=input,stdin=stdin,stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,**options)
    if result.returncode:
        # Docker output can include room credentials/config; keep it out of ordinary logs.
        raise RuntimeError(f'{args[0]} {args[1]} failed (exit {result.returncode}); run pawtalkctl doctor')
    return result.stdout


def protected_host_identity(protected, command):
    command('protected-healthcheck',protected['cutoverDigest'])
    address = command('info').decode().strip()
    server_id = protected['serverId']
    if not re.fullmatch(r'pawtalk://[^/\s]+/[a-f0-9]{64}',address) or not re.fullmatch(r'[a-f0-9]{32}',server_id):
        raise ValueError('Invalid protected room identity')
    return hashlib.sha256(('pawtalk-host-v2\n'+address+'\n'+server_id).encode()).hexdigest()


RELAY_RUNTIME_MOUNT = '/run/pawtalk/relay-authority'
RELAY_CAPACITY_MOUNT = '/run/pawtalk/relay-capacity'
RELAY_CAPACITY_FALLBACK_MARKER = object()


class RelayCapacityPrelaunchUnavailable(ValueError):
    """The optional neutral source failed before any Compose mutation."""


RELAY_CHECKPOINT_STAGE_MOUNT = '/run/pawtalk/relay-checkpoint-stage'
_RELAY_CHECKPOINT_STAGE = 'checkpoint-stage-'
_RELAY_CHECKPOINT_STATE_ENV = 'PAWTALK_RELAY_CHECKPOINT_STATE_BINDING'
_RELAY_SERVER_ID = 65532
_RELAY_BINDING_PATTERNS = {
    'project': r'pawtalk-[a-f0-9]{12}', 'relayId': r'[a-f0-9]{64}',
    'generation': r'[a-f0-9]{64}', 'runtimeId': r'[a-f0-9]{32}',
}
_RELAY_RESET_LINE_LIMIT = 4096
_RELAY_RESET_TIMEOUT = 45
_RELAY_RESET_DOCKER_TIMEOUT = 15
_RELAY_LOCAL_HOST = 'unix:///var/run/docker.sock'
_RELAY_DOCKER_SCOPE = ContextVar('pawtalk_relay_local_docker', default=False)
_COMMUNITY_ONLY_COMPOSE_OVERRIDE = b'services:\n  server:\n    command: ["community-only-v1"]\n'
_RELAY_RESET_OPERATION_LABEL = 'io.pawtalk.relay-reset-operation'
_RELAY_RESTORE_CREATION_LABEL = 'io.pawtalk.restore-creation'


def _docker_cli_env():
    return {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': os.environ.get('HOME', '/root')}


def _docker_args(*args):
    prefix = ['docker', '--host', _RELAY_LOCAL_HOST] if _RELAY_DOCKER_SCOPE.get() else ['docker']
    return [*prefix, *args]


def _docker_run(*args, **options):
    if _RELAY_DOCKER_SCOPE.get():
        options['env'] = _docker_cli_env()
    return run(_docker_args(*args), **options)


def _restore_timeout(deadline, maximum):
    remaining = maximum if deadline is None else min(maximum, deadline - time.monotonic())
    if remaining <= 0:
        raise ValueError('Community candidate import deadline expired')
    return remaining


def _write_bounded_volume_export(command, stream, *, deadline, byte_limit):
    with subprocess.Popen(command, env=_docker_cli_env(), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        fd = child.stdout.fileno()
        os.set_blocking(fd, False)
        watcher = select.poll()
        watcher.register(fd, select.POLLIN)
        remaining_bytes = byte_limit
        try:
            while (remaining := deadline - time.monotonic()) > 0:
                if not watcher.poll(min(1000, max(1, int(remaining * 1000)))):
                    continue
                try:
                    chunk = os.read(fd, min(64 * 1024, remaining_bytes + 1))
                except BlockingIOError:
                    continue
                if not chunk:
                    timeout = max(0, deadline - time.monotonic())
                    if child.wait(timeout=timeout) != 0:
                        raise RuntimeError('Retired Relay volume export failed')
                    return
                if len(chunk) > remaining_bytes:
                    raise ValueError('Retired Relay room archive exceeds its byte limit')
                if stream.write(chunk) != len(chunk):
                    raise OSError('Incomplete retired Relay room archive write')
                remaining_bytes -= len(chunk)
            raise ValueError('Retired Relay room export deadline expired')
        finally:
            if child.poll() is None:
                child.kill()


def _relay_reset_hex(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def _canonical_relay_reset_bootstrap(state, bootstrap):
    keys = {'binding', 'previousRelayId', 'previousGeneration', 'head', 'nonce', 'key'}
    optional = {'restoreOperation', 'denyPolicy'}
    if (type(bootstrap) is not dict or not keys <= bootstrap.keys() <= keys | optional
            or ('restoreOperation' in bootstrap and not _relay_reset_hex(bootstrap['restoreOperation']))):
        raise ValueError('Invalid Relay reset worker bootstrap')
    binding, head = bootstrap['binding'], bootstrap['head']
    if (type(binding) is not dict or binding.keys() != _RELAY_BINDING_PATTERNS.keys()
            or any(not isinstance(binding[field], str) or not re.fullmatch(pattern, binding[field])
                   for field, pattern in _RELAY_BINDING_PATTERNS.items())
            or binding['project'] != state['project'] or binding['generation'] == bootstrap['previousGeneration']
            or type(head) is not dict or head.keys() != {'revision', 'operation', 'digest'}
            or type(head['revision']) is not int or head['revision'] != 1
            or not all(_relay_reset_hex(value) for value in (bootstrap['previousRelayId'], bootstrap['previousGeneration'],
                                                             head['operation'], head['digest'], bootstrap['nonce'], bootstrap['key']))
            or bootstrap['key'] == '0' * 64):
        raise ValueError('Invalid Relay reset worker bootstrap')
    canonical = {'binding': {key: binding[key] for key in _RELAY_BINDING_PATTERNS},
                 'previousRelayId': bootstrap['previousRelayId'], 'previousGeneration': bootstrap['previousGeneration'],
                 'head': {'revision': head['revision'], 'operation': head['operation'], 'digest': head['digest']},
                 'nonce': bootstrap['nonce'], 'key': bootstrap['key']}
    if 'restoreOperation' in bootstrap:
        canonical['restoreOperation'] = bootstrap['restoreOperation']
    if 'denyPolicy' in bootstrap:
        policy = bootstrap['denyPolicy']
        if (type(policy) is not dict or policy.keys() != {'protocol', 'previousHead', 'policyDigest'}
                or type(policy['protocol']) is not int or policy['protocol'] not in
                (RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL,
                 RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL)
                or not _relay_reset_hex(policy['policyDigest']) or binding['relayId'] != bootstrap['previousRelayId']):
            raise ValueError('Invalid Relay deny policy worker bootstrap')
        previous = policy['previousHead']
        if (type(previous) is not dict or previous.keys() != {'revision', 'operation', 'digest'}
                or type(previous['revision']) is not int or not 1 <= previous['revision'] <= 2**53 - 1
                or not _relay_reset_hex(previous['operation']) or not _relay_reset_hex(previous['digest'])
                or previous['operation'] == head['operation']):
            raise ValueError('Invalid Relay deny policy predecessor')
        canonical['denyPolicy'] = {'protocol': policy['protocol'],
                                   'previousHead': {key: previous[key] for key in ('revision', 'operation', 'digest')},
                                   'policyDigest': policy['policyDigest']}
    return canonical


def _unique_relay_reset_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError('Duplicate Relay reset worker JSON key')
    return value


def _reject_relay_reset_constant(_value):
    raise ValueError('Invalid Relay reset worker JSON constant')


class _RelayResetPipe:
    def __init__(self, process, deadline, *, limit=_RELAY_RESET_LINE_LIMIT):
        self.input = process.stdin.fileno()
        self.output = process.stdout.fileno()
        self.deadline = deadline
        self.limit = limit
        self.received = bytearray()
        self.eof = False
        os.set_blocking(self.input, False)
        os.set_blocking(self.output, False)

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Relay reset worker timed out')
        return remaining

    def _wait(self, fd, event):
        watcher = select.poll()
        watcher.register(fd, event)
        if not watcher.poll(int(self.remaining() * 1000) + 1):
            raise TimeoutError('Relay reset worker timed out')

    def read_frame(self):
        self.remaining()
        while not self.eof:
            newline = self.received.find(b'\n')
            if newline >= 0:
                line = self.received[:newline]
                del self.received[:newline + 1]
                value = json.loads(line.decode('utf-8'), object_pairs_hook=_unique_relay_reset_object,
                                   parse_constant=_reject_relay_reset_constant)
                if type(value) is not dict:
                    raise ValueError('Invalid Relay reset worker frame')
                return value
            space = self.limit - len(self.received)
            if space == 0:
                raise ValueError('Oversized Relay reset worker frame')
            self.remaining()
            try:
                chunk = os.read(self.output, space)
            except BlockingIOError:
                self._wait(self.output, select.POLLIN)
                continue
            if chunk:
                self.received.extend(chunk)
            elif self.received:
                raise ValueError('Truncated Relay reset worker frame')
            else:
                self.eof = True
        return None

    def write_frame(self, value):
        if type(value) is not dict:
            raise ValueError('Invalid Relay reset worker response')
        payload = json.dumps(value, separators=(',', ':'), allow_nan=False).encode('utf-8') + b'\n'
        if len(payload) > self.limit:
            raise ValueError('Oversized Relay reset worker response')
        pending = memoryview(payload)
        while pending:
            self.remaining()
            try:
                written = os.write(self.input, pending)
            except BlockingIOError:
                self._wait(self.input, select.POLLOUT)
                continue
            if written <= 0:
                raise OSError('Unable to write Relay reset worker frame')
            pending = pending[written:]


def _relay_runtime_directory(run_directory):
    path = Path(run_directory)
    if (not path.is_absolute() or '..' in path.parts or '$' in str(path)
            or not re.fullmatch(r'authority-[a-f0-9]{32}', path.name)):
        raise ValueError('Invalid Relay runtime directory')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(path.parent, flags)
    try:
        parent = os.fstat(parent_fd)
        if parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError('Relay runtime parent must be private to root')
        run_fd = os.open(path.name, flags, dir_fd=parent_fd)
        try:
            directory = os.fstat(run_fd)
            if (directory.st_uid, directory.st_gid, stat.S_IMODE(directory.st_mode)) != (0, _RELAY_SERVER_ID, 0o750):
                raise ValueError('Invalid Relay runtime directory ownership or permissions')
            if set(os.listdir(run_fd)) != {'authority.sock', 'runtime.key'}:
                raise ValueError('Invalid Relay runtime directory contents')
            key = os.stat('runtime.key', dir_fd=run_fd, follow_symlinks=False)
            authority = os.stat('authority.sock', dir_fd=run_fd, follow_symlinks=False)
            if (not stat.S_ISREG(key.st_mode) or key.st_size != 32
                    or (key.st_uid, key.st_gid, stat.S_IMODE(key.st_mode)) != (0, _RELAY_SERVER_ID, 0o640)
                    or not stat.S_ISSOCK(authority.st_mode)
                    or (authority.st_uid, authority.st_gid, stat.S_IMODE(authority.st_mode)) != (0, _RELAY_SERVER_ID, 0o660)):
                raise ValueError('Invalid Relay runtime socket or credential metadata')
        finally:
            os.close(run_fd)
    finally:
        os.close(parent_fd)
    return path


@contextmanager
def _pin_relay_checkpoint_directory(checkpoint_directory, run_directory, *, runtime_id=None, fresh=False):
    if checkpoint_directory is None:
        yield None, None, lambda: None
        return
    path, authority = Path(checkpoint_directory), Path(run_directory)
    prefix = _RELAY_CHECKPOINT_STAGE
    if (path.anchor != '/' or '..' in path.parts or '$' in str(path)
            or not re.fullmatch(prefix + r'[a-f0-9]{32}', path.name) or path.name == prefix + '0' * 32
            or (runtime_id is not None and path.name != prefix + runtime_id)
            or path.parent == authority.parent or path.is_relative_to(authority) or authority.is_relative_to(path)):
        raise ValueError('Invalid Relay checkpoint staging directory')

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open('/', flags)
    try:
        for name in path.parent.parts[1:]:
            child = os.open(name, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child
            ancestor = os.fstat(parent_fd)
            if ancestor.st_uid != 0 or (ancestor.st_mode & 0o022 and not ancestor.st_mode & stat.S_ISVTX):
                raise ValueError('Relay checkpoint staging ancestry is not protected')
        parent = os.fstat(parent_fd)
        authority_parent = os.stat(authority.parent, follow_symlinks=False)
        if ((parent.st_uid, parent.st_gid, stat.S_IMODE(parent.st_mode)) != (0, 0, 0o700)
                or os.path.samestat(parent, authority_parent)):
            raise ValueError('Relay checkpoint staging parent must be independently private to root')
        stage_fd = os.open(path.name, flags, dir_fd=parent_fd)
        try:
            stage = os.fstat(stage_fd)

            def require_pinned():
                current_parent = os.stat(path.parent, follow_symlinks=False)
                observed = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                if (not os.path.samestat(parent, current_parent)
                        or (current_parent.st_uid, current_parent.st_gid, stat.S_IMODE(current_parent.st_mode)) != (0, 0, 0o700)
                        or not os.path.samestat(stage, observed)
                        or (observed.st_uid, observed.st_gid, stat.S_IMODE(observed.st_mode)) != (_RELAY_SERVER_ID, _RELAY_SERVER_ID, 0o700)
                        or not stat.S_ISDIR(observed.st_mode)):
                    raise ValueError('Relay checkpoint staging identity or permissions changed')

            require_pinned()
            if fresh and os.listdir(stage_fd):
                raise ValueError('Relay checkpoint launch requires an empty staging directory')
            yield path, stage_fd, require_pinned
        finally:
            os.close(stage_fd)
    finally:
        os.close(parent_fd)


class RelayRuntimeProcess:
    """Kernel reference to one Server launch. Only the owning host loop closes it."""

    def __init__(self, pid):
        if type(pid) is not int or not 1 < pid < 2**31:
            raise ValueError('Invalid Relay Server process')
        if sys.platform != 'linux' or not hasattr(os, 'pidfd_open'):
            raise ValueError('Kernel process fencing is unavailable for Relay')
        self._fd = os.pidfd_open(pid)
        self._peer = (pid, _RELAY_SERVER_ID, _RELAY_SERVER_ID)
        self._checkpoint_staging = None
        self._checkpoint_stop_verifier = None
        self._checkpoint_stop_volume = None
        self._checkpoint_stop_epoch = None

    @property
    def peer(self):
        return self._peer

    def fileno(self):
        if self._fd is None:
            raise ValueError('Relay Server process reference is closed')
        return self._fd

    def require_live(self):
        poller = select.poll()
        poller.register(self.fileno(), select.POLLIN)
        if poller.poll(0):
            raise ValueError('Relay Server process exited')

    def stop_checkpoint_writer(self, deadline, *, signal_deadline, require_paused):
        """Stop and observe the exact pinned Server without resolving a PID again."""
        verify = self._checkpoint_stop_verifier
        if verify is None:
            raise ValueError('Relay Server launch is not qualified for terminal checkpoint')
        descriptor = self.fileno()
        require_paused()
        verify(stopped=False, deadline=signal_deadline)
        require_paused()
        self.require_live()
        if time.monotonic() >= signal_deadline:
            raise ValueError('Relay Server stop deadline expired')
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        except ProcessLookupError:
            pass  # The exact pidfd must still independently confirm exit.
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        while (remaining := deadline - time.monotonic()) > 0:
            ready = dict(poller.poll(min(1000, max(1, int(remaining * 1000)))))
            if ready.get(descriptor, 0) & select.POLLNVAL or self.fileno() != descriptor:
                raise ValueError('Relay Server process reference changed during stop')
            if ready.get(descriptor, 0) & select.POLLIN and time.monotonic() < deadline:
                verify(stopped=True, deadline=deadline)
                return
        raise ValueError('Unable to confirm Relay Server stopped before deadline')

    def require_stopped_checkpoint_writer(self, volume, deadline):
        verify = self._checkpoint_stop_verifier
        if verify is None or volume != self._checkpoint_stop_volume:
            raise ValueError('Relay Server launch is not qualified for terminal checkpoint')
        descriptor = self.fileno()
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        if not (dict(poller.poll(0)).get(descriptor, 0) & select.POLLIN):
            raise ValueError('Relay checkpoint writer is still running')
        verify(stopped=True, deadline=deadline)

    def stopped_checkpoint_epoch(self, volume, deadline):
        self.require_stopped_checkpoint_writer(volume, deadline)
        if self._checkpoint_stop_epoch is None:
            raise ValueError('Relay Server has no verified stopped container epoch')
        return self._checkpoint_stop_epoch

    def _bind_checkpoint_staging(self, descriptor, require_pinned):
        if self._checkpoint_staging is not None:
            raise ValueError('Relay Server checkpoint staging is already pinned')
        self.require_live()
        self._checkpoint_staging = descriptor, require_pinned

    def checkpoint_staging_fd(self):
        """Borrow the exact stage descriptor until this runtime attachment exits."""
        if self._checkpoint_staging is None:
            raise ValueError('Relay Server has no pinned checkpoint staging')
        descriptor, require_pinned = self._checkpoint_staging
        self.require_live()
        require_pinned()
        self.require_live()
        return descriptor

    def close(self):
        self._checkpoint_staging = None
        self._checkpoint_stop_verifier = None
        self._checkpoint_stop_volume = None
        self._checkpoint_stop_epoch = None
        fd = self._fd
        if fd is not None:
            self._fd = None
            os.close(fd)


def _require_relay_checkpoint_state_option(checkpoint_directory, checkpoint_state_binding):
    if checkpoint_state_binding is not None and (checkpoint_directory is None or not isinstance(checkpoint_state_binding, str)
                                                  or not re.fullmatch(r'[a-f0-9]{64}', checkpoint_state_binding)):
        raise ValueError('Invalid Relay checkpoint installed state binding')


def _relay_binding_valid(binding):
    return (type(binding) is dict and binding.keys() == _RELAY_BINDING_PATTERNS.keys()
            and all(isinstance(binding[field], str) and re.fullmatch(pattern, binding[field])
                    for field, pattern in _RELAY_BINDING_PATTERNS.items()))


def _require_relay_checkpoint_mount(info, checkpoint_directory, checkpoint_state_binding, checkpoint_binding):
    target = RELAY_CHECKPOINT_STAGE_MOUNT
    mounts = [entry for entry in info.get('Mounts') or [] if isinstance(entry.get('Destination'), str)
              and (entry['Destination'] == target or entry['Destination'].startswith(target + '/'))]
    environment = (info.get('Config') or {}).get('Env') or []
    if type(environment) is not list:
        raise ValueError('Invalid Relay checkpoint launch environment')
    state_prefix = _RELAY_CHECKPOINT_STATE_ENV + '='
    states = [entry[len(state_prefix):] for entry in environment if isinstance(entry, str) and entry.startswith(state_prefix)]
    if states != ([] if checkpoint_state_binding is None else [checkpoint_state_binding]):
        raise ValueError('Relay checkpoint installed state does not match this Compose launch')
    if checkpoint_directory is None:
        if mounts:
            raise ValueError('Unexpected Relay checkpoint staging mount')
        return
    if (len(mounts) != 1 or mounts[0].get('Destination') != target or mounts[0].get('Type') != 'bind'
            or mounts[0].get('RW') is not True or mounts[0].get('Source') != str(checkpoint_directory)):
        raise ValueError('Relay Server does not match the checkpoint staging mount')
    prefix = 'PAWTALK_RELAY_HOST_BINDING='
    bindings = [entry[len(prefix):] for entry in environment if isinstance(entry, str) and entry.startswith(prefix)]
    binding = loads(bindings[0]) if len(bindings) == 1 else None
    if not _relay_binding_valid(binding) or binding != checkpoint_binding:
        raise ValueError('Relay checkpoint staging does not match this Compose launch')


def _relay_authority_mount_matches(info, run_directory):
    mounts = [entry for entry in info.get('Mounts') or [] if entry.get('Destination') == RELAY_RUNTIME_MOUNT]
    return (len(mounts) == 1 and mounts[0].get('Type') == 'bind'
            and mounts[0].get('RW') is False and mounts[0].get('Source') == str(run_directory))


def _require_relay_capacity_mount(info, directory):
    target = RELAY_CAPACITY_MOUNT
    mounts = [entry for entry in info.get('Mounts') or [] if isinstance(entry.get('Destination'), str)
              and (entry['Destination'] == target or entry['Destination'].startswith(target + '/'))]
    if directory is None:
        if mounts:
            raise ValueError('Unexpected Relay capacity mount')
        return
    if (len(mounts) != 1 or mounts[0].get('Destination') != target or mounts[0].get('Type') != 'bind'
            or mounts[0].get('RW') is not False or mounts[0].get('Source') != str(directory)):
        raise ValueError('Relay Server does not match the neutral capacity mount')


@contextmanager
def _pin_relay_capacity_directory(directory):
    if directory is None:
        yield None, lambda: None
        return
    from .relay_capacity_wire import neutral_compose_mount
    path = Path(directory)
    descriptor = None
    try:
        neutral_compose_mount(path)
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        original = os.fstat(descriptor)
    except (OSError, ValueError) as error:
        if descriptor is not None:
            os.close(descriptor)
        raise RelayCapacityPrelaunchUnavailable('Neutral capacity source is unavailable before launch') from error

    def require_directory():
        neutral_compose_mount(path)
        current = path.stat()
        if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
            raise ValueError('Neutral capacity directory changed during Relay launch')

    try:
        try:
            require_directory()
        except (OSError, ValueError) as error:
            raise RelayCapacityPrelaunchUnavailable('Neutral capacity source changed before launch') from error
        yield path, require_directory
    finally:
        os.close(descriptor)


_UNSPECIFIED_FRIEND_ISSUER = object()


def _require_relay_launch_identity(info, run_directory, binding, community_disclosure_plan=None,
                                   friend_decision_issuer_public=_UNSPECIFIED_FRIEND_ISSUER):
    """Match the exact Host mount and runtime binding in Docker's own snapshot."""
    if not _relay_binding_valid(binding) or not _relay_authority_mount_matches(info, run_directory):
        raise ValueError('Relay Server does not match the read-only authority mount')
    environment = (info.get('Config') or {}).get('Env')
    if type(environment) is not list:
        raise ValueError('Relay Server has no exact Host runtime binding')
    prefix = 'PAWTALK_RELAY_HOST_BINDING='
    values = [entry[len(prefix):] for entry in environment if isinstance(entry, str) and entry.startswith(prefix)]
    if len(values) != 1:
        raise ValueError('Relay Server has no exact Host runtime binding')
    try:
        observed = loads(values[0])
    except (ValueError, TypeError):
        raise ValueError('Relay Server has no exact Host runtime binding') from None
    if observed != binding or type(observed) is not dict or not _relay_binding_valid(observed):
        raise ValueError('Relay Server has no exact Host runtime binding')
    disclosure_prefix = 'PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN='
    disclosure_values = [entry[len(disclosure_prefix):] for entry in environment
                         if isinstance(entry, str) and entry.startswith(disclosure_prefix)]
    if community_disclosure_plan is None:
        if disclosure_values:
            raise ValueError('Unexpected Community disclosure launch plan')
    else:
        if len(disclosure_values) != 1:
            raise ValueError('Relay Server lacks the exact Community disclosure launch plan')
        try:
            disclosure_observed = loads(disclosure_values[0])
        except (ValueError, TypeError):
            raise ValueError('Invalid Community disclosure launch plan') from None
        if disclosure_observed != community_disclosure_plan:
            raise ValueError('Relay Server changed the Community disclosure launch plan')
    if friend_decision_issuer_public is not _UNSPECIFIED_FRIEND_ISSUER:
        issuer_prefix = 'PAWTALK_RELAY_DECISION_ISSUER_PUBLIC='
        issuer_values = [entry[len(issuer_prefix):] for entry in environment
                         if isinstance(entry, str) and entry.startswith(issuer_prefix)]
        if issuer_values != ([] if friend_decision_issuer_public is None else [friend_decision_issuer_public]):
            raise ValueError('Relay Server changed the exact friend decision Host issuer')


def _require_terminal_relay_container(info, volume, *, allow_automatic_restart=False):
    policy = (info.get('HostConfig') or {}).get('RestartPolicy') or {}
    mounts = [entry for entry in info.get('Mounts') or [] if isinstance(entry.get('Destination'), str)
              and (entry['Destination'] == '/data' or entry['Destination'].startswith('/data/'))]
    allowed = ('no', 'unless-stopped') if allow_automatic_restart else ('no',)
    if (policy.get('Name') not in allowed or type(info.get('RestartCount')) is not int or info['RestartCount'] != 0):
        raise ValueError('Terminal Relay checkpoint requires Docker restart policy disabled')
    if (len(mounts) != 1 or mounts[0].get('Destination') != '/data' or mounts[0].get('Type') != 'volume'
            or mounts[0].get('Name') != volume or mounts[0].get('RW') is not True):
        raise ValueError('Terminal Relay checkpoint requires the exact managed room volume')


def _verify_terminal_relay_epoch(epoch, volume, *, stopped, deadline, disable_restart=False):
    container_id, pid, started_at = epoch
    # The checkpoint executor does not inherit relay_reset_daemon's ContextVar.
    command = ['docker', '--host', _RELAY_LOCAL_HOST, 'inspect', container_id]
    while (remaining := deadline - time.monotonic()) > 0:
        info, = json.loads(run(command, env=_docker_cli_env(), timeout=remaining))
        _require_terminal_relay_container(info, volume, allow_automatic_restart=not stopped and disable_restart)
        state = info.get('State') or {}
        if (info.get('Id') != container_id or state.get('StartedAt') != started_at
                or state.get('Restarting') is not False or state.get('Paused') is not False
                or type(state.get('Pid')) is not int):
            raise ValueError('Terminal Relay checkpoint container epoch changed')
        running = state.get('Running') is True and state.get('Status') == 'running' and state['Pid'] == pid
        exited = (state.get('Running') is False and state.get('Status') == 'exited' and state['Pid'] == 0
                  and type(state.get('ExitCode')) is int and state['ExitCode'] == 0)
        if (exited if stopped else running) and time.monotonic() < deadline:
            if not stopped and disable_restart and info['HostConfig']['RestartPolicy']['Name'] != 'no':
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                run(['docker', '--host', _RELAY_LOCAL_HOST, 'update', '--restart=no', container_id],
                    env=_docker_cli_env(), timeout=remaining)
                disable_restart = False
                continue
            return
        if not stopped or not running:
            raise ValueError('Terminal Relay checkpoint container epoch changed')
        # Docker can briefly lag the kernel pidfd exit notification.
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))
    raise ValueError('Terminal Relay verification deadline expired')


@dataclass(frozen=True)
class RetiredRelayWriter:
    epoch: tuple[str, int, str]
    volume: str

    def require_stopped_checkpoint_writer(self, volume, deadline):
        if volume != self.volume:
            raise ValueError('Retired Relay writer belongs to another room volume')
        _verify_terminal_relay_epoch(self.epoch, self.volume, stopped=True, deadline=deadline)


def _relay_compose_epoch(info, image_id, run_directory, checkpoint_directory=None, checkpoint_state_binding=None,
                         checkpoint_binding=None, runtime_binding=None, capacity_directory=None,
                         community_disclosure_plan=None):
    state = info.get('State') or {}
    config = info.get('Config') or {}
    host = info.get('HostConfig') or {}
    container_id = info.get('Id')
    pid = state.get('Pid')
    started_at = state.get('StartedAt')
    if (not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id)
            or info.get('Image') != image_id or info.get('Path') != '/pawtalk' or info.get('Args') != ['serve']
            or config.get('User') != f'{_RELAY_SERVER_ID}:{_RELAY_SERVER_ID}'
            or host.get('PidMode') != '' or host.get('UsernsMode') != ''
            or host.get('Init') not in (None, False) or host.get('Privileged') is not False
            or host.get('ReadonlyRootfs') is not True or state.get('Running') is not True
            or state.get('Restarting') is not False or state.get('Paused') is not False
            or type(pid) is not int or not 1 < pid < 2**31
            or not isinstance(started_at, str) or not started_at or started_at.startswith('0001-')
            or not _relay_authority_mount_matches(info, run_directory)):
        raise ValueError('Relay Server does not match the managed Compose launch')
    _require_relay_checkpoint_mount(info, checkpoint_directory, checkpoint_state_binding, checkpoint_binding)
    _require_relay_capacity_mount(info, capacity_directory)
    if runtime_binding is not None:
        _require_relay_launch_identity(info, run_directory, runtime_binding, community_disclosure_plan)
    return (container_id, pid, started_at)


def _require_relay_compose_process(pid, container_id):
    # The Docker snapshot cannot prove that a recycled host PID still names a
    # process in the exact container. Verify that OS evidence while the original
    # descriptor is held and fail closed on a missing/unmapped identity.
    process = Path('/proc') / str(pid)
    names = {'NSpid', 'Uid', 'Gid', 'NoNewPrivs', 'CapPrm', 'CapEff', 'CapBnd'}
    status = {}
    for line in (process / 'status').read_text(encoding='ascii').splitlines():
        name, sep, value = line.partition(':')
        if sep and name in names:
            status[name] = value.split()
    namespaces = status.get('NSpid', [])
    ids = [str(_RELAY_SERVER_ID)] * 4
    if (len(namespaces) < 2 or namespaces[0] != str(pid) or namespaces[-1] != '1'
            or status.get('Uid') != ids or status.get('Gid') != ids):
        raise ValueError('Relay Server has an unexpected host process identity')
    if (status.get('NoNewPrivs') != ['1']
            or any(status.get(name) != ['0000000000000000'] for name in ('CapPrm', 'CapEff', 'CapBnd'))):
        raise ValueError('Relay Server process is missing required privilege restrictions')
    groups = set()
    for line in (process / 'cgroup').read_text(encoding='utf-8').splitlines():
        parts = line.split(':', 2)
        if len(parts) == 3:
            groups.update(parts[2].split('/'))
    if container_id not in groups and f'docker-{container_id}.scope' not in groups:
        raise ValueError('Relay Server process is outside the managed container')


class Runtime:
    def __init__(self, template, control=None):
        self.template = Path(template)
        self.control = control
        self._qa_f8_image = None

    def command(self, state, config, *args):
        container = self.container(state, config)['Id']
        return _docker_run('exec', container, '/pawtalk', 'serve', *args)

    def relay_genesis_plan(self, state, config, relay_id, generation, operation):
        """Read the genesis plan from the exact qualified running Server container."""
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay genesis planning requires the local host Manager')
        if any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
               for value in (relay_id, generation, operation)):
            raise ValueError('Invalid Relay genesis identity or operation')
        image = self.pinned_image(state)
        qualification = {'schema': 1, 'project': state['project'], 'minimumProtocol': 2}
        require_relay_recovery_artifact(qualification, state, windows=False)
        self.check_volume(state)
        image_id = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image]).decode().strip()
        if not DIGEST.fullmatch(image_id):
            raise ValueError('Unverified Relay Server image')
        info = self.container(state, config)
        container_id = info.get('Id')
        current = info.get('State') or {}
        data = [entry for entry in info.get('Mounts') or [] if entry.get('Destination') == '/data']
        if (not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id)
                or info.get('Image') != image_id or current.get('Running') is not True
                or current.get('Restarting') is not False or current.get('Paused') is not False
                or len(data) != 1 or data[0].get('Type') != 'volume' or data[0].get('Name') != state['volume']):
            raise ValueError('Running Server does not match the qualified managed image and volume')
        return run(['docker', 'exec', container_id, '/pawtalk', 'serve', 'relay-genesis-plan', relay_id, generation, operation])

    def _relay_reset_image(self, state):
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay reset requires the local host Manager')
        image = self.pinned_image(state)
        installed = read_relay_installation(self.control)
        floor = read_relay_recovery_floor(self.control)
        if (installed is None or any(installed.get(key) != state[key] for key in ('project', 'volume', 'image'))
                or floor is None or floor['schema'] != 2):
            raise ValueError('Missing qualified installed Relay Server')
        require_relay_recovery_artifact(floor, state, windows=False)
        return image, floor

    @contextmanager
    def relay_reset_daemon(self, *, deadline=None):
        """Keep every operation in a Relay reset on the verified local Docker daemon."""
        if _RELAY_DOCKER_SCOPE.get():
            yield
            return
        try:
            endpoint = run(['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'],
                           env=_docker_cli_env(), timeout=_restore_timeout(deadline, _RELAY_RESET_DOCKER_TIMEOUT)).decode('ascii').strip()
        except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError):
            raise ValueError('Unable to verify the local Docker daemon for Relay') from None
        if endpoint not in (_RELAY_LOCAL_HOST, 'unix:///run/docker.sock'):
            raise ValueError('Relay requires the local Docker daemon')
        token = _RELAY_DOCKER_SCOPE.set(True)
        try:
            yield
        finally:
            _RELAY_DOCKER_SCOPE.reset(token)

    def relay_reset_plan(self, state, relay_id, generation, operation):
        """Derive a pristine Relay head without attaching the managed room volume."""
        image, _ = self._relay_reset_image(state)
        if not all(_relay_reset_hex(value) for value in (relay_id, generation, operation)):
            raise ValueError('Invalid Relay reset plan scope')
        args = ['run', '--rm', *self._relay_reset_container_options(), image,
                'serve', 'relay-genesis-plan', relay_id, generation, operation]
        with self.relay_reset_daemon():
            try:
                plan = _docker_run(*args, timeout=_RELAY_RESET_DOCKER_TIMEOUT)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                raise RuntimeError('Unable to read the Relay reset plan') from None
        if not 1 <= len(plan) <= _RELAY_RESET_LINE_LIMIT:
            raise ValueError('Invalid Relay reset plan response')
        return plan

    def relay_preaccept_reset_plan(self, state, relay_id, generation, operation, projection):
        """Plan a protected successor from retained Host policy without mounting Server data."""
        from .relay_deny_policy import _MAX_ROWS, _rows, _encoded, deny_policy_digest
        from .controller import _relay_reset_head

        image, floor = self._relay_reset_image(state)
        protocol = floor['minimumProtocol']
        if (protocol not in (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                             RELAY_SUCCESSOR_PREKEY_PROTOCOL) or
                not all(_relay_reset_hex(value) for value in (relay_id, generation, operation)) or
                type(projection) is not dict or set(projection) != {'rows', 'policyDigest'} or
                not _relay_reset_hex(projection['policyDigest'])):
            raise ValueError('Invalid Relay pre-accept reset plan scope')
        rows = _rows(projection['rows'], _MAX_ROWS)
        raw = _encoded(rows).encode('ascii')
        if (len(raw) > 12_000_000 or
                deny_policy_digest(rows) != projection['policyDigest']):
            raise ValueError('Relay pre-accept reset Host projection changed')
        command = ('relay-successor-prekey-reset-plan' if protocol == RELAY_SUCCESSOR_PREKEY_PROTOCOL
                   else 'relay-decision-reset-plan' if protocol == RELAY_DECISION_PROTOCOL
                   else 'relay-preaccept-reset-plan')
        args = ['run', '--rm', '-i', *self._relay_reset_container_options(), image,
                'serve', command, relay_id, generation, operation,
                projection['policyDigest']]
        with self.relay_reset_daemon():
            try:
                result = _docker_run(*args, input=raw, timeout=_RELAY_RESET_DOCKER_TIMEOUT)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                raise RuntimeError('Unable to read the Relay pre-accept reset plan') from None
        if not 1 <= len(result) <= _RELAY_RESET_LINE_LIMIT:
            raise ValueError('Invalid Relay pre-accept reset response')
        try:
            head = _relay_reset_head(json.loads(result.decode('ascii'), object_pairs_hook=_unique_relay_reset_object,
                                           parse_constant=_reject_relay_reset_constant))
        except (UnicodeError, ValueError, RecursionError):
            raise ValueError('Invalid Relay pre-accept reset response') from None
        if head['operation'] != operation:
            raise ValueError('Relay pre-accept reset plan changed operation')
        return head

    @staticmethod
    def _relay_reset_container_options():
        return ['--pull=never', '--network', 'none', '--read-only', '--user', f'{_RELAY_SERVER_ID}:{_RELAY_SERVER_ID}',
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--log-driver', 'none', '--entrypoint', '/pawtalk']

    def relay_reset_room(self, state, config):
        """Identify the exact running room before an offline reset."""
        image, _ = self._relay_reset_image(state)
        with self.relay_reset_daemon():
            return self._inspect_relay_reset_room(state, config, image)

    def _inspect_relay_reset_room(self, state, config, image):
        matches = self.compose(state, config, 'ps', '-a', '-q', 'server').decode().split()
        if not matches:
            return False
        if len(matches) != 1 or not re.fullmatch(r'[a-f0-9]{12,64}', matches[0]):
            raise ValueError('Expected exactly one managed Relay reset room')
        info = self.container(state, config)
        container_id, current = info.get('Id'), info.get('State') or {}
        if (not _relay_reset_hex(container_id) or not container_id.startswith(matches[0])
                or current.get('Restarting') is not False or current.get('Paused') is not False):
            raise ValueError('Managed Relay reset room is changing state')
        if current.get('Running') is False and current.get('Status') in ('created', 'exited') and current.get('Pid') == 0:
            return False
        if current.get('Running') is not True or current.get('Status') != 'running':
            raise ValueError('Managed Relay reset room is changing state')
        image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image,
                               timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode().strip()
        data = [entry for entry in info.get('Mounts') or [] if entry.get('Destination') == '/data']
        if (not DIGEST.fullmatch(image_id) or info.get('Image') != image_id or len(data) != 1
                or data[0].get('Type') != 'volume' or data[0].get('Name') != state['volume']):
            raise ValueError('Running Relay reset room differs from the qualified image or managed volume')
        self.check_volume(state)
        return True

    def _relay_reset_worker_ids(self, state):
        self.names(state)
        name = state['project'] + '-relay-reset'
        return _docker_run('ps', '--all', '--quiet', '--no-trunc', '--filter', f'name=^/{name}$',
                           timeout=_RELAY_RESET_DOCKER_TIMEOUT).split()

    def assert_no_reset_worker(self, state):
        with self.relay_reset_daemon():
            if self._relay_reset_worker_ids(state):
                raise ValueError('A Relay reset worker still exists for this managed room')

    def recover_relay_reset_worker(self, state, head):
        """Remove a stranded worker for the exact journal entry validated by the host."""
        image, _ = self._relay_reset_image(state)
        if (type(head) is not dict or head.keys() != {'revision', 'operation', 'digest'}
                or type(head['revision']) is not int or head['revision'] != 1
                or not _relay_reset_hex(head['operation']) or not _relay_reset_hex(head['digest'])):
            raise ValueError('Invalid journaled Relay reset head')
        with self.relay_reset_daemon():
            ids = self._relay_reset_worker_ids(state)
            if not ids:
                return False
            try:
                if len(ids) != 1:
                    raise ValueError
                container_id = ids[0].decode('ascii')
                if not _relay_reset_hex(container_id):
                    raise ValueError
                image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image,
                                       timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode('ascii').strip()
                infos = json.loads(_docker_run('inspect', container_id, timeout=_RELAY_RESET_DOCKER_TIMEOUT),
                                   object_pairs_hook=_unique_relay_reset_object)
                if not DIGEST.fullmatch(image_id) or type(infos) is not list or len(infos) != 1:
                    raise ValueError
                self._require_journaled_reset_worker(infos[0], state, head['operation'], container_id, image_id)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError):
                raise ValueError('Unable to verify the journaled Relay reset worker') from None
            self._remove_relay_reset_worker(container_id)
            return True

    @staticmethod
    def _require_journaled_reset_worker(info, state, operation, container_id, image_id):
        config, host = info.get('Config') or {}, info.get('HostConfig') or {}
        labels, mounts = config.get('Labels') or {}, info.get('Mounts') or []
        specified = host.get('Mounts') or []
        command = ['serve', 'relay-reset-worker']
        if (info.get('Id') != container_id or info.get('Name') != '/' + state['project'] + '-relay-reset'
                or info.get('Image') != image_id or info.get('Path') != '/pawtalk' or info.get('Args') != command
                or labels.get('io.pawtalk.project') != state['project'] or labels.get(_RELAY_RESET_OPERATION_LABEL) != operation
                or config.get('Entrypoint') != ['/pawtalk'] or config.get('Cmd') != command
                or config.get('User') != f'{_RELAY_SERVER_ID}:{_RELAY_SERVER_ID}' or config.get('Tty') is not False
                or config.get('OpenStdin') is not True or config.get('StdinOnce') is not True
                or host.get('NetworkMode') != 'none' or host.get('ReadonlyRootfs') is not True
                or host.get('Privileged') is not False or host.get('Init') not in (None, False)
                or host.get('PidMode') != '' or host.get('UsernsMode') != ''
                or host.get('CapDrop') != ['ALL'] or host.get('CapAdd')
                or host.get('SecurityOpt') != ['no-new-privileges:true']
                or (host.get('LogConfig') or {}).get('Type') != 'none'
                or (host.get('RestartPolicy') or {}).get('Name') != 'no'
                or host.get('Binds') or host.get('Tmpfs') or len(specified) != 1 or len(mounts) != 1):
            raise ValueError('Unrecognized Relay reset worker container')
        mount, requested = mounts[0], specified[0]
        if (mount.get('Type') != 'volume' or mount.get('Name') != state['volume']
                or mount.get('Destination') != '/data' or mount.get('RW') is not True
                or requested.get('Type') != 'volume' or requested.get('Source') != state['volume']
                or requested.get('Target') != '/data' or requested.get('ReadOnly', False) is not False
                or (requested.get('VolumeOptions') or {}).get('NoCopy') is not True):
            raise ValueError('Unrecognized Relay reset worker volume')

    def _require_relay_reset_volume_offline(self, state, restore_operation, *, require_detached=False, deadline=None):
        if restore_operation is None:
            self.check_volume(state, deadline=deadline)
        else:
            self.verify_restored_volume(state, restore_operation, deadline=deadline)
        # A fresh import must have no other container configured to use it,
        # including a stopped container that could later be restarted.
        scope = ['--all'] if require_detached else []
        timeout = _RELAY_RESET_DOCKER_TIMEOUT if deadline is None else min(_RELAY_RESET_DOCKER_TIMEOUT, deadline - time.monotonic())
        if timeout <= 0:
            raise ValueError('Relay volume inspection deadline expired')
        if _docker_run('ps', *scope, '--quiet', '--no-trunc', '--filter', 'volume=' + state['volume'],
                       timeout=timeout).strip():
            raise ValueError('Managed Relay data volume is in use')

    def run_relay_reset_worker(self, state, bootstrap, drive):
        """Run one offline Docker helper and remove only its returned container ID."""
        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        bootstrap = _canonical_relay_reset_bootstrap(state, bootstrap)
        binding = bootstrap['binding']
        quarantined = (authority.get('quarantined') is True and authority.get('relayId') == bootstrap['previousRelayId']
                       and authority.get('generation') == bootstrap['previousGeneration'])
        target = {'relayId': binding['relayId'], 'generation': binding['generation'], 'head': bootstrap['head']}
        if 'denyPolicy' in bootstrap:
            policy = bootstrap['denyPolicy']
            intent = authority.get('reset')
            allowed_intents = (dict(target, phase='ready'),)
            if policy['protocol'] in (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                                      RELAY_SUCCESSOR_PREKEY_PROTOCOL):
                allowed_intents += (dict(target, phase='issued'),)
            if (floor['minimumProtocol'] != policy['protocol'] or not quarantined
                    or intent not in allowed_intents
                    or authority['pending'] is not None
                    or 'genesisAvailable' in authority or authority['committed'] != policy['previousHead']):
                raise ValueError('Relay deny policy worker requires the exact negotiated stopped reset')
        else:
            require_legacy_relay_authority(self.control, floor)
            if quarantined and 'reset' in authority:
                quarantined = authority['reset'] in (dict(target, phase='ready'), dict(target, phase='issued'))
            clean = (authority == {'relayId': binding['relayId'], 'generation': binding['generation'],
                                   'committed': bootstrap['head'], 'pending': None}
                     and type(authority['committed']['revision']) is int)
            if not quarantined and not clean:
                raise ValueError('Relay reset worker does not match an isolated or already finalized host scope')
        with self.relay_reset_daemon():
            self.assert_no_reset_worker(state)
            restore_operation = bootstrap.get('restoreOperation')
            self._require_relay_reset_volume_offline(state, restore_operation)
            name = state['project'] + '-relay-reset'
            mount = 'type=volume,source=' + state['volume'] + ',target=/data,volume-nocopy'
            operation = bootstrap['head']['operation']
            args = ['create', '--name', name, '-i', *self._relay_reset_container_options(),
                    '--label', _RELAY_RESET_OPERATION_LABEL + '=' + operation,
                    '--label', 'io.pawtalk.project=' + state['project'], '--mount', mount, image, 'serve', 'relay-reset-worker']
            try:
                container_id = _docker_run(*args, timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode('ascii').strip()
            except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError):
                raise RuntimeError('Unable to identify the created Relay reset worker') from None
            if not _relay_reset_hex(container_id):
                raise RuntimeError('Unable to identify the created Relay reset worker')
            try:
                self._require_relay_reset_volume_offline(state, restore_operation)
                isolation = None
                if 'denyPolicy' in bootstrap:
                    isolation = lambda: self._verify_active_reset_worker(state, bootstrap, container_id, image)
                self._drive_relay_reset_worker(container_id, bootstrap, drive, verify_isolation=isolation)
            finally:
                self._remove_relay_reset_worker(container_id)

    def _verify_active_reset_worker(self, state, bootstrap, container_id, image):
        """Require this exact worker to be the only running user of the volume."""
        ids = _docker_run('ps', '--quiet', '--no-trunc', '--filter', 'volume=' + state['volume'],
                          timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode('ascii').split()
        if ids != [container_id]:
            raise ValueError('Relay reset volume acquired another running container')
        image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image,
                               timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode('ascii').strip()
        infos = json.loads(_docker_run('inspect', container_id, timeout=_RELAY_RESET_DOCKER_TIMEOUT),
                           object_pairs_hook=_unique_relay_reset_object)
        if not DIGEST.fullmatch(image_id) or type(infos) is not list or len(infos) != 1:
            raise ValueError('Relay reset worker identity changed')
        self._require_journaled_reset_worker(infos[0], state, bootstrap['head']['operation'], container_id, image_id)
        running = infos[0].get('State') or {}
        if running.get('Running') is not True or running.get('Paused') is not False:
            raise ValueError('Relay reset worker is no longer running')

    def run_relay_deny_bootstrap_worker(self, state, request):
        """Export one current v2 deny projection from a stopped, pinned Server.

        The volume is mounted read-only and the returned proof still requires
        independent Host-anchor and MAC verification by the caller.
        """
        from .relay_deny_policy_bootstrap import FRAME_LIMIT

        image, floor = self._relay_reset_image(state)
        binding, head = request.get('binding'), request.get('head')
        authority = floor['authority']
        if (floor['minimumProtocol'] != 2 or type(binding) is not dict or type(head) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head or authority.get('pending') is not None
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay deny bootstrap requires a clean retained v2 authority')
        with self.relay_reset_daemon():
            self.assert_no_reset_worker(state)
            self._require_relay_reset_volume_offline(state, None)
            name = state['project'] + '-relay-deny-bootstrap'
            mount = 'type=volume,source=' + state['volume'] + ',target=/data,volume-nocopy,readonly'
            args = ['create', '--name', name, '-i', *self._relay_reset_container_options(),
                    '--label', 'io.pawtalk.project=' + state['project'], '--mount', mount,
                    image, 'serve', 'relay-deny-bootstrap-worker']
            try:
                container_id = _docker_run(*args, timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode('ascii').strip()
            except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError):
                raise RuntimeError('Unable to identify the Relay deny bootstrap worker') from None
            if not _relay_reset_hex(container_id):
                raise RuntimeError('Unable to identify the Relay deny bootstrap worker')
            try:
                self._require_relay_reset_volume_offline(state, None)
                deadline = time.monotonic() + _RELAY_RESET_TIMEOUT
                child = subprocess.Popen(_docker_args('start', '-a', '-i', container_id), stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0, env=_docker_cli_env())
                try:
                    pipe = _RelayResetPipe(child, deadline, limit=FRAME_LIMIT)
                    pipe.write_frame(request)
                    child.stdin.close()
                    response = pipe.read_frame()
                    if response is None or pipe.read_frame() is not None or child.wait(timeout=pipe.remaining()) != 0:
                        raise ValueError('Relay deny bootstrap worker did not finish its exchange')
                    return response
                finally:
                    try:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=3)
                    finally:
                        child.stdin.close()
                        child.stdout.close()
            except Exception:
                raise RuntimeError('Relay deny bootstrap worker exchange failed') from None
            finally:
                self._remove_relay_reset_worker(container_id)

    def run_relay_preaccept_plan_worker(self, state, request):
        """Prove a prospective v4 head from a stopped exact Server volume.

        This worker has a read-only mount and cannot prepare or commit the
        migration. A v4 artifact receipt is necessary, never sufficient.
        """
        from .relay_preaccept_plan import FRAME_LIMIT
        from .release import RELAY_PREACCEPT_PROTOCOL, RELAY_RECOVERY_ARTIFACTS

        image, floor = self._relay_reset_image(state)
        binding, head = request.get('binding'), request.get('head')
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        pending = authority.get('pending')
        if (floor['minimumProtocol'] != 3 or protocol < RELAY_PREACCEPT_PROTOCOL
                or type(binding) is not dict or type(head) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head
                or pending is not None and (type(pending) is not dict
                                            or pending.get('operation') != request.get('operation'))
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay pre-accept plan requires a clean v3 Host and exact v4 Server')
        return self._run_relay_preaccept_worker(state, request, image, commit=False)

    def run_relay_preaccept_commit_worker(self, state, request):
        """Use the exact prepared Host head to advance one stopped Server DB."""
        from .release import (RELAY_PREACCEPT_PROTOCOL, RELAY_RECOVERY_ARTIFACTS,
                              has_relay_preaccept_evidence)

        image, floor = self._relay_reset_image(state)
        binding, head, successor = (request.get(key) for key in ('binding', 'head', 'successor'))
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 3 or protocol < RELAY_PREACCEPT_PROTOCOL
                or not has_relay_preaccept_evidence(self.control)
                or type(binding) is not dict or type(head) is not dict or type(successor) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head or authority.get('pending') != successor
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay pre-accept commit requires exact prepared Host authority')
        return self._run_relay_preaccept_worker(state, request, image, commit=True)

    def _run_relay_preaccept_worker(self, state, request, image, *, commit):
        return self._run_relay_migration_worker(state, request, image, commit=commit, lane='preaccept')

    def run_relay_decision_plan_worker(self, state, request):
        from .release import RELAY_DECISION_PROTOCOL, RELAY_RECOVERY_ARTIFACTS, has_relay_preaccept_evidence

        image, floor = self._relay_reset_image(state)
        binding, head = request.get('binding'), request.get('head')
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        pending = authority.get('pending')
        if (floor['minimumProtocol'] != 4 or protocol < RELAY_DECISION_PROTOCOL
                or not has_relay_preaccept_evidence(self.control)
                or type(binding) is not dict or type(head) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head
                or pending is not None and (type(pending) is not dict
                                            or pending.get('operation') != request.get('operation'))
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay decision-head plan requires a clean v4 Host and exact v5 Server')
        return self._run_relay_migration_worker(state, request, image, commit=False, lane='decision')

    def run_relay_decision_commit_worker(self, state, request):
        from .release import (RELAY_DECISION_PROTOCOL, RELAY_RECOVERY_ARTIFACTS,
                              has_relay_decision_evidence, has_relay_preaccept_evidence)

        image, floor = self._relay_reset_image(state)
        binding, head, successor = (request.get(key) for key in ('binding', 'head', 'successor'))
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 4 or protocol < RELAY_DECISION_PROTOCOL
                or not has_relay_preaccept_evidence(self.control)
                or not has_relay_decision_evidence(self.control)
                or type(binding) is not dict or type(head) is not dict or type(successor) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head or authority.get('pending') != successor
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay decision-head commit requires exact prepared Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=True, lane='decision')

    def run_relay_successor_prekey_plan_worker(self, state, request):
        from .release import (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                              RELAY_RECOVERY_ARTIFACTS, has_relay_decision_evidence,
                              has_relay_successor_prekey_evidence)

        image, floor = self._relay_reset_image(state)
        binding, head = request.get('binding'), request.get('head')
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        pending = authority.get('pending')
        if (floor['minimumProtocol'] != RELAY_DECISION_PROTOCOL or protocol < RELAY_SUCCESSOR_PREKEY_PROTOCOL
                or not has_relay_decision_evidence(self.control)
                or has_relay_successor_prekey_evidence(self.control)
                or type(binding) is not dict or type(head) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head
                or pending is not None and (type(pending) is not dict
                                            or pending.get('operation') != request.get('operation'))
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay successor-prekey plan requires clean F5 Host and exact F6 Server')
        return self._run_relay_migration_worker(state, request, image, commit=False, lane='successor-prekey')

    def run_relay_successor_prekey_commit_worker(self, state, request):
        from .release import (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                              RELAY_RECOVERY_ARTIFACTS, has_relay_decision_evidence,
                              has_relay_successor_prekey_evidence)

        image, floor = self._relay_reset_image(state)
        binding, head, successor = (request.get(key) for key in ('binding', 'head', 'successor'))
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != RELAY_DECISION_PROTOCOL or protocol < RELAY_SUCCESSOR_PREKEY_PROTOCOL
                or not has_relay_decision_evidence(self.control)
                or not has_relay_successor_prekey_evidence(self.control)
                or type(binding) is not dict or type(head) is not dict or type(successor) is not dict
                or binding.get('project') != state['project'] or binding.get('relayId') != authority.get('relayId')
                or binding.get('generation') != authority.get('generation')
                or authority.get('committed') != head or authority.get('pending') != successor
                or authority.get('quarantined') is True or 'reset' in authority or 'genesisAvailable' in authority):
            raise ValueError('Relay successor-prekey commit requires exact prepared Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=True, lane='successor-prekey')

    def run_relay_v2_budget_plan_worker(self, state, request):
        from .release import RELAY_RECOVERY_ARTIFACTS, has_relay_successor_prekey_evidence

        image, floor = self._relay_reset_image(state)
        binding, head = request.get('binding'), request.get('head')
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 6 or protocol < 7 or
                not has_relay_successor_prekey_evidence(self.control) or
                type(binding) is not dict or type(head) is not dict or
                binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation') or
                authority.get('committed') != head or
                authority.get('pending') is not None or
                authority.get('quarantined') is True or 'reset' in authority or
                'genesisAvailable' in authority):
            raise ValueError('Relay v2 budget plan requires a clean F6 Host and exact F7 Server')
        return self._run_relay_migration_worker(state, request, image, commit=False, lane='v2-budget')

    def run_relay_v2_budget_commit_worker(self, state, request):
        from .release import RELAY_RECOVERY_ARTIFACTS, has_relay_successor_prekey_evidence

        image, floor = self._relay_reset_image(state)
        binding, head, successor = (request.get(name) for name in ('binding', 'head', 'successor'))
        authority = floor['authority']
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 6 or protocol < 7 or
                not has_relay_successor_prekey_evidence(self.control) or
                type(binding) is not dict or type(head) is not dict or type(successor) is not dict or
                binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation') or
                authority.get('committed') != head or authority.get('pending') != successor or
                authority.get('quarantined') is True or 'reset' in authority or
                'genesisAvailable' in authority):
            raise ValueError('Relay v2 budget commit requires exact prepared F7 Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=True, lane='v2-budget')

    def run_relay_v2_budget_broker_prepare_worker(self, state, request):
        from .release import RELAY_RECOVERY_ARTIFACTS, has_relay_v2_budget_evidence

        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head, successor = (request.get(name) for name in ('binding', 'head', 'successor'))
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 6 or protocol < 7 or
                not has_relay_v2_budget_evidence(self.control) or
                type(binding) is not dict or type(head) is not dict or type(successor) is not dict or
                binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation') or
                authority.get('committed') != head or authority.get('pending') != successor or
                authority.get('quarantined') is True or 'reset' in authority or
                'genesisAvailable' in authority):
            raise ValueError('Relay v2 budget broker requires exact prepared F7 Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=True,
                                                lane='v2-budget', broker=True)

    def run_relay_v2_budget_verify_head_worker(self, state, request):
        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head = request.get('binding'), request.get('head')
        if (floor['minimumProtocol'] != 7 or authority.get('committed') != head or
                authority.get('pending') is not None or authority.get('quarantined') is True or
                type(binding) is not dict or binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation')):
            raise ValueError('F7 stopped head requires exact finalized Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=False,
                                                lane='v2-budget', verify_head=True)

    def run_relay_f7_lease_marker_plan_worker(self, state, request):
        from .release import (RELAY_F7_LEASE_PROTOCOL, RELAY_RECOVERY_ARTIFACTS,
                              has_relay_v2_budget_evidence)

        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head = request.get('binding'), request.get('head')
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 7 or protocol < RELAY_F7_LEASE_PROTOCOL or
                not has_relay_v2_budget_evidence(self.control) or
                type(binding) is not dict or type(head) is not dict or
                binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation') or
                authority.get('committed') != head or authority.get('pending') is not None or
                authority.get('quarantined') is True or 'reset' in authority or
                'genesisAvailable' in authority):
            raise ValueError('F7 lease-marker plan requires clean exact protocol-7 Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=False,
                                                lane='f7-lease-marker')

    def run_relay_f7_lease_marker_commit_worker(self, state, request):
        from .release import (RELAY_F7_LEASE_PROTOCOL, RELAY_RECOVERY_ARTIFACTS,
                              has_relay_f7_lease_marker_evidence)

        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head, successor = (request.get(name) for name in ('binding', 'head', 'successor'))
        protocol = RELAY_RECOVERY_ARTIFACTS['compose'].get(image.split('@', 1)[1], 0)
        if (floor['minimumProtocol'] != 7 or protocol < RELAY_F7_LEASE_PROTOCOL or
                not has_relay_f7_lease_marker_evidence(self.control) or
                type(binding) is not dict or type(head) is not dict or type(successor) is not dict or
                binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation') or
                authority.get('committed') != head or authority.get('pending') != successor or
                authority.get('quarantined') is True or 'reset' in authority or
                'genesisAvailable' in authority):
            raise ValueError('F7 lease-marker commit requires exact prepared Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=True,
                                                lane='f7-lease-marker')

    def run_relay_f7_lease_marker_verify_head_worker(self, state, request):
        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head = request.get('binding'), request.get('head')
        if (floor['minimumProtocol'] != 8 or authority.get('committed') != head or
                authority.get('pending') is not None or authority.get('quarantined') is True or
                type(binding) is not dict or binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation')):
            raise ValueError('F7 lease-marker head requires exact finalized Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=False,
                                                lane='f7-lease-marker', verify_head=True)

    def run_relay_f7_lease_marker_broker_verify_worker(self, state, request):
        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head = request.get('binding'), request.get('head')
        if (floor['minimumProtocol'] != 8 or authority.get('committed') != head or
                authority.get('pending') is not None or authority.get('quarantined') is True or
                type(binding) is not dict or binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation')):
            raise ValueError('F7 lease-marker broker requires exact finalized Host authority')
        return self._run_relay_migration_worker(state, request, image, commit=False,
                                                lane='f7-lease-marker', verify_broker=True)

    def run_relay_v2_budget_broker_verify_worker(self, state, request):
        from .relay_v2_budget_migration import qualified_host_checkpoint

        image, floor = self._relay_reset_image(state)
        authority = floor['authority']
        binding, head = request.get('binding'), request.get('head')
        if (floor['minimumProtocol'] != 7 or type(binding) is not dict or type(head) is not dict or
                binding.get('project') != state['project'] or
                binding.get('relayId') != authority.get('relayId') or
                binding.get('generation') != authority.get('generation') or
                authority.get('committed') != head or authority.get('pending') is not None or
                authority.get('quarantined') is True or 'reset' in authority or
                'genesisAvailable' in authority):
            raise ValueError('F7 stopped broker verify requires exact finalized Host authority')
        _, approved, _, _, checkpoint = qualified_host_checkpoint(self.control, state, floor)
        if (checkpoint['successor'] != head or request.get('policy') != approved['policy'] or
                request.get('policyDigest') != checkpoint['splitDigest'] or
                request.get('expectedPhysicalDigest') != checkpoint['physicalDigest'] or
                request.get('maxEnvelopeBytes') != checkpoint['maxEnvelopeBytes']):
            raise ValueError('F7 stopped broker verify Host checkpoint changed')
        return self._run_relay_migration_worker(state, request, image, commit=False,
                                                lane='v2-budget', verify_broker=True)

    def _run_relay_migration_worker(self, state, request, image, *, commit, lane,
                                     verify_head=False, broker=False, verify_broker=False):
        from .relay_preaccept_plan import FRAME_LIMIT
        from .relay_v2_budget_wire import FRAME_LIMIT as V2_FRAME_LIMIT

        if (lane not in ('preaccept', 'decision', 'successor-prekey', 'v2-budget', 'f7-lease-marker') or
                verify_head and (lane not in ('v2-budget', 'f7-lease-marker') or commit or broker or verify_broker) or
                broker and (lane != 'v2-budget' or not commit or verify_broker) or
                verify_broker and (lane not in ('v2-budget', 'f7-lease-marker') or commit or verify_head)):
            raise ValueError('Invalid Relay migration worker lane')

        with self.relay_reset_daemon():
            self.assert_no_reset_worker(state)
            self._require_relay_reset_volume_offline(state, None)
            mode = ('broker-verify' if verify_broker else 'broker' if broker else
                    'verify-head' if verify_head else 'commit' if commit else 'plan')
            name = state['project'] + '-relay-' + lane + '-' + mode
            mount = 'type=volume,source=' + state['volume'] + ',target=/data,volume-nocopy'
            if not commit:
                mount += ',readonly'
            worker_command = (('relay-v2-budget-broker-verify' if lane == 'v2-budget' else
                               'relay-f7-lease-marker-broker-verify') if verify_broker else
                              'relay-' + lane + '-' + mode + '-worker')
            args = ['create', '--name', name, '-i', *self._relay_reset_container_options(),
                    '--label', 'io.pawtalk.project=' + state['project'], '--mount', mount,
                    *(['--tmpfs', '/run/pawtalk-broker-copy:uid=65532,gid=65532,mode=0700,size=1073741824,noexec,nosuid,nodev']
                      if verify_broker else []),
                     image, 'serve', worker_command]
            try:
                container_id = _docker_run(*args, timeout=_RELAY_RESET_DOCKER_TIMEOUT).decode('ascii').strip()
            except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError):
                raise RuntimeError('Unable to identify the Relay pre-accept worker') from None
            if not _relay_reset_hex(container_id):
                raise RuntimeError('Unable to identify the Relay pre-accept worker')
            try:
                self._require_relay_reset_volume_offline(state, None)
                deadline = time.monotonic() + _RELAY_RESET_TIMEOUT
                child = subprocess.Popen(_docker_args('start', '-a', '-i', container_id), stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0, env=_docker_cli_env())
                try:
                    frame_limit = (V2_FRAME_LIMIT if lane == 'v2-budget' or
                                   lane == 'f7-lease-marker' and verify_broker else FRAME_LIMIT)
                    pipe = _RelayResetPipe(child, deadline, limit=frame_limit)
                    pipe.write_frame(request)
                    child.stdin.close()
                    response = pipe.read_frame()
                    if response is None or pipe.read_frame() is not None or child.wait(timeout=pipe.remaining()) != 0:
                        raise ValueError('Relay pre-accept worker did not finish its exchange')
                    return response
                finally:
                    try:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=3)
                    finally:
                        child.stdin.close()
                        child.stdout.close()
            except Exception:
                raise RuntimeError('Relay pre-accept worker exchange failed') from None
            finally:
                self._remove_relay_reset_worker(container_id)

    @staticmethod
    def _remove_relay_reset_worker(container_id):
        try:
            _docker_run('rm', '-f', container_id, timeout=_RELAY_RESET_DOCKER_TIMEOUT)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            raise RuntimeError('Unable to remove the exact Relay reset worker') from None

    @staticmethod
    def _drive_relay_reset_worker(container_id, bootstrap, drive, *, verify_isolation=None):
        deadline = time.monotonic() + _RELAY_RESET_TIMEOUT
        try:
            child = subprocess.Popen(_docker_args('start', '-a', '-i', container_id), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0, env=_docker_cli_env())
            try:
                pipe = _RelayResetPipe(child, deadline)
                pipe.write_frame(bootstrap)
                if verify_isolation is None:
                    drive(pipe.read_frame, pipe.write_frame)
                else:
                    def require_live():
                        if child.poll() is not None:
                            raise ValueError('Relay reset worker exited during protected exchange')
                    drive(pipe.read_frame, pipe.write_frame, require_live, verify_isolation)
                child.stdin.close()
                if pipe.read_frame() is not None or child.wait(timeout=pipe.remaining()) != 0:
                    raise ValueError('Relay reset worker did not finish its exchange')
            finally:
                try:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)
                finally:
                    child.stdin.close()
                    child.stdout.close()
        except Exception:
            # Callback or Docker failures can contain private pipe contents.
            raise RuntimeError('Relay reset worker exchange failed') from None

    def migration_command(self,state,config,*args,archive=None):
        self.check_volume(state)
        volume = 'type=volume,source='+state['volume']+',target=/data'
        activate = len(args) == 2 and args[0] == 'migration-activate' and re.fullmatch(r'[a-f0-9]{64}',args[1])
        if archive is None and not activate:
            volume += ',readonly'
        return run(['docker','run','--rm','-i','--pull=never','--network','none','--read-only',
                    '--user','65532:65532','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                    '--mount',volume,'--entrypoint','/pawtalk',self.pinned_image(state),'serve',*args],
                   stdin=archive if archive is not None else subprocess.DEVNULL,timeout=600)

    def initialized(self, state, config):
        if state.get('protectedRuntime'):
            self.identity(state,config)
            return True
        from .admission import status
        return status(lambda *args: self.command(state, config, *args))

    def invitation(self, state, config):
        from .admission import initial_invitation
        return initial_invitation(lambda *args: self.command(state, config, *args))

    def names(self,state):
        if not isinstance(state.get('project'),str) or not isinstance(state.get('volume'),str) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}',state['project']) or not re.fullmatch(r'pawtalk-[a-f0-9]{12}(?:-restore-[a-f0-9]{12})?',state['volume']):
            raise ValueError('Unsafe managed project/volume')

    def compose(self, state, config, *args, _override=None):
        image = self.pinned_image(state)
        launch_guard = nullcontext()
        community_only = False
        if self.control is not None and args[0] in ('up', 'start', 'restart'):
            mode = community_start_mode(self.control, state, windows=False, qa_f8_image=self._qa_f8_image)
            fenced = mode == 'relay-eligible' and require_compatible_relay_server(
                self.control, state, windows=False, qa_f8_image=self._qa_f8_image)
            if mode == 'community-only':
                community_only = True
                if _override is not None or _RELAY_DOCKER_SCOPE.get():
                    raise ValueError('Community-only bridge cannot inherit Relay launch authority')
                # Stop the previous owner before publishing the durable fence.
                # A failed stop never permits a new Community process here.
                self.compose(state, config, 'stop', 'server')
                record_community_only_bridge(self.control, state, windows=False)
                # Always replace the previous container. Compose start/restart
                # would reuse its command, environment and private Relay mounts.
                args = ('up', '-d', '--no-deps', '--force-recreate', 'server')
                _override = _COMMUNITY_ONLY_COMPOSE_OVERRIDE
            if fenced:
                floor = read_relay_recovery_floor(self.control)
                if floor is not None and floor['schema'] == 2 and 'wipe' in floor['authority']:
                    from .relay_checkpoint_storage import read_wipe
                    if read_wipe(floor['authority'])['phase'] == 'cleaning':
                        raise ValueError('Complete the confirmed Relay wipe before restarting this room')
                if not _RELAY_DOCKER_SCOPE.get():
                    with self.relay_reset_daemon():
                        return self.compose(state, config, *args, _override=_override)
                self.assert_no_reset_worker(state)
                if 'relayRoomRestoreOperation' in state:
                    self.verify_restored_volume(state, state['relayRoomRestoreOperation'])
                # The authority supervisor owns the checkpoint lock for
                # Relay's explicit overlay launch.
                if _override is None:
                    launch_guard = self._community_writer_launch()
            if fenced and args[0] != 'up':
                # Compose starts or restarts an existing container regardless
                # of the digest selected in the desired room configuration.
                installed = self.container(state, config)
                expected = _docker_run('image', 'inspect', '--format', '{{.Id}}', image).decode().strip()
                data = [mount for mount in installed.get('Mounts', []) if mount.get('Destination') == '/data']
                if (not DIGEST.fullmatch(expected) or installed.get('Image') != expected or len(data) != 1
                        or data[0].get('Type') != 'volume' or data[0].get('Name') != state['volume']
                        or data[0].get('RW') is not True):
                    raise ValueError('Existing Server container does not match the qualified image or data volume')
        # Config travels only through the child environment; never execute/source it.
        env = {'PATH':os.environ.get('PATH','/usr/bin:/bin'), 'HOME':os.environ.get('HOME','/root'),
               **config,'PAWTALK_IMAGE':image,'PAWTALK_DATA_VOLUME':state['volume']}
        if community_only:
            env = {key: value for key, value in env.items()
                   if not key.upper().startswith(('PAWTALK_RELAY_', 'PAWTALK_TEST_RELAY_'))}
        if _RELAY_DOCKER_SCOPE.get():
            env = {key: value for key, value in env.items() if not key.startswith('DOCKER_')}
            env.update(_docker_cli_env())
        command = _docker_args('compose', '--project-name', state['project'], '--file', str(self.template))
        options = {'env': env, 'capture_output': True, 'timeout': 180}
        if _override is not None:
            command.extend(('--file', '-'))
            options['input'] = _override
        command.extend(('--env-file', '/dev/null', *args))
        try:
            with launch_guard:
                p = subprocess.run(command, **options)
        except subprocess.TimeoutExpired:
            if _override is None:
                raise
            raise RuntimeError('Compose Relay launch timed out; run pawtalkctl doctor') from None
        if p.returncode:
            raise RuntimeError('Compose command failed: '+args[0]+'; run pawtalkctl doctor')
        return p.stdout

    @contextmanager
    def _community_writer_launch(self):
        from .relay_final_checkpoint import _LOCK_FILE, _invalidate_durable_checkpoint_locked

        # Manager mutations already hold operation.lock. The supervisor can
        # acquire the checkpoint lock first, so an ordinary start never waits.
        with lock(self.control / _LOCK_FILE, timeout=0):
            _invalidate_durable_checkpoint_locked(self.control, time.monotonic() + 5)
            yield

    def pinned_image(self,state):
        self.names(state)
        image = state['image']
        if not image.startswith(IMAGE+'@') or not DIGEST.fullmatch(image[len(IMAGE)+1:]):
            raise ValueError('Runtime requires a pinned PawTalk Server digest')
        return image

    def container(self,state,config):
        ids = self.compose(state,config,'ps','-a','-q','server').decode().split()
        if len(ids) != 1 or not re.fullmatch(r'[a-f0-9]{12,64}',ids[0]):
            raise ValueError('Expected exactly one managed room container')
        info = json.loads(_docker_run('inspect', ids[0]))[0]
        labels = info['Config'].get('Labels',{})
        if labels.get('io.pawtalk.managed') != 'compose-v1' or labels.get('com.docker.compose.project') != state['project']:
            raise ValueError('Container ownership mismatch')
        return info

    @contextmanager
    def relay_process(self, state, config, run_directory, *, checkpoint_directory=None, checkpoint_state_binding=None,
                      checkpoint_binding=None, runtime_binding=None, capacity_directory=None,
                      community_disclosure_plan=None,
                      terminal_checkpoint=False, terminal_checkpoint_on_request=False):
        """Hold a qualified one-launch Compose process reference for Relay."""
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay process binding requires the local host Manager')
        run_directory = Path(run_directory)
        if not run_directory.is_absolute() or not require_compatible_relay_server(
                self.control, state, windows=False, qa_f8_image=self._qa_f8_image):
            raise ValueError('Missing verified Relay Compose launch')
        floor = read_relay_recovery_floor(self.control)
        if floor is None:
            raise ValueError('Missing Relay recovery authority for process attachment')
        if floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL and runtime_binding is None:
            raise ValueError('Relay deny policy process requires the exact Host runtime binding')
        if runtime_binding is not None and (not _relay_binding_valid(runtime_binding)
                                            or runtime_binding['project'] != state['project']):
            raise ValueError('Invalid Relay Compose runtime binding')
        if floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL and (
                floor['authority'].get('generation') != runtime_binding['generation']
                or floor['authority'].get('relayId') != runtime_binding['relayId']):
            raise ValueError('Relay process binding differs from the current Host authority')
        if checkpoint_binding is not None and runtime_binding is not None and checkpoint_binding != runtime_binding:
            raise ValueError('Relay checkpoint and runtime bindings differ')
        _require_relay_checkpoint_state_option(checkpoint_directory, checkpoint_state_binding)
        if (terminal_checkpoint or terminal_checkpoint_on_request) and checkpoint_directory is None:
            raise ValueError('Terminal Relay checkpoint requires pinned staging')
        if checkpoint_directory is None:
            if checkpoint_binding is not None:
                raise ValueError('Relay checkpoint launch binding requires a staging directory')
            runtime_id = None
        else:
            if not _relay_binding_valid(checkpoint_binding) or checkpoint_binding['project'] != state['project']:
                raise ValueError('Invalid Relay checkpoint launch binding')
            runtime_id = checkpoint_binding['runtimeId']
        with (_pin_relay_checkpoint_directory(checkpoint_directory, run_directory,
                                              runtime_id=runtime_id) as (stage, stage_fd, require_stage),
              _pin_relay_capacity_directory(capacity_directory) as (capacity, require_capacity),
              self.relay_reset_daemon()):
            image = self.pinned_image(state)
            image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image).decode().strip()
            if not DIGEST.fullmatch(image_id):
                raise ValueError('Unverified Relay Server image')
            info = self.container(state, config)
            if terminal_checkpoint:
                _require_terminal_relay_container(info, state['volume'])
            epoch = _relay_compose_epoch(info, image_id, run_directory, stage,
                                        checkpoint_state_binding, checkpoint_binding, runtime_binding, capacity,
                                        community_disclosure_plan)
            container_id, pid, _ = epoch
            process = RelayRuntimeProcess(pid)
            process.compose_epoch = epoch
            try:
                process.require_live()
                _require_relay_compose_process(pid, container_id)
                current = self.container(state, config)
                if terminal_checkpoint:
                    _require_terminal_relay_container(current, state['volume'])
                if _relay_compose_epoch(current, image_id, run_directory, stage,
                                        checkpoint_state_binding, checkpoint_binding, runtime_binding, capacity,
                                        community_disclosure_plan) != epoch:
                    raise ValueError('Relay Server process changed during attachment')
                require_stage()
                require_capacity()
                if stage_fd is not None:
                    process._bind_checkpoint_staging(stage_fd, require_stage)
                if terminal_checkpoint or terminal_checkpoint_on_request:
                    volume = state['volume']
                    process._checkpoint_stop_volume = volume
                    process._checkpoint_stop_epoch = epoch
                    process._checkpoint_stop_verifier = lambda **checks: _verify_terminal_relay_epoch(
                        epoch, volume, disable_restart=terminal_checkpoint_on_request, **checks)
                process.require_live()
                yield process
            finally:
                process.close()

    def create_volume(self,state, *, restore_operation=None, deadline=None):
        self.names(state)
        if restore_operation is not None and (not _RELAY_DOCKER_SCOPE.get() or not _relay_reset_hex(restore_operation)):
            raise ValueError('Invalid local Docker restore operation')
        # Never adopt an existing arbitrary volume, even if it has a similar name.
        options = {'env': _docker_cli_env()} if _RELAY_DOCKER_SCOPE.get() else {}
        if deadline is not None:
            options['timeout'] = _restore_timeout(deadline, _RELAY_RESET_DOCKER_TIMEOUT)
        existing = subprocess.run(_docker_args('volume', 'inspect', state['volume']), capture_output=True, **options)
        if existing.returncode == 0:
            if restore_operation is not None:
                raise ValueError('Restore requires a fresh Docker volume')
            info = json.loads(existing.stdout)[0]
            if (info.get('Labels') or {}).get('io.pawtalk.project') != state['project']:
                raise ValueError('Refusing to adopt an unowned Docker volume')
        else:
            # Inspect failure can mean unavailable Docker, not just an absent volume.
            _docker_run('info', '--format', '{{.OSType}}', timeout=_restore_timeout(deadline, 180))
            labels = {'io.pawtalk.project': state['project']}
            if restore_operation is not None:
                # Docker volume create can reuse a name which appeared after inspect.
                labels[_RELAY_RESTORE_CREATION_LABEL] = restore_operation
            flags = [part for key, value in labels.items() for part in ('--label', key+'='+value)]
            _docker_run('volume', 'create', *flags, state['volume'], timeout=_restore_timeout(deadline, 180))
            if restore_operation is not None:
                self.verify_restored_volume(state, restore_operation, deadline=deadline)

    def verify_restored_volume(self, state, restore_operation, *, deadline=None):
        """Require the exact managed volume created for the host-issued restore."""
        self.names(state)
        if not _relay_reset_hex(restore_operation):
            raise ValueError('Invalid local Docker restore operation')
        with self.relay_reset_daemon(deadline=deadline):
            raw = _docker_run('volume', 'inspect', state['volume'], timeout=_restore_timeout(deadline, 180))
            infos = json.loads(raw, object_pairs_hook=_unique_relay_reset_object)
            if type(infos) is not list or len(infos) != 1 or type(infos[0]) is not dict:
                raise ValueError('Restore Docker volume creation could not be verified')
            labels = infos[0].get('Labels')
            if (infos[0].get('Name') != state['volume'] or type(labels) is not dict
                    or labels.get('io.pawtalk.project') != state['project']
                    or labels.get(_RELAY_RESTORE_CREATION_LABEL) != restore_operation):
                raise ValueError('Restore Docker volume creation could not be verified')

    def require_retired_room_for_selection(self, state, config, *, deadline):
        """Prove that the currently managed Community writer cannot reopen during selection."""
        image = self.pinned_image(state)
        with self.relay_reset_daemon(deadline=deadline):
            self.assert_no_reset_worker(state)
            self._require_relay_reset_volume_offline(state, None, deadline=deadline)
            if not self.compose(state, config, 'ps', '-a', '-q', 'server').strip():
                return
            info = self.container(state, config)
            _require_terminal_relay_container(info, state['volume'])
            room = info.get('State') or {}
            expected_image = _docker_run('image', 'inspect', '--format', '{{.Id}}', image,
                                         timeout=_restore_timeout(deadline, _RELAY_RESET_DOCKER_TIMEOUT)).decode().strip()
            if (not DIGEST.fullmatch(expected_image) or info.get('Image') != expected_image or room.get('Status') != 'exited'
                    or room.get('Running') is not False or room.get('Restarting') is not False or room.get('Paused') is not False
                    or type(room.get('Pid')) is not int or room['Pid'] != 0):
                raise ValueError('Community source is not the exact retired Server container')

    def check_volume(self,state, *, deadline=None):
        self.names(state)
        options = {} if deadline is None else {'timeout': deadline - time.monotonic()}
        if options and options['timeout'] <= 0:
            raise ValueError('Relay volume inspection deadline expired')
        info = json.loads(_docker_run('volume', 'inspect', state['volume'], **options))[0]
        if (info.get('Labels') or {}).get('io.pawtalk.project') != state['project']:
            raise ValueError('Volume ownership mismatch')

    def pull(self,state):
        run(['docker','pull',state['image']],timeout=600)
        # Pulling and running the signed digest binds the exact registry object.
        run(['docker','image','inspect',state['image']])

    def verify_image(self,state):
        run(['docker','image','inspect',state['image']])

    def _check_managed_start(self, state, config):
        self.check_volume(state)
        if self.compose(state,config,'ps','-a','-q','server').strip():
            self.container(state,config) # Refuse replacing an unowned service.

    def start(self,state,config):
        if (not _RELAY_DOCKER_SCOPE.get() and self.control is not None
                and community_start_mode(self.control, state, windows=False) == 'relay-eligible'
                and require_compatible_relay_server(self.control, state, windows=False,
                                                    qa_f8_image=self._qa_f8_image)):
            with self.relay_reset_daemon():
                return self.start(state, config)
        self._check_managed_start(state, config)
        self.compose(state,config,'up','-d','--no-deps','server')

    def retire_relay_open_epoch(self, state, config, epoch):
        """Stop the journal-pinned old Server before any replacement launch.

        The Host retirement intent must already be durable. This method never
        selects a process by PID alone and never regards a Docker stop request
        as proof of exit.
        """
        if (sys.platform != 'linux' or os.geteuid() != 0 or self.control is None or
                not lock_held_by_current_thread(self.control / 'relay-supervisor.lock') or
                not lock_held_by_current_thread(self.control / 'operation.lock') or
                type(epoch) is not tuple or len(epoch) != 3):
            raise ValueError('Relay retirement requires pinned Host authority')
        container_id, pid, started_at = epoch
        if (not isinstance(container_id, str) or not re.fullmatch(r'[a-f0-9]{64}', container_id) or
                type(pid) is not int or not 1 < pid < 2**31 or
                not isinstance(started_at, str) or not started_at):
            raise ValueError('Invalid prior Relay container epoch')
        with self.relay_reset_daemon():
            image = self.pinned_image(state)
            image_id = _docker_run('image', 'inspect', '--format', '{{.Id}}', image).decode().strip()
            if not DIGEST.fullmatch(image_id):
                raise ValueError('Unverified prior Relay image')

            def observed():
                info = self.container(state, config)
                if (info.get('Id') != container_id or info.get('Image') != image_id or
                        (info.get('State') or {}).get('StartedAt') != started_at):
                    raise ValueError('Prior Relay container epoch changed')
                _require_terminal_relay_container(info, state['volume'], allow_automatic_restart=True)
                return info

            info = observed()
            status = info['State']
            if (status.get('Restarting') is not False or status.get('Paused') is not False or
                    type(status.get('Pid')) is not int):
                raise ValueError('Prior Relay process state is ambiguous')
            running = status.get('Running') is True and status.get('Status') == 'running'
            stopped = status.get('Running') is False and status.get('Status') == 'exited' and status['Pid'] == 0
            if not running and not stopped:
                raise ValueError('Prior Relay process state is ambiguous')
            process = None
            if running:
                if status['Pid'] != pid:
                    raise ValueError('Prior Relay PID changed')
                process = RelayRuntimeProcess(pid)
                try:
                    process.require_live()
                    _require_relay_compose_process(pid, container_id)
                    if (observed()['State'].get('Pid') != pid):
                        raise ValueError('Prior Relay process changed during pinning')
                except BaseException:
                    process.close()
                    raise
            try:
                _docker_run('update', '--restart=no', container_id, timeout=15)
                updated = observed()
                _require_terminal_relay_container(updated, state['volume'])
                if running:
                    if (updated['State'].get('Running') is not True or
                            updated['State'].get('Pid') != pid):
                        raise ValueError('Prior Relay process changed before stop')
                    _docker_run('stop', '-t', '20', container_id, timeout=30)
                    poller = select.poll()
                    poller.register(process.fileno(), select.POLLIN)
                    events = dict(poller.poll(5000))
                    if not events.get(process.fileno(), 0) & select.POLLIN:
                        raise ValueError('Prior Relay pidfd did not confirm exit')
                final = observed()
                _require_terminal_relay_container(final, state['volume'])
                final_state = final['State']
                if (final_state.get('Running') is not False or final_state.get('Status') != 'exited' or
                        final_state.get('Pid') != 0):
                    raise ValueError('Prior Relay did not remain stopped')
                return epoch
            finally:
                if process is not None:
                    process.close()

    def start_relay(self, state, config, run_directory, binding, *, genesis_operation=None, checkpoint_directory=None,
                    community_disclosure_plan=None,
                    friend_decision_issuer_public=None,
                    capacity_directory=None, capacity_observation_only=False,
                    capacity_plan_bytes=None, checkpoint_state_binding=None, terminal_checkpoint=False):
        """Recreate the Server with read-only Relay authority and optional isolated staging."""
        if sys.platform != 'linux' or os.geteuid() != 0 or self.control is None:
            raise ValueError('Relay Compose launch requires the local host Manager')
        if type(capacity_observation_only) is not bool or capacity_observation_only and capacity_directory is None:
            raise ValueError('Invalid neutral capacity fallback mode')
        if capacity_plan_bytes is not None and (capacity_directory is None or type(capacity_plan_bytes) is not bytes
                                                or not capacity_plan_bytes or len(capacity_plan_bytes) > 4096):
            raise ValueError('Invalid Relay capacity launch plan')
        _require_relay_checkpoint_state_option(checkpoint_directory, checkpoint_state_binding)
        if terminal_checkpoint and checkpoint_directory is None:
            raise ValueError('Terminal Relay checkpoint requires pinned staging')
        self.pinned_image(state)
        if not _relay_binding_valid(binding) or binding['project'] != state['project']:
            raise ValueError('Invalid Relay Compose binding')
        if community_disclosure_plan is not None:
            from .relay_community_disclosure_attestation import _scope
            plan = community_disclosure_plan
            if (type(plan) is not dict or not {'scope', 'operationId'} <= set(plan)
                    or not set(plan) <= {'scope', 'operationId', 'issuerPublicKey', 'migrationOperationId'}
                    or _scope(plan['scope']) != plan['scope']
                    or plan['scope']['project'] != binding['project']
                    or plan['scope']['relayId'] != binding['relayId']
                    or plan['scope']['generationId'] != binding['generation']
                    or plan['operationId'] is not None and
                    (type(plan['operationId']) is not str or not re.fullmatch(r'[a-f0-9]{64}', plan['operationId']))):
                raise ValueError('Community disclosure launch plan is not exact')
            if 'issuerPublicKey' in plan:
                public = plan['issuerPublicKey']
                if type(public) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{43}', public):
                    raise ValueError('Invalid Community disclosure issuer key')
                try:
                    raw = base64.urlsafe_b64decode(public + '=')
                except (ValueError, base64.binascii.Error):
                    raise ValueError('Invalid Community disclosure issuer key') from None
                if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii') != public:
                    raise ValueError('Invalid Community disclosure issuer key')
            if ('migrationOperationId' in plan and
                    (plan['operationId'] is not None or
                     type(plan['migrationOperationId']) is not str or
                     not re.fullmatch(r'[a-f0-9]{64}', plan['migrationOperationId']))):
                raise ValueError('Invalid Community disclosure migration operation')
        if friend_decision_issuer_public is not None:
            if (type(friend_decision_issuer_public) is not str or
                    not re.fullmatch(r'[A-Za-z0-9_-]{43}', friend_decision_issuer_public)):
                raise ValueError('Invalid friend decision Host issuer key')
            try:
                raw_issuer = base64.urlsafe_b64decode(friend_decision_issuer_public + '=')
            except (ValueError, base64.binascii.Error):
                raise ValueError('Invalid friend decision Host issuer key') from None
            if (len(raw_issuer) != 32 or base64.urlsafe_b64encode(raw_issuer).rstrip(b'=').decode('ascii')
                    != friend_decision_issuer_public):
                raise ValueError('Invalid friend decision Host issuer key')
        require_compatible_relay_server(self.control, state, windows=False, qa_f8_image=self._qa_f8_image)
        floor = read_relay_recovery_floor(self.control)
        if floor is None or floor['schema'] != 2 or floor['authority'].get('generation') != binding['generation']:
            raise ValueError('Missing matching Relay recovery authority')
        require_relay_recovery_artifact(floor, state, windows=False)
        if floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
            if not lock_held_by_current_thread(self.control / 'relay-supervisor.lock'):
                raise ValueError('Relay deny policy startup requires the supervisor lock')
            if not lock_held_by_current_thread(self.control / 'operation.lock'):
                raise ValueError('Relay deny policy startup requires the Host operation lock')
            if genesis_operation is not None:
                raise ValueError('Relay deny policy startup forbids legacy genesis')
            from .controller import RelayRecoveryAuthority
            RelayRecoveryAuthority(self.control).require_deny_policy_startup(state, binding, floor)
        else:
            require_legacy_relay_authority(self.control, floor)
        authority = floor['authority']
        if 'wipe' in authority:
            raise ValueError('Relay is disabled by the confirmed Host wipe')
        if 'relayId' in authority and authority['relayId'] != binding['relayId']:
            raise ValueError('Relay Compose identity does not match the registered authority')
        if genesis_operation is not None:
            committed = authority.get('committed')
            if (not isinstance(genesis_operation, str) or not re.fullmatch(r'[a-f0-9]{64}', genesis_operation)
                    or authority.keys() - {'relayId'} != {'generation', 'committed', 'pending', 'genesisAvailable'}
                    or authority['genesisAvailable'] is not True or authority['pending'] is not None
                    or not isinstance(committed, dict) or committed.keys() != {'revision', 'operation', 'digest'}
                    or type(committed['revision']) is not int or committed['revision'] != 1
                    or committed['operation'] != genesis_operation or not isinstance(committed['digest'], str)
                    or not re.fullmatch(r'[a-f0-9]{64}', committed['digest'])):
                raise ValueError('Relay genesis operation does not match the committed host authority')
        path = _relay_runtime_directory(run_directory)
        binding_json = json.dumps({field: binding[field] for field in _RELAY_BINDING_PATTERNS}, separators=(',', ':'))
        environment = {'PAWTALK_RELAY_HOST_BINDING': binding_json}
        if genesis_operation is not None:
            environment['PAWTALK_RELAY_GENESIS_OPERATION'] = genesis_operation
        if community_disclosure_plan is not None:
            environment['PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN'] = json.dumps(
                community_disclosure_plan, sort_keys=True, separators=(',', ':'))
        if friend_decision_issuer_public is not None:
            if floor['minimumProtocol'] not in (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                                               RELAY_F7_LEASE_PROTOCOL) or authority['pending'] is not None:
                raise ValueError('Friend decision Host issuer requires clean decision floor')
            if floor['minimumProtocol'] == RELAY_F7_LEASE_PROTOCOL and (
                    community_disclosure_plan is None or
                    community_disclosure_plan.get('issuerPublicKey') != friend_decision_issuer_public):
                raise ValueError('F8 Host issuer is not pinned by the exact disclosure plan')
            environment['PAWTALK_RELAY_DECISION_ISSUER_PUBLIC'] = friend_decision_issuer_public
        if checkpoint_state_binding is not None:
            environment[_RELAY_CHECKPOINT_STATE_ENV] = checkpoint_state_binding
        # The trusted supervisor has already validated the fresh directory.
        # On subsequent Docker restarts the bind source may be recreated empty
        # after /run is cleared. Server can then start Community without Relay.
        mounts = [{'type': 'bind', 'source': str(path), 'target': RELAY_RUNTIME_MOUNT,
                   'read_only': True, 'bind': {'create_host_path': True}}]
        with (_pin_relay_checkpoint_directory(checkpoint_directory, path, runtime_id=binding['runtimeId'],
                                              fresh=True) as (stage, _, require_stage),
              _pin_relay_capacity_directory(capacity_directory) as (capacity, require_capacity),
              self.relay_reset_daemon()):
            def require_exact_capacity():
                require_capacity()
                if capacity_plan_bytes is not None:
                    from .relay_operator_launch_plan import require_launch_plan
                    require_launch_plan(capacity, capacity_plan_bytes)
            if stage is not None:
                mounts.append({'type': 'bind', 'source': str(stage), 'target': RELAY_CHECKPOINT_STAGE_MOUNT,
                               'read_only': False, 'bind': {'create_host_path': False}})
            if capacity is not None:
                mounts.append({'type': 'bind', 'source': str(capacity), 'target': RELAY_CAPACITY_MOUNT,
                               'read_only': True, 'bind': {'create_host_path': False}})
            override = {'services': {'server': {'environment': environment, 'volumes': mounts}}}
            if terminal_checkpoint:
                override['services']['server']['restart'] = 'no'
            self._check_managed_start(state, config)
            require_stage()
            try:
                require_exact_capacity()
            except (OSError, ValueError) as error:
                raise RelayCapacityPrelaunchUnavailable('Neutral capacity source changed before launch') from error
            self.compose(state, config, 'up', '-d', '--no-deps', '--force-recreate', 'server',
                         _override=json.dumps(override, separators=(',', ':')).encode('utf-8'))
            info = self.container(state, config)
            require_stage()
            _require_relay_launch_identity(info, path, binding, community_disclosure_plan,
                                           friend_decision_issuer_public)
            _require_relay_checkpoint_mount(info, stage, checkpoint_state_binding, binding)
            try:
                require_exact_capacity()
                _require_relay_capacity_mount(info, capacity)
            except (OSError, ValueError):
                if not capacity_observation_only:
                    raise
                # The closed-only observation lane has no OPEN proof provider.
                # Compose returned and the first container's non-capacity
                # identity was verified above. Recreate it explicitly without
                # this optional source and verify the replacement snapshot.
                logging.warning('Neutral Relay capacity mount failed after Compose launch; recreating Community without it')
                override['services']['server']['volumes'] = mounts[:-1]
                self.compose(state, config, 'up', '-d', '--no-deps', '--force-recreate', 'server',
                             _override=json.dumps(override, separators=(',', ':')).encode('utf-8'))
                info = self.container(state, config)
                require_stage()
                _require_relay_launch_identity(info, path, binding, community_disclosure_plan,
                                               friend_decision_issuer_public)
                _require_relay_checkpoint_mount(info, stage, checkpoint_state_binding, binding)
                _require_relay_capacity_mount(info, None)
                info = dict(info)
                info[RELAY_CAPACITY_FALLBACK_MARKER] = True
            if terminal_checkpoint:
                _require_terminal_relay_container(info, state['volume'])
            return info

    def project_exists(self,state,config):
        if not re.fullmatch(r'pawtalk-[a-f0-9]{12}',state['project']):
            raise ValueError('Unsafe project name')
        return bool(_docker_run('ps', '-a', '-q', '--filter', 'label=com.docker.compose.project='+state['project']).strip())

    def data_size(self,state):
        self.check_volume(state)
        size = run(['docker','run','--rm','--network','none','--read-only','--user','65532:65532','--cap-drop','ALL',
                    '--security-opt','no-new-privileges:true','--mount','type=volume,source='+state['volume']+',target=/data,readonly',
                    '--entrypoint','du',state['image'],'-sk','/data'])
        return int(size.split()[0])*1024

    def stop(self,state,config):
        self.container(state,config)
        self.compose(state,config,'stop','-t','20','server')

    def identity_parts(self,command):
        from .admission import inspect_status
        raw = command('info').decode().strip()
        if not re.fullmatch(r'pawtalk://[^/\s]+/[a-f0-9]{64}',raw):
            raise ValueError('Invalid room identity')
        status = inspect_status(command)
        if status is None:
            raise ValueError('Server does not support API 2 host status')
        return raw,status['serverId']

    def identity_digest(self,address,server_id):
        return hashlib.sha256(('pawtalk-host-v2\n'+address+'\n'+server_id).encode()).hexdigest()

    def identity(self,state,config):
        protected = state.get('protectedRuntime')
        if protected is not None:
            return protected_host_identity(protected,lambda *args: self.command(state,config,*args))
        return self.identity_digest(*self.identity_parts(lambda action: self.command(state,config,action)))

    def reconfigure_network(self,state,old,new):
        from .preflight import check_ports

        if old['PAWTALK_PORT'] != new['PAWTALK_PORT']:
            check_ports(int(new['PAWTALK_PORT']))
        self.check_volume(state)
        image = self.pinned_image(state)

        def offline(config,action):
            return run(['docker','run','--rm','--network','none','--read-only','--user','65532:65532',
                        '--cap-drop','ALL','--security-opt','no-new-privileges:true',
                        '--mount','type=volume,source='+state['volume']+',target=/data',
                        '--env','PAWTALK_PUBLIC_IP='+config['PAWTALK_PUBLIC_IP'],
                        '--env','PAWTALK_PORT='+config['PAWTALK_PORT'],
                        '--entrypoint','/pawtalk',image,'serve',action])

        previous,server_id = self.identity_parts(lambda action: offline(old,action))
        if self.identity_digest(previous,server_id) != state['identity']:
            raise ValueError('Existing TLS/invitation identity changed')
        rebind = old['PAWTALK_PUBLIC_IP'] != new['PAWTALK_PUBLIC_IP']
        if rebind:
            offline(new,'rebind')
        address,current_id = self.identity_parts(lambda action: offline(new,action))
        endpoint,fingerprint = address.rsplit('/',1)
        if (endpoint != f'pawtalk://{new["PAWTALK_PUBLIC_IP"]}:{int(new["PAWTALK_PORT"])}'
                or current_id != server_id or (fingerprint == previous.rsplit('/',1)[1]) == rebind):
            raise ValueError('Unexpected TLS or room identity after network change')
        return self.identity_digest(address,server_id)

    def healthy(self,state,config,expected=None,timeout=90):
        deadline = time.monotonic()+timeout
        while time.monotonic()<deadline:
            try:
                info = self.container(state,config)
                if info['State'].get('Health',{}).get('Status') == 'healthy':
                    _docker_run('exec', info['Id'], '/pawtalk', 'serve', 'healthcheck')
                    identity = self.identity(state,config)
                    if expected is not None and identity != expected:
                        raise ValueError('TLS/invitation identity changed')
                    return identity
            except RuntimeError:
                pass
            time.sleep(1)
        raise RuntimeError('Room health verification timed out')

    def export(self,state,destination):
        self.check_volume(state)
        with open(destination,'xb') as stream:
            run(['docker','run','--rm','--network','none','--read-only','--user','65532:65532','--cap-drop','ALL',
                 '--security-opt','no-new-privileges:true','--mount','type=volume,source='+state['volume']+',target=/data,readonly',
                 '--entrypoint','tar',state['image'],'-C','/data','-cf','-','.'],output=stream,timeout=600)
            import os
            stream.flush()
            os.fsync(stream.fileno())

    def export_retired_relay_volume(self, state, stream, *, process, deadline, byte_limit):
        """Read the managed room volume while the exact terminal owner is stopped."""
        image = self.pinned_image(state)
        with self.relay_reset_daemon():
            def require_offline():
                process.require_stopped_checkpoint_writer(state['volume'], deadline)
                self._require_relay_reset_volume_offline(state, None, deadline=deadline)

            require_offline()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError('Retired Relay room export deadline expired')
            command = _docker_args('run', '--rm', '--pull=never', '--network', 'none', '--read-only', '--user', '65532:65532',
                                   '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--mount',
                                   'type=volume,source='+state['volume']+',target=/data,readonly', '--entrypoint', 'tar', image,
                                   '-C', '/data', '-cf', '-', '.')
            _write_bounded_volume_export(command, stream, deadline=deadline, byte_limit=byte_limit)
            require_offline()

    def import_backup(self,state,source, *, restore_operation=None, deadline=None):
        scoped = _RELAY_DOCKER_SCOPE.get()
        if restore_operation is not None:
            if not _relay_reset_hex(restore_operation):
                raise ValueError('Invalid local Docker restore operation')
            self.pinned_image(state)
            if not scoped:
                with self.relay_reset_daemon(deadline=deadline):
                    return self.import_backup(state, source, restore_operation=restore_operation, deadline=deadline)
            self.create_volume(state, restore_operation=restore_operation, deadline=deadline)
            self._require_relay_reset_volume_offline(state, restore_operation, require_detached=True, deadline=deadline)
        elif scoped:
            raise ValueError('Local Docker restore requires the host-issued operation')
        else:
            self.create_volume(state)
        # Destination is a newly generated volume; the damaged/original volume survives.
        options = {'env': _docker_cli_env()} if scoped else {}
        # A verified restore can pass the same opened archive it already hashed.
        archive = open(source, 'rb') if isinstance(source, (str, bytes, os.PathLike)) else nullcontext(source)
        with archive as stream:
            pull = ['--pull=never'] if scoped else []
            spec = ['-i', *pull, '--network', 'none', '--read-only', '--user', '65532:65532', '--cap-drop', 'ALL',
                    '--security-opt', 'no-new-privileges:true', '--mount', 'type=volume,source='+state['volume']+',target=/data',
                    '--entrypoint', 'tar', state['image'], '-C', '/data', '--no-same-owner', '-xf', '-']
            if scoped and deadline is not None:
                self._extract_relay_candidate(state, spec, stream, restore_operation, deadline)
            else:
                p = subprocess.run(_docker_args('run', '--rm', *spec), stdin=stream, capture_output=True,
                                   timeout=_restore_timeout(deadline, 600), **options)
                if p.returncode:
                    raise RuntimeError('Restore extraction failed; original room data retained')
        if scoped:
            self._require_relay_reset_volume_offline(state, restore_operation, require_detached=True, deadline=deadline)

    def _extract_relay_candidate(self, state, spec, stream, restore_operation, deadline):
        """Track one Docker importer by its returned container ID through extraction."""
        name = state['project'] + '-restore-import-' + restore_operation[:16]
        label = _RELAY_RESTORE_CREATION_LABEL + '=' + restore_operation
        identity = _docker_run('create', '--name', name, '--label', label, *spec,
                               timeout=_restore_timeout(deadline, _RELAY_RESET_DOCKER_TIMEOUT)).decode('ascii').strip()
        if not _relay_reset_hex(identity):
            raise ValueError('Invalid Community candidate importer identity')
        complete = False
        try:
            _docker_run('start', '--attach', '--interactive', identity, stdin=stream,
                        timeout=_restore_timeout(deadline, 600))
            complete = True
        finally:
            # Docker CLI cancellation alone does not stop the daemon-side writer.
            # Reserve a short independent cleanup interval for this exact ID.
            flags = [] if complete else ['--force']
            _docker_run('rm', *flags, identity, timeout=5)

    def verify_recovered_relay_membership(self, state, snapshot, *, restore_operation, request, digest, attachments, deadline):
        """Compare the new volume with archived SQLite and Relay ciphertext."""
        project, relay_id, generation, _ = request.binding
        revision, operation, head_digest = request.head
        if (project != state['project'] or ',' in snapshot or not os.path.isabs(snapshot)
                or not _relay_reset_hex(restore_operation) or not _relay_reset_hex(digest)):
            raise ValueError('Invalid recovered Relay membership check scope')
        image = self.pinned_image(state)
        manifest = json.dumps(attachments, separators=(',', ':')).encode('ascii')
        with self.relay_reset_daemon(deadline=deadline):
            self._require_relay_reset_volume_offline(state, restore_operation, require_detached=True, deadline=deadline)
            _docker_run('run', '--rm', '--interactive', '--pull=never', '--network', 'none', '--read-only', '--user', '65532:65532',
                        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                        '--tmpfs', '/tmp:uid=65532,gid=65532,mode=0700,size=67108864', '--mount',
                        'type=volume,source='+state['volume']+',target=/data,readonly,volume-nocopy', '--mount',
                        'type=bind,source='+snapshot+',target=/run/pawtalk/recovery/membership.sqlite,readonly',
                        '--entrypoint', '/pawtalk', image, 'serve', 'relay-recovery-membership-check', relay_id, generation, str(revision),
                        operation, head_digest, digest, 'attachments', input=manifest, timeout=_restore_timeout(deadline, 60))
            self._require_relay_reset_volume_offline(state, restore_operation, require_detached=True, deadline=deadline)
