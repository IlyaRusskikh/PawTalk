"""Root-only operator command for the exact supervised Linux Relay."""

import json
import hashlib
import hmac
import os
import shutil
import secrets
import socket
import stat
import struct
import time
from contextlib import contextmanager
from pathlib import Path
from threading import Event

from .config import lock, valid_checkpoint_id
from .controller import (_read_relay_file, _relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _remaining_relay_host_window)
from .relay_checkpoint_archive import (
    RelayCheckpointExportRetirementUnknown, RelayCheckpointRoomExportFailed, export_relay_process_recovery_pair,
)
from .relay_checkpoint_wire import accept_relay_checkpoint_peer, _read_frame, _send_frame
from .relay_status import decode_verified_runtime_projection, validate_runtime_projection


_SOCKET = 'checkpoint-operator.sock'
_REQUEST = b'pawtalk-terminal-checkpoint-v1'
_STATUS = b'pawtalk-terminal-checkpoint-status-v1'
_RUNTIME_STATUS = b'pawtalk-runtime-observation-v1'
_OPERATIONS = b'pawtalk-relay-operations-v1'
_GRANT_INVENTORY = b'pawtalk-relay-grant-inventory-v1:'
_INTAKE_CONTROL = b'pawtalk-relay-intake-v1:'
_OPERATOR_ASSIGNMENT = b'pawtalk-relay-operator-assignment-v1:'
_CAPACITY_IDENTITY = b'pawtalk-relay-capacity-identity-v1:'
_CAPACITY_OBSERVATION = b'pawtalk-relay-capacity-observation-v1:'
_CAPACITY_FIRST_POLICY = b'pawtalk-relay-capacity-first-policy-v1:'
_CAPACITY_EMPTY_INIT = b'pawtalk-relay-capacity-empty-init-v1:'
_OPERATOR_INTENT_LIMIT = 512
_CAPACITY_POLICY_LIMIT = 4096
_MAX_RESPONSE = 256
_MAX_RUNTIME_STATUS = 4096
_RUNTIME_STATUS_TIMEOUT = 2
_OPERATIONS_INTERVAL = 60
_AUTOMATIC_OPERATIONS_TIMEOUT = 0.5
_ARCHIVE_LIMIT = 64 * 1024**3
_TIMEOUT = 300
_SERVER_UID = 65532


def _peer(channel):
    return struct.unpack('3i', channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))


@contextmanager
def _private_runtime(root):
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700):
            raise ValueError('Unqualified Relay operator runtime directory')
        yield descriptor, f'/proc/self/fd/{descriptor}/{_SOCKET}'
    finally:
        os.close(descriptor)


@contextmanager
def _operator_channel(runtime_root, supervisor_pid):
    with (_private_runtime(runtime_root) as (_, path),
          socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel):
        channel.settimeout(5)
        try:
            channel.connect(path)
        except (FileNotFoundError, ConnectionRefusedError):
            raise ValueError('Relay checkpoint endpoint unavailable. Check any previous archive outcome before restarting.') from None
        if _peer(channel) != (supervisor_pid, 0, 0):
            raise ValueError('Relay operator endpoint does not belong to the registered supervisor')
        yield channel


def observe_relay_checkpoint_operator(runtime_root, supervisor_pid):
    """Read the exact current operator run without starting a capture."""
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.settimeout(1)
        channel.sendall(_STATUS)
        reply = channel.recv(33).decode('ascii')
    if not valid_checkpoint_id(reply):
        raise ValueError('Relay checkpoint operator did not confirm its runtime')
    return reply


def observe_relay_runtime_status(runtime_root, supervisor_pid):
    """Return sanitized metrics from the same exact supervisor, or no observation."""
    try:
        with _operator_channel(runtime_root, supervisor_pid) as channel:
            channel.settimeout(_RUNTIME_STATUS_TIMEOUT + 1)
            channel.sendall(_RUNTIME_STATUS)
            data, _, flags, _ = channel.recvmsg(_MAX_RUNTIME_STATUS)
        if not data or flags & socket.MSG_TRUNC:
            return None
        return validate_runtime_projection(json.loads(data), now_ms=time.time_ns() // 1_000_000)
    except (OSError, ValueError, RecursionError):
        return None


def collect_relay_runtime_operations(runtime_root, supervisor_pid):
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.settimeout(_RUNTIME_STATUS_TIMEOUT + 2)
        channel.sendall(_OPERATIONS)
        return channel.recv(3) == b'OK'


def observe_relay_grant_inventory(runtime_root, supervisor_pid, cursor=''):
    from .relay_operations import decode_relay_grant_inventory, valid_grant_inventory_cursor

    if cursor != '' and not valid_grant_inventory_cursor(cursor):
        raise ValueError('Invalid Relay grant inventory cursor')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.settimeout(_RUNTIME_STATUS_TIMEOUT + 1)
        channel.sendall(_GRANT_INVENTORY + cursor.encode('ascii'))
        data, _, flags, _ = channel.recvmsg(_MAX_RUNTIME_STATUS)
    if not data or data == b'null' or flags & socket.MSG_TRUNC:
        raise ValueError('Relay grant inventory is unavailable. Restart from the first page.')
    return decode_relay_grant_inventory(data, now_ms=time.time_ns() // 1_000_000, continuation=bool(cursor))


def request_relay_intake(runtime_root, supervisor_pid, runtime_id, action, head_token=None):
    from .relay_status import _nonzero_hex, valid_relay_intake_request

    if not valid_checkpoint_id(runtime_id) or not valid_relay_intake_request(action, head_token):
        raise ValueError('Invalid Relay intake command')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.settimeout(_RUNTIME_STATUS_TIMEOUT + 1)
        parts = (runtime_id, action) if head_token is None else (runtime_id, action, head_token)
        channel.sendall(_INTAKE_CONTROL + ':'.join(parts).encode('ascii'))
        data, _, flags, _ = channel.recvmsg(_MAX_RESPONSE)
    if not data or data == b'null' or flags & socket.MSG_TRUNC:
        raise ValueError('Relay intake change was not confirmed. Read its current state before retrying.')
    result = json.loads(data)
    fields = {'mode', 'changed', 'headToken'} if head_token == 'current' else {'mode', 'changed'}
    if (not isinstance(result, dict) or set(result) != fields or type(result['changed']) is not bool
            or result['mode'] not in ('running', 'paused-ingress')
            or (head_token == 'current' and not _nonzero_hex(result['headToken'], 64))):
        raise ValueError('Invalid Relay intake result')
    return result


def _control_current_intake(listener_factory, process, binding, secret, read_head, cancellation, action, head_token=None):
    from .relay_status import authenticate_relay_intake_reply, build_relay_intake_command, relay_intake_head_token

    deadline = time.monotonic() + _RUNTIME_STATUS_TIMEOUT
    process.require_live()
    predecessor = read_head(deadline)
    if head_token not in (None, 'current') and relay_intake_head_token(predecessor) != head_token:
        raise ValueError('Relay intake requires a fresh authority observation')
    command, operation = build_relay_intake_command(action, binding, predecessor, secret)
    frame = _exchange_relay_control(listener_factory, process, command, deadline)
    result, successor = authenticate_relay_intake_reply(frame, command, secret, binding, action, operation, predecessor)
    if cancellation.is_set() or read_head(deadline) != successor:
        raise ValueError('Relay intake authority changed during the operation')
    process.require_live()
    return {'mode': result['mode'], 'changed': result['changed'],
            **({'headToken': relay_intake_head_token(successor)} if head_token == 'current' else {})}


def _exchange_relay_control(listener_factory, process, command, deadline):
    with listener_factory() as listener, accept_relay_checkpoint_peer(listener, process, deadline) as channel:
        _send_frame(channel, command[1:33], deadline)
        channel.sendall(command[:1] + command[33:])
        channel.shutdown(socket.SHUT_WR)
        frame = _read_frame(channel, _MAX_RUNTIME_STATUS, deadline)
        channel.settimeout(_remaining_relay_host_window(deadline, 'operator control'))
        if channel.recv(1) or len(frame) <= 32:
            raise ValueError('Invalid Relay operator control reply')
    return frame


def request_relay_operator(runtime_root, supervisor_pid, intent):
    from .relay_status import require_relay_operator_intent
    require_relay_operator_intent(intent)
    encoded = json.dumps(intent, sort_keys=True, separators=(',', ':')).encode('ascii')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.settimeout(_RUNTIME_STATUS_TIMEOUT + 1)
        channel.sendall(_OPERATOR_ASSIGNMENT + encoded)
        data, _, flags, _ = channel.recvmsg(_OPERATOR_INTENT_LIMIT)
    if not data or data == b'null' or flags & socket.MSG_TRUNC:
        raise ValueError('Relay operator assignment was not confirmed. Read its current state before retrying.')
    return json.loads(data)


def _control_current_operator(listener_factory, process, binding, secret, read_head, cancellation, intent):
    from .relay_status import authenticate_relay_operator_reply, build_relay_operator_command, project_relay_operator_result

    deadline = time.monotonic() + _RUNTIME_STATUS_TIMEOUT
    process.require_live()
    predecessor = read_head(deadline)
    command = build_relay_operator_command(intent, binding, predecessor, secret)
    frame = _exchange_relay_control(listener_factory, process, command, deadline)
    result, successor = authenticate_relay_operator_reply(frame, command, secret, binding, intent, predecessor)
    if cancellation.is_set() or read_head(deadline) != successor:
        raise ValueError('Relay operator authority changed during the operation')
    process.require_live()
    return project_relay_operator_result(result, binding['runtimeId'])


def _observe_current_runtime(listener_factory, process, binding, secret, read_head, cancellation, *,
                             operations=False, inventory_cursor=None, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + _RUNTIME_STATUS_TIMEOUT
    requested_at = time.time_ns() // 1_000_000
    process.require_live()
    head = read_head(deadline)
    inventory = inventory_cursor is not None
    offers = (b'\x04',) if inventory else (b'\x03',) if operations else (b'\x02', b'')
    cursor_bytes = inventory_cursor.encode('ascii') if inventory else b''
    for extension in offers:
        nonce = secrets.token_bytes(32)
        with listener_factory() as listener, accept_relay_checkpoint_peer(listener, process, deadline) as channel:
            _send_frame(channel, nonce, deadline)
            if extension:
                channel.sendall(extension + cursor_bytes)
            channel.shutdown(socket.SHUT_WR)
            if extension and not operations and not inventory:
                # The older peer closes without writing a response to an
                # unsupported offer. A partial response is never retried.
                channel.settimeout(_remaining_relay_host_window(deadline, 'runtime status'))
                if channel.recv(1, socket.MSG_PEEK) == b'':
                    continue
            frame = _read_frame(channel, _MAX_RUNTIME_STATUS, deadline)
            channel.settimeout(_remaining_relay_host_window(deadline, 'runtime status'))
            if channel.recv(1) or len(frame) <= 32:
                raise ValueError('Invalid Relay runtime status reply')
        break
    mac, raw = frame[:32], frame[32:]
    scope = _relay_host_binding_scope(binding, 'runtime status')
    fields = (*scope, str(head['revision']), head['operation'], head['digest'],
              (extension + nonce + cursor_bytes).hex(), hashlib.sha256(raw).hexdigest())
    purpose = 'pawtalk-relay-operations-reply-v1' if operations else 'pawtalk-relay-runtime-status-reply-v1'
    if inventory:
        purpose = 'pawtalk-relay-grant-inventory-reply-v1'
    expected = _relay_host_mac(secret, purpose, fields)
    if not hmac.compare_digest(mac.hex(), expected):
        raise ValueError('Relay runtime status did not authenticate this request')
    now_ms = time.time_ns() // 1_000_000
    if inventory:
        from .relay_operations import decode_relay_grant_inventory

        projection = decode_relay_grant_inventory(raw, now_ms=now_ms, continuation=bool(inventory_cursor))
    elif operations:
        from .relay_operations import decode_relay_operations
        projection = decode_relay_operations(raw, now_ms=now_ms)
    else:
        projection = decode_verified_runtime_projection(raw)
    if cancellation.is_set() or read_head(deadline) != head or (not inventory_cursor and projection['observedAtMs'] < requested_at):
        raise ValueError('Relay runtime authority changed during observation')
    process.require_live()
    if operations:
        return raw, head
    if inventory:
        return raw
    return validate_runtime_projection(projection, now_ms=time.time_ns() // 1_000_000)


def request_relay_checkpoint(runtime_root, supervisor_pid, *, expected_runtime=None):
    """Request a stop once, only from the registered systemd process."""
    if expected_runtime is not None and not valid_checkpoint_id(expected_runtime):
        raise ValueError('Invalid Relay checkpoint runtime')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        request = _REQUEST if expected_runtime is None else _REQUEST + b':' + expected_runtime.encode('ascii')
        channel.sendall(request)
        channel.settimeout(_TIMEOUT + 5)
        data, _, flags, _ = channel.recvmsg(_MAX_RESPONSE)
    if not data or flags & socket.MSG_TRUNC:
        raise ValueError('Relay checkpoint outcome was not confirmed')
    response = json.loads(data)
    status = response.get('status') if isinstance(response, dict) else None
    if status in ('not-ready', 'unconfirmed', 'runtime-changed') and set(response) == {'status'}:
        return response
    operation = response.get('checkpointOperation') if status is not None else None
    if (status not in ('published', 'retired', 'retirement-unconfirmed')
            or set(response) != {'status', 'checkpointOperation'}
            or not valid_checkpoint_id(operation)):
        raise ValueError('Invalid Relay checkpoint outcome')
    return response


def request_relay_capacity_identity(runtime_root, supervisor_pid, expected_runtime):
    """Ask the pinned root supervisor for one explicit, live-F identity creation."""
    if not valid_checkpoint_id(expected_runtime):
        raise ValueError('Exact Relay runtime is required')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.sendall(_CAPACITY_IDENTITY + expected_runtime.encode('ascii'))
        channel.settimeout(5)
        data, _, flags, _ = channel.recvmsg(_MAX_RESPONSE)
    if not data or flags & socket.MSG_TRUNC:
        raise ValueError('Capacity identity outcome was not confirmed')
    response = json.loads(data)
    if type(response) is not dict or response.keys() != {'status'} or response['status'] not in (
            'created', 'unavailable', 'runtime-changed'):
        raise ValueError('Invalid capacity identity outcome')
    return response


def request_relay_capacity_observation(runtime_root, supervisor_pid, expected_runtime):
    """Ask the exact supervisor whether its pinned Server supplied fresh F/S/C.

    This is diagnostic evidence only. It never grants capacity or Relay OPEN.
    """
    if not valid_checkpoint_id(expected_runtime):
        raise ValueError('Exact Relay runtime is required')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.sendall(_CAPACITY_OBSERVATION + expected_runtime.encode('ascii'))
        channel.settimeout(5)
        data, _, flags, _ = channel.recvmsg(_MAX_RESPONSE)
    if not data or flags & socket.MSG_TRUNC:
        raise ValueError('Capacity observation outcome was not confirmed')
    response = json.loads(data)
    if (type(response) is not dict or response.keys() != {'status'} or
            response['status'] not in ('observed', 'unavailable', 'runtime-changed')):
        raise ValueError('Invalid capacity observation outcome')
    return response


def request_relay_capacity_first_policy(runtime_root, supervisor_pid, request):
    """Submit one exact first policy to a separately qualified live coordinator.

    A missing installed coordinator refuses the operation. An uncertain reply
    must be reconciled from Host journals before any retry.
    """
    from .relay_capacity_records import hex_id, validate_limits
    from .relay_capacity_operator_plan import validate_operator_plan
    fields = {'runtimeId', 'relayId', 'generation', 'limits', 'operationId',
              'openOperationId', 'expectedRevision', 'commandRevision',
              'schemaVersion', 'operatorPlan'}
    if type(request) is not dict or request.keys() != fields or not valid_checkpoint_id(request['runtimeId']):
        raise ValueError('Invalid exact capacity policy request')
    for name in ('relayId', 'generation', 'operationId', 'openOperationId'):
        hex_id(request[name])
    validate_limits(request['limits'])
    if request['schemaVersion'] != '2':
        raise ValueError('Installed capacity requires v2 operator plan')
    validate_operator_plan(request['operatorPlan'], request['limits'])
    if (type(request['expectedRevision']) is not int or request['expectedRevision'] != 0 or
            type(request['commandRevision']) is not int or request['commandRevision'] != 1 or
            request['operationId'] == request['openOperationId']):
        raise ValueError('Only the first exact capacity transition is supported')
    body = json.dumps(request, separators=(',', ':'), sort_keys=True).encode('ascii')
    if len(body) > _CAPACITY_POLICY_LIMIT:
        raise ValueError('Capacity policy request exceeds limit')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.sendall(_CAPACITY_FIRST_POLICY + body)
        channel.settimeout(125)
        data, _, flags, _ = channel.recvmsg(_MAX_RESPONSE)
    if not data or flags & socket.MSG_TRUNC:
        raise ValueError('Capacity policy outcome is unconfirmed; inspect Host journals')
    response = json.loads(data)
    if (type(response) is not dict or response.keys() != {'status'} or
            response['status'] not in ('unavailable', 'runtime-changed', 'unconfirmed', 'intent-published')):
        raise ValueError('Invalid capacity policy outcome')
    return response


def request_relay_capacity_empty_init(runtime_root, supervisor_pid, expected_runtime):
    """Request only empty Host capacity journals from the exact supervisor."""
    if not valid_checkpoint_id(expected_runtime):
        raise ValueError('Exact Relay runtime is required')
    with _operator_channel(runtime_root, supervisor_pid) as channel:
        channel.sendall(_CAPACITY_EMPTY_INIT + expected_runtime.encode('ascii'))
        channel.settimeout(15)
        data, _, flags, _ = channel.recvmsg(_MAX_RESPONSE)
    if not data or flags & socket.MSG_TRUNC:
        raise ValueError('Initial capacity outcome is unconfirmed; inspect Host journals')
    response = json.loads(data)
    if (type(response) is not dict or response.keys() != {'status'} or
            response['status'] not in ('ready', 'unavailable', 'runtime-changed')):
        raise ValueError('Invalid initial capacity outcome')
    return response


class RelayCheckpointOperator:
    def __init__(self, controller, runtime_root):
        self.controller = controller
        self.runtime_root = runtime_root
        self.ready = Event()
        self.stage = None
        self.retired = False

    def prepare_stage(self, binding):
        control = self.controller.directory
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        descriptor = os.open(control, flags)
        try:
            info = os.fstat(descriptor)
            if (info.st_uid, info.st_gid) != (0, 0) or info.st_mode & 0o022:
                raise ValueError('Unqualified Relay checkpoint Manager directory')
            try:
                os.mkdir('relay-checkpoint-staging', 0o700, dir_fd=descriptor)
            except FileExistsError:
                pass
            parent = os.open('relay-checkpoint-staging', flags, dir_fd=descriptor)
            try:
                info = os.fstat(parent)
                if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700):
                    raise ValueError('Unqualified Relay checkpoint staging parent')
                self.stage = control / 'relay-checkpoint-staging' / ('checkpoint-stage-' + binding['runtimeId'])
                os.mkdir(self.stage.name, 0o700, dir_fd=parent)
                try:
                    os.chown(self.stage.name, _SERVER_UID, _SERVER_UID, dir_fd=parent, follow_symlinks=False)
                except BaseException:
                    os.rmdir(self.stage.name, dir_fd=parent)
                    raise
            finally:
                os.close(parent)
        finally:
            os.close(descriptor)
        return self.stage

    def require_ready(self):
        if not self.ready.wait(5):
            raise ValueError('Relay operator control did not become ready')

    def close(self):
        if self.retired and self.stage is not None:
            shutil.rmtree(self.stage)

    def serve(self, checkpoint_listener, process, binding, secret, state_binding, cancellation, *,
              status_listener=None, capacity_wire=None, capacity_coordinator=None):
        # Only this supervisor can bind while it holds relay-supervisor.lock.
        with (_private_runtime(self.runtime_root) as (descriptor, path),
              socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener):
            try:
                prior = os.stat(_SOCKET, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISSOCK(prior.st_mode) or (prior.st_uid, prior.st_gid) != (0, 0):
                    raise ValueError('Invalid previous Relay operator socket')
                os.unlink(_SOCKET, dir_fd=descriptor)
            listener.bind(path)
            current = binding['runtimeId'].encode('ascii')
            from .relay_capacity_wire import NeutralCapacityWire
            if isinstance(capacity_wire, NeutralCapacityWire):
                def qualified_intake_pause(command, proof, peer, checked):
                    if (status_listener is None or cancellation.is_set() or peer != process.peer or
                            command['desiredState'] != 'OPEN' or
                            proof['currentFHead'] != checked['f']['digest']):
                        raise ValueError('Current exact intake pause is unavailable')
                    process.require_live()
                    result = self._observe(status_listener, process, binding, secret,
                                           state_binding, cancellation, intake_action='status')
                    process.require_live()
                    if result is None or result.get('mode') != 'paused-ingress' or result.get('changed') is not False:
                        raise ValueError('Current Server intake is not paused')
                    return {'pausedIngress': '1', 'fDigest': checked['f']['digest'],
                            'sDigest': checked['s']['capacityHeadDigest'],
                            'cDigest': checked['c']['commandDigest'],
                            'policyDigest': proof['policyDigest']}
                capacity_wire.intake_pause_provider = qualified_intake_pause
            try:
                os.chmod(_SOCKET, 0o600, dir_fd=descriptor)
                listener.listen(1)
                listener.settimeout(0.25)
                self.ready.set()
                next_collection = time.monotonic() + _OPERATIONS_INTERVAL
                while not cancellation.is_set():
                    if status_listener is not None and time.monotonic() >= next_collection:
                        self._collect_operations(status_listener, process, binding, secret, state_binding, cancellation,
                                                 timeout=_AUTOMATIC_OPERATIONS_TIMEOUT)
                        next_collection = time.monotonic() + _OPERATIONS_INTERVAL
                        if cancellation.is_set():
                            return
                    try:
                        channel, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with channel:
                        channel.settimeout(1)
                        try:
                            _, uid, gid = _peer(channel)
                            if (uid, gid) != (0, 0):
                                continue
                            request, _, flags, _ = channel.recvmsg(max(
                                len(_OPERATOR_ASSIGNMENT) + _OPERATOR_INTENT_LIMIT,
                                len(_CAPACITY_FIRST_POLICY) + _CAPACITY_POLICY_LIMIT))
                            if flags & socket.MSG_TRUNC:
                                continue
                            if request == _STATUS:
                                if not cancellation.is_set():
                                    process.require_live()
                                    channel.sendall(current)
                                continue
                            if request == _RUNTIME_STATUS:
                                observation = None
                                if status_listener is not None and not cancellation.is_set():
                                    observation = self._observe(status_listener, process, binding, secret, state_binding, cancellation)
                                channel.sendall(json.dumps(observation, separators=(',', ':')).encode('ascii'))
                                continue
                            if request == _OPERATIONS:
                                collected = status_listener is not None and self._collect_operations(
                                    status_listener, process, binding, secret, state_binding, cancellation)
                                if collected:
                                    next_collection = time.monotonic() + _OPERATIONS_INTERVAL
                                channel.sendall(b'OK' if collected else b'NO')
                                continue
                            if request.startswith(_GRANT_INVENTORY):
                                from .relay_operations import valid_grant_inventory_cursor

                                cursor = request[len(_GRANT_INVENTORY):].decode('ascii')
                                if cursor and not valid_grant_inventory_cursor(cursor):
                                    continue
                                page = None
                                if status_listener is not None and not cancellation.is_set():
                                    page = self._observe(status_listener, process, binding, secret, state_binding,
                                                         cancellation, inventory_cursor=cursor)
                                channel.sendall(page if page is not None else b'null')
                                continue
                            if request.startswith(_INTAKE_CONTROL):
                                from .relay_status import valid_relay_intake_request

                                runtime_id, _, name = request[len(_INTAKE_CONTROL):].partition(b':')
                                name, delimiter, token = name.partition(b':')
                                action, head_token = name.decode('ascii'), token.decode('ascii') if delimiter else None
                                result = None
                                if (runtime_id == current and valid_relay_intake_request(action, head_token) and status_listener is not None
                                        and not cancellation.is_set()):
                                    result = self._observe(status_listener, process, binding, secret, state_binding,
                                                           cancellation, intake_action=action, intake_head_token=head_token)
                                channel.sendall(json.dumps(result, separators=(',', ':')).encode('ascii'))
                                continue
                            if request.startswith(_OPERATOR_ASSIGNMENT):
                                from .release import loads
                                from .relay_status import require_relay_operator_intent

                                raw = request[len(_OPERATOR_ASSIGNMENT):]
                                intent = require_relay_operator_intent(loads(raw))
                                result = None
                                if (intent['runtimeId'] == binding['runtimeId'] and status_listener is not None
                                        and not cancellation.is_set()):
                                    result = self._observe(status_listener, process, binding, secret, state_binding,
                                                           cancellation, operator_intent=intent)
                                channel.sendall(json.dumps(result, separators=(',', ':')).encode('ascii'))
                                continue
                            if request.startswith(_CAPACITY_IDENTITY):
                                runtime_id = request[len(_CAPACITY_IDENTITY):]
                                if not valid_checkpoint_id(runtime_id.decode('ascii')):
                                    continue
                                if runtime_id != current:
                                    result = 'runtime-changed'
                                elif cancellation.is_set():
                                    result = 'unavailable'
                                else:
                                    try:
                                        process.require_live()
                                        self.controller.initialize_installed_capacity_identity_from_live_f()
                                        process.require_live()
                                        result = 'created'
                                    except (OSError, ValueError):
                                        result = 'unavailable'
                                channel.sendall(json.dumps({'status': result}, separators=(',', ':')).encode('ascii'))
                                continue
                            if request.startswith(_CAPACITY_OBSERVATION):
                                runtime_id = request[len(_CAPACITY_OBSERVATION):]
                                if not valid_checkpoint_id(runtime_id.decode('ascii')):
                                    continue
                                if runtime_id != current:
                                    result = 'runtime-changed'
                                elif cancellation.is_set() or capacity_wire is None:
                                    result = 'unavailable'
                                else:
                                    try:
                                        from .relay_capacity_wire import neutral_runtime_ids
                                        process.require_live()
                                        runtime, session = neutral_runtime_ids(binding, capacity_wire.key)
                                        observed = capacity_wire.observation_cache.snapshot(runtime, session, process.peer)
                                        process.require_live()
                                        result = 'observed' if observed is not None else 'unavailable'
                                    except (AttributeError, OSError, ValueError):
                                        result = 'unavailable'
                                channel.sendall(json.dumps({'status': result}, separators=(',', ':')).encode('ascii'))
                                continue
                            if request.startswith(_CAPACITY_EMPTY_INIT):
                                runtime_id = request[len(_CAPACITY_EMPTY_INIT):]
                                if not valid_checkpoint_id(runtime_id.decode('ascii')):
                                    continue
                                if runtime_id != current:
                                    result = 'runtime-changed'
                                elif cancellation.is_set() or capacity_wire is None:
                                    result = 'unavailable'
                                else:
                                    result = 'unavailable'
                                    try:
                                        from .relay_capacity_installed_bootstrap import initialize_installed_empty_capacity
                                        initialize_installed_empty_capacity(
                                            self.controller.directory, process, binding, capacity_wire)
                                        process.require_live()
                                        result = 'ready'
                                    except (OSError, ValueError):
                                        pass
                                channel.sendall(json.dumps({'status': result}, separators=(',', ':')).encode('ascii'))
                                continue
                            if request.startswith(_CAPACITY_FIRST_POLICY):
                                from .relay_capacity_coordinator import CapacityCoordinator
                                from .relay_capacity_records import _object_pairs, hex_id, validate_limits
                                from .relay_capacity_operator_plan import validate_operator_plan
                                payload = request[len(_CAPACITY_FIRST_POLICY):]
                                try:
                                    if len(payload) > _CAPACITY_POLICY_LIMIT:
                                        continue
                                    intent = json.loads(payload, object_pairs_hook=_object_pairs)
                                    if json.dumps(intent, separators=(',', ':'), sort_keys=True).encode('ascii') != payload:
                                        continue
                                    fields = {'runtimeId', 'relayId', 'generation', 'limits', 'operationId',
                                              'openOperationId', 'expectedRevision', 'commandRevision',
                                              'schemaVersion', 'operatorPlan'}
                                    if (type(intent) is not dict or intent.keys() != fields or
                                            not valid_checkpoint_id(intent['runtimeId'])):
                                        continue
                                    for name in ('relayId', 'generation', 'operationId', 'openOperationId'):
                                        hex_id(intent[name])
                                    validate_limits(intent['limits'])
                                    if intent['schemaVersion'] != '2':
                                        continue
                                    validate_operator_plan(intent['operatorPlan'], intent['limits'])
                                    if (type(intent['expectedRevision']) is not int or intent['expectedRevision'] != 0 or
                                            type(intent['commandRevision']) is not int or intent['commandRevision'] != 1 or
                                            intent['operationId'] == intent['openOperationId']):
                                        continue
                                except (TypeError, ValueError):
                                    continue
                                if intent['runtimeId'].encode('ascii') != current:
                                    result = 'runtime-changed'
                                elif (cancellation.is_set() or capacity_wire is None or
                                      type(capacity_coordinator) is not CapacityCoordinator or
                                      capacity_coordinator.wire is not capacity_wire or
                                      capacity_coordinator.peer != process.peer):
                                    result = 'unavailable'
                                else:
                                    result = 'unconfirmed'
                                    try:
                                        from .relay_capacity_wire import neutral_runtime_ids
                                        from .relay_operator_launch_plan import require_first_policy_selection
                                        require_first_policy_selection(self.controller.directory, intent)
                                        runtime, session = neutral_runtime_ids(binding, capacity_wire.key)
                                        process.require_live()
                                        if capacity_wire.observation_cache.snapshot(runtime, session, process.peer) is None:
                                            result = 'unavailable'
                                        else:
                                            capacity_coordinator.apply_after_drain(
                                                intent['relayId'], intent['generation'], intent['limits'],
                                                0, intent['operationId'], intent['openOperationId'], 1,
                                                runtime, session, timeout=120,
                                                operator_plan=intent['operatorPlan'])
                                            process.require_live()
                                            # OPEN_INTENT is durable, but Server S/C and Host
                                            # OPEN_CONFIRMED remain separate witnessed steps.
                                            result = 'intent-published'
                                    except (OSError, ValueError):
                                        pass
                                channel.sendall(json.dumps({'status': result}, separators=(',', ':')).encode('ascii'))
                                continue
                            if request != _REQUEST:
                                action, _, runtime_id = request.partition(b':')
                                if action != _REQUEST or not valid_checkpoint_id(runtime_id.decode('ascii')):
                                    continue
                                if runtime_id != current:
                                    channel.sendall(b'{"status":"runtime-changed"}')
                                    continue
                        except (ImportError, OSError, ValueError, RecursionError):
                            continue
                        if cancellation.is_set():
                            return
                        result = self._capture(checkpoint_listener, status_listener, process, binding, secret,
                                               state_binding, cancellation)
                        try:
                            channel.sendall(json.dumps(result).encode('ascii'))
                        except OSError:
                            pass  # The capture result is retained on the host.
                        if result['status'] == 'not-ready':
                            continue  # No offer or retirement action was started.
                        # An unconfirmed result can still follow a durable final
                        # record or a closed broker. Never retry it on this run.
                        return
            finally:
                os.unlink(_SOCKET, dir_fd=descriptor)

    def _observe(self, listener_factory, process, binding, secret, state_binding, cancellation, *,
                 operations=False, inventory_cursor=None, intake_action=None, intake_head_token=None, operator_intent=None,
                 deadline=None):
        controller = self.controller

        def exact_head(deadline):
            remaining = _remaining_relay_host_window(deadline, 'runtime status')
            with lock(controller.relay_recovery.lock_file, timeout=0 if operations else remaining):
                return self._current_observation_head_locked(process, binding, state_binding)

        try:
            if operator_intent is not None:
                return _control_current_operator(listener_factory, process, binding, secret, exact_head, cancellation, operator_intent)
            if intake_action is not None:
                return _control_current_intake(listener_factory, process, binding, secret, exact_head, cancellation,
                                               intake_action, intake_head_token)
            return _observe_current_runtime(listener_factory, process, binding, secret, exact_head, cancellation,
                                            operations=operations, inventory_cursor=inventory_cursor, deadline=deadline)
        except (ImportError, OSError, ValueError, RuntimeError, RecursionError):
            return None

    def _current_observation_head_locked(self, process, binding, state_binding):
        controller = self.controller
        process.require_live()
        state, authority = controller._qualified_relay_authority_locked(relay_id=binding['relayId'])
        installed = _read_relay_file(controller.state_file, 4 * 1024 * 1024, 'installed Server state')
        if (state['project'] != binding['project'] or authority['generation'] != binding['generation']
                or authority.get('relayId') != binding['relayId'] or authority['pending'] is not None
                or authority.get('genesisAvailable') is True or authority.get('quarantined') is True
                or authority.get('reset') is not None or installed is None
                or hashlib.sha256(installed).hexdigest() != state_binding):
            raise ValueError('Relay runtime status authority is unavailable')
        return _relay_authority_head(authority['committed'])

    def _collect_operations(self, listener_factory, process, binding, secret, state_binding, cancellation, *, timeout=None):
        if cancellation.is_set():
            return False
        try:
            from .relay_operations import record_relay_operations
            deadline = None if timeout is None else time.monotonic() + timeout
            observation = self._observe(listener_factory, process, binding, secret, state_binding, cancellation,
                                        operations=True, deadline=deadline)
            if observation is None or cancellation.is_set():
                return False
            raw, head = observation
            scope = _relay_host_binding_scope(binding, 'operations')

            def require_live():
                if cancellation.is_set():
                    raise ValueError('Relay operations collection was cancelled')
                process.require_live()

            def before_save():
                require_live()
                if deadline is not None:
                    _remaining_relay_host_window(deadline, 'automatic operations collection')

            # Keep the verified head fixed through the durable write. Diagnostics
            # never wait behind a Host transition or another journal writer.
            with lock(self.controller.relay_recovery.lock_file, timeout=0):
                if self._current_observation_head_locked(process, binding, state_binding) != head:
                    return False
                record_relay_operations(self.controller.directory, scope, raw, now_ms=time.time_ns() // 1_000_000,
                                        lock_timeout=0, require_live=before_save)
                require_live()
        except (ImportError, OSError, RuntimeError, ValueError, RecursionError):
            return False
        return True

    def _capture(self, checkpoint_listener, status_listener, process, binding, secret, state_binding, cancellation):
        controller = self.controller
        deadline = time.monotonic() + _TIMEOUT
        # A checkpoint is offered only after the authenticated current runtime
        # has durably entered paused ingress. This supervisor serializes intake
        # commands with capture until the retained Server effect fence releases.
        if status_listener is None or cancellation.is_set():
            return {'status': 'not-ready'}
        pause = self._observe(status_listener, process, binding, secret, state_binding, cancellation,
                              intake_action='pause')
        if pause is None or pause.get('mode') != 'paused-ingress' or cancellation.is_set():
            return {'status': 'not-ready'}
        try:
            with lock(controller.relay_recovery.lock_file, timeout=5):
                head = self._current_observation_head_locked(process, binding, state_binding)
            process.require_live()
        except (OSError, ValueError):
            return {'status': 'not-ready'}
        scope = tuple(binding[key] for key in ('project', 'relayId', 'generation', 'runtimeId'))
        observed_head = head['revision'], head['operation'], head['digest']

        def require_paused(request):
            if (cancellation.is_set() or request.binding != scope or request.head != observed_head
                    or request.state_binding != state_binding):
                raise ValueError('Relay checkpoint lost its exact supervised launch')
            process.require_live()
            with lock(controller.relay_recovery.lock_file, timeout=5):
                if self._current_observation_head_locked(process, binding, state_binding) != head:
                    raise ValueError('Relay checkpoint authority changed after intake pause')

        try:
            with checkpoint_listener() as listener:
                pair = export_relay_process_recovery_pair(
                    controller, listener, process, binding=binding, head=head, state_binding=state_binding, secret=secret,
                    attachment_limit=4096, byte_limit=_ARCHIVE_LIMIT, broker_limit=_ARCHIVE_LIMIT,
                    room_byte_limit=_ARCHIVE_LIMIT, deadline=deadline, require_paused=require_paused)
        except RelayCheckpointRoomExportFailed as error:
            self.retired = True
            return {'status': 'retired', 'checkpointOperation': error.archive_path.stem.removeprefix('relay-checkpoint-')}
        except RelayCheckpointExportRetirementUnknown as error:
            return {'status': 'retirement-unconfirmed',
                    'checkpointOperation': error.archive_path.stem.removeprefix('relay-checkpoint-')}
        except (OSError, ValueError, RuntimeError):
            return {'status': 'unconfirmed'}
        self.retired = True
        return {'status': 'published', 'checkpointOperation': Path(pair).parent.name.removeprefix('relay-room-')}
