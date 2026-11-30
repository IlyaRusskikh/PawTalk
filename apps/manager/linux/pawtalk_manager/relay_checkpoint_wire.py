"""One checkpoint capture exchange on a supervisor-owned private channel."""

import hashlib
import hmac
import json
import math
import os
import select
import socket
import stat
import sys
import time
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path

from .controller import (
    _relay_host_mac, _relay_observation_integer, _remaining_relay_host_window,
    _reject_relay_socket_json_constant, _require_relay_host_mac,
    _require_relay_host_secret, _require_relay_socket_peer, _unique_relay_socket_json_object,
)
from .relay_checkpoint import _check_owner, _exact, _hex, _receipt_context


_CONTROL_LIMIT = 4096
_RELEASE_LIMIT = 128
_WIRE_FRAME_LIMIT = 1 << 20
_MAC_SIZE = 32
_CALL_MS = 5000
_COMPOSE_CHECKPOINT_SOCKET = 'checkpoint.sock'
_COMPOSE_SERVER_GID = 65532


def relay_compose_checkpoint_listener(run_directory):
    """Own the private endpoint after Compose has verified its initial runtime files."""
    return _relay_compose_owned_listener(run_directory, _COMPOSE_CHECKPOINT_SOCKET)


def relay_compose_runtime_status_listener(run_directory):
    """Offer one authenticated read without creating a checkpoint endpoint."""
    return _relay_compose_owned_listener(run_directory, 'runtime-status.sock')


@contextmanager
def _relay_compose_owned_listener(run_directory, name):
    directory = Path(run_directory)
    if (sys.platform != 'linux' or os.geteuid() != 0 or not directory.is_absolute()
            or not directory.name.startswith('authority-') or not _hex(directory.name[10:], 32)):
        raise ValueError('Invalid Relay checkpoint runtime directory')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as cleanup:
        parent = os.open(directory.parent, flags)
        cleanup.callback(os.close, parent)
        root = os.fstat(parent)
        if root.st_uid != 0 or stat.S_IMODE(root.st_mode) != 0o700:
            raise ValueError('Invalid Relay checkpoint runtime root')
        run = os.open(directory.name, flags, dir_fd=parent)
        cleanup.callback(os.close, run)
        info = os.fstat(run)
        if info.st_uid != 0 or info.st_gid != _COMPOSE_SERVER_GID or stat.S_IMODE(info.st_mode) != 0o750:
            raise ValueError('Invalid Relay checkpoint runtime owner')
        listener = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        listener.bind(f'/proc/self/fd/{run}/{name}')
        cleanup.callback(os.unlink, name, dir_fd=run)
        endpoint = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=run)
        cleanup.callback(os.close, endpoint)
        if not stat.S_ISSOCK(os.fstat(endpoint).st_mode):
            raise ValueError('Invalid Relay checkpoint socket entry')
        pinned = f'/proc/self/fd/{endpoint}'
        os.chown(pinned, 0, _COMPOSE_SERVER_GID)
        os.chmod(pinned, 0o660)
        listener.listen()
        listener.setblocking(False)
        yield listener


@contextmanager
def accept_relay_checkpoint_peer(listener, process, deadline, *, retired=None):
    """Accept the existing Server; the caller also checks it during the pause."""
    if (sys.platform != 'linux' or listener.family != socket.AF_UNIX
            or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            or listener.getblocking() or type(deadline) not in (int, float) or not math.isfinite(deadline)):
        raise ValueError('Invalid Relay checkpoint listener')
    process.require_live()
    socket_fd, process_fd = listener.fileno(), process.fileno()
    if min(socket_fd, process_fd) < 0 or socket_fd == process_fd:
        raise ValueError('Invalid Relay checkpoint owner descriptors')
    watcher = select.poll()
    watcher.register(socket_fd, select.POLLIN)
    watcher.register(process_fd, select.POLLIN)
    while True:
        remaining = _remaining_relay_host_window(deadline, 'checkpoint peer')
        ready = dict(watcher.poll(min(5000, math.ceil(remaining * 1000))))
        if process_fd in ready or ready.get(socket_fd, 0) & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
            raise ValueError('Relay checkpoint owner closed')
        if not ready.get(socket_fd, 0) & select.POLLIN:
            continue
        try:
            channel, _ = listener.accept()
        except BlockingIOError:
            continue
        with channel:
            try:
                _require_relay_socket_peer(channel, process.peer)
            except (OSError, ValueError):
                continue
            process.require_live()
            _remaining_relay_host_window(deadline, 'checkpoint peer')
            yield channel
            if retired is None or not retired():
                process.require_live()
            _remaining_relay_host_window(deadline, 'checkpoint peer')
            return


@contextmanager
def relay_process_checkpoint_capture(listener, process, request, *, secret, max_attachments, max_broker_bytes,
                                     deadline, require_paused, open_component, require_durable_components,
                                     _retained=None):
    """Bind one publisher capture to its already-held supervisor pause and pidfd.

    The supervisor continues to own the process reference, pause, listener,
    and staged byte handles. Closing this scope cannot resume the runtime.
    """
    if (sys.platform != 'linux' or type(deadline) not in (int, float) or not math.isfinite(deadline)
            or not all(callable(callback) for callback in (require_paused, open_component, require_durable_components))):
        raise ValueError('Invalid Relay process checkpoint capture scope')
    _require_relay_host_secret(secret, 'checkpoint capture scope')
    capture = _RelayProcessCheckpointCapture(listener, process, request, secret, max_attachments, max_broker_bytes,
                                            deadline, require_paused, open_component, require_durable_components, _retained)
    try:
        capture.require_current(request)
        yield capture
    finally:
        capture._active = False


@contextmanager
def with_relay_process_checkpoint(controller, listener, process, *, binding, head, state_binding, secret,
                                  attachment_limit, total_limit, broker_limit, deadline, require_paused,
                                  open_component=None, require_durable_components=None, staging_fd=None,
                                  retire_writer=False, record_stopped_writer=None):
    """Publish, use and release one exact checkpoint on a pinned Linux stream.

    The caller supplies its already-held pause and keeps the host authority
    responder available independently. Normal scope exit requests resumption
    or, in explicit retirement mode, stops the same writer while still fenced.
    An exceptional exit closes the stream while the writer is still paused.
    """
    from .relay_final_checkpoint import _RelayFinalCheckpointPublisher

    with ExitStack() as resources:
        retained = None
        if staging_fd is None and open_component is None and require_durable_components is None:
            staging_fd = process.checkpoint_staging_fd()
        if staging_fd is not None:
            if open_component is not None or require_durable_components is not None:
                raise ValueError('Relay checkpoint has conflicting retention providers')
            from .relay_checkpoint_storage import retain_relay_checkpoint

            retained = resources.enter_context(retain_relay_checkpoint(controller, staging_fd))
            open_component = retained.open_component
            require_durable_components = retained.require_durable_components
        capture = None

        class Supervisor:
            @contextmanager
            def hold_capture(self, request, capture_deadline):
                nonlocal capture
                if capture is not None:
                    raise ValueError('Relay checkpoint capture already selected')
                capture = resources.enter_context(relay_process_checkpoint_capture(
                    listener, process, request, secret=secret, max_attachments=attachment_limit,
                    max_broker_bytes=broker_limit, deadline=capture_deadline, require_paused=require_paused,
                    open_component=open_component, require_durable_components=require_durable_components,
                    _retained=(controller, resources, retained)))
                yield capture

            @contextmanager
            def hold_resume(self, request, resume_deadline):
                if capture is None:
                    raise ValueError('No retained Relay checkpoint capture')
                capture.select_resume(request, resume_deadline)
                yield capture

        publisher = _RelayFinalCheckpointPublisher(controller, Supervisor())
        record = publisher.publish(binding=binding, head=head, state_binding=state_binding,
                                   attachment_limit=attachment_limit, total_limit=total_limit, broker_limit=broker_limit,
                                   deadline=deadline)
        yield record, lambda: capture.require_current(record.request)
        if retire_writer:
            publisher.record_retirement(record, capture.stop_writer, deadline, before_commit=record_stopped_writer)
        else:
            publisher.resume(binding=binding, revision=record.revision, operation_id=record.request.operation_id,
                             deadline=deadline)


class _RelayProcessCheckpointCapture:
    def __init__(self, listener, process, request, secret, max_attachments, max_broker_bytes, deadline,
                 require_paused, open_component, require_durable_components, retained):
        self._listener = listener
        self._process = process
        self._process_fd = process.fileno()
        self._peer = process.peer
        self._request = request
        self.secret = secret
        self._max_attachments = max_attachments
        self._max_broker_bytes = max_broker_bytes
        self._deadline = deadline
        self._require_paused = require_paused
        self._open = open_component
        self._require_durable = require_durable_components
        self._retained = retained
        self._retained_receipt = None
        self._retained_channel = None
        self._resume_request = None
        self._active = True
        self._started = False
        self._received = False
        self._retired = False

    def require_current(self, request):
        if not self._active or request is None or (request is not self._request and request is not self._resume_request):
            raise ValueError('Relay checkpoint capture does not match the held request')
        # A failed check retires this capture even if a subsequent callback
        # would succeed. The holder keeps the same pidfd open throughout.
        self._active = False
        self._require_process()
        deadline = self._deadline
        if self._retained_channel is not None:
            deadline = min(deadline, self._retained_receipt._deadline)
            self._require_waiting_channel()
        _check_owner(lambda: self._require_paused(self._request), deadline)
        self._require_process()
        if self._retained_channel is not None:
            self._require_waiting_channel()
        self._active = True

    def _require_process(self):
        if self._process.fileno() != self._process_fd or self._process.peer != self._peer:
            raise ValueError('Relay checkpoint process reference changed')
        self._process.require_live()

    def _require_waiting_channel(self):
        # A paused Server sends no frames before release. Readability here is
        # EOF or unsolicited data, either of which invalidates this capture.
        watcher = select.poll()
        watcher.register(self._retained_channel.fileno(), select.POLLIN)
        if watcher.poll(0):
            raise ValueError('Retained Relay checkpoint channel closed or sent unexpected data')

    def produce_checkpoint(self, request, deadline):
        if self._started:
            raise ValueError('Relay checkpoint capture was already used')
        deadline = min(deadline, self._deadline)

        def require():
            self.require_current(request)

        _check_owner(require, deadline)
        self._started = True
        try:
            options = dict(secret=self.secret, max_attachments=self._max_attachments,
                           max_broker_bytes=self._max_broker_bytes, deadline=deadline, require_paused=require)
            channel_scope = accept_relay_checkpoint_peer(self._listener, self._process, deadline, retired=lambda: self._retired)
            if self._retained is None:
                with channel_scope as channel:
                    receipt = capture_relay_checkpoint_receipt(channel, request.wire(), **options)
            else:
                controller, resources, _ = self._retained
                channel = resources.enter_context(channel_scope)
                self._retained_receipt = capture_retained_relay_checkpoint_receipt(
                    channel, request.wire(), controller=controller, **options)
                self._retained_channel = channel
                self.require_current(request)
                receipt = self._retained_receipt.receipt
        except (OSError, ValueError):
            self._active = False
            raise
        self._received = True
        return receipt

    def protect_publication(self, request):
        self.require_current(request)
        if self._retained is not None and self._retained[2] is not None:
            self._retained[2].protect_publication(request)

    def bind_final_checkpoint(self, request, record, deadline):
        if self._retained is not None:
            if self._retained_receipt is None:
                raise ValueError('No retained Relay checkpoint receipt')
            self.require_current(request)
            self._retained_receipt.bind_final_checkpoint(request, record, deadline)

    def select_resume(self, request, deadline):
        if self._retained_receipt is None or self._resume_request is not None or request != self._request:
            raise ValueError('Relay checkpoint resume does not match its capture')
        _check_owner(lambda: self.require_current(self._request), deadline)
        self._resume_request = request

    def resume_writes(self, request, deadline):
        if self._resume_request is None or request is not self._resume_request:
            raise ValueError('Relay checkpoint release is outside its resume scope')
        self.require_current(request)
        try:
            self._retained_receipt.resume_writes(request, deadline)
        finally:
            self._active = False
        self._require_process()

    def open_component(self, path, deadline):
        if not self._received:
            raise ValueError('Relay checkpoint capture has no staged receipt')
        _check_owner(lambda: self.require_current(self._request), deadline)
        return self._open(path, min(deadline, self._deadline))

    def stop_writer(self, request, deadline):
        if self._retained_receipt is None or self._resume_request is not None:
            raise ValueError('Relay checkpoint retirement is outside its capture scope')
        self.require_current(request)
        try:
            # Signaling must begin while the authenticated pause is current.
            # With no release frame possible, use the operator's remaining
            # deadline to observe graceful exit and verify Docker state.
            signal_deadline = min(deadline, self._deadline, self._retained_receipt._deadline)
            self._process.stop_checkpoint_writer(deadline, signal_deadline=signal_deadline,
                                                 require_paused=lambda: self.require_current(request))
            self._retired = True
        finally:
            self._active = False

    def require_durable_components(self, request, files, deadline):
        if not self._received:
            raise ValueError('Relay checkpoint capture has no staged receipt')
        deadline = min(deadline, self._deadline)

        def require():
            self.require_current(request)

        _check_owner(require, deadline)
        result = self._require_durable(request, files, deadline)
        _check_owner(require, deadline)
        return result


def _compact(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode('ascii')


def _read_exact(channel, size, deadline):
    received = bytearray()
    while len(received) < size:
        channel.settimeout(_remaining_relay_host_window(deadline, 'checkpoint wire'))
        chunk = channel.recv(min(size - len(received), 64 * 1024))
        if not chunk:
            raise ValueError('Incomplete Relay checkpoint wire message')
        received.extend(chunk)
    return bytes(received)


def _read_frame(channel, limit, deadline):
    length = int.from_bytes(_read_exact(channel, 4, deadline), 'big')
    if not 1 <= length <= limit:
        raise ValueError('Invalid Relay checkpoint wire frame length')
    return _read_exact(channel, length, deadline)


def _send_frame(channel, body, deadline):
    if not 1 <= len(body) <= _CONTROL_LIMIT:
        raise ValueError('Invalid Relay checkpoint control frame length')
    channel.settimeout(_remaining_relay_host_window(deadline, 'checkpoint wire'))
    channel.sendall(len(body).to_bytes(4, 'big') + body)


def capture_relay_checkpoint_receipt(channel, expected, *, secret, max_attachments, max_broker_bytes, deadline, require_paused):
    """Return staged receipt bytes for the independent Manager verifier.

    The caller supplies a dedicated, peer-pinned channel and a sticky,
    already-held pause for this exact runtime. Its authority remains held
    through final publication outside this exchange. This function neither
    establishes the pause nor permits resuming writes or exporting data.
    """
    receipt, *_ = _capture_relay_checkpoint_wire(channel, expected, secret, max_attachments, max_broker_bytes,
                                               deadline, require_paused)
    return receipt


def capture_retained_relay_checkpoint_receipt(channel, expected, *, controller, secret, max_attachments,
                                             max_broker_bytes, deadline, require_paused):
    """Return a one-use release scope on the supervisor-owned live channel.

    The supervisor must keep this same channel and the exact pause scope
    through final publication and invalidation. It must close or retire the
    exchange on any failure. This function does not acquire either resource.
    """
    expected_context = _receipt_context(expected)
    receipt, nonce, request_mac, proof, wire_deadline = _capture_relay_checkpoint_wire(
        channel, expected, secret, max_attachments, max_broker_bytes, deadline, require_paused, retained=True)
    aggregate = json.loads(receipt.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                           parse_constant=_reject_relay_socket_json_constant)
    if (type(aggregate) is not dict or not {'Binding', 'Head', 'OperationID', 'StateBinding', 'MAC'} <= aggregate.keys()
            or _receipt_context(aggregate) != expected_context or not _hex(aggregate['MAC'], 64)):
        raise ValueError('Invalid retained Relay checkpoint receipt scope')
    return _RetainedRelayCheckpointReceipt(channel, controller, secret, require_paused, wire_deadline,
                                          expected_context, nonce, request_mac, proof, aggregate['MAC'], receipt)


class _RetainedRelayCheckpointReceipt:
    def __init__(self, channel, controller, secret, require_paused, deadline, context, nonce, request_mac,
                 reply_mac, aggregate_mac, receipt):
        self._channel = channel
        self._controller = controller
        self._secret = secret
        self._require_paused = require_paused
        self._deadline = deadline
        self._context = context
        self._mac_fields = (nonce, request_mac, reply_mac.hex())
        self._aggregate_mac = aggregate_mac
        self.receipt = receipt
        self._final = None
        self._release_attempted = False

    def bind_final_checkpoint(self, request, record, deadline):
        from .relay_final_checkpoint import _read_durable_checkpoint_record

        deadline = min(deadline, self._deadline)
        if (self._final is not None or self._release_attempted or _receipt_context(request.wire()) != self._context
                or record.request != request or record.phase != 'final' or record.receipt_mac != self._aggregate_mac):
            raise ValueError('Retained Relay checkpoint does not match final publication')
        _check_owner(self._require_paused, deadline)
        if _read_durable_checkpoint_record(self._controller, deadline) != record:
            raise ValueError('Retained Relay checkpoint final publication was not durable')
        _check_owner(self._require_paused, deadline)
        self._final = record

    def resume_writes(self, request, deadline):
        from .relay_final_checkpoint import _read_durable_checkpoint_record

        deadline = min(deadline, self._deadline)
        if self._release_attempted or self._final is None or request != self._final.request:
            raise ValueError('Retained Relay checkpoint release does not match its final publication')
        self._release_attempted = True
        revision = self._final.revision + 1
        if revision <= 1 or not _relay_observation_integer(revision):
            raise ValueError('Invalid retained Relay checkpoint release revision')
        _check_owner(self._require_paused, deadline)
        invalidated = replace(self._final, revision=revision, phase='writable')
        if _read_durable_checkpoint_record(self._controller, deadline) != invalidated:
            raise ValueError('Retained Relay checkpoint has no exact durable invalidation')
        _check_owner(self._require_paused, deadline)
        fields = (*self._mac_fields, str(revision))
        mac = _relay_host_mac(self._secret, 'pawtalk-relay-checkpoint-wire-release-v1', fields)
        _send_frame(self._channel, _compact({'revision': revision, 'mac': mac}), deadline)
        raw = _read_frame(self._channel, _RELEASE_LIMIT, deadline)
        reply = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                           parse_constant=_reject_relay_socket_json_constant)
        _exact(reply, {'revision', 'mac'})
        if (not _relay_observation_integer(reply['revision']) or reply['revision'] != revision or not _hex(reply['mac'], 64)
                or raw != _compact({'revision': revision, 'mac': reply['mac']})):
            raise ValueError('Invalid retained Relay checkpoint release acknowledgment')
        _require_relay_host_mac(self._secret, 'pawtalk-relay-checkpoint-wire-released-v1', fields,
                                reply['mac'], 'checkpoint release acknowledgment')
        _remaining_relay_host_window(deadline, 'checkpoint release acknowledgment')


def _capture_relay_checkpoint_wire(channel, expected, secret, max_attachments, max_broker_bytes, deadline, require_paused,
                                  *, retained=False):
    _exact(expected, {'Binding', 'Head', 'OperationID', 'StateBinding'})
    binding, head, operation, state_binding = _receipt_context(expected)
    _require_relay_host_secret(secret, 'checkpoint wire')
    if (type(deadline) not in (int, float) or not math.isfinite(deadline) or not callable(require_paused)
            or not _relay_observation_integer(max_attachments) or not _relay_observation_integer(max_broker_bytes)):
        raise ValueError('Invalid Relay checkpoint wire policy')
    limit = _CONTROL_LIMIT + _MAC_SIZE + 192 * max_attachments
    if limit > _WIRE_FRAME_LIMIT:
        raise ValueError('Invalid Relay checkpoint wire reply bound')
    deadline = min(deadline, time.monotonic() + _CALL_MS / 1000)
    _check_owner(require_paused, deadline)
    raw = _read_frame(channel, _CONTROL_LIMIT, deadline)
    challenge = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                           parse_constant=_reject_relay_socket_json_constant)
    _exact(challenge, {'nonce', 'mac'})
    nonce = challenge['nonce']
    if not _hex(nonce, 64) or not _hex(challenge['mac'], 64) or raw != _compact({'nonce': nonce, 'mac': challenge['mac']}):
        raise ValueError('Invalid Relay checkpoint wire challenge')
    challenge_domain = ('pawtalk-relay-checkpoint-wire-retained-challenge-v1' if retained
                        else 'pawtalk-relay-checkpoint-wire-challenge-v1')
    _require_relay_host_mac(secret, challenge_domain,
                            (*binding, state_binding, nonce), challenge['mac'], 'checkpoint wire challenge')
    _check_owner(require_paused, deadline)
    issued = time.time_ns() // 1_000_000
    expires = issued + min(_CALL_MS, int(1000 * _remaining_relay_host_window(deadline, 'checkpoint wire')))
    if not _relay_observation_integer(issued) or not _relay_observation_integer(expires) or expires <= issued:
        raise ValueError('Relay checkpoint wire expired')
    request_mac = _relay_host_mac(secret, 'pawtalk-relay-checkpoint-wire-request-v1',
                                  (*binding, state_binding, nonce, str(head[0]), *head[1:], operation,
                                   str(issued), str(expires), str(max_broker_bytes)))
    request = {'nonce': nonce, 'Binding': dict(zip(('project', 'relayId', 'generation', 'runtimeId'), binding)),
               'Head': dict(zip(('revision', 'operation', 'digest'), head)),
               'OperationID': operation, 'StateBinding': state_binding, 'issuedAtMs': issued,
               'expiresAtMs': expires, 'maxBrokerBytes': max_broker_bytes, 'mac': request_mac}
    _send_frame(channel, _compact(request), deadline)
    reply = _read_frame(channel, limit, deadline)
    if len(reply) <= _MAC_SIZE:
        raise ValueError('Invalid Relay checkpoint wire receipt')
    proof, receipt = reply[:_MAC_SIZE], reply[_MAC_SIZE:]
    expected_mac = _relay_host_mac(secret, 'pawtalk-relay-checkpoint-wire-receipt-v1',
                                  (nonce, request_mac, hashlib.sha256(receipt).hexdigest()))
    if not hmac.compare_digest(proof, bytes.fromhex(expected_mac)):
        raise ValueError('Invalid Relay checkpoint wire receipt authentication')
    _check_owner(require_paused, deadline)
    return receipt, nonce, request_mac, proof, deadline
