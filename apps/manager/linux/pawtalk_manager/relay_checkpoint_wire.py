"""One checkpoint capture exchange on a supervisor-owned private channel."""

import hashlib
import hmac
import json
import math
import time

from .controller import (
    _relay_host_mac, _relay_observation_integer, _remaining_relay_host_window,
    _reject_relay_socket_json_constant, _require_relay_host_mac,
    _require_relay_host_secret, _unique_relay_socket_json_object,
)
from .relay_checkpoint import _check_owner, _exact, _hex, _receipt_context


_CONTROL_LIMIT = 4096
_WIRE_FRAME_LIMIT = 1 << 20
_MAC_SIZE = 32
_CALL_MS = 5000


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
    _require_relay_host_mac(secret, 'pawtalk-relay-checkpoint-wire-challenge-v1',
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
    return receipt
