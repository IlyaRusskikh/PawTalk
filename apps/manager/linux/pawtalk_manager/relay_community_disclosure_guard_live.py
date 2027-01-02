"""Authenticate a live, registered Community disclosure writer guard.

The public issuer must not infer guard liveness from a stopped SQLite worker
or from a previously committed Host head. This offer is answered by the pinned
Server process through the existing private runtime-status socket.
"""

import hashlib
import hmac
import json
import re
import secrets
import socket
import time

from .controller import (_relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _reject_relay_socket_json_constant,
                         _unique_relay_socket_json_object)
from .relay_checkpoint_wire import (accept_relay_checkpoint_peer,
                                    _read_frame, _send_frame,
                                    _remaining_relay_host_window)
from .relay_community_disclosure_attestation import _scope
from .relay_community_disclosure_authority import _head


_OFFER = b'\x07'
_DOMAIN = 'pawtalk-community-disclosure-guard-live-reply-v1'
_FRAME_LIMIT = 4096
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')


def decode_guard_sample(frame, secret, binding, authority_head, nonce, scope, disclosure_head):
    """Return the opaque guard instance only for the exact authenticated offer."""
    binding_fields = _relay_host_binding_scope(binding, 'Community disclosure guard')
    authority_head = _relay_authority_head(authority_head)
    scope, disclosure_head = _scope(scope), _head(disclosure_head)
    if (type(frame) is not bytes or not 32 < len(frame) <= _FRAME_LIMIT
            or type(secret) is not bytes or len(secret) != 32 or secret == bytes(32)
            or type(nonce) is not bytes or len(nonce) != 32 or nonce == bytes(32)):
        raise ValueError('Invalid Community disclosure live guard frame')
    mac, raw = frame[:32], frame[32:]
    fields = (*binding_fields, str(authority_head['revision']), authority_head['operation'],
              authority_head['digest'], (_OFFER + nonce).hex(), hashlib.sha256(raw).hexdigest())
    expected = _relay_host_mac(secret, _DOMAIN, fields)
    if not hmac.compare_digest(mac.hex(), expected):
        raise ValueError('Community disclosure live guard MAC changed')
    response = json.loads(raw, object_pairs_hook=_unique_relay_socket_json_object,
                          parse_constant=_reject_relay_socket_json_constant)
    if (type(response) is not dict or set(response) != {'scope', 'head', 'runtimeId', 'instance'}
            or response['scope'] != scope or response['head'] != disclosure_head
            or response['runtimeId'] != binding['runtimeId']
            or type(response['instance']) is not str
            or not _HEX64.fullmatch(response['instance'])):
        raise ValueError('Community disclosure live guard scope changed')
    return response['instance']


def read_guard_sample(listener_factory, process, binding, secret, read_head,
                      scope, disclosure_head, *, deadline=None):
    """Challenge the exact Server through a fresh supervisor-owned socket."""
    if (not callable(listener_factory) or not callable(read_head)
            or process is None or not callable(getattr(process, 'require_live', None))):
        raise ValueError('Missing Community disclosure live guard owner')
    if deadline is None:
        deadline = time.monotonic() + 2
    process.require_live()
    before = read_head(deadline)
    nonce = secrets.token_bytes(32)
    with listener_factory() as listener, accept_relay_checkpoint_peer(listener, process, deadline) as channel:
        _send_frame(channel, nonce, deadline)
        channel.sendall(_OFFER)
        channel.shutdown(socket.SHUT_WR)
        frame = _read_frame(channel, _FRAME_LIMIT, deadline)
        channel.settimeout(_remaining_relay_host_window(deadline, 'Community disclosure guard'))
        if channel.recv(1) or len(frame) <= 32:
            raise ValueError('Community disclosure live guard reply was not final')
    process.require_live()
    instance = decode_guard_sample(frame, secret, binding, before, nonce, scope, disclosure_head)
    if read_head(deadline) != before:
        raise ValueError('Community disclosure Host authority changed during guard offer')
    process.require_live()
    return instance


class LiveCommunityDisclosureVerifier:
    """Provide one request-local guard instance across Host signing callbacks."""

    def __init__(self, listener_factory, process, binding, secret, read_head, verify_projection):
        if not callable(listener_factory) or not callable(read_head) or not callable(verify_projection):
            raise ValueError('Missing Community disclosure verifier')
        self.listener_factory = listener_factory
        self.process = process
        self.binding = binding
        self.secret = secret
        self.read_head = read_head
        self.verify_projection = verify_projection

    def for_request(self):
        previous = None

        def verify(scope, head, action):
            nonlocal previous
            if action != 'observe':
                return self.verify_projection(scope, head, action)
            first = read_guard_sample(self.listener_factory, self.process, self.binding,
                                      self.secret, self.read_head, scope, head)
            if self.verify_projection(scope, head, action) is not True:
                raise ValueError('Community disclosure live projection changed')
            second = read_guard_sample(self.listener_factory, self.process, self.binding,
                                       self.secret, self.read_head, scope, head)
            if first != second or previous is not None and first != previous:
                raise ValueError('Community disclosure writer guard changed during observation')
            previous = first
            return True

        return verify


__all__ = ['LiveCommunityDisclosureVerifier', 'decode_guard_sample', 'read_guard_sample']
