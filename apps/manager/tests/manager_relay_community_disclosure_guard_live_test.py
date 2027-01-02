"""Fresh private guard samples for the Linux Community disclosure issuer."""

import hashlib
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import unittest
from unittest.mock import patch
from contextlib import contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_community_disclosure_guard_live import (
    LiveCommunityDisclosureVerifier, decode_guard_sample, read_guard_sample,
)


class CommunityGuardLiveTests(unittest.TestCase):
    def setUp(self):
        self.secret = bytes(range(1, 33))
        self.scope = {'project': 'pawtalk-' + '1' * 12, 'serverId': '2' * 32,
                      'cutoverDigest': '3' * 64, 'relayId': '4' * 64, 'generationId': '5' * 64}
        self.binding = {'project': self.scope['project'], 'relayId': self.scope['relayId'],
                        'generation': self.scope['generationId'], 'runtimeId': '6' * 32}
        self.authority = {'revision': 7, 'operation': '7' * 64, 'digest': '8' * 64}
        self.head = {'sequence': 9, 'operationId': '9' * 64, 'authorityDigest': 'a' * 64}
        self.nonce = bytes([0x42] * 32)

    def frame(self, *, sample=None, nonce=None, authority=None):
        sample = sample or {'scope': self.scope, 'head': self.head,
                            'runtimeId': self.binding['runtimeId'], 'instance': 'b' * 64}
        nonce = nonce or self.nonce
        authority = authority or self.authority
        raw = json.dumps(sample, separators=(',', ':')).encode('ascii')
        fields = (self.binding['project'], self.binding['relayId'], self.binding['generation'],
                  self.binding['runtimeId'], str(authority['revision']), authority['operation'],
                  authority['digest'], (b'\x07' + nonce).hex(), hashlib.sha256(raw).hexdigest())
        mac = _relay_host_mac(self.secret, 'pawtalk-community-disclosure-guard-live-reply-v1', fields)
        return bytes.fromhex(mac) + raw

    def decode(self, frame, **changes):
        return decode_guard_sample(frame, self.secret, self.binding, self.authority,
                                   self.nonce, self.scope, self.head, **changes)

    def test_exact_mac_nonce_scope_and_instance(self):
        frame = self.frame()
        self.assertEqual(self.decode(frame), 'b' * 64)
        with self.assertRaises(ValueError):
            decode_guard_sample(frame, self.secret, self.binding, self.authority,
                                bytes([0x43] * 32), self.scope, self.head)
        with self.assertRaises(ValueError):
            decode_guard_sample(frame, self.secret, self.binding,
                                {'revision': 8, **{k: v for k, v in self.authority.items() if k != 'revision'}},
                                self.nonce, self.scope, self.head)
        changed = dict(self.scope, serverId='f' * 32)
        with self.assertRaises(ValueError):
            decode_guard_sample(self.frame(sample={'scope': changed, 'head': self.head,
                'runtimeId': self.binding['runtimeId'], 'instance': 'b' * 64}),
                self.secret, self.binding, self.authority, self.nonce, self.scope, self.head)
        with self.assertRaises(ValueError):
            self.decode(self.frame(sample={'scope': self.scope, 'head': self.head,
                'runtimeId': self.binding['runtimeId'], 'instance': 'B' * 64}))
        with self.assertRaises(ValueError):
            self.decode(frame + b' ')

    def test_request_local_guard_instance_must_survive_signing(self):
        verifier = LiveCommunityDisclosureVerifier(lambda: None, object(), self.binding,
                                                    self.secret, lambda _: self.authority,
                                                    lambda *_: True).for_request()
        with patch('pawtalk_manager.relay_community_disclosure_guard_live.read_guard_sample',
                   side_effect=['b' * 64, 'b' * 64, 'b' * 64, 'c' * 64]):
            self.assertIs(verifier(self.scope, self.head, 'observe'), True)
            with self.assertRaisesRegex(ValueError, 'guard changed'):
                verifier(self.scope, self.head, 'observe')

    def test_non_observe_actions_cannot_require_guard_before_activation(self):
        calls = []
        verifier = LiveCommunityDisclosureVerifier(lambda: None, object(), self.binding,
                                                    self.secret, lambda _: self.authority,
                                                    lambda *args: calls.append(args) or True).for_request()
        with patch('pawtalk_manager.relay_community_disclosure_guard_live.read_guard_sample',
                   side_effect=AssertionError('unexpected guard sample')):
            self.assertIs(verifier(self.scope, self.head, 'activate'), True)
        self.assertEqual(calls, [(self.scope, self.head, 'activate')])

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open'), 'Linux pidfd is required')
    def test_exact_unix_peer_answers_one_fresh_guard_offer(self):
        class Process:
            peer = (os.getpid(), os.getuid(), os.getgid())
            def __init__(self):
                self.fd = os.pidfd_open(os.getpid())
            def fileno(self):
                return self.fd
            def require_live(self):
                if self.fd < 0:
                    raise ValueError('closed peer')

        def exact_read(channel, length):
            data = bytearray()
            while len(data) < length:
                part = channel.recv(length - len(data))
                if not part:
                    raise ValueError('short guard challenge')
                data.extend(part)
            return bytes(data)

        with TemporaryDirectory() as directory:
            path = str(Path(directory) / 'guard.sock')
            ready = Event()
            failure = []
            @contextmanager
            def listener_factory():
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(path)
                    listener.listen(1)
                    listener.setblocking(False)
                    ready.set()
                    yield listener
            def server():
                try:
                    if not ready.wait(2):
                        raise ValueError('missing listener')
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
                        channel.connect(path)
                        length = int.from_bytes(exact_read(channel, 4), 'big')
                        nonce = exact_read(channel, length)
                        if length != 32 or exact_read(channel, 1) != b'\x07':
                            raise ValueError('wrong guard offer')
                        frame = self.frame(nonce=nonce)
                        channel.sendall(len(frame).to_bytes(4, 'big') + frame)
                        channel.shutdown(socket.SHUT_WR)
                except (OSError, ValueError) as err:
                    failure.append(err)
            worker = Thread(target=server, daemon=True)
            worker.start()
            process = Process()
            try:
                instance = read_guard_sample(listener_factory, process, self.binding, self.secret,
                                             lambda _: self.authority, self.scope, self.head)
                self.assertEqual(instance, 'b' * 64)
            finally:
                worker.join(2)
                os.close(process.fd)
            self.assertFalse(worker.is_alive())
            self.assertFalse(failure)


if __name__ == '__main__':
    unittest.main()
