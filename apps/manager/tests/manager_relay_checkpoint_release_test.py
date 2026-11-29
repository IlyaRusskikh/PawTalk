"""Retained checkpoint release against the persisted Manager state."""

from contextlib import contextmanager
import hashlib
import json
import struct
import time
import unittest
from unittest.mock import patch

import manager_relay_checkpoint_wire_test as wire_fixture
from pawtalk_manager.relay_checkpoint_wire import capture_retained_relay_checkpoint_receipt
from pawtalk_manager.relay_final_checkpoint import (
    _RelayFinalCheckpointPublisher, _read_durable_checkpoint_record,
)


class RetainedCheckpointReleaseTests(unittest.TestCase):
    def setUp(self):
        self.wire = wire_fixture.CheckpointWireTests('test_exact_receipt_feeds_independent_host_and_bytes_verifier')
        self.addCleanup(self.wire.doCleanups)
        self.wire.setUp()
        self.fixture = self.wire.scope
        self.publisher = _RelayFinalCheckpointPublisher(self.fixture.manager, self)
        self.releases = []
        self.ack = 'correct'
        binding = self.fixture.binding
        mac = self.wire.mac('retained-challenge', binding['project'], binding['relayId'], binding['generation'],
                            binding['runtimeId'], self.fixture.state_binding, self.wire.nonce).hex()
        challenge = json.dumps({'nonce': self.wire.nonce, 'mac': mac}, separators=(',', ':')).encode('ascii')
        self.wire.incoming = bytearray(struct.pack('>I', len(challenge)) + challenge)

    @contextmanager
    def hold_capture(self, request, _deadline):
        self.assertEqual(request.wire(), self.wire.expected)
        yield self

    @contextmanager
    def hold_resume(self, request, _deadline):
        self.assertEqual(request.wire(), self.wire.expected)
        yield self

    @property
    def secret(self):
        return self.fixture.secret

    def require_current(self, request):
        self.assertEqual(request.wire(), self.wire.expected)
        self.wire.require_paused()

    def open_component(self, path, deadline):
        return self.fixture.open_component(path, deadline)

    def require_durable_components(self, request, files, _deadline):
        self.require_current(request)
        self.assertEqual({file.path for file in files}, set(self.fixture.files))

    def produce_checkpoint(self, request, deadline):
        self.retained = capture_retained_relay_checkpoint_receipt(
            self, request.wire(), controller=self.fixture.manager, secret=self.secret, max_attachments=2,
            max_broker_bytes=512, deadline=deadline, require_paused=self.wire.require_paused)
        return self.retained.receipt

    def bind_final_checkpoint(self, request, record, deadline):
        return self.retained.bind_final_checkpoint(request, record, deadline)

    def resume_writes(self, request, deadline):
        return self.retained.resume_writes(request, deadline)

    def settimeout(self, timeout):
        self.wire.settimeout(timeout)

    def recv(self, size):
        return self.wire.recv(size)

    def sendall(self, frame):
        if not self.wire.sent:
            self.wire.sendall(frame)
            return
        length = struct.unpack('>I', frame[:4])[0]
        self.assertEqual(len(frame), length + 4)
        release = json.loads(frame[4:])
        self.assertEqual(set(release), {'revision', 'mac'})
        stored = self.read_record()
        self.assertEqual(stored.phase, 'writable')
        self.assertEqual(stored.revision, release['revision'])
        self.assertEqual(stored.receipt_mac, json.loads(self.wire.raw_receipt)['MAC'])
        request_mac = self.wire.sent[0]['mac']
        reply_mac = self.wire.mac('receipt', self.wire.nonce, request_mac, hashlib.sha256(self.wire.raw_receipt).hexdigest()).hex()
        fields = (self.wire.nonce, request_mac, reply_mac, str(release['revision']))
        self.assertEqual(release['mac'], self.wire.mac('release', *fields).hex())
        self.releases.append(release)
        if self.ack != 'absent':
            mac = self.wire.mac('released' if self.ack == 'correct' else 'release', *fields).hex()
            ack = json.dumps({'revision': release['revision'], 'mac': mac}, separators=(',', ':')).encode('ascii')
            self.wire.incoming.extend(struct.pack('>I', len(ack)) + ack)

    def read_record(self):
        return _read_durable_checkpoint_record(self.fixture.manager, time.monotonic()+5)

    def publish(self):
        with patch('pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=self.fixture.operation):
            return self.publisher.publish(binding=self.fixture.binding, head=self.fixture.head,
                                          state_binding=self.fixture.state_binding, attachment_limit=2,
                                          total_limit=1024, broker_limit=512, deadline=time.monotonic()+5)

    def resume(self, final):
        return self.publisher.resume(binding=self.fixture.binding, revision=final.revision,
                                     operation_id=final.request.operation_id, deadline=time.monotonic()+5)

    def test_final_record_cannot_send_release_before_durable_invalidation(self):
        final = self.publish()
        with self.assertRaisesRegex(ValueError, 'exact durable invalidation'):
            self.retained.resume_writes(final.request, time.monotonic()+5)
        self.assertEqual(self.releases, [])
        self.assertEqual(self.read_record(), final)

    def test_ordinary_challenge_cannot_open_a_retained_capture(self):
        self.wire.queue_challenge()
        with self.assertRaisesRegex(ValueError, 'challenge.*authentication'):
            self.publish()
        self.assertEqual(self.wire.sent, [])
        self.assertEqual(self.releases, [])
        with self.assertRaisesRegex(ValueError, 'Missing durable'):
            self.read_record()

    def check_ambiguous_release(self, ack, expected_error):
        final = self.publish()
        self.ack = ack
        with self.assertRaisesRegex(ValueError, expected_error):
            self.resume(final)
        written = self.read_record()
        self.assertEqual((written.phase, written.revision), ('writable', final.revision + 1))
        self.assertEqual(written.request, final.request)
        with self.assertRaisesRegex(ValueError, 'does not match its final publication'):
            self.retained.resume_writes(final.request, time.monotonic()+5)
        with self.assertRaisesRegex(ValueError, 'current final owner'):
            self.resume(final)
        self.assertEqual(len(self.releases), 1)

    def test_reflected_release_mac_is_not_a_released_ack(self):
        self.check_ambiguous_release('reflected', 'acknowledgment.*authentication')

    def test_absent_ack_cannot_resend_or_restore_final_checkpoint(self):
        self.check_ambiguous_release('absent', 'Incomplete Relay checkpoint wire message')


if __name__ == '__main__':
    unittest.main()
