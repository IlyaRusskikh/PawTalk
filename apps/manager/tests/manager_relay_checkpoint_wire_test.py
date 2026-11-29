"""Private Manager framing and authentication tests with an in-memory channel."""

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import struct
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manager_relay_checkpoint_receiver_test as fixture
from pawtalk_manager import controller, release
from pawtalk_manager.config import save
from pawtalk_manager.relay_checkpoint_wire import capture_relay_checkpoint_receipt
from pawtalk_manager.relay_final_checkpoint import (
    _RelayFinalCheckpointPublisher, _STATE_FILE, _checkpoint_transaction, _read_record,
)


class CheckpointWireTests(unittest.TestCase):
    def setUp(self):
        self.scope = fixture.RelayCheckpointReceiverTests('test_scoped_exact_streams_return_immutable_evidence')
        self.addCleanup(self.scope.doCleanups)
        self.scope.setUp()
        receipt = self.scope.receipt()
        self.expected = {field: receipt[field] for field in ('Binding', 'Head', 'OperationID', 'StateBinding')}
        self.raw_receipt = json.dumps(receipt, separators=(',', ':')).encode('ascii')
        self.nonce = 'd' * 64
        self.sent = []
        self.reads = []
        self.frozen = True
        self.tampered_receipt = False
        self.oversized_reply = False
        self.lose_pause_before_receipt = False
        self.incoming = bytearray()
        self.queue_challenge()

    def mac(self, kind, *fields):
        return hmac.new(self.scope.secret, fixture.frame('pawtalk-relay-checkpoint-wire-' + kind + '-v1', *fields),
                        hashlib.sha256).digest()

    def require_paused(self):
        if not self.frozen:
            raise ValueError('fixture checkpoint pause lost')

    def queue_challenge(self, *, runtime=None, duplicate=False):
        binding = self.scope.binding
        digest = self.mac('challenge', binding['project'], binding['relayId'], binding['generation'],
                          runtime or binding['runtimeId'], self.scope.state_binding, self.nonce).hex()
        raw = json.dumps({'nonce': self.nonce, 'mac': digest}, separators=(',', ':')).encode('ascii')
        if duplicate:
            raw = b'{"nonce":"' + self.nonce.encode() + b'",' + raw[1:]
        self.incoming = bytearray(struct.pack('>I', len(raw)) + raw)

    def settimeout(self, timeout):
        self.assertGreater(timeout, 0)

    def recv(self, size):
        self.reads.append(size)
        count = min(size, 23)
        result = bytes(self.incoming[:count])
        del self.incoming[:count]
        return result

    def sendall(self, frame):
        length = struct.unpack('>I', frame[:4])[0]
        self.assertEqual(len(frame), length + 4)
        request = json.loads(frame[4:])
        self.sent.append(request)
        binding, head = request['Binding'], request['Head']
        self.assertEqual({field: request[field] for field in self.expected}, self.expected)
        self.assertEqual(request['nonce'], self.nonce)
        self.assertGreater(request['expiresAtMs'], request['issuedAtMs'])
        self.assertLessEqual(request['expiresAtMs'] - request['issuedAtMs'], 5000)
        mac = self.mac('request', binding['project'], binding['relayId'], binding['generation'], binding['runtimeId'],
                       request['StateBinding'], self.nonce, str(head['revision']), head['operation'], head['digest'],
                       request['OperationID'], str(request['issuedAtMs']), str(request['expiresAtMs']),
                       str(request['maxBrokerBytes'])).hex()
        self.assertEqual(mac, request['mac'])
        if self.oversized_reply:
            self.incoming.extend(struct.pack('>I', 2**30))
            return
        reply_mac = self.mac('receipt', self.nonce, request['mac'], hashlib.sha256(self.raw_receipt).hexdigest())
        reply = reply_mac + (self.raw_receipt + b' ' if self.tampered_receipt else self.raw_receipt)
        self.incoming.extend(struct.pack('>I', len(reply)) + reply)
        if self.lose_pause_before_receipt:
            self.frozen = False

    def capture(self):
        return capture_relay_checkpoint_receipt(self, self.expected, secret=self.scope.secret,
                                              max_attachments=2, max_broker_bytes=1024,
                                              deadline=time.monotonic()+5, require_paused=self.require_paused)

    def test_exact_receipt_feeds_independent_host_and_bytes_verifier(self):
        raw = self.capture()
        self.assertEqual(raw, self.raw_receipt)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.scope.verify(raw).receipt_mac, json.loads(raw)['MAC'])

    def test_bad_or_duplicate_challenge_denies_before_request(self):
        self.queue_challenge(runtime='f' * 32)
        with self.assertRaisesRegex(ValueError, 'challenge.*authentication'):
            self.capture()
        self.queue_challenge(duplicate=True)
        with self.assertRaises(ValueError):
            self.capture()
        self.assertEqual(self.sent, [])

    def test_oversized_reply_is_rejected_without_body_read(self):
        self.oversized_reply = True
        with self.assertRaisesRegex(ValueError, 'frame length'):
            self.capture()
        self.assertEqual(self.reads[-1], 4)
        self.assertFalse(self.incoming)

    def test_changed_receipt_or_ended_outer_pause_denies(self):
        self.tampered_receipt = True
        with self.assertRaisesRegex(ValueError, 'receipt authentication'):
            self.capture()
        self.tampered_receipt = False
        self.lose_pause_before_receipt = True
        self.queue_challenge()
        with self.assertRaisesRegex(ValueError, 'pause lost'):
            self.capture()


def interop(address, raw_expected, root):
    """Run the private publisher against the Go test's isolated staged server."""
    expected = json.loads(raw_expected)
    binding, head = expected['Binding'], expected['Head']
    host, port = address.split(':')
    staging = Path(root)
    installed = (staging / 'installed-fixture.json').read_bytes()

    class ScopedSupervisor:
        @contextmanager
        def hold_capture(self, request, deadline):
            if request.wire() != expected:
                raise ValueError('interop checkpoint scope mismatch')
            with socket.create_connection((host, int(port)), timeout=4) as private_channel:
                self.channel, self.request = private_channel, request
                try:
                    yield self
                finally:
                    self.request = None

        def require_current(self, request):
            if self.request is not request:
                raise ValueError('interop capture scope ended')

        @property
        def secret(self):
            return hashlib.sha256(b'fixture-only private runtime key').digest()

        def produce_checkpoint(self, request, deadline):
            self.receipt = capture_relay_checkpoint_receipt(
                self.channel, request.wire(), secret=self.secret, max_attachments=2, max_broker_bytes=1024,
                deadline=deadline, require_paused=lambda: self.require_current(request))
            return self.receipt

        def open_component(self, relative, _deadline):
            self.require_current(self.request)
            path = str(staging.joinpath(*relative))
            if os.name == 'nt':
                path = '\\\\?\\' + path
            return open(path, 'rb')

        def require_durable_components(self, request, files, deadline):
            self.require_current(request)
            # Disposable test handles. Production needs the independently
            # qualified ownership/durable staging capability.
            for component in files:
                with self.open_component(component.path, deadline) as stream:
                    if os.fstat(stream.fileno()).st_size != component.size:
                        raise ValueError('interop staged file changed size')

    with (TemporaryDirectory() as directory,
          patch.object(controller, 'admin', return_value=True), patch('pawtalk_manager.config.secure'),
          patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'windows': {'b' * 64: 2}, 'compose': {'sha256:' + 'a' * 64: 2}}),
          patch('pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=expected['OperationID'])):
        manager = controller.Controller(directory)
        manager.directory.mkdir(parents=True)
        manager.state_file.write_bytes(installed)
        save(manager.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': binding['project']})
        save(manager.relay_recovery.path, {'schema': 2, 'project': binding['project'], 'minimumProtocol': 2,
                                         'authority': {'relayId': binding['relayId'], 'generation': binding['generation'],
                                                       'committed': head, 'pending': None}})
        supervisor = ScopedSupervisor()
        publisher = _RelayFinalCheckpointPublisher(manager, supervisor)
        record = publisher.publish(binding=binding, head=head, state_binding=expected['StateBinding'],
                                   attachment_limit=2, total_limit=2**24, broker_limit=1024, deadline=time.monotonic()+5)
        with _checkpoint_transaction(manager.directory / _STATE_FILE, time.monotonic()+5) as (database, _):
            if record.phase != 'final' or record != _read_record(database):
                raise ValueError('interop did not persist the exact final checkpoint')
        sys.stdout.buffer.write(supervisor.receipt)


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--interop':
        interop(*sys.argv[2:])
    else:
        unittest.main()
