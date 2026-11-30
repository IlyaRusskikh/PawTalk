"""Private Manager framing and authentication tests with an in-memory channel."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
from io import BytesIO
import hashlib
import hmac
import json
import os
import signal
from pathlib import Path
import select
import socket
import stat
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manager_relay_checkpoint_receiver_test as fixture
from manager_relay_checkpoint_storage_test import stage_checkpoint
from pawtalk_manager import controller, release, runtime
from pawtalk_manager.config import lock, save
from pawtalk_manager.relay_checkpoint_archive import (
    RelayCheckpointExportResumeUnknown, RelayCheckpointExportRetirementUnknown, RelayCheckpointRoomExportFailed,
    _verify_room_archive_members, _with_current_relay_checkpoint_archive,
    export_relay_process_checkpoint, export_relay_process_recovery_pair,
    observe_retired_relay_room, prepare_relay_recovery_room, publish_retired_relay_room, room_candidate_fingerprint, stage_relay_recovery_room,
    verify_relay_checkpoint_archive, verify_relay_process_recovery_pair,
)
from pawtalk_manager.relay_checkpoint_wire import (
    accept_relay_checkpoint_peer, capture_relay_checkpoint_receipt, capture_retained_relay_checkpoint_receipt,
    relay_compose_checkpoint_listener,
    relay_process_checkpoint_capture, with_relay_process_checkpoint,
)
from pawtalk_manager.relay_final_checkpoint import (
    _RelayFinalCheckpointPublisher, _STATE_FILE, _checkpoint_transaction, _read_record, _write_record,
)
from pawtalk_manager.runtime import RelayRuntimeProcess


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


@unittest.skipUnless(sys.platform == 'win32', 'Windows NTFS checkpoint retention required')
class WindowsTerminalCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.wire = CheckpointWireTests('test_exact_receipt_feeds_independent_host_and_bytes_verifier')
        self.addCleanup(self.wire.doCleanups)
        self.wire.setUp()
        self.scope = self.wire.scope
        self.staging = self.scope.manager.directory / ('relay-checkpoint-stage-' + self.scope.binding['runtimeId'])
        self.staging.mkdir()
        for path, content in self.scope.files.items():
            target = Path('\\\\?\\' + str(self.staging.joinpath(*path)))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        values = self.scope.binding
        mac = self.wire.mac('retained-challenge', values['project'], values['relayId'], values['generation'],
                            values['runtimeId'], self.scope.state_binding, self.wire.nonce).hex()
        challenge = json.dumps({'nonce': self.wire.nonce, 'mac': mac}, separators=(',', ':')).encode('ascii')
        self.wire.incoming = bytearray(struct.pack('>I', len(challenge)) + challenge)
        self.enterContext(patch('pawtalk_manager.windows_relay_archive_handles._protected_manager_acl', return_value=True))
        self.enterContext(patch('pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=self.scope.operation))
        self.terminal_ack = b'\x03'
        self.terminal_commits = []
        send_frame = self.wire.sendall

        def send(data):
            if data != b'\x02':
                return send_frame(data)
            self.assert_final_checkpoint()
            self.terminal_commits.append(data)
            self.wire.incoming.extend(self.terminal_ack)

        self.enterContext(patch.object(self.wire, 'sendall', side_effect=send))

    def capture(self, stop_writer, *, different_identity=False):
        from pawtalk_manager.native import _pin_candidate_directory
        from pawtalk_manager.windows_relay_checkpoint import retire_windows_relay_checkpoint
        with _pin_candidate_directory(self.staging) as identity:
            if different_identity:
                identity = {**identity, 'fileIndex': '0' * 16}
            return retire_windows_relay_checkpoint(self.scope.manager, self.wire, self.staging, identity,
                binding=self.scope.binding, head=self.scope.head, state_binding=self.scope.state_binding, secret=self.scope.secret,
                attachment_limit=2, total_limit=2**24, broker_limit=1024, deadline=time.monotonic()+5,
                require_paused=lambda _request: self.wire.require_paused(), stop_writer=stop_writer)

    def assert_final_checkpoint(self):
        path = self.scope.manager.directory / _STATE_FILE
        with _checkpoint_transaction(path, time.monotonic()+5) as (database, _):
            record = _read_record(database)
            self.assertEqual(record.phase, 'final')

    def test_declined_terminal_stop_keeps_checkpoint_ineligible(self):
        def stop(_request, _deadline):
            self.assertEqual(self.terminal_commits, [b'\x02'])
            self.assertFalse(self.wire.incoming)
            return False

        with self.assertRaisesRegex(ValueError, 'retirement was not confirmed'):
            self.capture(stop)
        self.assertEqual(len(self.wire.sent), 1)
        self.assert_final_checkpoint()
        retained = self.scope.manager.directory / 'relay-checkpoints' / self.scope.stage
        self.assertEqual((retained/'broker.snapshot').read_bytes(), self.scope.files[self.scope.broker])

    def assert_terminal_commit_denied(self, response):
        self.terminal_ack = response
        with self.assertRaisesRegex(ValueError, 'terminal commit was not acknowledged'):
            self.capture(lambda *_args: self.fail('must not request a stop'))
        self.assertEqual(self.terminal_commits, [b'\x02'])
        self.assert_final_checkpoint()

    def test_terminal_commit_with_wrong_ack_does_not_stop_writer(self):
        self.assert_terminal_commit_denied(b'\x04')

    def test_terminal_commit_without_ack_does_not_stop_writer(self):
        self.assert_terminal_commit_denied(b'')

    def test_terminal_ack_after_pause_loss_does_not_stop_writer(self):
        receive_frame = self.wire.recv

        def receive(size):
            received = receive_frame(size)
            if self.terminal_commits:
                self.wire.frozen = False
            return received

        self.enterContext(patch.object(self.wire, 'recv', side_effect=receive))
        with self.assertRaisesRegex(ValueError, 'pause lost'):
            self.capture(lambda *_args: self.fail('must not request a stop'))
        self.assertEqual(self.terminal_commits, [b'\x02'])
        self.assert_final_checkpoint()

    def test_other_staging_identity_is_rejected_before_wire_request(self):
        with self.assertRaisesRegex(ValueError, 'staging directory was replaced'):
            self.capture(lambda *_args: self.fail('must not request a stop'), different_identity=True)
        self.assertEqual(self.wire.sent, [])
        self.assertFalse((self.scope.manager.directory / _STATE_FILE).exists())

    def test_staging_pin_blocks_rename_until_released(self):
        from pawtalk_manager.native import _pin_candidate_directory

        destination = self.staging.with_name('different-stage')
        with _pin_candidate_directory(self.staging):
            with self.assertRaises(OSError):
                self.staging.rename(destination)
        self.staging.rename(destination)
        self.assertTrue(destination.is_dir())


@unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open'), 'Linux pidfd required')
class CheckpointPeerTests(unittest.TestCase):
    def test_socket_uses_pinned_runtime_directory_and_never_replaces_existing_endpoint(self):
        if os.geteuid() != 0:
            self.skipTest('Host root ownership required')
        with TemporaryDirectory() as root:
            run = Path(root) / ('authority-' + 'a' * 32)
            run.mkdir()
            os.chown(run, 0, 65532)
            run.chmod(0o750)
            endpoint = run / 'checkpoint.sock'
            with relay_compose_checkpoint_listener(run) as listener:
                info = endpoint.lstat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 65532, 0o660))
                self.assertTrue(stat.S_ISSOCK(info.st_mode))
                self.assertFalse(listener.getblocking())
                with self.assertRaises(OSError), relay_compose_checkpoint_listener(run):
                    pass
                self.assertEqual(endpoint.lstat().st_ino, info.st_ino)
            self.assertFalse(endpoint.exists())
            run.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'runtime owner'), relay_compose_checkpoint_listener(run):
                pass

    def test_accept_discards_wrong_process_then_admits_the_pinned_peer(self):
        with TemporaryDirectory() as root, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            address = str(Path(root) / 'listener.sock')
            listener.bind(address)
            listener.listen()
            listener.setblocking(False)
            subprocess.run([sys.executable, '-c', 'import socket,sys; c=socket.socket(socket.AF_UNIX); c.connect(sys.argv[1])',
                            address], check=True, timeout=4)
            pidfd = os.pidfd_open(os.getpid())
            self.addCleanup(os.close, pidfd)
            process = SimpleNamespace(fileno=lambda: pidfd, require_live=lambda: None,
                                      peer=(os.getpid(), os.geteuid(), os.getegid()))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as expected:
                expected.connect(address)
                expected.sendall(b'ok')
                with accept_relay_checkpoint_peer(listener, process, time.monotonic()+2) as channel:
                    channel.settimeout(1)
                    self.assertEqual(channel.recv(2), b'ok')
            with self.assertRaisesRegex(ValueError, 'expired'), accept_relay_checkpoint_peer(listener, process, time.monotonic()+.02):
                pass

    def test_exit_of_the_pinned_process_denies_even_with_an_accepted_peer_waiting(self):
        with TemporaryDirectory() as root, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            address = str(Path(root) / 'listener.sock')
            listener.bind(address)
            listener.listen()
            listener.setblocking(False)
            with subprocess.Popen([sys.executable, '-c', 'import socket,sys; c=socket.socket(socket.AF_UNIX); c.connect(sys.argv[1]); sys.stdin.read()',
                                   address], stdin=subprocess.PIPE) as peer:
                pidfd = os.pidfd_open(peer.pid)
                self.addCleanup(os.close, pidfd)
                peer.stdin.close()
                self.assertEqual(peer.wait(timeout=4), 0)
                process = SimpleNamespace(fileno=lambda: pidfd, require_live=lambda: None,
                                          peer=(peer.pid, os.geteuid(), os.getegid()))
                with self.assertRaisesRegex(ValueError, 'owner closed'), accept_relay_checkpoint_peer(listener, process, time.monotonic()+1):
                    pass


_CAPTURE_PEER = r'''
import hashlib, hmac, json, socket, struct, sys

def frame(*fields):
    encoded = [field.encode('ascii') for field in fields]
    return b''.join(struct.pack('>I', len(field)) + field for field in encoded)

def mac(kind, *fields):
    return hmac.new(secret, frame('pawtalk-relay-checkpoint-wire-' + kind + '-v1', *fields), hashlib.sha256).digest()

address, raw_receipt, key, mode = sys.argv[1:]
secret, receipt = bytes.fromhex(key), raw_receipt.encode('ascii')
binding = json.loads(raw_receipt)['Binding']
nonce = 'e' * 64
purpose = 'retained-challenge' if mode.startswith('retained') else 'challenge'
challenge = {'nonce': nonce, 'mac': mac(purpose, binding['project'], binding['relayId'], binding['generation'],
                                      binding['runtimeId'], json.loads(raw_receipt)['StateBinding'], nonce).hex()}
with socket.socket(socket.AF_UNIX) as peer:
    peer.connect(address)
    with peer.makefile('rb') as request:
        body = json.dumps(challenge, separators=(',', ':')).encode('ascii')
        peer.sendall(struct.pack('>I', len(body)) + body)
        size = struct.unpack('>I', request.read(4))[0]
        incoming = json.loads(request.read(size))
        reply = mac('receipt', nonce, incoming['mac'], hashlib.sha256(receipt).hexdigest()) + receipt
        sys.stdout.buffer.write(b'R')
        sys.stdout.buffer.flush()
        peer.sendall(struct.pack('>I', len(reply)) + reply)
        if mode == 'retained-eof':
            sys.stdin.buffer.read(1)
            peer.shutdown(socket.SHUT_WR)
            sys.stdout.buffer.write(b'E')
            sys.stdout.buffer.flush()
        if mode in ('retained', 'retained-no-ack'):
            header = request.read(4)
            if not header:
                sys.stdout.buffer.write(b'E')
                sys.stdout.buffer.flush()
                sys.exit(0)
            release = json.loads(request.read(struct.unpack('>I', header)[0]))
            fields = (nonce, incoming['mac'], reply[:32].hex(), str(release['revision']))
            assert release['revision'] == 2 and release['mac'] == mac('release', *fields).hex()
            if mode == 'retained':
                ack = json.dumps({'revision': 2, 'mac': mac('released', *fields).hex()}, separators=(',', ':')).encode('ascii')
                peer.sendall(struct.pack('>I', len(ack)) + ack)
            else:
                peer.shutdown(socket.SHUT_WR)
            sys.stdout.buffer.write(b'A')
            sys.stdout.buffer.flush()
        sys.stdin.buffer.read(1)
'''


@unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open') and os.geteuid() == 0,
                     'Linux root and pidfd required for the qualified test peer')
class ProcessBoundCheckpointCaptureTests(unittest.TestCase):
    def setUp(self):
        self.scope = fixture.RelayCheckpointReceiverTests('test_scoped_exact_streams_return_immutable_evidence')
        self.addCleanup(self.scope.doCleanups)
        self.scope.setUp()
        receipt = self.scope.receipt()
        expected = {key: receipt[key] for key in ('Binding', 'Head', 'OperationID', 'StateBinding')}
        self.request = SimpleNamespace(wire=lambda: expected)
        self.raw = json.dumps(receipt, separators=(',', ':')).encode('ascii')
        self.retained = []

    @contextmanager
    def peer(self, mode='staged'):
        with TemporaryDirectory() as root, socket.socket(socket.AF_UNIX) as listener:
            address = str(Path(root) / 'capture.sock')
            os.chown(root, 0, 65532)
            os.chmod(root, 0o750)
            listener.bind(address)
            os.chown(address, 0, 65532)
            os.chmod(address, 0o660)
            listener.listen()
            listener.setblocking(False)
            child = subprocess.Popen([sys.executable, '-c', _CAPTURE_PEER, address, self.raw.decode('ascii'),
                                      self.scope.secret.hex(), mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     user=65532, group=65532, extra_groups=())
            try:
                process = RelayRuntimeProcess(child.pid)
                try:
                    yield listener, process, child
                finally:
                    process.close()
            finally:
                if child.poll() is None:
                    child.terminate()
                with child:
                    child.wait(timeout=2)

    def capture(self, listener, process, require, deadline):
        def retain(request, files, _deadline):
            self.assertIs(request, self.request)
            self.retained.append(files)

        return relay_process_checkpoint_capture(listener, process, self.request, secret=self.scope.secret, max_attachments=2,
                                                max_broker_bytes=1024, deadline=deadline, require_paused=require,
                                                open_component=self.scope.open_component, require_durable_components=retain)

    def test_real_pinned_peer_one_shot_receipt_and_scoped_files(self):
        with self.peer() as (listener, process, child):
            deadline = time.monotonic() + 4
            with self.capture(listener, process, lambda request: self.assertIs(request, self.request), deadline) as capture:
                with self.assertRaisesRegex(ValueError, 'no staged receipt'):
                    capture.open_component(self.scope.sqlite, deadline)
                self.assertEqual(capture.produce_checkpoint(self.request, deadline), self.raw)
                proof = self.scope.verify(self.raw, require_live=lambda: capture.require_current(self.request),
                                          open_component=capture.open_component)
                capture.require_durable_components(self.request, proof.files, deadline)
                self.assertEqual(self.retained, [proof.files])
                with self.assertRaisesRegex(ValueError, 'already used'):
                    capture.produce_checkpoint(self.request, deadline)
                self.assertIsNone(child.poll())
                child.stdin.close()
                self.assertEqual(child.wait(timeout=2), 0)
                with self.assertRaisesRegex(ValueError, 'Server process exited'):
                    capture.open_component(self.scope.sqlite, deadline)
            with self.assertRaisesRegex(ValueError, 'held request'):
                capture.require_current(self.request)

    def test_buffered_valid_receipt_does_not_survive_exact_process_exit(self):
        with self.peer() as (listener, process, child):
            deadline = time.monotonic() + 4

            def require(request):
                self.assertIs(request, self.request)
                if select.select([child.stdout], [], [], 0)[0]:
                    self.assertEqual(child.stdout.read(1), b'R')
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=2), 0)

            with self.capture(listener, process, require, deadline) as capture:
                with self.assertRaisesRegex(ValueError, 'Server process exited'):
                    capture.produce_checkpoint(self.request, deadline)
                with self.assertRaisesRegex(ValueError, 'held request'):
                    capture.require_current(self.request)
            self.assertEqual(self.scope.opened, [])

    def retained_scope(self, listener, process, deadline, staging_fd=None):
        expected = self.request.wire()
        storage = (dict(open_component=self.scope.open_component, require_durable_components=lambda *_: None)
                   if staging_fd is None else dict(staging_fd=staging_fd))
        return with_relay_process_checkpoint(
            self.scope.manager, listener, process, binding=expected['Binding'], head=expected['Head'],
            state_binding=expected['StateBinding'], secret=self.scope.secret, attachment_limit=2,
            total_limit=2**24, broker_limit=1024, deadline=deadline,
            require_paused=lambda request: self.assertEqual(request.wire(), expected), **storage)

    def test_retained_process_scope_publishes_and_acknowledges_resume_on_same_socket(self):
        with stage_checkpoint(self.scope.files) as (_stage, staging_fd), self.peer('retained') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=self.request.wire()['OperationID']):
            deadline = time.monotonic()+4
            with self.retained_scope(listener, process, deadline, staging_fd) as (checkpoint, require_current):
                require_current()
                self.assertEqual(checkpoint.phase, 'final')
                self.assertEqual(child.stdout.read(1), b'R')
                manifest = self.scope.manager.directory / 'relay-checkpoints' / self.scope.stage / 'manifest.json'
                self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(), checkpoint.manifest_digest)
                # The authority responder uses this lock independently while
                # the original checkpoint stream is held open.
                with lock(self.scope.manager.relay_recovery.lock_file, timeout=.1):
                    require_current()
            self.assertEqual(child.stdout.read(1), b'A')
            with self.assertRaisesRegex(ValueError, 'held request'):
                require_current()
            with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'writable')

    def test_retained_process_scope_closes_without_release_if_consumer_fails(self):
        with self.peer('retained') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=self.request.wire()['OperationID']):
            deadline = time.monotonic()+4
            with self.assertRaisesRegex(ValueError, 'failed artifact consumer'):
                with self.retained_scope(listener, process, deadline) as (_checkpoint, require_current):
                    require_current()
                    raise ValueError('failed artifact consumer')
            self.assertEqual(child.stdout.read(2), b'RE')
            with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'final')

    def test_pinned_process_exports_verified_archive_before_confirmed_resume(self):
        expected = self.request.wire()
        with stage_checkpoint(self.scope.files) as (_stage, staging_fd), self.peer('retained') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=expected['OperationID']):
            deadline = time.monotonic()+4
            path = export_relay_process_checkpoint(
                self.scope.manager, listener, process, binding=expected['Binding'], head=expected['Head'],
                state_binding=expected['StateBinding'], secret=self.scope.secret, attachment_limit=2,
                byte_limit=2**24, broker_limit=1024, deadline=deadline, staging_fd=staging_fd,
                require_paused=lambda request: self.assertEqual(request.wire(), expected))
            self.assertEqual(child.stdout.read(2), b'RA')
            with tarfile.open(path) as archive:
                self.assertEqual(archive.extractfile('data/broker.snapshot').read(), self.scope.files[self.scope.broker])
            with verify_relay_checkpoint_archive(self.scope.manager, path, deadline=deadline,
                                                 attachment_limit=2, byte_limit=2**24) as verified:
                self.assertEqual(verified.checkpoint.phase, 'final')
                self.assertEqual(verified.archive_sha256, hashlib.sha256(path.read_bytes()).hexdigest())
                for component in verified.components:
                    with verified.open_component(component.path) as stream:
                        self.assertEqual(stream.read(), self.scope.files[component.path])
            with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'writable')
            with self.assertRaisesRegex(ValueError, 'exact durable final checkpoint'), _with_current_relay_checkpoint_archive(
                    self.scope.manager, path, deadline=deadline, attachment_limit=2, byte_limit=2**24):
                self.fail('Archive remained current after Server resumed writing')

    def test_terminal_export_stops_exact_writer_and_binds_the_retired_record(self):
        path, deadline = self.terminal_export()
        with _with_current_relay_checkpoint_archive(self.scope.manager, path, deadline=deadline,
                                                    attachment_limit=2, byte_limit=2**24, require_retired=True) as archive:
            self.assertEqual(archive.checkpoint.phase, 'final')
            with archive.open_component(self.scope.broker) as stream:
                self.assertEqual(stream.read(), self.scope.files[self.scope.broker])
        with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
            record = _read_record(database)
            self.assertEqual((record.phase, record.revision), ('retired', 2))

    def terminal_export(self, *, fail_stop=False, pair_room=None, fail_room=False):
        expected = self.request.wire()
        with stage_checkpoint(self.scope.files) as (_stage, staging_fd), self.peer('retained') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=expected['OperationID']):
            deadline = time.monotonic()+15
            states = []

            def require_paused(request):
                self.assertEqual(request.wire(), expected)
                if fail_stop and states:
                    raise ValueError('fixture pause lost during Docker preflight')

            def verify(*, stopped, deadline):
                self.assertLess(time.monotonic(), deadline)
                states.append((stopped, deadline))

            process._checkpoint_stop_verifier = verify
            process._checkpoint_stop_epoch = ('c' * 64, process.peer[0], '2026-11-30T00:00:00.123456789Z')
            process._checkpoint_stop_volume = self.scope.manager.state()['volume']
            options = dict(binding=expected['Binding'], head=expected['Head'], state_binding=expected['StateBinding'],
                           secret=self.scope.secret, attachment_limit=2, byte_limit=2**24, broker_limit=1024,
                           deadline=deadline, staging_fd=staging_fd, retire_writer=True,
                           require_paused=require_paused)
            if fail_stop:
                with (patch.object(signal, 'pidfd_send_signal') as send_signal,
                      self.assertRaises(RelayCheckpointExportRetirementUnknown) as raised):
                    export_relay_process_checkpoint(self.scope.manager, listener, process, **options)
                send_signal.assert_not_called()
                self.assertIn('pause lost during Docker preflight', str(raised.exception.__cause__))
                self.assertEqual(child.stdout.read(2), b'RE')  # Closed channel, never an authenticated release.
                return raised.exception.archive_path, deadline
            if pair_room is None:
                path = export_relay_process_checkpoint(self.scope.manager, listener, process, **options)
            else:
                options.pop('retire_writer')
                with patch.object(self.scope.manager.runtime, 'export_retired_relay_volume', side_effect=pair_room):
                    if fail_room:
                        with self.assertRaises(RelayCheckpointRoomExportFailed) as raised:
                            export_relay_process_recovery_pair(self.scope.manager, listener, process, room_byte_limit=64*1024, **options)
                        path = raised.exception.archive_path
                    else:
                        path = export_relay_process_recovery_pair(self.scope.manager, listener, process, room_byte_limit=64*1024, **options)
            self.assertEqual(child.wait(timeout=1), -signal.SIGTERM)
            self.assertEqual(child.stdout.read(), b'R')
            self.assertEqual([stopped for stopped, _ in states], [False, True] + ([True] if pair_room is not None else []))
            self.assertLess(states[0][1], deadline)
            self.assertEqual(states[1][1], deadline)
            return path, deadline

    def test_terminal_pair_binds_stopped_room_to_the_exact_relay_archive(self):
        room = self.room_tar()

        def export(installed, stream, *, process, deadline, byte_limit):
            self.assertEqual(installed['project'], self.scope.binding['project'])
            self.assertEqual(byte_limit, 64*1024)
            with self.assertRaisesRegex(ValueError, 'process exited'):
                process.require_live()
            self.assertLess(time.monotonic(), deadline)
            stream.write(room)

        path, _ = self.terminal_export(pair_room=export)
        record = json.loads(path.read_bytes())
        self.assertEqual((record['roomBytes'], record['roomSHA256']), (len(room), hashlib.sha256(room).hexdigest()))
        self.assertEqual(path.with_name('room.tar').read_bytes(), room)
        archive = path.parent.parent / ('relay-checkpoint-' + record['checkpointOperation'] + '.tar')
        self.assertEqual(record['relaySHA256'], hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertEqual(record['checkpointRevision'], 2)

    def test_terminal_room_publication_retries_only_the_exact_stopped_epoch(self):
        manager = self.scope.manager
        room = self.room_tar()
        def fail_room(installed, stream, **_options):
            stream.write(room[:512])
            raise OSError('fixture interruption during export')

        archive, _ = self.terminal_export(pair_room=fail_room, fail_room=True)
        operation = self.request.wire()['OperationID']
        pair = archive.parent / ('relay-room-' + operation)
        witness = archive.parent / 'relay-retired-writer.json'
        self.assertFalse(pair.exists())
        self.assertTrue(witness.is_file())
        # Leave evidence of an interrupted process after it allocated a private staging directory.
        pending = archive.parent / ('.relay-room-' + operation + '.pending')
        pending.mkdir(mode=0o700)
        partial = pending / 'room.tar'
        partial.write_bytes(room[:512])
        partial.chmod(0o600)
        options = dict(deadline=time.monotonic()+12, attachment_limit=2, byte_limit=2**24, room_byte_limit=64*1024)

        def export(installed, stream, *, process, deadline, **_options):
            process.require_stopped_checkpoint_writer(installed['volume'], deadline)
            stream.write(room)

        with patch.object(manager.runtime, 'export_retired_relay_volume', side_effect=export) as exporter:
            with (patch.object(runtime, '_verify_terminal_relay_epoch', side_effect=ValueError('container epoch changed')),
                  self.assertRaisesRegex(ValueError, 'epoch changed')):
                publish_retired_relay_room(manager, operation, **options)
            self.assertFalse(pair.exists())
            with patch.object(runtime, '_verify_terminal_relay_epoch') as preflight:
                self.assertEqual(observe_retired_relay_room(manager, options['deadline']), (operation, None))
                preflight.assert_called_once()
                self.assertEqual(exporter.call_count, 1)
            journal = manager.directory / 'relay-final-checkpoint.sqlite-journal'
            journal.write_bytes(b'pending checkpoint recovery')
            with self.assertRaisesRegex(ValueError, 'verification or recovery'):
                observe_retired_relay_room(manager, options['deadline'])
            self.assertEqual(journal.read_bytes(), b'pending checkpoint recovery')
            journal.unlink()
            with patch.object(runtime, '_verify_terminal_relay_epoch') as verifier:
                fsync = os.fsync
                def lose_publication_confirmation(fd):
                    if pair.exists() and Path(os.readlink(f'/proc/self/fd/{fd}')) == pair.parent:
                        raise OSError('lost parent directory synchronization')
                    fsync(fd)

                with (patch('pawtalk_manager.relay_checkpoint_archive.os.fsync', side_effect=lose_publication_confirmation),
                      self.assertRaisesRegex(OSError, 'lost parent directory synchronization')):
                    publish_retired_relay_room(manager, operation, **options)
                self.assertFalse(pending.exists())
                self.assertEqual((pair / 'room.tar').read_bytes(), room)
                synced = []
                def confirm(fd):
                    synced.append(Path(os.readlink(f'/proc/self/fd/{fd}')))
                    fsync(fd)

                with patch('pawtalk_manager.relay_checkpoint_archive.os.fsync', side_effect=confirm):
                    self.assertEqual(publish_retired_relay_room(manager, operation, **options), pair / 'pair.json')
                self.assertEqual(synced[-2:], [pair, pair.parent])
                self.assertEqual(exporter.call_count, 2)  # Epoch refusal, then one export. The last call only verified the pair.
                self.assertEqual(verifier.call_count, 2)

    def room_tar(self, *, unsafe=False, conflicts=()):
        bytes_out = BytesIO()
        with tarfile.open(fileobj=bytes_out, mode='w') as archive:
            root = tarfile.TarInfo('./')
            root.type = tarfile.DIRTYPE
            archive.addfile(root)
            for name in ('./state.json', './membership-v2.sqlite'):
                content = ('fixture bytes for ' + name).encode()
                item = tarfile.TarInfo(name)
                item.size = len(content)
                archive.addfile(item, BytesIO(content))
            if unsafe:
                archive.addfile(tarfile.TarInfo('./../outside'))
            for conflict in conflicts:
                archive.addfile(tarfile.TarInfo(conflict))
        return bytes_out.getvalue()

    def verify_pair(self, operation, **overrides):
        options = dict(deadline=time.monotonic()+5, attachment_limit=2, byte_limit=2**24, room_byte_limit=64*1024)
        options.update(overrides)
        return verify_relay_process_recovery_pair(self.scope.manager, operation, **options)

    def test_pair_reader_holds_verified_bytes_across_source_changes(self):
        room = self.room_tar()
        path, _ = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(room))
        receipt = json.loads(path.read_bytes())
        operation = receipt['checkpointOperation']
        source = path.with_name('room.tar')
        with self.verify_pair(operation) as (relay, room_stream):
            self.assertEqual(relay.archive_sha256, receipt['relaySHA256'])
            source.write_bytes(b'changed after verification')
            self.assertEqual(room_stream.read(), room)
            self.assertFalse(room_stream.writable())
        with self.assertRaisesRegex(ValueError, 'archive size changed'), self.verify_pair(operation):
            self.fail('Changed room archive passed verification')

    def test_pair_reader_rejects_tampered_hashes_and_unretired_revision(self):
        room = self.room_tar()
        path, _ = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(room))
        receipt = json.loads(path.read_bytes())
        operation = receipt['checkpointOperation']
        source = path.with_name('room.tar')
        source.write_bytes(b'x' + room[1:])
        with self.assertRaisesRegex(ValueError, 'archive digest changed'), self.verify_pair(operation):
            self.fail('Same-size substituted room archive passed verification')
        source.write_bytes(room)
        expected = path.read_bytes()
        path.write_bytes(json.dumps({**receipt, 'relaySHA256': 'a' * 64}, separators=(',', ':'), sort_keys=True).encode())
        with self.assertRaisesRegex(ValueError, 'does not match its recovery pair'), self.verify_pair(operation):
            self.fail('A different Relay hash passed verification')
        path.write_bytes(expected)
        with self.assertRaisesRegex(ValueError, 'Invalid Relay recovery pair manifest'), self.verify_pair(operation, room_byte_limit=len(room)-1):
            self.fail('An oversized room archive passed verification')
        with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, time.monotonic()+5) as (database, _):
            record = _read_record(database)
            self.assertEqual(record.phase, 'retired')
            _write_record(database, record, replace(record, revision=record.revision + 1, phase='writable'))
        with self.assertRaisesRegex(ValueError, 'exact durable final checkpoint'), self.verify_pair(operation):
            self.fail('A retired archive remained eligible after invalidation')

    def test_pair_reader_rejects_unconfined_room_members_with_a_matching_digest(self):
        path, _ = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(self.room_tar()))
        room = self.room_tar(unsafe=True)
        receipt = json.loads(path.read_bytes())
        operation = receipt['checkpointOperation']
        path.with_name('room.tar').write_bytes(room)
        receipt.update(roomBytes=len(room), roomSHA256=hashlib.sha256(room).hexdigest())
        path.write_bytes(json.dumps(receipt, separators=(',', ':'), sort_keys=True).encode())
        with self.assertRaisesRegex(ValueError, 'Unsafe paired Community archive member'), self.verify_pair(operation):
            self.fail('An unsafe Room tar passed structural verification')

    def test_room_inventory_rejects_conflicting_ancestors_and_nonzero_footer(self):
        for entries in (('./leaf', './leaf/child'), ('./leaf/child', './leaf')):
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, 'Conflicting paired Community archive paths'):
                _verify_room_archive_members(BytesIO(self.room_tar(conflicts=entries)), time.monotonic()+5)
        for extra in (b'\0' * 511, b'!' + b'\0' * 511):
            with self.subTest(extra=extra[:1]), self.assertRaisesRegex(ValueError, 'Invalid paired Community archive footer'):
                _verify_room_archive_members(BytesIO(self.room_tar()+extra), time.monotonic()+5)

    def test_verified_pair_stages_normalized_community_in_an_unselected_volume(self):
        original = BytesIO()
        long_name = 'room/' + ('a' * 150)
        payloads = {'state.json': b'{}', 'membership-v2.sqlite': b'fixture SQLite', long_name: b'long path'}
        with tarfile.open(fileobj=original, mode='w', format=tarfile.PAX_FORMAT) as source:
            for name, data in payloads.items():
                entry = tarfile.TarInfo('./' + name)
                entry.mode = 0o4755
                entry.size = len(data)
                entry.uid = 1234
                entry.pax_headers['comment'] = 'not part of restored data'
                source.addfile(entry, BytesIO(data))
        path, _ = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(original.getvalue()))
        operation = json.loads(path.read_bytes())['checkpointOperation']
        manager = self.scope.manager
        state = manager.state_file.read_bytes()
        deadline = time.monotonic()+5

        def import_backup(candidate, stream, *, restore_operation, deadline):
            self.assertEqual(candidate['project'], self.scope.binding['project'])
            self.assertRegex(candidate['volume'], self.scope.binding['project'] + r'-restore-[a-f0-9]{12}$')
            self.assertRegex(restore_operation, r'^[a-f0-9]{64}$')
            self.assertLess(time.monotonic(), deadline)
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'), lock(manager.relay_recovery.lock_file):
                self.fail('Candidate extraction did not hold the Manager operation lock')
            with tarfile.open(fileobj=stream, mode='r:') as archive:
                self.assertEqual(archive.getnames(), list(payloads))
                for item in archive.getmembers():
                    self.assertEqual((item.uid, item.mode, item.pax_headers), (0, 0o755, {}))
                    with archive.extractfile(item) as content:
                        self.assertEqual(content.read(), payloads[item.name])

        def verify_membership(candidate, snapshot, *, restore_operation, request, digest, attachments, deadline):
            self.assertEqual(candidate, imported.call_args.args[0])
            self.assertEqual(restore_operation, imported.call_args.kwargs['restore_operation'])
            self.assertEqual(request.wire(), self.request.wire())
            expected = self.scope.files[self.scope.sqlite]
            self.assertEqual(Path(snapshot).read_bytes(), expected)
            self.assertEqual(digest, hashlib.sha256(expected).hexdigest())
            media = self.scope.files[self.scope.media]
            self.assertEqual(attachments, [{'ID': self.scope.media[-1], 'Size': len(media),
                                            'SHA256': hashlib.sha256(media).hexdigest()}])

        with (patch.object(manager.runtime, 'import_backup', side_effect=import_backup) as imported,
              patch.object(manager.runtime, 'verify_recovered_relay_membership', side_effect=verify_membership) as verified,
              patch.object(manager.runtime, 'start') as start):
            volume, token = stage_relay_recovery_room(manager, operation, deadline=deadline,
                                                     attachment_limit=2, byte_limit=2**24, room_byte_limit=64*1024)
            self.assertEqual((volume, token), (imported.call_args.args[0]['volume'], imported.call_args.kwargs['restore_operation']))
            imported.assert_called_once()
            verified.assert_called_once()
            self.assertFalse(Path(verified.call_args.args[1]).exists())
            start.assert_not_called()
        self.assertEqual(manager.state_file.read_bytes(), state)
        self.assertFalse(manager.relay_restore_receipt.exists())

    def test_failed_room_pair_preserves_only_the_relay_archive(self):
        def export(_installed, stream, **_options):
            stream.write(b'incomplete Community bytes')
            raise OSError('fixture failed to read stopped volume')

        with self.assertRaises(RelayCheckpointRoomExportFailed) as raised:
            self.terminal_export(pair_room=export)
        archive = raised.exception.archive_path
        self.assertTrue(archive.is_file())
        self.assertEqual(list(archive.parent.glob('relay-room-*')), [])

    def test_prepared_candidate_reopens_and_requires_exact_archive_and_detached_volume(self):
        path, _ = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(self.room_tar()))
        operation = json.loads(path.read_bytes())['checkpointOperation']
        manager = self.scope.manager
        options = dict(deadline=time.monotonic()+8, attachment_limit=2, byte_limit=2**24, room_byte_limit=64*1024)
        candidate_file = manager.directory / 'relay-room-candidate.json'
        state = manager.state_file.read_bytes()

        with (patch.object(manager.runtime, 'import_backup') as imported,
              patch.object(manager.runtime, 'verify_recovered_relay_membership') as verify,
              patch.object(runtime, '_verify_terminal_relay_epoch')):
            self.assertEqual(observe_retired_relay_room(manager, options['deadline']),
                             (operation, {'phase': 'unprepared', 'receipt': None}))
            with self.assertRaisesRegex(ValueError, 'No prepared room candidate'):
                prepare_relay_recovery_room(manager, operation, **options, verify_only=True)
            imported.assert_not_called()
            verify.side_effect = ValueError('fixture import verification failed')
            with self.assertRaisesRegex(ValueError, 'fixture import verification failed'):
                prepare_relay_recovery_room(manager, operation, **options)
            attempt = json.loads(candidate_file.read_bytes())
            self.assertEqual(attempt['phase'], 'importing')
            self.assertEqual(observe_retired_relay_room(manager, options['deadline']),
                             (operation, {'phase': 'importing', 'receipt': room_candidate_fingerprint(attempt)}))
            with self.assertRaisesRegex(ValueError, 'No prepared room candidate'):
                prepare_relay_recovery_room(manager, operation, **options, verify_only=True)
            imported.side_effect = ValueError('Restore requires a fresh Docker volume')
            with self.assertRaisesRegex(ValueError, 'Restore requires a fresh Docker volume'):
                prepare_relay_recovery_room(manager, operation, **options)
            self.assertEqual(json.loads(candidate_file.read_bytes()), attempt)
            self.assertEqual([call.args[0]['volume'] for call in imported.call_args_list], [attempt['volume']] * 2)
            self.assertEqual([call.kwargs['restore_operation'] for call in imported.call_args_list], [attempt['restoreOperation']] * 2)
            verify.side_effect = None
            expected = prepare_relay_recovery_room(manager, operation, **options)
            self.assertEqual(expected, {**attempt, 'phase': 'prepared'})
            self.assertEqual(observe_retired_relay_room(manager, options['deadline']),
                             (operation, {'phase': 'prepared', 'receipt': room_candidate_fingerprint(expected)}))
            self.assertEqual(imported.call_count, 2)
            self.assertEqual(candidate_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(candidate_file.read_bytes()), expected)
            self.assertEqual(expected['roomSHA256'], json.loads(path.read_bytes())['roomSHA256'])
            self.assertEqual(expected['installedSHA256'], hashlib.sha256(state).hexdigest())
            self.assertEqual(expected['restoreOperation'], imported.call_args.kwargs['restore_operation'])

        reopened = controller.Controller(manager.root)
        with (patch.object(reopened.runtime, 'import_backup') as imported,
              patch.object(reopened.runtime, 'verify_recovered_relay_membership') as verify,
              patch.object(reopened.runtime, 'start') as start):
            self.assertEqual(prepare_relay_recovery_room(reopened, operation, **options, verify_only=True), expected)
            self.assertEqual(prepare_relay_recovery_room(reopened, operation, **options), expected)
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(verify.call_args.args[0]['volume'], expected['volume'])
            verify.side_effect = ValueError('candidate token or detached check failed')
            with self.assertRaisesRegex(ValueError, 'candidate token or detached check failed'):
                prepare_relay_recovery_room(reopened, operation, **options, verify_only=True)
            save(candidate_file, {**expected, 'roomSHA256': '0' * 64})
            with self.assertRaisesRegex(ValueError, 'does not match the retired checkpoint'):
                prepare_relay_recovery_room(reopened, operation, **options, verify_only=True)
            save(candidate_file, expected)
            save(reopened.relay_reset_journal, {'phase': 'prepared'})
            with self.assertRaisesRegex(ValueError, 'pending Relay generation reset'):
                prepare_relay_recovery_room(reopened, operation, **options, verify_only=True)
            imported.assert_not_called()
            start.assert_not_called()
        self.assertEqual(reopened.state_file.read_bytes(), state)

    def test_confirmed_room_selection_recovers_exact_quarantined_volume_after_pointer_write(self):
        path, _ = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(self.room_tar()))
        operation = json.loads(path.read_bytes())['checkpointOperation']
        manager = self.scope.manager
        previous = manager.state()
        options = dict(deadline=time.monotonic() + 20, attachment_limit=2, byte_limit=2**24, room_byte_limit=64*1024)
        candidate_file = manager.directory / 'relay-room-candidate.json'

        def fail_after_pointer(file, value):
            save(file, value)
            if file == manager.state_file:
                raise OSError('fixture crash after selecting volume')

        with (patch.object(manager.runtime, 'import_backup') as imported,
              patch.object(manager.runtime, 'verify_recovered_relay_membership') as verify,
              patch.object(manager.runtime, 'require_retired_room_for_selection') as retired,
              patch.object(manager.runtime, 'verify_restored_volume') as token,
              patch.object(manager.runtime, 'start') as start,
              patch.object(manager, 'config', return_value={})):
            candidate = prepare_relay_recovery_room(manager, operation, **options)
            selected = {**previous, 'volume': candidate['volume'], 'relayRoomRestoreOperation': candidate['restoreOperation']}
            fingerprint = room_candidate_fingerprint(candidate)
            with self.assertRaisesRegex(ValueError, 'confirmed Community candidate changed'):
                manager.select_relay_recovery_community(operation, expected_candidate='f' * 64, **options)
            retired.assert_not_called()
            self.assertEqual(manager.state(), previous)
            self.assertFalse(manager.journal.exists())
            retired.side_effect = ValueError('source is running')
            with self.assertRaisesRegex(ValueError, 'source is running'):
                manager.select_relay_recovery_community(operation, **options)
            self.assertEqual(manager.state(), previous)
            self.assertFalse(manager.journal.exists())
            retired.side_effect = None

            with patch('pawtalk_manager.relay_room_selection.save', side_effect=fail_after_pointer):
                with self.assertRaisesRegex(OSError, 'fixture crash after selecting volume'):
                    manager.select_relay_recovery_community(operation, expected_candidate=fingerprint, **options)
            self.assertEqual(manager.state(), selected)
            self.assertTrue(manager.journal.exists())
            floor = release.read_relay_recovery_floor(manager.directory)
            authority = floor['authority']
            self.assertTrue(controller._relay_authority_quarantined(authority))

            save(candidate_file, {**candidate, 'restoreOperation': '0' * 64})
            with lock(manager.relay_recovery.lock_file, timeout=0):
                with self.assertRaisesRegex(ValueError, 'different candidate evidence'):
                    manager.recover()
            self.assertTrue(manager.journal.exists())
            save(candidate_file, candidate)
            with lock(manager.relay_recovery.lock_file, timeout=0):
                self.assertTrue(manager.recover())
            self.assertFalse(manager.journal.exists())
            self.assertEqual(manager.state(), selected)
            restore = manager._relay_restore_for_reset(selected, authority['relayId'], authority['generation'], None)
            self.assertEqual(restore['restoreOperation'], candidate['restoreOperation'])
            self.assertEqual(restore['archiveSha256'], candidate['roomSHA256'])
            self.assertEqual(manager.select_relay_recovery_community(operation, expected_candidate=fingerprint, **options), candidate)
            self.assertEqual(retired.call_count, 3)
            self.assertGreaterEqual(verify.call_count, 3)
            token.assert_called_once_with(selected, candidate['restoreOperation'], deadline=options['deadline'])
            imported.assert_called_once()
            start.assert_not_called()

    def test_ordinary_community_launch_invalidates_retired_checkpoint_before_docker_starts(self):
        path, deadline = self.terminal_export(pair_room=lambda _state, stream, **_options: stream.write(self.room_tar()))
        manager = self.scope.manager

        def docker(args, **_options):
            self.assertEqual(args[-4:], ['up', '-d', '--no-deps', 'server'])
            with _checkpoint_transaction(manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'writable')
            return SimpleNamespace(returncode=0, stdout=b'')

        with (patch.object(manager.runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(manager.runtime, 'assert_no_reset_worker'),
              patch.object(runtime, '_RELAY_DOCKER_SCOPE', SimpleNamespace(get=lambda: True)),
              patch.object(runtime.subprocess, 'run', side_effect=docker)):
            manager.runtime.compose(manager.state(), {}, 'up', '-d', '--no-deps', 'server')

        operation = json.loads(path.read_bytes())['checkpointOperation']
        with self.assertRaisesRegex(ValueError, 'exact durable final checkpoint'):
            prepare_relay_recovery_room(manager, operation, deadline=deadline, attachment_limit=2,
                                        byte_limit=2**24, room_byte_limit=64*1024)

    def test_unconfirmed_terminal_export_preserves_archive_without_marking_retirement(self):
        path, deadline = self.terminal_export(fail_stop=True)
        self.assertTrue(path.is_file())
        with self.assertRaisesRegex(ValueError, 'exact durable final checkpoint'), _with_current_relay_checkpoint_archive(
                self.scope.manager, path, deadline=deadline, attachment_limit=2, byte_limit=2**24, require_retired=True):
            self.fail('Unconfirmed stop admitted the archive as retired')

    def test_pinned_process_reports_archive_path_if_resume_ack_is_lost(self):
        expected = self.request.wire()
        with stage_checkpoint(self.scope.files) as (_stage, staging_fd), self.peer('retained-no-ack') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=expected['OperationID']):
            deadline = time.monotonic()+4
            with self.assertRaises(RelayCheckpointExportResumeUnknown) as fault:
                export_relay_process_checkpoint(
                    self.scope.manager, listener, process, binding=expected['Binding'], head=expected['Head'],
                    state_binding=expected['StateBinding'], secret=self.scope.secret, attachment_limit=2,
                    byte_limit=2**24, broker_limit=1024, deadline=deadline, staging_fd=staging_fd,
                    require_paused=lambda request: self.assertEqual(request.wire(), expected))
            self.assertEqual(child.stdout.read(2), b'RA')
            with tarfile.open(fault.exception.archive_path) as archive:
                self.assertEqual(archive.extractfile('data/broker.snapshot').read(), self.scope.files[self.scope.broker])
            with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'writable')

    def test_retained_process_exit_after_publication_blocks_resume(self):
        with self.peer('retained') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=self.request.wire()['OperationID']):
            deadline = time.monotonic()+4
            with self.assertRaisesRegex(ValueError, 'Server process exited'):
                with self.retained_scope(listener, process, deadline) as (checkpoint, _require_current):
                    self.assertEqual(checkpoint.phase, 'final')
                    child.terminate()
                    child.wait(timeout=2)
            with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'final')

    def test_retained_stream_eof_blocks_resume_while_process_is_alive(self):
        with self.peer('retained-eof') as (listener, process, child), patch(
                'pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=self.request.wire()['OperationID']):
            deadline = time.monotonic()+4
            with self.assertRaisesRegex(ValueError, 'checkpoint channel closed'):
                with self.retained_scope(listener, process, deadline) as (_checkpoint, require_current):
                    require_current()
                    self.assertEqual(child.stdout.read(1), b'R')
                    child.stdin.write(b'C')
                    child.stdin.flush()
                    self.assertEqual(child.stdout.read(1), b'E')
                    process.require_live()
                    require_current()
            with _checkpoint_transaction(self.scope.manager.directory / _STATE_FILE, deadline) as (database, _):
                self.assertEqual(_read_record(database).phase, 'final')


def interop(address, raw_expected, root, *, retained=False, terminal_pid=None, windows_terminal=False):
    """Run the private publisher against the Go test's isolated staged server."""
    expected = json.loads(raw_expected)
    binding, head = expected['Binding'], expected['Head']
    host, port = address.split(':')
    staging = Path(root).resolve() if windows_terminal else Path(root)
    installed = (staging / 'installed-fixture.json').read_bytes()

    class ScopedSupervisor:
        def __init__(self, channel):
            self.channel = channel
            self.request = None

        @contextmanager
        def hold_capture(self, request, deadline):
            if request.wire() != expected:
                raise ValueError('interop checkpoint scope mismatch')
            self.request = request
            try:
                yield self
            finally:
                self.request = None

        def require_current(self, request):
            if self.request is not request:
                raise ValueError('interop capture scope ended')

        @contextmanager
        def hold_resume(self, request, _deadline):
            if request.wire() != expected:
                raise ValueError('interop resume scope mismatch')
            self.request = request
            try:
                yield self
            finally:
                self.request = None

        def resume_writes(self, request, deadline):
            self.require_current(request)
            return self.retained.resume_writes(request, deadline)

        def bind_final_checkpoint(self, request, record, deadline):
            if retained:
                self.require_current(request)
                self.retained.bind_final_checkpoint(request, record, deadline)

        @property
        def secret(self):
            return hashlib.sha256(b'fixture-only private runtime key').digest()

        def produce_checkpoint(self, request, deadline):
            def require_pause():
                if self.request is None or self.request.wire() != expected:
                    raise ValueError('interop capture scope ended')

            options = dict(secret=self.secret, max_attachments=2, max_broker_bytes=1024, deadline=deadline,
                           require_paused=require_pause)
            if retained:
                self.retained = capture_retained_relay_checkpoint_receipt(self.channel, request.wire(), controller=manager,
                                                                          **options)
                self.receipt = self.retained.receipt
            else:
                self.receipt = capture_relay_checkpoint_receipt(self.channel, request.wire(), **options)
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

    manager_root = nullcontext(staging.parents[3]) if windows_terminal else TemporaryDirectory()
    with (manager_root as directory,
          patch.object(controller, 'admin', return_value=True), patch('pawtalk_manager.config.secure'),
          patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'windows': {'b' * 64: 2}, 'compose': {'sha256:' + 'a' * 64: 2}}),
          patch('pawtalk_manager.relay_final_checkpoint.secrets.token_hex', return_value=expected['OperationID'])):
        manager = controller.Controller(directory)
        manager.directory.mkdir(parents=True, exist_ok=windows_terminal)
        manager.state_file.write_bytes(installed)
        save(manager.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': binding['project']})
        save(manager.relay_recovery.path, {'schema': 2, 'project': binding['project'], 'minimumProtocol': 2,
                                         'authority': {'relayId': binding['relayId'], 'generation': binding['generation'],
                                                       'committed': head, 'pending': None}})
        with socket.create_connection((host, int(port)), timeout=4) as channel:
            if windows_terminal:
                from pawtalk_manager.native import _pin_candidate_directory
                from pawtalk_manager.windows_relay_checkpoint import retire_windows_relay_checkpoint

                def require_paused(request):
                    if request.wire() != expected:
                        raise ValueError('Windows terminal fixture lost the paused channel')

                def stop_fixture(request, deadline):
                    require_paused(request)
                    channel.settimeout(deadline - time.monotonic())
                    if channel.recv(1) != b'':
                        raise ValueError('Windows terminal fixture sent data after retirement acknowledgment')

                with _pin_candidate_directory(staging) as identity, patch('pawtalk_manager.windows_relay_archive_handles._protected_manager_acl', return_value=True):
                    record = retire_windows_relay_checkpoint(manager, channel, staging, identity, binding=binding, head=head,
                        state_binding=expected['StateBinding'], secret=hashlib.sha256(b'fixture-only private runtime key').digest(),
                        attachment_limit=2, total_limit=2**24, broker_limit=1024, deadline=time.monotonic()+5,
                        require_paused=require_paused, stop_writer=stop_fixture)
                with _checkpoint_transaction(manager.directory / _STATE_FILE, time.monotonic()+5) as (database, _):
                    if record.phase != 'retired' or _read_record(database) != record:
                        raise ValueError('Windows fixture did not persist retired checkpoint')
                retained = manager.directory / 'relay-checkpoints' / ('checkpoint-' + expected['OperationID'])
                if hashlib.sha256((retained/'manifest.json').read_bytes()).hexdigest() != record.manifest_digest:
                    raise ValueError('Windows fixture did not retain the matching manifest')
                return
            supervisor = ScopedSupervisor(channel)
            publisher = _RelayFinalCheckpointPublisher(manager, supervisor)
            record = publisher.publish(binding=binding, head=head, state_binding=expected['StateBinding'],
                                       attachment_limit=2, total_limit=2**24, broker_limit=1024, deadline=time.monotonic()+5)
            with _checkpoint_transaction(manager.directory / _STATE_FILE, time.monotonic()+5) as (database, _):
                if record.phase != 'final' or record != _read_record(database):
                    raise ValueError('interop did not persist the exact final checkpoint')
            if terminal_pid is not None:
                descriptor = os.pidfd_open(terminal_pid)
                try:
                    if select.select([channel], [], [], 0)[0]:
                        raise ValueError('terminal interop stream ended before the signal')
                    signal.pidfd_send_signal(descriptor, signal.SIGTERM)
                finally:
                    os.close(descriptor)
                if channel.recv(1) != b'':
                    raise ValueError('terminal interop unexpectedly released the writer')
            elif retained:
                publisher.resume(binding=binding, revision=record.revision, operation_id=record.request.operation_id,
                                 deadline=time.monotonic()+5)
            sys.stdout.buffer.write(supervisor.receipt)


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] in ('--interop', '--interop-retained'):
        interop(*sys.argv[2:], retained=sys.argv[1] == '--interop-retained')
    elif len(sys.argv) == 6 and sys.argv[1] == '--interop-terminal':
        interop(*sys.argv[2:5], retained=True, terminal_pid=int(sys.argv[5]))
    elif len(sys.argv) == 5 and sys.argv[1] == '--interop-windows-terminal':
        interop(*sys.argv[2:5], windows_terminal=True)
    else:
        unittest.main()
