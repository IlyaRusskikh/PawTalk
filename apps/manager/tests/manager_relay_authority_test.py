"""Host authority transition tests with synthetic verified Server observations."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest.mock import patch
import base64
import hashlib
import json
import hmac
import os
import select
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import time
import unittest
from io import BytesIO

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli, controller, release, runtime
from pawtalk_manager.config import save
from pawtalk_manager.relay_capacity_live_f import LiveRelayFObservation
from pawtalk_manager.relay_capacity_store import CapacityUnavailable


requires_linux_peer = unittest.skipUnless(sys.platform == 'linux' and hasattr(socket, 'SO_PEERCRED'),
                                         'Linux Unix peer credentials are required')
requires_linux_root = unittest.skipUnless(sys.platform == 'linux' and getattr(os, 'geteuid', lambda: -1)() == 0,
                                         'Linux root is required for the runtime socket permissions')
requires_linux_pidfd = unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open'),
                                          'Linux pidfd is required for the runtime process')


def socket_frame(payload):
    return struct.pack('>I', len(payload)) + payload


def observation_mac(secret, kind, request, *, protocol='observation'):
    head = request['head']
    fields = (f'pawtalk-relay-host-{protocol}-{kind}-v1', request['project'], request['relayId'],
              request['generation'], request['runtimeId'], request['nonce'], str(head['revision']),
              head['operation'], head['digest'], str(request['issuedAtMs']), str(request['expiresAtMs']))
    return fixture_mac(secret, fields)


def transition_mac(secret, kind, request, *, protocol='transition'):
    predecessor, successor = request['predecessor'], request['successor']
    fields = (f'pawtalk-relay-host-{protocol}-{kind}-v1', request['project'], request['relayId'],
              request['generation'], request['runtimeId'], request['nonce'], request['action'],
              str(predecessor['revision']), predecessor['operation'], predecessor['digest'],
              str(successor['revision']), successor['operation'], successor['digest'],
              str(request['issuedAtMs']), str(request['expiresAtMs']))
    return fixture_mac(secret, fields)


def reset_mac(secret, kind, request, *, protocol='reset'):
    head = request['head']
    fields = (f'pawtalk-relay-host-{protocol}-{kind}-v1', request['project'], request['relayId'],
              request['generation'], request['runtimeId'], request['nonce'], request['action'], request['previousRelayId'],
              request['previousGeneration'], str(head['revision']), head['operation'], head['digest'],
              str(request['issuedAtMs']), str(request['expiresAtMs']))
    return fixture_mac(secret, fields)


def reset_worker_receipt(secret, operation, binding, nonce, previous_relay_id, previous_generation, head):
    fields = (f'pawtalk-relay-reset-{operation}-v1', binding['project'], binding['relayId'], binding['generation'],
              binding['runtimeId'], nonce, previous_relay_id, previous_generation,
              str(head['revision']), head['operation'], head['digest'])
    return {'operation': operation, 'mac': fixture_mac(secret, fields)}


def fixture_mac(secret, fields):
    encoded = [field.encode('utf-8') for field in fields]
    frame = b''.join(struct.pack('>I', len(field)) + field for field in encoded)
    return hmac.new(secret, frame, 'sha256').hexdigest()


class FixtureRuntimeProcess:
    def __init__(self):
        self.peer = (os.getpid(), os.getuid(), os.getgid())
        self.exited = Event()

    def require_live(self):
        if self.exited.is_set():
            raise ValueError('fixture process has exited')


class RelayRecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manager = controller.Controller(self.root)
        self.authority = self.manager.relay_recovery
        self.manager.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.generation = '2' * 64
        digest = 'sha256:' + 'a' * 64
        windows = 'b' * 64
        self.installed = dict(project=self.project, image=release.IMAGE + '@' + digest,
                              windows={'sha256': windows})
        save(self.manager.state_file, self.installed)
        self.first = dict(revision=1, operation='3' * 64, digest='4' * 64)
        self.next = dict(revision=2, operation='5' * 64, digest='6' * 64)
        self.other = dict(revision=2, operation='7' * 64, digest='8' * 64)
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                                       {'compose': {digest: 2}, 'windows': {windows: 2}}))

    def provision(self):
        return self.authority.provision(self.generation, 2, self.first)

    def test_windows_native_floor_witness_blocks_python_writer(self):
        # A current Manager must not bypass a retained native lineage. Older
        # installed Managers still require a separate compatibility fence.
        self.authority.lineage = None
        with patch.object(controller, 'WINDOWS', True):
            self.provision()
            before = self.authority.path.read_bytes()
            for name in (release.RELAY_HOST_CUTOVER_FILE, release.RELAY_HOST_LINEAGE_FILE):
                with self.subTest(name=name):
                    witness = self.manager.directory / name
                    witness.write_bytes(b'partial or complete native migration')
                    try:
                        with self.assertRaisesRegex(ValueError, 'native Host authority'):
                            self.authority.prepare(self.project, self.generation, self.first, self.next)
                        with self.assertRaisesRegex(ValueError, 'native Host authority'):
                            self.authority._quarantine_restore_locked()
                        self.assertEqual(self.authority.path.read_bytes(), before)
                    finally:
                        witness.unlink()

    def test_windows_native_floor_witness_blocks_legacy_provision_before_marker(self):
        self.authority.lineage = None
        for name in (release.RELAY_HOST_CUTOVER_FILE, release.RELAY_HOST_LINEAGE_FILE):
            with self.subTest(name=name):
                witness = self.manager.directory / name
                witness.write_bytes(b'partial or complete native migration')
                with patch.object(controller, 'WINDOWS', True):
                    with self.assertRaisesRegex(ValueError, 'native Host authority'):
                        self.provision()
                witness.unlink()
        self.assertFalse(self.authority.path.exists())
        self.assertFalse((self.manager.directory / release.RELAY_PROVISIONED_FILE).exists())

    def snapshot(self):
        return self.authority.snapshot(self.project, self.generation)

    def observation_request(self, head=None, **changes):
        binding = dict(project=self.project, relayId='a' * 64, generation=self.generation, runtimeId='b' * 32)
        secret = bytes(range(32))
        request = dict(binding, head=dict(self.first if head is None else head), nonce='c' * 64,
                       issuedAtMs=1000, expiresAtMs=1200)
        request.update(changes)
        request['mac'] = observation_mac(secret, 'request', request)
        return binding, request, secret

    def transition_request(self, action, **changes):
        binding = dict(project=self.project, relayId='a' * 64, generation=self.generation, runtimeId='b' * 32)
        secret = bytes(range(32))
        request = dict(binding, action=action, predecessor=dict(self.first), successor=dict(self.next),
                       nonce='c' * 64, issuedAtMs=1000, expiresAtMs=6000)
        request.update(changes)
        request['mac'] = transition_mac(secret, 'request', request)
        return binding, request, secret

    def apply_transition(self, action, **changes):
        binding, request, secret = self.transition_request(action, **changes)
        self.assertEqual(self.authority.transition_runtime(binding, request, secret, 1000),
                         {'mac': transition_mac(secret, 'response', request)})

    @requires_linux_peer
    def test_exact_authority_socket_latches_f_for_explicit_capacity_identity(self):
        relay_id = 'a' * 64
        self.manager.directory.chmod(0o700)
        self.authority.provision(self.generation, 2, self.first, relay_id=relay_id)
        self.authority.prepare(self.project, self.generation, self.first, self.next)
        self.authority.finalize(self.project, self.generation, self.next)
        now = time.time_ns() // 1_000_000
        binding, request, secret = self.observation_request(head=self.next,
            issuedAtMs=now, expiresAtMs=now + 4000)
        request['mac'] = observation_mac(secret, 'request', request)
        process = FixtureRuntimeProcess()
        latch = LiveRelayFObservation(binding, secret, process)
        self.authority._live_f_observer = latch
        with self.assertRaises(CapacityUnavailable):
            latch.initialize_fresh(self.manager.directory)
        server, host = socket.socketpair()
        frame = json.dumps({'operation': 'observe', 'request': request},
                           separators=(',', ':')).encode()
        worker = Thread(target=self.authority.serve_runtime_connection,
                        args=(host, binding, secret, process.peer), kwargs={'_process': process})
        worker.start()
        with server:
            server.sendall(socket_frame(frame))
            server.shutdown(socket.SHUT_WR)
            size = int.from_bytes(server.recv(4), 'big')
            response = server.recv(size)
            self.assertEqual(json.loads(response), {'mac': observation_mac(secret, 'response', request)})
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        identity = latch.initialize_fresh(self.manager.directory)
        self.assertEqual(identity.current_scope()['relayID'], relay_id)
        with self.assertRaises(CapacityUnavailable):
            latch.initialize_fresh(self.manager.directory)

    @requires_linux_peer
    def test_capacity_identity_witness_expires_and_cannot_replay_or_override_f(self):
        relay_id = 'a' * 64
        self.manager.directory.chmod(0o700)
        self.authority.provision(self.generation, 2, self.first, relay_id=relay_id)
        self.authority.prepare(self.project, self.generation, self.first, self.next)
        self.authority.finalize(self.project, self.generation, self.next)
        now = time.time_ns() // 1_000_000
        binding, request, secret = self.observation_request(head=self.next,
            issuedAtMs=now, expiresAtMs=now + 4000)
        request['mac'] = observation_mac(secret, 'request', request)
        frame = json.dumps({'operation': 'observe', 'request': request}).encode()
        response = json.dumps(self.authority.observe_runtime(binding, request, secret, now)).encode()
        ticking = [0.0]
        process = FixtureRuntimeProcess()
        latch = LiveRelayFObservation(binding, secret, process, clock=lambda: ticking[0])
        with self.assertRaises(CapacityUnavailable):
            latch.record_authenticated_exchange(frame, json.dumps({'mac': '0' * 64}).encode())
        latch.record_authenticated_exchange(frame, response)
        with self.assertRaises(CapacityUnavailable):
            latch.record_authenticated_exchange(frame, response)
        ticking[0] = 5.0
        with self.assertRaises(CapacityUnavailable):
            latch.initialize_fresh(self.manager.directory)
        self.assertFalse((self.manager.directory.parent / 'pawtalk-host-identity').exists())

    @requires_linux_root
    def test_supervisor_exposes_explicit_live_f_operation_only_during_pinned_lifetime(self):
        relay_id = 'a' * 64
        self.manager.directory.chmod(0o700)
        self.authority.provision(self.generation, 2, self.first, relay_id=relay_id)
        runtime_root = self.root / 'capacity-identity-runtime'
        runtime_root.mkdir(mode=0o700)
        process = FixtureRuntimeProcess()

        @contextmanager
        def pin(_state, _config, _directory, **_options):
            yield process

        def serve(_listener, binding, secret, attached):
            self.assertIs(attached, process)
            observer = self.manager._capacity_live_f_observation
            self.assertIsNotNone(observer)
            self.assertFalse((self.manager.directory.parent / 'pawtalk-host-identity').exists())
            now = time.time_ns() // 1_000_000
            request = dict(binding, head=dict(self.first), nonce='e' * 64,
                           issuedAtMs=now, expiresAtMs=now + 4000)
            request['mac'] = observation_mac(secret, 'request', request)
            frame = json.dumps({'operation': 'observe', 'request': request}).encode()
            response = json.dumps(self.authority.observe_runtime(binding, request, secret, now)).encode()
            observer.record_authenticated_exchange(frame, response)
            identity = self.manager.initialize_installed_capacity_identity_from_live_f()
            self.assertEqual(identity.current_scope()['relayID'], relay_id)

        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', return_value={}),
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(self.authority, 'serve_runtime_process', side_effect=serve)):
            self.manager.serve_relay_authority(runtime_root, relay_id)
        self.assertIsNone(self.manager._capacity_live_f_observation)
        with self.assertRaises(CapacityUnavailable):
            self.manager.initialize_installed_capacity_identity_from_live_f()

    def test_runtime_transition_prepares_exact_heads_and_observes_clean_finalize_recovery(self):
        self.provision()
        with self.assertRaisesRegex(ValueError, 'pending transition'):
            self.apply_transition('finalize')
        with patch.object(controller, 'lock', wraps=controller.lock) as operation_lock:
            self.apply_transition('prepare')
            operation_lock.assert_called_once()
            self.assertEqual(operation_lock.call_args.args, (self.authority.lock_file,))
        prepared = self.authority.path.read_bytes()
        self.assertEqual(self.snapshot()['committed'], self.first)
        self.assertEqual(self.snapshot()['pending'], self.next)
        with patch.object(controller, 'save', side_effect=AssertionError('idempotent retry wrote the floor')):
            self.apply_transition('prepare', nonce='d' * 64)
        with self.assertRaisesRegex(ValueError, 'Another Relay authority transition is pending'):
            self.apply_transition('prepare', successor=self.other)
        with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
            self.apply_transition('prepare', predecessor=dict(self.first, digest='a' * 64))
        for changes in (dict(successor=self.other), dict(predecessor=dict(self.first, digest='a' * 64))):
            with self.assertRaisesRegex(ValueError, 'pending transition'):
                self.apply_transition('finalize', **changes)
        self.assertEqual(self.authority.path.read_bytes(), prepared)

        self.apply_transition('finalize')
        self.assertEqual(self.snapshot()['committed'], self.next)
        self.assertIsNone(self.snapshot()['pending'])
        clean = self.authority.path.read_bytes()
        for predecessor in (self.first, dict(self.first, digest='a' * 64)):
            with self.assertRaisesRegex(ValueError, 'pending transition'):
                self.apply_transition('finalize', nonce='e' * 64, predecessor=predecessor)
        binding, observation, secret = self.observation_request(head=self.next)
        self.assertEqual(self.authority.observe_runtime(binding, observation, secret, 1000),
                         {'mac': observation_mac(secret, 'response', observation)})
        binding, stale, secret = self.observation_request(head=self.first)
        with self.assertRaisesRegex(ValueError, 'committed authority'):
            self.authority.observe_runtime(binding, stale, secret, 1000)
        self.assertEqual(self.authority.finalize(self.project, self.generation, self.next)['committed'], self.next)
        self.assertEqual(self.authority.path.read_bytes(), clean)
        with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
            self.apply_transition('prepare')
        future = dict(revision=3, operation='9' * 64, digest='0' * 64)
        self.apply_transition('prepare', predecessor=self.next, successor=future)
        with self.assertRaisesRegex(ValueError, 'pending transition'):
            self.apply_transition('finalize')
        self.assertEqual(self.snapshot()['pending'], future)

    def test_runtime_transition_denies_forged_action_domains_heads_and_binding(self):
        self.provision()
        binding, prepare, secret = self.transition_request('prepare')
        original = self.authority.path.read_bytes()
        _, wrong_runtime, _ = self.transition_request('prepare', runtimeId='f' * 32)
        _, wrong_generation, _ = self.transition_request('prepare', generation='f' * 64)
        _, wrong_successor, _ = self.transition_request('prepare', successor=dict(self.next, revision=3))
        _, wrong_action, _ = self.transition_request('publish')
        for invalid in (dict(prepare, action='finalize'), dict(prepare, successor=self.other),
                        dict(prepare, predecessor=dict(self.first, extra=True)), wrong_successor, wrong_action,
                        dict(prepare, mac='a' * 64), dict(prepare, mac=transition_mac(secret, 'response', prepare)),
                        dict(prepare, mac=transition_mac(secret, 'request', prepare, protocol='observation')),
                        dict(prepare, extra=True), wrong_runtime, wrong_generation):
            with self.assertRaises(ValueError):
                self.authority.transition_runtime(binding, invalid, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'different installation or generation'):
            self.authority.transition_runtime(dict(binding, generation=wrong_generation['generation']), wrong_generation, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'host binding'):
            self.authority.transition_runtime(dict(binding, relayId='z' * 64), prepare, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'credential'):
            self.authority.transition_runtime(binding, prepare, bytes(32), 1000)
        with patch.object(controller, 'admin', return_value=False), self.assertRaises(PermissionError):
            self.authority.transition_runtime(binding, prepare, secret, 1000)
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.authority.transition_runtime(binding, prepare, secret, 1000)
        self.assertEqual(self.authority.path.read_bytes(), original)

    def test_runtime_transition_expiry_blocks_late_mutation_or_reply(self):
        self.provision()
        binding, request, secret = self.transition_request('prepare', expiresAtMs=1200)
        with self.assertRaisesRegex(ValueError, 'time window'):
            self.authority.transition_runtime(binding, request, secret, 1200)
        for clocks in ((10, 10.05, 10.21), (10, 10.05, 10.08, 10.21)):
            with (patch.object(controller, 'monotonic', side_effect=clocks),
                  patch.object(controller, 'lock', wraps=controller.lock) as operation_lock,
                  self.assertRaisesRegex(ValueError, 'transition expired')):
                self.authority.transition_runtime(binding, request, secret, 1000)
            self.assertAlmostEqual(operation_lock.call_args.kwargs['timeout'], 0.15)
            self.assertIsNone(self.snapshot()['pending'])

        with (patch.object(controller, 'monotonic', side_effect=(10, 10.05, 10.08, 10.09, 10.21)),
              self.assertRaisesRegex(ValueError, 'transition expired')):
            self.authority.transition_runtime(binding, request, secret, 1000)
        self.assertEqual(self.snapshot()['pending'], self.next, 'a durable write remains after a missed response window')
        self.apply_transition('prepare', nonce='d' * 64)

    def exchange_runtime_socket(self, wire, binding, secret, expected_peer=None, *, process=None):
        if expected_peer is None:
            expected_peer = (os.getpid(), os.getuid(), os.getgid())
        with TemporaryDirectory(dir=self.root) as directory:
            address = str(Path(directory) / 'host.sock')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                listener.bind(address)
                listener.listen(1)
                listener.settimeout(2)
                peer.settimeout(2)
                peer.connect(address)
                accepted, _ = listener.accept()
                with accepted:
                    peer.sendall(wire)
                    peer.shutdown(socket.SHUT_WR)
                    self.authority.serve_runtime_connection(accepted, binding, secret, expected_peer, _process=process)
                    self.assertEqual(accepted.fileno(), -1, 'the adapter owns and closes the accepted socket')
                    result = bytearray()
                    try:
                        while chunk := peer.recv(512):
                            result.extend(chunk)
                    except ConnectionResetError:
                        self.assertFalse(result, 'a denied request must not emit response bytes before reset')
                    return bytes(result)

    @requires_linux_peer
    def test_runtime_socket_authenticated_linux_observation_and_transition(self):
        self.provision()
        now = time.time_ns() // 1_000_000
        for operation, (binding, request, secret) in (
            ('observe', self.observation_request(issuedAtMs=now, expiresAtMs=now + 5000)),
            ('transition', self.transition_request('prepare', issuedAtMs=now, expiresAtMs=now + 5000)),
        ):
            wire = socket_frame(json.dumps({'operation': operation, 'request': request}).encode('utf-8'))
            response = self.exchange_runtime_socket(wire, binding, secret)
            self.assertGreater(len(response), 4)
            self.assertEqual(struct.unpack('>I', response[:4])[0], len(response) - 4)
            mac = observation_mac if operation == 'observe' else transition_mac
            self.assertEqual(json.loads(response[4:]), {'mac': mac(secret, 'response', request)})
        self.assertEqual(self.snapshot()['pending'], self.next)

    @requires_linux_peer
    def test_runtime_socket_rejects_each_wrong_linux_peer_credential_before_authority(self):
        self.provision()
        binding, request, secret = self.observation_request()
        wire = socket_frame(json.dumps({'operation': 'observe', 'request': request}).encode('utf-8'))
        pid, uid, gid = os.getpid(), os.getuid(), os.getgid()
        with (patch.object(self.authority, 'observe_runtime') as observe,
              patch.object(self.authority, 'transition_runtime') as transition):
            for peer in ((pid + 1, uid, gid), (pid, uid + 1, gid), (pid, uid, gid + 1),
                         (0, uid, gid), (pid, 2**32, gid), (pid, uid, -1)):
                with self.subTest(peer=peer):
                    self.assertEqual(self.exchange_runtime_socket(wire, binding, secret, peer), b'')
            accepted, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            with accepted, other:
                self.authority.serve_runtime_connection(accepted, binding, secret, (pid, uid, gid))
                self.assertEqual(accepted.fileno(), -1)
            observe.assert_not_called()
            transition.assert_not_called()

    @requires_linux_peer
    def test_runtime_socket_rejects_invalid_frames_before_authority(self):
        self.provision()
        binding, request, secret = self.observation_request()
        encoded = json.dumps({'operation': 'observe', 'request': request}).encode('utf-8')
        valid_frame = socket_frame(encoded)
        invalid = {
            'empty EOF': b'', 'short header': valid_frame[:3], 'short body': valid_frame[:-1],
            'zero length': struct.pack('>I', 0), 'too long': struct.pack('>I', 4097),
            'bad UTF-8': socket_frame(b'\xff'), 'bad JSON': socket_frame(b'{'),
            'unexpected envelope field': socket_frame(b'{"operation":"observe","request":{},"extra":0}'),
            'duplicate operation': socket_frame(b'{"operation":"observe","operation":"transition","request":{}}'),
            'nested duplicate': socket_frame(b'{"operation":"observe","request":{"head":{"digest":1,"digest":2}}}'),
            'non-JSON constant': socket_frame(b'{"operation":"observe","request":{"value":NaN}}'),
            'invalid operation': socket_frame(b'{"operation":"finalize","request":{}}'),
            'invalid request shape': socket_frame(b'{"operation":"observe","request":[]}'),
            'trailing data': valid_frame + b'x', 'second request': valid_frame + valid_frame,
        }
        with (patch.object(self.authority, 'observe_runtime') as observe,
              patch.object(self.authority, 'transition_runtime') as transition):
            for reason, wire in invalid.items():
                with self.subTest(reason=reason):
                    self.assertEqual(self.exchange_runtime_socket(wire, binding, secret), b'')
            observe.assert_not_called()
            transition.assert_not_called()

    @requires_linux_peer
    def test_runtime_socket_deadline_covers_request_processing_and_response(self):
        binding, request, secret = self.observation_request()
        wire = socket_frame(json.dumps({'operation': 'observe', 'request': request}).encode('utf-8'))
        with (patch.object(controller, 'monotonic', side_effect=(10, 10.1, 10.2, 10.3, 15)),
              patch.object(self.authority, 'observe_runtime') as observe):
            self.assertEqual(self.exchange_runtime_socket(wire, binding, secret), b'')
            observe.assert_not_called()
        with (patch.object(controller, 'monotonic', side_effect=(10, 10.1, 10.2, 10.3, 10.4, 15)),
              patch.object(self.authority, 'observe_runtime', return_value={'mac': 'a' * 64}) as observe):
            self.assertEqual(self.exchange_runtime_socket(wire, binding, secret), b'')
            self.assertEqual(observe.call_args.kwargs, {'_connection_deadline': 15})

    @requires_linux_peer
    def test_runtime_process_death_while_waiting_for_lock_does_not_read_or_mutate_authority(self):
        self.provision()
        now = time.time_ns() // 1_000_000
        binding, request, secret = self.transition_request('prepare', issuedAtMs=now, expiresAtMs=now + 5000)
        wire = socket_frame(json.dumps({'operation': 'transition', 'request': request}).encode('utf-8'))
        process = FixtureRuntimeProcess()
        waiting = Event()
        original = self.authority.path.read_bytes()
        operation_lock = controller.lock

        def queued_lock(*args, **kwargs):
            waiting.set()
            return operation_lock(*args, **kwargs)

        with (ThreadPoolExecutor(max_workers=1) as pool,
              patch.object(controller, 'lock', side_effect=queued_lock),
              patch.object(self.authority, '_read', wraps=self.authority._read) as read,
              patch.object(controller, 'save', wraps=save) as write):
            with operation_lock(self.authority.lock_file):
                future = pool.submit(self.exchange_runtime_socket, wire, binding, secret, process=process)
                self.assertTrue(waiting.wait(2), 'peer never reached the held authority lock')
                process.exited.set()
            self.assertEqual(future.result(timeout=2), b'')
            read.assert_not_called()
            write.assert_not_called()
        self.assertEqual(self.authority.path.read_bytes(), original)
        self.assertIsNone(self.snapshot()['pending'])

    @requires_linux_peer
    def test_runtime_process_death_during_durable_write_suppresses_signed_reply(self):
        self.provision()
        now = time.time_ns() // 1_000_000
        binding, request, secret = self.transition_request('prepare', issuedAtMs=now, expiresAtMs=now + 5000)
        wire = socket_frame(json.dumps({'operation': 'transition', 'request': request}).encode('utf-8'))
        process = FixtureRuntimeProcess()

        def save_then_exit(file, record):
            process.exited.set()
            save(file, record)

        with patch.object(controller, 'save', side_effect=save_then_exit) as write:
            self.assertEqual(self.exchange_runtime_socket(wire, binding, secret, process=process), b'')
            write.assert_called_once()
        self.assertEqual(self.snapshot()['committed'], self.first)
        self.assertEqual(self.snapshot()['pending'], self.next, 'an already-started durable write survived process death')
        with patch.object(self.authority, 'transition_runtime') as handler:
            self.assertEqual(self.exchange_runtime_socket(wire, binding, secret, process=process), b'')
            handler.assert_not_called()

    @requires_linux_pidfd
    def test_runtime_process_service_stops_on_kernel_pidfd_exit(self):
        binding, _, secret = self.observation_request()
        waiting = Event()
        actual_poll = select.poll
        observed_events = []

        class Watcher:
            def __init__(self):
                self.kernel = actual_poll()

            def register(self, fd, events):
                self.kernel.register(fd, events)

            def poll(self):
                if observed_events:
                    raise AssertionError('runtime returned to poll after the tracked process exited')
                waiting.set()
                events = self.kernel.poll(3000)
                if not events:
                    raise AssertionError('kernel pidfd never became ready')
                observed_events.extend(events)
                return events

        class TrackedChild:
            def __init__(self, pid, fd):
                self.peer = (pid, os.getuid(), os.getgid())
                self.fd = fd

            def fileno(self):
                return self.fd

            def require_live(self):
                if select.select([self.fd], [], [], 0)[0]:
                    raise ValueError('fixture child has exited')

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.root / 'host.sock'))
            listener.listen()
            child = subprocess.Popen([sys.executable, '-B', '-c', 'import sys; sys.stdin.buffer.read(1)'],
                                     stdin=subprocess.PIPE)
            try:
                fd = os.pidfd_open(child.pid)
                try:
                    with ThreadPoolExecutor(max_workers=1) as pool, patch.object(controller.select, 'poll', Watcher):
                        future = pool.submit(self.authority.serve_runtime_process, listener, binding, secret,
                                             TrackedChild(child.pid, fd))
                        try:
                            self.assertTrue(waiting.wait(2), 'runtime service did not reach the kernel poll')
                        finally:
                            child.stdin.close()
                            try:
                                child.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                child.kill()
                                child.wait(timeout=2)
                        future.result(timeout=2)
                    self.assertEqual([ready_fd for ready_fd, _ in observed_events], [fd])
                    self.assertNotEqual(listener.fileno(), -1, 'the outer runtime scope still owns the listener')
                finally:
                    os.close(fd)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=2)
                child.stdin.close()

    @requires_linux_root
    def test_supervised_capacity_listener_binds_only_the_attached_process(self):
        from pawtalk_manager.relay_capacity_wire import NeutralCapacityWire, neutral_runtime_ids
        relay_id = 'c' * 64
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(controller.secrets, 'token_hex', return_value=self.first['operation']),
              patch.object(self.manager.runtime, 'relay_genesis_plan', return_value=json.dumps(self.first).encode())):
            self.manager.provision_relay_authority(relay_id, self.generation)
        runtime_root = self.root / 'capacity-run'
        runtime_root.mkdir(mode=0o700)
        attached = object()
        observed = []

        def start(_state, _config, _directory, _binding, **options):
            capacity = options['capacity_directory']
            self.assertTrue((capacity / 'capacity.sock').is_socket())
            self.assertEqual(len((capacity / 'runtime.key').read_bytes()), 32)
            observed.append(('launch', capacity))

        @contextmanager
        def pin(_state, _config, _directory, **options):
            self.assertEqual(options['capacity_directory'], observed[0][1])
            observed.append(('attached', options['runtime_binding']))
            yield attached

        def factory(process, binding, key, runtime_id, session):
            self.assertIs(process, attached)
            self.assertEqual((runtime_id, session), neutral_runtime_ids(binding, key))
            observed.append(('factory', runtime_id))
            return NeutralCapacityWire(key, lambda *_: False, lambda *_: False)

        def serve_capacity(listener, wire, process, cancellation):
            self.assertIs(process, attached)
            self.assertEqual(wire.key, (observed[0][1] / 'runtime.key').read_bytes())
            self.assertTrue(listener.fileno() >= 0)
            observed.append(('capacity', cancellation.is_set()))

        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=start),
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(self.authority, 'serve_runtime_process', return_value=None),
              patch('pawtalk_manager.relay_capacity_wire.serve_neutral_capacity_process',
                    side_effect=serve_capacity)):
            self.manager.serve_relay_authority(runtime_root, relay_id, capacity_wire_factory=factory)
        self.assertEqual([kind for kind, _ in observed], ['launch', 'attached', 'factory', 'capacity'])
        self.assertEqual({entry.name for entry in runtime_root.iterdir()},
                         {'capacity', 'capacity-owner.lock'})

    @requires_linux_root
    def test_unavailable_neutral_listener_preserves_community_launch(self):
        relay_id = 'c' * 64
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(controller.secrets, 'token_hex', return_value=self.first['operation']),
              patch.object(self.manager.runtime, 'relay_genesis_plan', return_value=json.dumps(self.first).encode())):
            self.manager.provision_relay_authority(relay_id, self.generation)
        runtime_root = self.root / 'capacity-unavailable'
        runtime_root.mkdir(mode=0o700)
        launches = []
        def start(_state, _config, _directory, _binding, **options):
            self.assertNotIn('capacity_directory', options)
            launches.append(True)
        @contextmanager
        def pin(_state, _config, _directory, **options):
            self.assertNotIn('capacity_directory', options)
            yield object()
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=start),
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(self.authority, 'serve_runtime_process', return_value=None),
              patch('pawtalk_manager.relay_capacity_wire.neutral_capacity_listener',
                    side_effect=ValueError('bad capacity endpoint'))):
            self.manager.serve_relay_authority(runtime_root, relay_id,
                capacity_wire_factory=lambda *_: self.fail('unavailable capacity lane was used'))
        self.assertEqual(launches, [True])

    @requires_linux_root
    def test_capacity_prelaunch_failure_retries_only_closed_observer_without_mount(self):
        relay_id = 'c' * 64
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(controller.secrets, 'token_hex', return_value=self.first['operation']),
              patch.object(self.manager.runtime, 'relay_genesis_plan', return_value=json.dumps(self.first).encode())):
            self.manager.provision_relay_authority(relay_id, self.generation)
        runtime_root = self.root / 'capacity-prelaunch'
        runtime_root.mkdir(mode=0o700)
        @contextmanager
        def pin(_state, _config, _directory, **options):
            self.assertNotIn('capacity_directory', options)
            yield object()
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=[
                  runtime.RelayCapacityPrelaunchUnavailable('source lost'), {}]) as start,
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(self.authority, 'serve_runtime_process', return_value=None)):
            self.manager.serve_relay_authority(runtime_root, relay_id,
                capacity_wire_factory=lambda *_: self.fail('capacity factory was used after fallback'),
                capacity_observation_only=True)
        self.assertEqual(start.call_count, 2)
        self.assertIn('capacity_directory', start.call_args_list[0].kwargs)
        self.assertNotIn('capacity_directory', start.call_args_list[1].kwargs)
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay',
                           return_value={runtime.RELAY_CAPACITY_FALLBACK_MARKER: True}) as start,
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(self.authority, 'serve_runtime_process', return_value=None)):
            self.manager.serve_relay_authority(runtime_root, relay_id,
                capacity_wire_factory=lambda *_: self.fail('partial-launch fallback reused capacity'),
                capacity_observation_only=True)
        self.assertEqual(start.call_count, 1)
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=ValueError('unrelated startup')) as start,
              self.assertRaisesRegex(ValueError, 'unrelated startup')):
            self.manager.serve_relay_authority(runtime_root, relay_id,
                capacity_wire_factory=lambda *_: None, capacity_observation_only=True)
        self.assertEqual(start.call_count, 1)

    @requires_linux_root
    def test_supervised_relay_launch_releases_operation_lock_and_rotates_credentials(self):
        relay_id = 'c' * 64
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(controller.secrets, 'token_hex', return_value=self.first['operation']),
              patch.object(self.manager.runtime, 'relay_genesis_plan', return_value=json.dumps(self.first).encode())):
            self.manager.provision_relay_authority(relay_id, self.generation)
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        launches = []
        served = []
        guarded = []
        process = object()

        def launch_guard():
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with controller.lock(self.authority.lock_file, timeout=0):
                    self.fail('supervisor launch guard ran without operation.lock')
            guarded.append(True)

        def start(state, config, run_directory, binding, **bootstrap):
            self.assertEqual(state['project'], self.project)
            self.assertEqual(binding['generation'], self.generation)
            self.assertEqual(binding['relayId'], relay_id)
            self.assertTrue((run_directory / 'authority.sock').is_socket())
            launches.append((run_directory, dict(binding), (run_directory / 'runtime.key').read_bytes(), bootstrap))

        @contextmanager
        def pin(state, config, run_directory, *, runtime_binding):
            self.assertEqual(runtime_binding, launches[-1][1])
            self.assertEqual(launches[-1][0], run_directory)
            yield process

        def serve(listener, binding, secret, leased_process):
            self.assertIs(leased_process, process)
            self.assertEqual(binding, launches[-1][1])
            self.assertEqual(secret, launches[-1][2])
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with controller.lock(self.manager.directory / 'relay-supervisor.lock', timeout=0):
                    self.fail('a second supervisor acquired the running launch')
            # A callback must be able to take the authority lock after launch.
            with controller.lock(self.authority.lock_file, timeout=0.25):
                served.append(binding['runtimeId'])
            if len(served) == 1:
                request = dict(binding, head=self.first, nonce='9' * 64, issuedAtMs=1000, expiresAtMs=6000)
                request['mac'] = observation_mac(secret, 'request', request, protocol='genesis')
                self.assertEqual(self.authority.authorize_genesis_runtime(binding, request, secret, 1000),
                                 {'mac': observation_mac(secret, 'response', request, protocol='genesis')})

        with patch.object(self.manager, 'config', return_value={}), patch.object(
                self.manager.runtime, 'start_relay', side_effect=start, create=True) as started, patch.object(
                    self.manager.runtime, 'relay_process', side_effect=pin), patch.object(
                        self.authority, 'serve_runtime_process', side_effect=serve):
            self.manager.serve_relay_authority(runtime_root, relay_id, launch_guard=launch_guard)
            self.manager.serve_relay_authority(runtime_root, relay_id, launch_guard=launch_guard)
            self.assertEqual(started.call_count, 2)
            with self.assertRaisesRegex(ValueError, 'different Relay identity'):
                self.manager.serve_relay_authority(runtime_root, 'e' * 64)
            self.assertEqual(started.call_count, 2)
            self.authority.prepare(self.project, self.generation, self.first, self.next)
            with self.assertRaisesRegex(ValueError, 'pending Relay checkpoint'):
                self.manager.serve_relay_authority(runtime_root, relay_id)
            self.assertEqual(started.call_count, 2)
            self.authority.finalize(self.project, self.generation, self.next)
            self.manager.serve_relay_authority(runtime_root, relay_id, launch_guard=launch_guard)
            self.assertEqual(started.call_count, 3)
        self.assertEqual(len(set(served)), 3)
        self.assertEqual(guarded, [True] * 3)
        self.assertEqual([launch[3] for launch in launches], [
            {'genesis_operation': self.first['operation']}, {}, {},
        ])
        self.assertNotEqual(launches[0][0], launches[1][0])
        self.assertNotEqual(launches[0][2], launches[1][2])
        self.assertEqual(list(runtime_root.iterdir()), [])

    @requires_linux_root
    def test_prelaunch_refuses_legacy_supervisor_before_socket_or_room_replacement(self):
        self.explicit_genesis_fixture()
        relay_id = self.manager.registered_relay_id()
        root = self.root / 'not-created-runtime'
        marker = self.manager.directory / release.RELAY_DENY_POLICY_MARKER
        record = release.read_relay_recovery_floor(self.manager.directory)
        artifact = self.installed['image'].split('@', 1)[1]
        with (patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {artifact: 3}, 'windows': {}}),
              patch.object(self.authority, 'runtime_socket', side_effect=AssertionError('Legacy launch reached the socket')) as socket,
              patch.object(self.manager.runtime, 'start_relay') as start,
              patch.object(self.manager, 'config') as config):
            for floor, files in ((3, ()), (2, (marker,))):
                with self.subTest(floor=floor):
                    save(self.authority.path, dict(record, minimumProtocol=floor))
                    for file in files:
                        file.write_bytes(b'preserved activation evidence')
                    before = self.authority.path.read_bytes()
                    self.assertEqual(self.manager.registered_relay_id(), relay_id)
                    with self.assertRaisesRegex(ValueError, 'requires the negotiated deny policy bridge'):
                        self.manager.registered_relay_id(legacy_launch=True)
                    expected = ('clean registered Host Anchor' if floor == 3
                                else 'requires the negotiated deny policy bridge')
                    with self.assertRaisesRegex(ValueError, expected):
                        self.manager.serve_relay_authority(root, relay_id)
                    self.assertEqual(self.authority.path.read_bytes(), before)
            config.assert_not_called()
            socket.assert_not_called()
            start.assert_not_called()
            self.assertFalse(root.exists())

    @requires_linux_root
    def test_supervised_checkpoint_joins_before_closing_scoped_resources(self):
        self.explicit_genesis_fixture()
        relay_id = self.manager.registered_relay_id()
        runtime_root, workspace = self.root / 'run', self.root / 'checkpoint-workspace'
        runtime_root.mkdir(mode=0o700)
        workspace.mkdir(mode=0o700)
        state_binding = hashlib.sha256(self.manager.state_file.read_bytes()).hexdigest()
        for fault in (None, 'authority', 'checkpoint'):
            with self.subTest(fault=fault):
                started_job, finished_job = Event(), Event()
                launched = {}
                listeners = []
                process = FixtureRuntimeProcess()

                def stage(binding):
                    launched['binding'] = dict(binding)
                    directory = workspace / ('checkpoint-stage-' + binding['runtimeId'])
                    directory.mkdir(mode=0o700)
                    os.chown(directory, 65532, 65532)
                    launched['stage'] = directory
                    binding['runtimeId'] = '0' * 32  # The private job gets its own copy.
                    return directory

                def start(_state, _config, directory, binding, **options):
                    self.assertEqual(binding, launched['binding'])
                    self.assertEqual(options['checkpoint_directory'], launched['stage'])
                    self.assertEqual(options['checkpoint_state_binding'], state_binding)
                    self.assertEqual({item.name for item in directory.iterdir()}, {'runtime.key', 'authority.sock'})
                    launched['directory'] = directory
                    launched['secret'] = (directory / 'runtime.key').read_bytes()

                @contextmanager
                def pin(_state, _config, directory, *, checkpoint_directory, checkpoint_state_binding, checkpoint_binding, runtime_binding):
                    self.assertEqual(runtime_binding, launched['binding'])
                    self.assertEqual(directory, launched['directory'])
                    self.assertEqual(checkpoint_directory, launched['stage'])
                    self.assertEqual(checkpoint_state_binding, state_binding)
                    self.assertEqual(checkpoint_binding, launched['binding'])
                    self.assertFalse((directory / 'checkpoint.sock').exists())
                    try:
                        yield process
                    finally:
                        self.assertTrue(finished_job.is_set())
                        self.assertEqual([item.fileno() for item in listeners], [-1])
                        self.assertFalse((directory / 'checkpoint.sock').exists())

                def ready():
                    self.assertTrue((launched['directory'] / 'checkpoint.sock').is_socket())

                def job(listener, current, binding, secret, installed_digest, cancellation):
                    listeners.append(listener)
                    self.assertIs(current, process)
                    self.assertEqual(binding, launched['binding'])
                    self.assertEqual(secret, launched['secret'])
                    self.assertEqual(installed_digest, state_binding)
                    binding['runtimeId'] = '0' * 32
                    with controller.lock(self.authority.lock_file, timeout=1):
                        started_job.set()
                    self.assertTrue(cancellation.wait(timeout=2))
                    self.assertGreaterEqual(listener.fileno(), 0)
                    current.require_live()
                    finished_job.set()
                    if fault == 'checkpoint':
                        raise RuntimeError('fixture checkpoint failure')

                def serve(listener, binding, secret, current):
                    self.assertTrue(started_job.wait(timeout=2))
                    self.assertFalse(finished_job.is_set())
                    self.assertIsNot(listener, listeners[0])
                    self.assertIs(current, process)
                    self.assertEqual(binding, launched['binding'])
                    self.assertEqual(secret, launched['secret'])
                    if fault == 'authority':
                        raise RuntimeError('fixture authority failure')

                with (patch.object(self.manager, 'config', return_value={}),
                      patch.object(self.manager.runtime, 'start_relay', side_effect=start),
                      patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
                      patch.object(self.authority, 'serve_runtime_process', side_effect=serve)):
                    check = self.assertRaisesRegex(RuntimeError, f'fixture {fault} failure') if fault else nullcontext()
                    with check:
                        self.manager.serve_relay_authority(runtime_root, relay_id, on_ready=ready,
                                                           checkpoint_stage=stage, checkpoint_job=job)
                self.assertEqual(len(listeners), 1)
                self.assertTrue(launched['stage'].is_dir())
                self.assertFalse(launched['directory'].exists())

    @requires_linux_root
    def test_failed_checkpoint_worker_unlinks_offer_while_authority_remains_live(self):
        from pawtalk_manager import relay_checkpoint_wire

        self.explicit_genesis_fixture()
        relay_id = self.manager.registered_relay_id()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        process = FixtureRuntimeProcess()
        original_listener = relay_checkpoint_wire.relay_compose_checkpoint_listener
        closed = Event()
        paths = []

        @contextmanager
        def watch_listener(directory):
            paths.append(directory)
            try:
                with original_listener(directory) as listener:
                    yield listener
            finally:
                closed.set()

        def failed_job(*_args):
            raise RuntimeError('fixture checkpoint failed while Server stayed alive')

        def serve(listener, _binding, _secret, current):
            self.assertTrue(closed.wait(timeout=2))
            self.assertFalse((paths[0] / 'checkpoint.sock').exists())
            self.assertTrue((paths[0] / 'authority.sock').is_socket())
            self.assertGreaterEqual(listener.fileno(), 0)
            self.assertIs(current, process)
            current.require_live()

        stage = self.root / 'checkpoint-stage-fixture'
        stage.mkdir()
        with (patch.object(self.manager, 'config', return_value={}), patch.object(self.manager.runtime, 'start_relay'),
              patch.object(self.manager.runtime, 'relay_process', return_value=nullcontext(process)),
              patch.object(relay_checkpoint_wire, 'relay_compose_checkpoint_listener', side_effect=watch_listener),
              patch.object(self.authority, 'serve_runtime_process', side_effect=serve),
              self.assertRaisesRegex(RuntimeError, 'checkpoint failed while Server stayed alive')):
            self.manager.serve_relay_authority(runtime_root, relay_id, checkpoint_stage=lambda _binding: stage,
                                               checkpoint_job=failed_job)
        self.assertTrue(stage.is_dir())

    @requires_linux_root
    def test_supervised_checkpoint_requires_a_paired_nonempty_stage_factory(self):
        self.explicit_genesis_fixture()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        relay_id = self.manager.registered_relay_id()
        with patch.object(self.manager.runtime, 'start_relay') as launch:
            for options in (dict(checkpoint_stage=lambda binding: runtime_root), dict(checkpoint_job=lambda *_: None),
                            dict(checkpoint_stage=runtime_root, checkpoint_job=lambda *_: None)):
                with self.assertRaisesRegex(ValueError, 'enabled together'):
                    self.manager.serve_relay_authority(runtime_root, relay_id, **options)
            with patch.object(self.manager, 'config', return_value={}):
                with self.assertRaisesRegex(ValueError, 'factory did not supply'):
                    self.manager.serve_relay_authority(runtime_root, relay_id, checkpoint_stage=lambda binding: None,
                                                       checkpoint_job=lambda *_: None)
            launch.assert_not_called()
        self.assertEqual(list(runtime_root.iterdir()), [])

    @requires_linux_root
    def test_supervised_checkpoint_rejects_installed_state_substitution_before_launch(self):
        self.explicit_genesis_fixture()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        relay_id = self.manager.registered_relay_id()

        def stage(_binding):
            save(self.manager.state_file, dict(self.installed, identity='changed during qualification'))
            return self.root / 'unused-checkpoint-stage'

        with (patch.object(self.manager.runtime, 'start_relay') as launch, patch.object(self.manager, 'config', return_value={}),
              self.assertRaisesRegex(ValueError, 'installed Server state changed')):
            self.manager.serve_relay_authority(runtime_root, relay_id, checkpoint_stage=stage, checkpoint_job=lambda *_: None)
        launch.assert_not_called()
        self.assertEqual(list(runtime_root.iterdir()), [])

    @requires_linux_root
    @requires_linux_pidfd
    def test_supervisor_publishes_ready_after_pin_and_revokes_authority_on_exit_and_restart(self):
        self.explicit_genesis_fixture()
        self.manager.directory.chmod(0o700)
        relay_id = self.manager.registered_relay_id()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        lifetimes = []
        children = []
        witness_recorded = Event()
        witness_outcomes = []
        original_record = LiveRelayFObservation.record_authenticated_exchange

        def record_witness(observation, request, response):
            try:
                result = original_record(observation, request, response)
                witness_outcomes.append('accepted')
                return result
            except (OSError, ValueError):
                witness_outcomes.append('refused')
                raise
            finally:
                witness_recorded.set()

        child_program = """
import socket, sys
directory = '/proc/self/fd/' + sys.argv[1]
size = int.from_bytes(sys.stdin.buffer.read(4), 'big')
request = sys.stdin.buffer.read(size)
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(3)
    client.connect(directory + '/authority.sock')
    client.sendall(size.to_bytes(4, 'big') + request)
    client.shutdown(socket.SHUT_WR)
    with client.makefile('rb') as response:
        size = int.from_bytes(response.read(4), 'big')
        body = response.read(size)
        sys.stdout.buffer.write(size.to_bytes(4, 'big') + body)
        sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
"""

        def start(_state, _config, directory, binding, **_options):
            lifetimes.append((directory, binding, (directory / 'runtime.key').read_bytes()))

        @contextmanager
        def pin(_state, _config, directory, *, runtime_binding):
            self.assertEqual(runtime_binding, lifetimes[-1][1])
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                child = subprocess.Popen([sys.executable, '-B', '-c', child_program, str(directory_fd)],
                                         user=65532, group=65532, pass_fds=(directory_fd,),
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                children.append(child)
                self.addCleanup(child.stdin.close)
                self.addCleanup(child.stdout.close)
                process = runtime.RelayRuntimeProcess(child.pid)
                try:
                    yield process
                finally:
                    process.close()
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=3)
            finally:
                os.close(directory_fd)

        # Substitute only container creation and identity lookup. The callback,
        # notification, framed transport, peer identity and pidfd are real.
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=start),
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(LiveRelayFObservation, 'record_authenticated_exchange', record_witness),
              socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify,
              ThreadPoolExecutor(max_workers=1) as executor):
            notify_path = str(self.root / 'notify.sock')
            notify.bind(notify_path)
            notify.settimeout(5)
            for operation, protocol in (('genesis', 'genesis'), ('observe', 'observation')):
                future = executor.submit(self.manager.serve_relay_authority, runtime_root, relay_id,
                                         preserve_mount=True, on_ready=lambda: cli._notify_relay_supervisor_ready(notify_path))
                try:
                    self.assertEqual(notify.recv(32), b'READY=1')
                    self.assertEqual(len(children), len(lifetimes))
                    directory, binding, secret = lifetimes[-1]
                    # The manager owns its protected run directory. The child
                    # accesses that isolated directory through the inherited fd.
                    now = time.time_ns() // 1_000_000
                    request = dict(binding, head=self.first, nonce='9' * 64, issuedAtMs=now, expiresAtMs=now + 5000)
                    request['mac'] = observation_mac(secret, 'request', request, protocol=protocol)
                    child = children[-1]
                    witness_recorded.clear()
                    child.stdin.write(socket_frame(json.dumps({'operation': operation, 'request': request}).encode()))
                    child.stdin.flush()
                    received_size = int.from_bytes(child.stdout.read(4), 'big')
                    received = child.stdout.read(received_size)
                    self.assertEqual(json.loads(received), {'mac': observation_mac(secret, 'response', request, protocol=protocol)})
                    self.assertTrue(witness_recorded.wait(2), 'Host did not finish live-F witness attempt')
                    if operation == 'genesis':
                        self.assertEqual(witness_outcomes[-1], 'refused')
                        with self.assertRaises(CapacityUnavailable):
                            self.manager.initialize_installed_capacity_identity_from_live_f()
                    else:
                        self.assertEqual(witness_outcomes[-1], 'accepted')
                        identity = self.manager.initialize_installed_capacity_identity_from_live_f()
                        self.assertEqual(identity.current_scope()['relayGeneration'], self.generation)
                        with self.assertRaises(CapacityUnavailable):
                            self.manager.initialize_installed_capacity_identity_from_live_f()
                    child.stdin.write(b'x')
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=3), 0)
                finally:
                    if children:
                        children[-1].stdin.close()
                    future.result(timeout=5)
                self.assertEqual(list(directory.iterdir()), [])
                snapshot = self.snapshot()
                self.assertEqual(snapshot['committed'], self.first)
                self.assertNotIn('genesisAvailable', snapshot)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
                    with self.assertRaises(FileNotFoundError):
                        stale.connect(str(directory / 'authority.sock'))
            self.assertNotEqual(lifetimes[0][1]['runtimeId'], lifetimes[1][1]['runtimeId'])
            self.assertNotEqual(lifetimes[0][2], lifetimes[1][2])
            missing_notify_path = str(self.root / 'missing-notify.sock')
            with self.assertRaisesRegex(ValueError, 'negotiated capacity policy bridge'):
                self.manager.serve_relay_authority(runtime_root, relay_id, preserve_mount=True,
                                                  on_ready=lambda: cli._notify_relay_supervisor_ready(missing_notify_path))
            self.assertIsNotNone(children[-1].poll())
            self.assertEqual(list(lifetimes[-1][0].iterdir()), [])
            notify.setblocking(False)
            with self.assertRaises(BlockingIOError):
                notify.recv(32)

    @requires_linux_root
    def test_registered_supervisor_preserves_only_empty_mount_sources_on_exit(self):
        self.explicit_genesis_fixture()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        relay_id = self.manager.registered_relay_id()
        launched = []
        listeners = []

        def start(_state, _config, directory, _binding, **_options):
            self.assertEqual({entry.name for entry in directory.iterdir()}, {'authority.sock', 'runtime.key'})
            launched.append(directory)

        @contextmanager
        def pin(_state, _config, _directory, *, runtime_binding):
            self.assertEqual(runtime_binding['relayId'], relay_id)
            yield object()

        def serve(listener, _binding, _secret, _process):
            listeners.append(listener)
            if len(listeners) == 2:
                raise RuntimeError('synthetic supervisor failure after launch')

        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=start),
              patch.object(self.manager.runtime, 'relay_process', side_effect=pin),
              patch.object(self.authority, 'serve_runtime_process', side_effect=serve)):
            self.manager.serve_relay_authority(runtime_root, relay_id, preserve_mount=True)
            with self.assertRaisesRegex(RuntimeError, 'supervisor failure'):
                self.manager.serve_relay_authority(runtime_root, relay_id, preserve_mount=True)
            with self.assertRaisesRegex(ValueError, 'different Relay identity'):
                self.manager.serve_relay_authority(runtime_root, 'f' * 64, preserve_mount=True)
        self.assertEqual(len(set(launched)), 2)
        self.assertEqual(set(runtime_root.iterdir()), set(launched))
        self.assertEqual([listener.fileno() for listener in listeners], [-1, -1])
        for directory in launched:
            info = directory.lstat()
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 65532, 0o750))
            self.assertEqual(list(directory.iterdir()), [])

    @requires_linux_root
    def test_runtime_socket_bootstrap_private_layout_live_socket_and_fresh_runs(self):
        runtime_root = self.root / 'ipc'
        runtime_root.mkdir(mode=0o700)
        server_gid = 65534

        def expect_mode(path, kind, mode, gid):
            info = path.lstat()
            self.assertTrue(kind(info.st_mode))
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, gid, mode))

        with self.authority.runtime_socket(runtime_root, server_gid) as (run, listener, secret):
            self.assertEqual(run.parent, runtime_root)
            self.assertEqual({entry.name for entry in run.iterdir()}, {'authority.sock', 'runtime.key'})
            self.assertEqual(stat.S_IMODE(runtime_root.stat().st_mode), 0o700)
            expect_mode(run, stat.S_ISDIR, 0o750, server_gid)
            expect_mode(run / 'runtime.key', stat.S_ISREG, 0o640, server_gid)
            expect_mode(run / 'authority.sock', stat.S_ISSOCK, 0o660, server_gid)
            self.assertEqual((run / 'runtime.key').read_bytes(), secret)
            self.assertEqual(len(secret), 32)
            self.assertNotEqual(secret, bytes(32))
            listener.settimeout(2)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                peer.settimeout(2)
                peer.connect(str(run / 'authority.sock'))
                accepted, _ = listener.accept()
                with accepted:
                    peer.sendall(b'local fixture')
                    self.assertEqual(accepted.recv(64), b'local fixture')
        self.assertEqual(listener.fileno(), -1)
        self.assertFalse(run.exists())
        with self.authority.runtime_socket(runtime_root, server_gid) as (next_run, _, next_secret):
            self.assertNotEqual(next_run, run)
            self.assertNotEqual(next_secret, secret)
        self.assertEqual(list(runtime_root.iterdir()), [])

    @requires_linux_root
    def test_runtime_socket_bootstrap_denies_bad_roots_or_existing_run(self):
        runtime_root = self.root / 'ipc'
        runtime_root.mkdir(mode=0o700)
        alias = self.root / 'alias'
        alias.symlink_to(runtime_root, target_is_directory=True)
        with self.assertRaises(OSError), self.authority.runtime_socket(alias, 65534):
            self.fail('symlink to private runtime root accepted')
        with self.assertRaises(OSError), self.authority.runtime_socket(self.root / 'missing', 65534):
            self.fail('missing runtime root accepted')
        runtime_root.chmod(0o750)
        with self.assertRaises(PermissionError), self.authority.runtime_socket(runtime_root, 65534):
            self.fail('nonprivate runtime root accepted')
        runtime_root.chmod(0o700)
        os.chown(runtime_root, 65534, 65534)
        with self.assertRaises(PermissionError), self.authority.runtime_socket(runtime_root, 65534):
            self.fail('nonroot-owned runtime root accepted')
        os.chown(runtime_root, 0, 0)
        with patch.object(controller, 'admin', return_value=False), self.assertRaises(PermissionError):
            with self.authority.runtime_socket(runtime_root, 65534):
                self.fail('nonadministrator could create a runtime socket')
        for gid in (True, -1, 2**32 - 1):
            with self.subTest(gid=gid), self.assertRaises(ValueError), self.authority.runtime_socket(runtime_root, gid):
                self.fail('invalid runtime group accepted')
        self.assertEqual(list(runtime_root.iterdir()), [])

        old_run = runtime_root / ('authority-' + 'a' * 32)
        old_run.mkdir(mode=0o700)
        marker = old_run / 'existing'
        marker.write_bytes(b'old run fixture')
        with patch.object(controller.secrets, 'token_hex', return_value='a' * 32):
            with self.assertRaises(FileExistsError), self.authority.runtime_socket(runtime_root, 65534):
                self.fail('existing runtime was reused')
        self.assertEqual(marker.read_bytes(), b'old run fixture')
        self.assertEqual(list(runtime_root.iterdir()), [old_run])

    @requires_linux_root
    def test_runtime_socket_bootstrap_cleans_partial_setup_and_launcher_failure(self):
        runtime_root = self.root / 'ipc'
        runtime_root.mkdir(mode=0o700)
        fchmod = os.fchmod

        def reject_publish(fd, mode):
            if mode == 0o750:
                raise OSError('synthetic publication failure')
            return fchmod(fd, mode)

        for preserve_mount in (False, True):
            with self.subTest(preserve_mount=preserve_mount), patch.object(controller.os, 'fchmod', side_effect=reject_publish):
                with self.assertRaisesRegex(OSError, 'publication failure'):
                    with self.authority.runtime_socket(runtime_root, 65534, preserve_mount=preserve_mount):
                        self.fail('partially prepared runtime was yielded')
            self.assertEqual(list(runtime_root.iterdir()), [])
        with self.assertRaisesRegex(RuntimeError, 'launcher failed'):
            with self.authority.runtime_socket(runtime_root, 65534) as (run, listener, _):
                self.assertTrue(run.is_dir())
                raise RuntimeError('synthetic launcher failed')
        self.assertEqual(listener.fileno(), -1)
        self.assertFalse(run.exists())
        self.assertEqual(list(runtime_root.iterdir()), [])

    def test_runtime_observation_signs_only_exact_current_live_request(self):
        self.provision()
        binding, request, secret = self.observation_request(expiresAtMs=6000)
        original = self.authority.path.read_bytes()
        installed = self.manager.state_file.read_bytes()
        want = observation_mac(secret, 'response', request)
        self.assertEqual(self.authority.observe_runtime(binding, request, secret, 1000), {'mac': want})
        with patch.object(controller, 'monotonic', return_value=10):
            self.assertEqual(self.authority.observe_runtime(binding, request, secret, 5999), {'mac': want})
        self.assertNotEqual(want, request['mac'])
        self.assertEqual(self.authority.path.read_bytes(), original)
        self.assertEqual(self.manager.state_file.read_bytes(), installed)
        with patch.object(controller, 'admin', return_value=False):
            with self.assertRaises(PermissionError):
                self.authority.observe_runtime(binding, request, secret, 1000)

    def test_runtime_observation_denies_signed_wrong_binding_and_tampering(self):
        self.provision()
        binding, request, secret = self.observation_request()
        for field, alternate in (('project', 'pawtalk-' + 'f' * 12), ('relayId', 'd' * 64),
                                 ('generation', 'e' * 64), ('runtimeId', 'f' * 32)):
            with self.subTest(field=field):
                _, signed_for_other, _ = self.observation_request(**{field: alternate})
                with self.assertRaisesRegex(ValueError, 'Invalid Relay observation request'):
                    self.authority.observe_runtime(binding, signed_for_other, secret, 1000)
                with self.assertRaises(ValueError):
                    self.authority.observe_runtime(dict(binding, **{field: alternate}), request, secret, 1000)

        for invalid in (dict(request, unexpected='extra'), dict(request, nonce='5' * 64),
                        dict(request, mac='0' * 64), dict(request, mac='A' * 64),
                        dict(request, mac=observation_mac(secret, 'response', request)),
                        dict(request, head=dict(self.first, digest='f' * 64)), dict(request, head=dict(self.first, extra=True))):
            with self.assertRaises(ValueError):
                self.authority.observe_runtime(binding, invalid, secret, 1000)
        for invalid in (dict(binding, extra=True), dict(binding, runtimeId='b' * 64), dict(binding, relayId='A' * 64)):
            with self.assertRaisesRegex(ValueError, 'host binding'):
                self.authority.observe_runtime(invalid, request, secret, 1000)
        for invalid in (bytes(32), secret[:-1], bytearray(secret), bytes(reversed(secret))):
            with self.assertRaises(ValueError):
                self.authority.observe_runtime(binding, request, invalid, 1000)

    def test_runtime_observation_denies_expiry_future_or_invalid_times(self):
        self.provision()
        binding, request, secret = self.observation_request()
        for invalid in (True, 1000.0, 999, 1200, 1201, 0, 2**53):
            with self.subTest(now=invalid), self.assertRaisesRegex(ValueError, 'time window'):
                self.authority.observe_runtime(binding, request, secret, invalid)
        for issued, expires in ((1000, 1000), (1000, 6001), (0, 1200), (True, 1200), (1000, 2**53)):
            _, bad, _ = self.observation_request(issuedAtMs=issued, expiresAtMs=expires)
            with self.subTest(issued=issued, expires=expires), self.assertRaisesRegex(ValueError, 'time window'):
                self.authority.observe_runtime(binding, bad, secret, 1000)

    def test_runtime_observation_lock_wait_and_io_cannot_extend_the_signed_window(self):
        self.provision()
        binding, request, secret = self.observation_request()
        for clocks in ((10, 10.05, 10.21), (10, 10.05, 10.08, 10.21)):
            with (self.subTest(clocks=clocks),
                  patch.object(controller, 'monotonic', side_effect=clocks),
                  patch.object(controller, 'lock', wraps=controller.lock) as operation_lock,
                  self.assertRaisesRegex(ValueError, 'observation expired')):
                self.authority.observe_runtime(binding, request, secret, 1000)
            operation_lock.assert_called_once()
            self.assertEqual(operation_lock.call_args.args, (self.authority.lock_file,))
            self.assertAlmostEqual(operation_lock.call_args.kwargs['timeout'], 0.15)

    def test_runtime_observation_denies_pending_stale_generation_and_artifact_downgrade(self):
        self.provision()
        binding, first, secret = self.observation_request()
        _, successor, _ = self.observation_request(self.next)
        self.authority.prepare(self.project, self.generation, self.first, self.next)
        for request in (first, successor):
            with self.assertRaisesRegex(ValueError, 'committed authority'):
                self.authority.observe_runtime(binding, request, secret, 1000)
        self.authority.finalize(self.project, self.generation, self.next)
        with self.assertRaisesRegex(ValueError, 'committed authority'):
            self.authority.observe_runtime(binding, first, secret, 1000)
        self.assertEqual(self.authority.observe_runtime(binding, successor, secret, 1000),
                         {'mac': observation_mac(secret, 'response', successor)})
        _, wrong_generation, _ = self.observation_request(self.next, generation='d' * 64)
        with self.assertRaisesRegex(ValueError, 'different installation or generation'):
            self.authority.observe_runtime(dict(binding, generation='d' * 64), wrong_generation, secret, 1000)
        _, wrong_project, _ = self.observation_request(self.next, project='pawtalk-' + 'f' * 12)
        with self.assertRaisesRegex(ValueError, 'installed project'):
            self.authority.observe_runtime(dict(binding, project='pawtalk-' + 'f' * 12), wrong_project, secret, 1000)
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.authority.observe_runtime(binding, successor, secret, 1000)

    def test_provision_keeps_compatibility_and_authority_in_one_host_record(self):
        initial = self.provision()
        reopened = controller.Controller(self.root)
        self.assertEqual(reopened.relay_recovery.snapshot(self.project, self.generation), initial)
        self.assertEqual(initial, {'generation': self.generation, 'committed': self.first, 'pending': None})
        self.assertEqual(self.authority.path.parent, self.manager.directory)
        self.assertTrue(release.require_compatible_relay_server(
            self.manager.directory, self.installed, windows=controller.WINDOWS))
        original = self.authority.path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.provision()
        self.assertEqual(self.authority.path.read_bytes(), original)

    def test_first_provision_refuses_an_interrupted_host_operation_before_the_server_plan(self):
        marker = self.manager.directory / release.RELAY_PROVISIONED_FILE
        artifacts = ('transaction.json', 'relay-reset-operation.json', 'relay-restore-receipt.json',
                     'relay-final-checkpoint.sqlite')
        with patch.object(self.manager.runtime, 'relay_genesis_plan') as plan:
            for name in artifacts:
                with self.subTest(name=name):
                    artifact = self.manager.directory / name
                    artifact.write_bytes(b'partial fixture record')
                    try:
                        with self.assertRaisesRegex(ValueError, 'Recover the managed Host state'):
                            self.manager.provision_relay_authority('a' * 64, self.generation)
                        with self.assertRaisesRegex(ValueError, 'Recover the managed Host state'):
                            self.provision()
                        self.assertEqual(artifact.read_bytes(), b'partial fixture record')
                    finally:
                        artifact.unlink()
            save(self.manager.state_file, {**self.installed, 'relayRoomRestoreOperation': 'fixture'})
            with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                self.manager.provision_relay_authority('a' * 64, self.generation)
            plan.assert_not_called()
        self.assertFalse(marker.exists())
        self.assertFalse(self.authority.path.exists())

    def test_provision_discards_the_plan_if_host_state_changes_during_the_read(self):
        marker = self.manager.directory / release.RELAY_PROVISIONED_FILE

        def plan(_state, _config, _relay, _generation, operation):
            save(self.manager.state_file, {**self.installed, 'identity': 'restored'})
            return json.dumps({**self.first, 'operation': operation}).encode()

        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'relay_genesis_plan', side_effect=plan) as planner):
            with self.assertRaisesRegex(ValueError, 'Managed Host state changed'):
                self.manager.provision_relay_authority('a' * 64, self.generation)
            planner.assert_called_once()
        self.assertFalse(marker.exists())
        self.assertFalse(self.authority.path.exists())
        self.assertEqual(self.manager.state()['identity'], 'restored')

    @requires_linux_root
    def test_genesis_provision_reads_exact_plan_under_lock_then_creates_only_host_records(self):
        relay_id = 'c' * 64
        config = {'PAWTALK_PUBLIC_IP': '203.0.113.10'}
        marker = self.manager.directory / release.RELAY_PROVISIONED_FILE
        initial = dict(self.first, operation='d' * 64)
        installed = self.manager.state_file.read_bytes()
        order = []

        def plan(state, current_config, relay, generation, operation):
            self.assertEqual((state, current_config, relay, generation, operation),
                             (self.installed, config, relay_id, self.generation, initial['operation']))
            self.assertFalse(marker.exists())
            self.assertFalse(self.authority.path.exists())
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with controller.lock(self.authority.lock_file, timeout=0):
                    self.fail('planning ran without holding the host operation lock')
            order.append('plan')
            return json.dumps(initial).encode()

        def write(path, value):
            order.append(path.name)
            save(path, value)

        with (patch.object(self.manager, 'config', return_value=config),
              patch.object(controller.secrets, 'token_hex', return_value=initial['operation']) as operation,
              patch.object(controller, 'save', side_effect=write),
              patch.object(self.manager.runtime, 'relay_genesis_plan', side_effect=plan) as planner,
              patch.object(self.manager.runtime, 'start_relay') as launch):
            result = self.manager.provision_relay_authority(relay_id, self.generation)
            with self.assertRaisesRegex(ValueError, 'already exists'):
                self.manager.provision_relay_authority(relay_id, self.generation)
            planner.assert_called_once()
            operation.assert_called_once_with(32)
            launch.assert_not_called()
        self.assertEqual(order, ['plan', release.RELAY_PROVISIONED_FILE, release.FLOOR_FILE])
        self.assertEqual(result, {'generation': self.generation, 'committed': initial, 'pending': None,
                                  'genesisAvailable': True, 'relayId': relay_id})
        self.assertEqual(self.snapshot(), result)
        self.assertEqual(self.manager.registered_relay_id(), relay_id)
        self.assertEqual(self.manager.state_file.read_bytes(), installed)

    @requires_linux_root
    def test_genesis_provision_rejects_invalid_plan_or_failed_command_without_host_files(self):
        relay_id = 'c' * 64
        initial = dict(self.first, operation='d' * 64)
        invalid = (b'', b'\xff', b' ' * 4097, b'[]', json.dumps(dict(initial, revision=True)).encode(),
                   json.dumps(dict(initial, revision=2)).encode(), json.dumps(dict(initial, operation='e' * 64)).encode(),
                   json.dumps(dict(initial, digest='Z' * 64)).encode(), json.dumps(dict(initial, extra='ignored')).encode(),
                   b'{"revision":1,"revision":1,"operation":"' + initial['operation'].encode() +
                   b'","digest":"' + initial['digest'].encode() + b'"}')
        marker = self.manager.directory / release.RELAY_PROVISIONED_FILE
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(controller.secrets, 'token_hex', return_value=initial['operation']),
              patch.object(self.manager.runtime, 'relay_genesis_plan') as plan):
            for output in invalid:
                plan.return_value = output
                with self.assertRaisesRegex(ValueError, 'genesis plan'):
                    self.manager.provision_relay_authority(relay_id, self.generation)
                self.assertFalse(self.authority.path.exists())
                self.assertFalse(marker.exists())
            plan.side_effect = RuntimeError('fixture command failed')
            with self.assertRaisesRegex(RuntimeError, 'fixture command failed'):
                self.manager.provision_relay_authority(relay_id, self.generation)
        self.assertFalse(self.authority.path.exists())
        self.assertFalse(marker.exists())

    @requires_linux_root
    def test_genesis_provision_denies_unqualified_or_previously_active_installation_before_plan(self):
        relay_id = 'c' * 64
        with patch.object(self.manager.runtime, 'relay_genesis_plan') as plan:
            with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
                with self.assertRaisesRegex(ValueError, 'protocol floor'):
                    self.manager.provision_relay_authority(relay_id, self.generation)
            with patch.object(controller, 'admin', return_value=False), self.assertRaises(PermissionError):
                self.manager.provision_relay_authority(relay_id, self.generation)
            for relay, generation in (('c' * 32, self.generation), (relay_id, 'G' * 64)):
                with self.assertRaisesRegex(ValueError, 'identity or generation'):
                    self.manager.provision_relay_authority(relay, generation)
            marker = self.manager.directory / release.RELAY_PROVISIONED_FILE
            save(marker, {'schema': 1, 'project': self.project})
            with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                self.manager.provision_relay_authority(relay_id, self.generation)
            plan.assert_not_called()
            self.assertFalse(self.authority.path.exists())

    def genesis_request(self, head=None, **changes):
        binding, request, secret = self.observation_request(head, **changes)
        request['mac'] = observation_mac(secret, 'request', request, protocol='genesis')
        return binding, request, secret

    def explicit_genesis_fixture(self):
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(controller.secrets, 'token_hex', return_value=self.first['operation']),
              patch.object(self.manager.runtime, 'relay_genesis_plan', return_value=json.dumps(self.first).encode())):
            self.manager.provision_relay_authority('a' * 64, self.generation)

    @requires_linux_root
    def test_genesis_authorization_is_exact_single_use_and_separate_from_observation(self):
        self.explicit_genesis_fixture()
        binding, ordinary, secret = self.observation_request()
        _, wrong_head, _ = self.genesis_request(dict(self.first, digest='a' * 64))
        for denied in (ordinary, wrong_head):
            with self.assertRaises(ValueError):
                self.authority.authorize_genesis_runtime(binding, denied, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'committed authority'):
            self.authority.observe_runtime(binding, ordinary, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'genesis has not been authorized'):
            self.apply_transition('prepare')
        self.assertIs(self.snapshot()['genesisAvailable'], True)

        now = time.time_ns() // 1_000_000
        _, request, _ = self.genesis_request(issuedAtMs=now, expiresAtMs=now + 5000)
        wire = socket_frame(json.dumps({'operation': 'genesis', 'request': request}).encode())
        response = self.exchange_runtime_socket(wire, binding, secret)
        self.assertGreater(len(response), 4)
        self.assertEqual(struct.unpack('>I', response[:4])[0], len(response) - 4)
        self.assertEqual(json.loads(response[4:]), {'mac': observation_mac(secret, 'response', request, protocol='genesis')})
        self.assertNotIn('genesisAvailable', self.snapshot())
        self.assertEqual(self.exchange_runtime_socket(wire, binding, secret), b'')
        self.assertEqual(self.authority.observe_runtime(binding, ordinary, secret, 1000),
                         {'mac': observation_mac(secret, 'response', ordinary)})

    @requires_linux_root
    def test_genesis_authorization_does_not_reissue_after_ambiguous_host_save(self):
        self.explicit_genesis_fixture()
        binding, request, secret = self.genesis_request()

        def save_then_error(path, record):
            save(path, record)
            raise OSError('synthetic reply lost after durable consume')

        with patch.object(controller, 'save', side_effect=save_then_error):
            with self.assertRaisesRegex(OSError, 'durable consume'):
                self.authority.authorize_genesis_runtime(binding, request, secret, 1000)
        self.assertNotIn('genesisAvailable', self.snapshot())
        _, retry, _ = self.genesis_request(nonce='7' * 64)
        with self.assertRaisesRegex(ValueError, 'genesis authorization is unavailable'):
            self.authority.authorize_genesis_runtime(binding, retry, secret, 1000)

    def test_genesis_authorization_raw_floor_has_no_bootstrap_and_invalid_flags_deny(self):
        self.provision()
        binding, request, secret = self.genesis_request()
        with self.assertRaisesRegex(ValueError, 'genesis authorization is unavailable'):
            self.authority.authorize_genesis_runtime(binding, request, secret, 1000)
        record = json.loads(self.authority.path.read_text())
        for committed, pending, flag in ((self.first, None, False), (self.first, None, 1),
                                         (self.next, None, True), (self.first, self.next, True)):
            record['authority'].update(committed=committed, pending=pending, genesisAvailable=flag)
            save(self.authority.path, record)
            with self.assertRaisesRegex(ValueError, 'genesis authorization state'):
                self.snapshot()

    @requires_linux_root
    def test_registered_relay_rejects_signed_other_identity_and_preserves_id_across_updates(self):
        self.explicit_genesis_fixture()
        binding, request, secret = self.genesis_request()
        relay_id = binding['relayId']
        wrong_id = 'f' * 64
        wrong_binding = dict(binding, relayId=wrong_id)
        _, wrong_genesis, _ = self.genesis_request(relayId=wrong_id)
        self.assertEqual(self.manager.registered_relay_id(), relay_id)
        original = self.authority.path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'different Relay identity'):
            self.authority.authorize_genesis_runtime(wrong_binding, wrong_genesis, secret, 1000)
        self.assertEqual(self.authority.path.read_bytes(), original)

        self.authority.authorize_genesis_runtime(binding, request, secret, 1000)
        self.assertNotIn('genesisAvailable', self.snapshot())
        self.assertEqual(self.snapshot()['relayId'], relay_id)
        self.assertEqual(self.manager.registered_relay_id(), relay_id)
        _, wrong_observation, _ = self.observation_request(relayId=wrong_id)
        _, wrong_transition, _ = self.transition_request('prepare', relayId=wrong_id)
        for handler, wrong_request in ((self.authority.observe_runtime, wrong_observation),
                                       (self.authority.transition_runtime, wrong_transition)):
            with self.assertRaisesRegex(ValueError, 'different Relay identity'):
                handler(wrong_binding, wrong_request, secret, 1000)

        self.apply_transition('prepare')
        self.assertEqual(self.snapshot()['relayId'], relay_id)
        with self.assertRaisesRegex(ValueError, 'pending Relay checkpoint'):
            self.manager.registered_relay_id()
        self.apply_transition('finalize')
        self.assertEqual(self.snapshot()['relayId'], relay_id)
        self.assertEqual(self.manager.registered_relay_id(), relay_id)

    @requires_linux_root
    def test_registered_relay_lookup_denies_unqualified_incomplete_or_legacy_floor(self):
        with self.assertRaisesRegex(ValueError, 'not provisioned'):
            self.manager.registered_relay_id()
        self.provision()
        self.assertEqual(self.snapshot()['committed'], self.first)
        with self.assertRaisesRegex(ValueError, 'No registered Relay identity'):
            self.manager.registered_relay_id()
        record = json.loads(self.authority.path.read_text())
        for invalid in (None, 1, 'a' * 63, 'A' * 64):
            record['authority']['relayId'] = invalid
            save(self.authority.path, record)
            with self.assertRaisesRegex(ValueError, 'Invalid registered Relay identity'):
                self.manager.registered_relay_id()
        record['authority']['relayId'] = 'a' * 64
        save(self.authority.path, record)
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.manager.registered_relay_id()
        with patch.object(controller, 'admin', return_value=False), self.assertRaises(PermissionError):
            self.manager.registered_relay_id()

    def relay_restore_fixture(self):
        self.manager.template.parent.mkdir(parents=True)
        self.manager.template.write_bytes(b'original fixture template')
        controller.write_config(self.manager.etc / 'config.env', {'PAWTALK_PUBLIC_IP': '203.0.113.10'})
        meta = dict(state=dict(self.installed, volume=self.project, identity='fixture room'),
                    config={'PAWTALK_PUBLIC_IP': '192.0.2.10'},
                    template=base64.b64encode(b'restored fixture template').decode())
        archive = self.root / 'candidate.tar'
        archive.write_bytes(b'synthetic snapshot data')
        meta['sha256'] = controller.checksum(archive)
        source = self.root / 'original-room'
        source.write_bytes(b'original Community data')
        return meta, archive, source

    @requires_linux_root
    def test_ordinary_relay_backup_is_community_only_and_restore_quarantines(self):
        self.explicit_genesis_fixture()
        installed = {**self.installed, 'volume': self.project, 'dataSchema': 2,
                     'version': '1.2.3', 'managerVersion': '1.2.3', 'identity': 'fixture room'}
        save(self.manager.state_file, installed)
        self.manager.template.parent.mkdir(parents=True, exist_ok=True)
        self.manager.template.write_bytes(b'fixture template')
        config = {'PAWTALK_PUBLIC_IP': '203.0.113.10'}
        controller.write_config(self.manager.etc / 'config.env', config)

        def export(_state, destination):
            with tarfile.open(destination, 'w') as archive:
                for name, payload in (('state.json', b'{}'), ('membership-v2.sqlite', b'synthetic SQLite')):
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    archive.addfile(member, BytesIO(payload))

        with (patch.object(self.manager.runtime, 'data_size', return_value=0),
              patch.object(self.manager.runtime, 'container', return_value={'State': {'Running': False}}),
              patch.object(self.manager.runtime, 'stop'),
              patch.object(self.manager.runtime, 'export', side_effect=export),
              patch.object(self.manager, 'prune')):
            name = self.manager.create_backup()
        meta, archive = self.manager.snapshot(name)
        self.assertEqual(meta['relayArchiveScope'], 'community-only')
        self.assertIs(meta['state']['relayRecoveryActivated'], True)
        self.assertFalse(self.manager.state().get('relayRecoveryActivated', False))
        metadata_path = self.manager.backups / name / 'metadata.json'
        for invalid in ({**meta, 'relayArchiveScope': 'relay-current'},
                        {**meta, 'state': {**meta['state'], 'relayRecoveryActivated': False}}):
            save(metadata_path, invalid)
            with self.assertRaisesRegex(ValueError, 'Community-only Relay backup scope'):
                self.manager.snapshot(name)
        save(metadata_path, meta)
        self.assertFalse(self.manager.journal.exists())

        with (patch.object(self.manager.runtime, 'relay_reset_daemon', side_effect=nullcontext, create=True),
              patch.object(self.manager.runtime, 'import_backup') as imported,
              patch.object(self.manager.runtime, 'verify_restored_volume', create=True),
              patch.object(self.manager.runtime, 'prepare', create=True),
              controller.lock(self.authority.lock_file, timeout=5)):
            restored = self.manager._restore_snapshot(meta, archive, resume=False)
        imported.assert_called_once()
        self.assertNotEqual(restored['volume'], installed['volume'])
        self.assertIs(restored['relayRecoveryActivated'], True)
        self.assertIs(json.loads(self.authority.path.read_text())['authority']['quarantined'], True)
        quarantined_floor = self.authority.path.read_bytes()
        reopened = controller.Controller(self.root)
        with self.assertRaisesRegex(ValueError, 'quarantined'):
            reopened.registered_relay_id()

        # Loss of the independent Host floor cannot turn the archived flag into
        # Relay authority on a replacement host or after a partial wipe.
        self.authority.path.unlink()
        with patch.object(self.manager.runtime, 'import_backup') as imported:
            with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                self.manager._restore_snapshot(meta, archive, resume=False)
            imported.assert_not_called()
        controller.atomic(self.authority.path, quarantined_floor)
        reopened = controller.Controller(self.root)
        with self.assertRaisesRegex(ValueError, 'quarantined'):
            reopened.registered_relay_id()


    @requires_linux_root
    def test_restore_quarantines_before_import_and_keeps_relay_denied_after_community_is_healthy(self):
        self.explicit_genesis_fixture()
        meta, archive, source = self.relay_restore_fixture()
        floor = json.loads(self.authority.path.read_text())
        floor['authority']['quarantined'] = True
        marker = (self.manager.directory / release.RELAY_PROVISIONED_FILE).read_bytes()
        imported = {}

        def import_backup(state, candidate, *, restore_operation):
            self.assertEqual(json.loads(self.authority.path.read_text()), floor)
            self.assertEqual(self.manager.state(), self.installed)
            self.assertEqual(self.manager.template.read_bytes(), b'original fixture template')
            self.assertEqual(self.manager.config()['PAWTALK_PUBLIC_IP'], '203.0.113.10')
            self.assertNotEqual(state['volume'], self.project)
            self.assertEqual(Path(candidate.name), archive)
            imported[state['volume']] = candidate.read()
            self.assertRegex(restore_operation, r'^[a-f0-9]{64}$')

        def healthy(state, _config, identity):
            self.assertEqual(imported[state['volume']], b'synthetic snapshot data')
            self.assertEqual(identity, 'fixture room')
            self.assertEqual(json.loads(self.authority.path.read_text()), floor)

        with (patch.object(self.manager.runtime, 'relay_reset_daemon', side_effect=nullcontext),
              patch.object(self.manager.runtime, 'import_backup', side_effect=import_backup) as load,
              patch.object(self.manager.runtime, 'verify_restored_volume'),
              patch.object(self.manager.runtime, 'start') as start,
              patch.object(self.manager.runtime, 'healthy', side_effect=healthy) as check,
              controller.lock(self.authority.lock_file, timeout=5)):
            restored = self.manager._restore_snapshot(meta, archive, resume=True)
        load.assert_called_once()
        self.assertEqual(load.call_args.args[0], restored)
        self.assertTrue(load.call_args.args[1].closed)
        start.assert_called_once_with(restored, meta['config'])
        check.assert_called_once_with(restored, meta['config'], 'fixture room')
        self.assertEqual(source.read_bytes(), b'original Community data')
        self.assertEqual(self.manager.state(), restored)
        self.assertEqual(self.manager.template.read_bytes(), b'restored fixture template')
        self.assertEqual(self.manager.config()['PAWTALK_PUBLIC_IP'], '192.0.2.10')
        self.assertEqual((self.manager.directory / release.RELAY_PROVISIONED_FILE).read_bytes(), marker)
        self.assertEqual(json.loads(self.authority.path.read_text()), floor)

        for handler, fixture in ((self.authority.observe_runtime, self.observation_request),
                                 (self.authority.authorize_genesis_runtime, self.genesis_request),
                                 (self.authority.transition_runtime, lambda: self.transition_request('prepare')),
                                 (self.authority.transition_runtime, lambda: self.transition_request('finalize'))):
            binding, request, secret = fixture()
            with self.assertRaisesRegex(ValueError, 'quarantined'):
                handler(binding, request, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'quarantined'):
            self.manager.registered_relay_id()
        with patch.object(self.manager.runtime, 'start_relay') as relay_start:
            with self.assertRaisesRegex(ValueError, 'quarantined'):
                self.manager.serve_relay_authority(self.root / 'missing-runtime-root', 'a' * 64)
            relay_start.assert_not_called()

    def test_failed_restore_leaves_pending_relay_fenced_and_does_not_rewrite_the_quarantine_on_retry(self):
        self.provision()
        self.authority.prepare(self.project, self.generation, self.first, self.next)
        meta, archive, source = self.relay_restore_fixture()
        expected = json.loads(self.authority.path.read_text())
        expected['authority']['quarantined'] = True
        original = self.manager.state_file.read_bytes()
        original_config = (self.manager.etc / 'config.env').read_bytes()

        def failed_import(state, candidate):
            self.assertNotEqual(state['volume'], self.project)
            self.assertEqual(candidate, archive)
            self.assertEqual(json.loads(self.authority.path.read_text()), expected)
            raise OSError('synthetic candidate import failure')

        with (patch.object(self.manager.runtime, 'import_backup', side_effect=failed_import) as load,
              patch.object(self.manager.runtime, 'start') as start,
              controller.lock(self.authority.lock_file, timeout=5)):
            with self.assertRaisesRegex(OSError, 'candidate import failure'):
                self.manager._restore_snapshot(meta, archive, resume=True)
            durable = self.authority.path.read_bytes()
            with patch.object(controller, 'save', side_effect=AssertionError('restore rewrote existing quarantine')):
                with self.assertRaisesRegex(OSError, 'candidate import failure'):
                    self.manager._restore_snapshot(meta, archive, resume=True)
        self.assertEqual(load.call_count, 2)
        start.assert_not_called()
        self.assertEqual(self.authority.path.read_bytes(), durable)
        self.assertEqual(json.loads(durable), expected)
        self.assertEqual(self.manager.state_file.read_bytes(), original)
        self.assertEqual((self.manager.etc / 'config.env').read_bytes(), original_config)
        self.assertEqual(self.manager.template.read_bytes(), b'original fixture template')
        self.assertEqual(source.read_bytes(), b'original Community data')
        with self.assertRaisesRegex(ValueError, 'quarantined'):
            self.authority.finalize(self.project, self.generation, self.next)

    def test_restore_without_schema2_floor_does_not_create_relay_quarantine(self):
        meta, archive, _source = self.relay_restore_fixture()
        marker = self.manager.directory / release.RELAY_PROVISIONED_FILE
        for floor in (None, {'schema': 1, 'project': self.project, 'minimumProtocol': 2}):
            if floor is not None:
                save(self.authority.path, floor)
            original = self.authority.path.read_bytes() if floor is not None else None
            with (self.subTest(floor=floor), patch.object(self.manager.runtime, 'import_backup', side_effect=OSError('at import')) as load,
                  self.authority.reset_runtime_lease(),
                  controller.lock(self.authority.lock_file, timeout=5)):
                with self.assertRaisesRegex(OSError, 'at import'):
                    self.manager._restore_snapshot(meta, archive, resume=True)
                load.assert_called_once()
            self.assertFalse(marker.exists())
            if original is None:
                self.assertFalse(self.authority.path.exists())
            else:
                self.assertEqual(self.authority.path.read_bytes(), original)

    def test_live_reset_lease_denies_restore_before_quarantine_or_candidate_effects(self):
        self.quarantined_reset_fixture()
        self.stage_fixture_reset()
        meta, archive, source = self.relay_restore_fixture()
        protected_files = (self.authority.path, self.manager.state_file, self.manager.template,
                           self.manager.etc / 'config.env', source)
        original = {path: path.read_bytes() for path in protected_files}
        with patch.object(controller, 'admin', return_value=False), self.assertRaises(PermissionError):
            with self.authority.reset_runtime_lease():
                self.fail('nonadministrator obtained a reset runtime lease')

        with (self.authority.reset_runtime_lease(), controller.lock(self.authority.lock_file, timeout=0),
              patch.object(self.manager.runtime, 'import_backup') as load,
              patch.object(self.manager.runtime, 'start') as start):
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                self.manager._restore_snapshot(meta, archive, resume=True)
            load.assert_not_called()
            start.assert_not_called()
        for path, expected in original.items():
            self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(json.loads(self.authority.path.read_text())['authority']['reset']['phase'], 'ready')

    def test_relay_restore_holds_reset_lease_through_candidate_success_and_releases_on_failure(self):
        self.quarantined_reset_fixture()
        self.stage_fixture_reset()
        meta, archive, _source = self.relay_restore_fixture()
        phases = []
        real_atomic, real_config = controller.atomic, controller.write_config

        def phase(name):
            phases.append(name)
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with self.authority.reset_runtime_lease():
                    self.fail(f'reset runtime was admitted during {name}')

        def fail_import(_state, _candidate, *, restore_operation=None):
            phase('failed import')
            raise OSError('fixture import failed')

        with (patch.object(self.manager.runtime, 'relay_reset_daemon', side_effect=nullcontext, create=True),
              patch.object(self.manager.runtime, 'import_backup', side_effect=fail_import),
              controller.lock(self.authority.lock_file, timeout=0)):
            with self.assertRaisesRegex(OSError, 'fixture import failed'):
                self.manager._restore_snapshot(meta, archive, resume=True)
        with self.authority.reset_runtime_lease():
            self.assertNotIn('reset', json.loads(self.authority.path.read_text())['authority'])

        def replace_template(path, value):
            phase('template')
            real_atomic(path, value)

        def replace_config(path, value):
            phase('config')
            real_config(path, value)

        def save_state(path, value):
            if path == self.manager.state_file:
                phase('state')
            save(path, value)

        with (patch.object(self.manager.runtime, 'relay_reset_daemon', side_effect=nullcontext, create=True),
              patch.object(self.manager.runtime, 'import_backup', side_effect=lambda *_, **__: phase('import')),
              patch.object(self.manager.runtime, 'verify_restored_volume', create=True),
              patch.object(controller, 'atomic', side_effect=replace_template),
              patch.object(controller, 'write_config', side_effect=replace_config),
              patch.object(controller, 'save', side_effect=save_state),
              patch.object(self.manager.runtime, 'start', side_effect=lambda *_: phase('start')),
              patch.object(self.manager.runtime, 'healthy', side_effect=lambda *_: phase('healthy')),
              controller.lock(self.authority.lock_file, timeout=0)):
            self.manager._restore_snapshot(meta, archive, resume=True)
        with self.authority.reset_runtime_lease():
            self.assertTrue(json.loads(self.authority.path.read_text())['authority']['quarantined'])
        self.assertEqual(phases, ['failed import', 'import', 'template', 'config', 'start', 'healthy', 'state'])

    def test_restore_validates_compatibility_and_rejects_invalid_quarantine_flags_before_import(self):
        self.provision()
        meta, archive, _source = self.relay_restore_fixture()
        original = self.authority.path.read_bytes()
        with (patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}),
              patch.object(self.manager.runtime, 'import_backup') as load,
              controller.lock(self.authority.lock_file, timeout=5)):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.manager._restore_snapshot(meta, archive, resume=True)
            load.assert_not_called()
        self.assertEqual(self.authority.path.read_bytes(), original)
        record = json.loads(original)
        for invalid in (False, 1, 'true', None):
            record['authority']['quarantined'] = invalid
            save(self.authority.path, record)
            binding, request, secret = self.observation_request()
            with self.assertRaisesRegex(ValueError, 'Invalid Relay recovery quarantine'):
                self.authority.observe_runtime(binding, request, secret, 1000)
            with (patch.object(self.manager.runtime, 'import_backup') as load,
                  controller.lock(self.authority.lock_file, timeout=5)):
                with self.assertRaisesRegex(ValueError, 'Invalid Relay recovery quarantine'):
                    self.manager._restore_snapshot(meta, archive, resume=True)
                load.assert_not_called()

    def reset_request(self, action, **changes):
        binding = dict(project=self.project, relayId='b' * 64, generation='c' * 64, runtimeId='d' * 32)
        request = dict(binding, action=action, previousRelayId='a' * 64, previousGeneration=self.generation,
                       head=dict(revision=1, operation='e' * 64, digest='f' * 64),
                       nonce='9' * 64, issuedAtMs=1000, expiresAtMs=6000)
        request.update(changes)
        secret = bytes(range(32))
        request['mac'] = reset_mac(secret, 'request', request)
        return binding, request, secret

    def stage_fixture_reset(self, require_isolation=lambda: None, **changes):
        _, request, _ = self.reset_request('authorize', **changes)
        return self.authority.stage_reset(request['project'], request['previousRelayId'], request['previousGeneration'],
                                          request['relayId'], request['generation'], request['head'], require_isolation)

    def quarantined_reset_fixture(self):
        self.authority.provision(self.generation, 2, self.first, relay_id='a' * 64)
        record = json.loads(self.authority.path.read_text())
        # The old pending transition is independent of the isolated replacement head.
        record['authority'].update(relayId='a' * 64, quarantined=True, pending=self.next)
        save(self.authority.path, record)
        return record

    def test_stage_reset_requires_qualified_quarantined_scope_and_fresh_isolation_only_once(self):
        original = self.quarantined_reset_fixture()
        count = 0

        def isolated():
            nonlocal count
            count += 1
            self.assertEqual(json.loads(self.authority.path.read_text()), original)
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with controller.lock(self.authority.lock_file, timeout=0):
                    self.fail('isolation was checked without the host operation lock')

        def denied():
            raise ValueError('fixture target is not isolated')

        with self.assertRaisesRegex(ValueError, 'not isolated'):
            self.stage_fixture_reset(denied)
        for result in (False, True):
            with self.assertRaisesRegex(ValueError, 'isolation verifier did not explicitly succeed'):
                self.stage_fixture_reset(lambda: result)
        self.assertEqual(json.loads(self.authority.path.read_text()), original)
        for changes in (dict(previousRelayId='7' * 64), dict(previousGeneration='7' * 64),
                        dict(generation=self.generation), dict(head=dict(self.first, revision=2))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.stage_fixture_reset(isolated, **changes)
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.stage_fixture_reset(isolated)
        self.assertEqual(count, 0)

        staged = self.stage_fixture_reset(isolated)
        expected = {'relayId': 'b' * 64, 'generation': 'c' * 64,
                    'head': dict(revision=1, operation='e' * 64, digest='f' * 64), 'phase': 'ready'}
        self.assertEqual(staged, expected)
        durable = self.authority.path.read_bytes()
        with patch.object(controller, 'save', side_effect=AssertionError('exact retry must not rewrite reset intent')):
            self.assertEqual(self.stage_fixture_reset(denied), expected)
            with self.assertRaisesRegex(ValueError, 'different Relay reset'):
                self.stage_fixture_reset(denied, generation='7' * 64)
        self.assertEqual(count, 1)
        self.assertEqual(self.authority.path.read_bytes(), durable)
        self.assertEqual(json.loads(durable), dict(original, authority=dict(original['authority'], reset=expected)))

    def test_reset_requires_exact_signed_scopes_intent_and_order_before_replacing_authority(self):
        original = self.quarantined_reset_fixture()
        _, old_observation, old_secret = self.observation_request()
        binding, authorize, secret = self.reset_request('authorize')
        _, finalize, _ = self.reset_request('finalize')
        with self.assertRaisesRegex(ValueError, 'reset intent'):
            self.authority.reset_runtime(binding, authorize, secret, 1000)
        staged = self.stage_fixture_reset()
        for changes in (dict(previousRelayId='8' * 64), dict(previousGeneration='8' * 64),
                        dict(relayId='8' * 64), dict(generation='8' * 64), dict(head=dict(staged['head'], digest='8' * 64))):
            _, wrong, _ = self.reset_request('authorize', **changes)
            wrong_binding = {key: wrong[key] for key in binding}
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.authority.reset_runtime(wrong_binding, wrong, secret, 1000)
        for wrong in (dict(authorize, action='finalize'), dict(authorize, extra=True),
                      dict(authorize, mac=reset_mac(secret, 'response', authorize)),
                      dict(authorize, mac=reset_mac(secret, 'request', authorize, protocol='genesis'))):
            with self.assertRaises(ValueError):
                self.authority.reset_runtime(binding, wrong, secret, 1000)
        with self.assertRaisesRegex(ValueError, 'time window'):
            self.authority.reset_runtime(binding, authorize, secret, authorize['expiresAtMs'])
        with self.assertRaisesRegex(ValueError, 'phase'):
            self.authority.reset_runtime(binding, finalize, secret, 1000)
        self.assertEqual(self.authority.reset_runtime(binding, authorize, secret, 1000),
                         {'mac': reset_mac(secret, 'response', authorize)})
        self.assertEqual(self.stage_fixture_reset(lambda: self.fail('issued reset retried isolation')),
                         dict(staged, phase='issued'))
        with self.assertRaisesRegex(ValueError, 'phase'):
            self.authority.reset_runtime(binding, authorize, secret, 1000)
        old_binding = {key: old_observation[key] for key in binding}
        with self.assertRaisesRegex(ValueError, 'quarantined'):
            self.authority.observe_runtime(old_binding, old_observation, old_secret, 1000)

        self.assertEqual(self.authority.reset_runtime(binding, finalize, secret, 1000),
                         {'mac': reset_mac(secret, 'response', finalize)})
        expected = dict(original, authority={'relayId': binding['relayId'], 'generation': binding['generation'],
                                            'committed': staged['head'], 'pending': None})
        self.assertEqual(json.loads(self.authority.path.read_text()), expected)
        with self.assertRaises(ValueError):
            self.authority.reset_runtime(binding, finalize, secret, 1000)
        with self.assertRaises(ValueError):
            self.authority.observe_runtime(old_binding, old_observation, old_secret, 1000)
        _, observe, _ = self.observation_request(staged['head'], **binding)
        self.assertEqual(self.authority.observe_runtime(binding, observe, secret, 1000),
                         {'mac': observation_mac(secret, 'response', observe)})

    def test_reset_after_lost_host_replies_uses_issued_intent_and_then_ordinary_observation(self):
        self.quarantined_reset_fixture()
        staged = self.stage_fixture_reset()
        binding, authorize, secret = self.reset_request('authorize')
        _, finalize, _ = self.reset_request('finalize')

        def save_then_error(path, record):
            save(path, record)
            raise OSError('fixture ambiguous save after durable replacement')

        with patch.object(controller, 'save', side_effect=save_then_error):
            with self.assertRaisesRegex(OSError, 'ambiguous save'):
                self.authority.reset_runtime(binding, authorize, secret, 1000)
        self.assertEqual(json.loads(self.authority.path.read_text())['authority']['reset'], dict(staged, phase='issued'))
        with self.assertRaisesRegex(ValueError, 'phase'):
            self.authority.reset_runtime(binding, authorize, secret, 1000)
        with patch.object(controller, 'save', side_effect=save_then_error):
            with self.assertRaisesRegex(OSError, 'ambiguous save'):
                self.authority.reset_runtime(binding, finalize, secret, 1000)
        with self.assertRaises(ValueError):
            self.authority.reset_runtime(binding, finalize, secret, 1000)
        _, observe, _ = self.observation_request(staged['head'], **binding)
        self.assertEqual(self.authority.observe_runtime(binding, observe, secret, 1000),
                         {'mac': observation_mac(secret, 'response', observe)})

    @requires_linux_peer
    def test_reset_wire_operation_uses_exact_runtime_scope(self):
        self.quarantined_reset_fixture()
        self.stage_fixture_reset()
        now = time.time_ns() // 1_000_000
        for action in ('authorize', 'finalize'):
            binding, request, secret = self.reset_request(action, issuedAtMs=now, expiresAtMs=now + 5000)
            wire = socket_frame(json.dumps({'operation': 'reset', 'request': request}).encode())
            response = self.exchange_runtime_socket(wire, binding, secret)
            self.assertGreater(len(response), 4)
            self.assertEqual(struct.unpack('>I', response[:4])[0], len(response) - 4)
            self.assertEqual(json.loads(response[4:]), {'mac': reset_mac(secret, 'response', request)})
            self.assertEqual(self.exchange_runtime_socket(wire, binding, secret), b'')

    def test_reset_without_registered_quarantine_and_malformed_intent_fails_closed(self):
        self.provision()
        with self.assertRaisesRegex(ValueError, 'quarantined registered authority'):
            self.stage_fixture_reset()
        original = json.loads(self.authority.path.read_text())
        save(self.authority.path, dict(original, authority=dict(original['authority'], quarantined=True)))
        with self.assertRaisesRegex(ValueError, 'quarantined registered authority'):
            self.stage_fixture_reset()
        original['authority'].update(relayId='a' * 64, reset=None)
        save(self.authority.path, original)
        binding, request, secret = self.observation_request()
        with self.assertRaisesRegex(ValueError, 'reset intent without quarantine'):
            self.authority.observe_runtime(binding, request, secret, 1000)
        original['authority']['quarantined'] = True
        save(self.authority.path, original)
        # A fabricated registration on a zero-ID genesis is rejected before
        # the malformed reset intent is considered.
        with self.assertRaisesRegex(ValueError, 'Host floor diverged from authority witness'):
            self.stage_fixture_reset()

    def test_later_restore_invalidates_ready_or_issued_isolation_before_candidate_import(self):
        original = self.quarantined_reset_fixture()
        meta, archive, _source = self.relay_restore_fixture()
        binding, authorize, secret = self.reset_request('authorize')
        _, finalize, _ = self.reset_request('finalize')

        def import_candidate(_state, _archive, *, restore_operation=None):
            self.assertEqual(json.loads(self.authority.path.read_text()), original)
            raise OSError('fixture later restore failure')

        for issued in (False, True):
            with self.subTest(issued=issued):
                self.stage_fixture_reset()
                if issued:
                    self.authority.reset_runtime(binding, authorize, secret, 1000)
                with (patch.object(self.manager.runtime, 'relay_reset_daemon', side_effect=nullcontext, create=True),
                      patch.object(self.manager.runtime, 'import_backup', side_effect=import_candidate) as load,
                      controller.lock(self.authority.lock_file, timeout=5)):
                    with self.assertRaisesRegex(OSError, 'later restore failure'):
                        self.manager._restore_snapshot(meta, archive, resume=True)
                    load.assert_called_once()
                for request in (authorize, finalize):
                    with self.assertRaisesRegex(ValueError, 'Invalid Relay reset intent'):
                        self.authority.reset_runtime(binding, request, secret, 1000)
                self.assertEqual(json.loads(self.authority.path.read_text()), original)

    def reset_pipe_fixture(self, nonce='0' * 64):
        now = time.time_ns() // 1_000_000
        binding, authorize, secret = self.reset_request('authorize', issuedAtMs=now, expiresAtMs=now + 5000)
        _, finalize, _ = self.reset_request('finalize', issuedAtMs=now, expiresAtMs=now + 5000)
        _, observe, _ = self.observation_request(authorize['head'], issuedAtMs=now, expiresAtMs=now + 5000, **binding)
        fixed = (binding, authorize['previousRelayId'], authorize['previousGeneration'], authorize['head'], secret, nonce)
        isolated = reset_worker_receipt(secret, 'isolated', binding, nonce, *fixed[1:4])
        complete = reset_worker_receipt(secret, 'complete', binding, nonce, *fixed[1:4])
        requests = {'authorize': {'operation': 'reset', 'request': authorize},
                    'finalize': {'operation': 'reset', 'request': finalize},
                    'observe': {'operation': 'observe', 'request': observe}}
        return fixed, isolated, complete, requests

    def drive_reset_pipe_fixture(self, fixed, frames, responses):
        def read():
            with controller.lock(self.authority.lock_file, timeout=0):
                return next(frames, None)

        def write(frame):
            with controller.lock(self.authority.lock_file, timeout=0):
                responses.append(frame)

        with self.authority.reset_runtime_lease():
            self.authority.drive_reset_worker(*fixed, read, write)

    def test_reset_worker_pipe_validates_isolation_and_resolves_the_exact_clean_head(self):
        self.quarantined_reset_fixture()
        fixed, isolated, complete, requests = self.reset_pipe_fixture()
        responses = []
        frames = [isolated, requests['observe'], requests['authorize'], requests['finalize'], requests['observe'], complete]
        self.drive_reset_pipe_fixture(fixed, iter(frames), responses)
        self.assertEqual(responses, [
            {'ready': True}, {'denied': True},
            {'mac': reset_mac(fixed[4], 'response', requests['authorize']['request'])},
            {'mac': reset_mac(fixed[4], 'response', requests['finalize']['request'])},
            {'mac': observation_mac(fixed[4], 'response', requests['observe']['request'])},
        ])
        self.assertEqual(self.authority.snapshot(fixed[0]['project'], fixed[0]['generation']),
                         {'relayId': fixed[0]['relayId'], 'generation': fixed[0]['generation'],
                          'committed': fixed[3], 'pending': None})

        fixed, isolated, complete, requests = self.reset_pipe_fixture(nonce='1' * 64)
        responses.clear()
        with patch.object(self.authority, 'stage_reset', side_effect=AssertionError('clean restart must not restage')):
            self.drive_reset_pipe_fixture(fixed, iter([isolated, requests['authorize'], requests['observe'], complete]), responses)
        self.assertEqual(responses, [{'ready': True}, {'denied': True},
                                      {'mac': observation_mac(fixed[4], 'response', requests['observe']['request'])}])

    def test_reset_worker_pipe_rejects_unauthenticated_receipt_and_uncommitted_complete(self):
        original = self.quarantined_reset_fixture()
        fixed, isolated, complete, _requests = self.reset_pipe_fixture()
        for forged in (None, dict(isolated, mac='a' * 64), dict(isolated, unexpected=True), complete):
            responses = []
            with self.subTest(forged=forged), self.assertRaisesRegex(ValueError, 'isolated receipt'):
                self.drive_reset_pipe_fixture(fixed, iter([forged]), responses)
            self.assertEqual(responses, [])
            self.assertEqual(json.loads(self.authority.path.read_text()), original)

        responses = []
        # A signed worker claim cannot substitute for a missing durable finalization.
        with self.assertRaises(ValueError):
            self.drive_reset_pipe_fixture(fixed, iter([isolated, complete]), responses)
        self.assertEqual(responses, [{'ready': True}])
        self.assertEqual(json.loads(self.authority.path.read_text())['authority']['reset']['phase'], 'ready')
        for forged in (dict(complete, mac=isolated['mac']), dict(complete, unexpected=True)):
            with self.assertRaisesRegex(ValueError, 'complete receipt'):
                self.drive_reset_pipe_fixture(fixed, iter([isolated, forged]), [])

    def test_reset_worker_pipe_denies_other_target_and_limits_phases_and_trailing_data(self):
        self.quarantined_reset_fixture()
        fixed, isolated, complete, requests = self.reset_pipe_fixture()
        with self.assertRaisesRegex(ValueError, 'exchange frame'):
            self.drive_reset_pipe_fixture(fixed, iter([isolated, {'operation': 'genesis', 'request': {}}]), [])
        with self.assertRaisesRegex(ValueError, 'exchange frame'):
            self.drive_reset_pipe_fixture(fixed, iter([isolated]), [])
        responses = []
        with self.assertRaisesRegex(ValueError, 'exchange limit'):
            self.drive_reset_pipe_fixture(fixed, iter([isolated] + [requests['observe']] * 5), responses)
        self.assertEqual(responses, [{'ready': True}] + [{'denied': True}] * 4)

        wrong = dict(requests['authorize']['request'], previousRelayId='7' * 64)
        wrong['mac'] = reset_mac(fixed[4], 'request', wrong)
        responses.clear()
        with patch.object(self.authority, 'reset_runtime', side_effect=AssertionError('other prior scope reached reset')):
            with self.assertRaisesRegex(ValueError, 'exchange frame'):
                self.drive_reset_pipe_fixture(fixed, iter([isolated, {'operation': 'reset', 'request': wrong}]), responses)
        self.assertEqual(responses, [{'ready': True}, {'denied': True}])
        self.assertEqual(json.loads(self.authority.path.read_text())['authority']['reset']['phase'], 'ready')

        self.drive_reset_pipe_fixture(fixed, iter([isolated, requests['authorize'], requests['finalize'], complete]), [])
        with self.assertRaisesRegex(ValueError, 'Trailing Relay reset worker frame'):
            self.drive_reset_pipe_fixture(fixed, iter([isolated, complete, requests['observe']]), [])

    def test_provision_denies_unknown_artifact_or_missing_anchor_after_activation(self):
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.provision()
        self.assertFalse(self.authority.path.exists())
        save(self.manager.state_file, dict(self.installed, relayRecoveryActivated=True))
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.provision()
        self.assertFalse(self.authority.path.exists())


    def test_losing_floor_after_provision_stays_fenced_without_any_backup_flag(self):
        self.provision()
        self.authority.path.unlink()
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            release.require_compatible_relay_server(self.manager.directory, self.installed,
                                                    windows=controller.WINDOWS)
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.provision()

    def test_fault_between_provisioning_marker_and_floor_does_not_enable_recreation(self):
        def fail_floor_write(file, value):
            if file == self.authority.path:
                raise OSError('floor write interrupted')
            save(file, value)

        with patch.object(controller, 'save', side_effect=fail_floor_write):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                self.provision()
        self.assertFalse(self.authority.path.exists())
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            release.require_compatible_relay_server(self.manager.directory, self.installed,
                                                    windows=controller.WINDOWS)
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.provision()

    def test_installed_project_change_does_not_finalize_previous_project(self):
        self.provision()
        self.authority.prepare(self.project, self.generation, self.first, self.next)
        before = self.authority.path.read_bytes()
        save(self.manager.state_file, dict(self.installed, project='pawtalk-' + 'f' * 12))
        with self.assertRaisesRegex(ValueError, 'does not match the installed project'):
            self.authority.finalize(self.project, self.generation, self.next)
        self.assertEqual(self.authority.path.read_bytes(), before)

    def test_non_administrator_cannot_write_the_authority(self):
        self.provision()
        before = self.authority.path.read_bytes()
        with patch.object(controller, 'admin', return_value=False):
            self.assertEqual(self.snapshot()['committed'], self.first)
            for method, args in ((self.authority.provision, (self.generation, 2, self.first)),
                                 (self.authority.prepare, (self.project, self.generation, self.first, self.next)),
                                 (self.authority.finalize, (self.project, self.generation, self.next))):
                with self.assertRaises(PermissionError):
                    method(*args)
        self.assertEqual(self.authority.path.read_bytes(), before)

    def test_reopen_pending_only_finalizes_an_exact_observed_successor(self):
        self.provision()
        pending = self.authority.prepare(self.project, self.generation, self.first, self.next)
        reopened = controller.Controller(self.root).relay_recovery
        self.assertEqual(reopened.snapshot(self.project, self.generation), pending)
        before = reopened.path.read_bytes()
        for head in (self.first, self.other, dict(self.next, digest='9' * 64)):
            with self.assertRaisesRegex(ValueError, 'does not match the pending transition'):
                reopened.finalize(self.project, self.generation, head)
        with self.assertRaisesRegex(ValueError, 'different installation or generation'):
            reopened.finalize(self.project, 'a' * 64, self.next)
        self.assertEqual(reopened.path.read_bytes(), before)
        # Retry preparation after a lost reply without changing the target.
        self.assertEqual(reopened.prepare(self.project, self.generation, self.first, self.next), pending)
        self.assertEqual(reopened.path.read_bytes(), before)
        completed = reopened.finalize(self.project, self.generation, self.next)
        self.assertIsNone(completed['pending'])
        self.assertEqual(completed['committed'], self.next)
        self.assertEqual(reopened.finalize(self.project, self.generation, self.next), completed)
        self.assertEqual(self.snapshot(), completed)

    def test_conflicting_preparations_only_one_can_claim_the_successor(self):
        self.provision()
        def prepare(head):
            try:
                result = self.authority.prepare(self.project, self.generation, self.first, head)
            except ValueError as error:
                if str(error) != 'Another Relay authority transition is pending':
                    raise
                return None
            return result['pending']

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(prepare, (self.next, self.other)))
        self.assertEqual(results.count(None), 1)
        self.assertIn(self.snapshot()['pending'], results)
        self.assertEqual(self.snapshot()['committed'], self.first)

    def test_failed_prepare_and_ambiguous_finalization_recover_without_advancing_twice(self):
        self.provision()
        with patch.object(controller, 'save', side_effect=OSError('before replace')):
            with self.assertRaisesRegex(OSError, 'before replace'):
                self.authority.prepare(self.project, self.generation, self.first, self.next)
        self.assertIsNone(self.snapshot()['pending'])
        with self.assertRaisesRegex(ValueError, 'does not match the pending transition'):
            self.authority.finalize(self.project, self.generation, self.next)
        self.authority.prepare(self.project, self.generation, self.first, self.next)

        def save_then_fail(file, record):
            save(file, record)
            raise OSError('after replace')

        with patch.object(controller, 'save', side_effect=save_then_fail):
            with self.assertRaisesRegex(OSError, 'after replace'):
                self.authority.finalize(self.project, self.generation, self.next)
        self.assertEqual(self.authority.finalize(self.project, self.generation, self.next)['committed'], self.next)
        with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
            self.authority.prepare(self.project, self.generation, self.first, self.other)

    def test_process_termination_after_prepare_leaves_pending_on_disk(self):
        self.provision()
        ready = self.root / 'after-prepare'
        command = r"""
import json
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from pawtalk_manager import controller

root, project, generation, current, proposed, marker = sys.argv[2:]
with patch.object(controller, 'admin', return_value=True):
    authority = controller.Controller(root).relay_recovery
    authority.prepare(project, generation, json.loads(current), json.loads(proposed))
Path(marker).write_text('durable prepare completed', encoding='utf-8')
sys.stdin.read(1)
"""
        module_path = str(Path(__file__).resolve().parents[3] / 'apps/manager/linux')
        args = [sys.executable, '-B', '-c', command, module_path, str(self.root), self.project,
                self.generation, json.dumps(self.first), json.dumps(self.next), str(ready)]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), 'child did not persist the pending transition')
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)
        reopened = controller.Controller(self.root).relay_recovery
        authority = reopened.snapshot(self.project, self.generation)
        self.assertEqual(authority['committed'], self.first)
        self.assertEqual(authority['pending'], self.next)
        with self.assertRaisesRegex(ValueError, 'does not match the pending transition'):
            reopened.finalize(self.project, self.generation, self.first)


    def test_malformed_authority_cannot_be_reinitialized_or_updated(self):
        self.provision()
        record = json.loads(self.authority.path.read_text())
        record['authority']['pending'] = dict(self.next, revision=3)
        save(self.authority.path, record)
        before = self.authority.path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'Invalid successor'):
            self.snapshot()
        with self.assertRaisesRegex(ValueError, 'Invalid successor'):
            self.authority.finalize(self.project, self.generation, self.next)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.provision()
        self.assertEqual(self.authority.path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
