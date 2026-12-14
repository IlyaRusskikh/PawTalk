"""Stopped v2 Host proof is required before activating retained deny evidence."""

from contextlib import nullcontext
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
import json
import os
import socket
import struct
import subprocess
import time
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import config, controller, relay_deny_policy, relay_deny_policy_bootstrap as bootstrap, release, runtime
from pawtalk_manager import windows_relay_archive_handles
from pawtalk_manager.relay_capacity_live_f import LiveRelayFObservation
from pawtalk_manager.relay_capacity_store import CapacityUnavailable


@unittest.skipUnless(sys.platform == 'win32', 'requires native NTFS handles')
class WindowsDenyKeyHandleTests(unittest.TestCase):
    def setUp(self):
        self.control = Path(self.enterContext(TemporaryDirectory())).resolve() / 'manager'
        self.control.mkdir()
        self.path = self.control / bootstrap.KEY_FILE
        self.key = bytes(range(32))
        self.path.write_bytes(self.key.hex().encode('ascii'))

    def test_key_requires_protected_acl_and_exact_pinned_file(self):
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            bootstrap.read_key(self.control)
        with patch.object(windows_relay_archive_handles, '_protected_manager_acl', return_value=True) as acl:
            self.assertEqual(bootstrap.read_key(self.control), self.key)
            self.assertEqual(acl.call_count, 2)
            hardlink = self.path.with_suffix('.hardlink')
            os.link(self.path, hardlink)
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                bootstrap.read_key(self.control)

    def test_missing_and_invalid_key_fail_closed(self):
        self.path.unlink()
        with patch.object(windows_relay_archive_handles, '_protected_manager_acl', return_value=True):
            self.assertIsNone(bootstrap.read_key(self.control))
            self.path.write_bytes(b'0' * 64)
            with self.assertRaises(ValueError):
                bootstrap.read_key(self.control)
            self.path.write_bytes(self.key.hex().encode('ascii') + b'x')
            with self.assertRaisesRegex(ValueError, 'Invalid'):
                bootstrap.read_key(self.control)

    def test_manager_path_alias_is_rejected(self):
        with patch.object(windows_relay_archive_handles, '_protected_manager_acl', return_value=True):
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                bootstrap.read_key(self.control / '..' / 'manager')

    def test_reparse_key_is_rejected(self):
        target = self.control / 'target.hex'
        target.write_bytes(self.key.hex().encode('ascii'))
        self.path.unlink()
        try:
            self.path.symlink_to(target)
        except OSError as error:
            self.skipTest(f'creating a Windows file reparse point is unavailable: {error.winerror}')
        with patch.object(windows_relay_archive_handles, '_protected_manager_acl', return_value=True):
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                bootstrap.read_key(self.control)


class DenyBootstrapTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manager = controller.Controller(self.root, runtime=self)
        self.directory = self.manager.directory
        self.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.relay_id = '2' * 64
        self.generation = '3' * 64
        self.head = {'revision': 1, 'operation': '4' * 64, 'digest': '5' * 64}
        self.binding = {'project': self.project, 'relayId': self.relay_id, 'generation': self.generation,
                        'runtimeId': '6' * 32}
        self.secret = bytes(range(32))
        self.rows = [['7' * 64, True, 1, 1000], ['8' * 64, False, 2, 2000]]
        self.installed = {'project': self.project, 'volume': self.project + '-data',
                          'image': release.IMAGE + '@sha256:' + 'a' * 64,
                          'windows': {'sha256': 'b' * 64}}
        self.calls = 0
        self.mutate = None
        self.enterContext(patch.object(config, 'secure'))
        # Windows test files do not model POSIX owner-only mode bits.
        if os.name == 'nt':
            self.enterContext(patch.object(bootstrap.stat, 'S_IMODE', return_value=0o600))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(controller.sys, 'platform', 'linux'))
        self.enterContext(patch.object(controller.os, 'geteuid', return_value=0, create=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                               {'compose': {'sha256:' + 'a' * 64: 3}, 'windows': {'b' * 64: 3}}))
        self.enterContext(patch.object(self.manager, 'config', return_value={'fixture': True}))
        config.save(self.manager.state_file, self.installed)
        config.save(self.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': self.project})
        config.save(self.manager.relay_recovery.path, {'schema': 2, 'project': self.project, 'minimumProtocol': 2,
                    'authority': {'relayId': self.relay_id, 'generation': self.generation,
                                  'committed': self.head, 'pending': None}})

    def relay_reset_daemon(self):
        return nullcontext()

    def run_relay_deny_bootstrap_worker(self, state, request):
        self.calls += 1
        self.assertEqual(state, self.installed)
        if self.mutate:
            self.mutate(request)
        rows = [row.copy() for row in self.rows]
        digest = relay_deny_policy.deny_policy_digest(rows)
        fields = bootstrap._fields(request['binding'], request['head'], request['nonce'])
        return {'version': 1, 'binding': request['binding'], 'head': request['head'], 'nonce': request['nonce'],
                'policyDigest': digest, 'rows': rows,
                'mac': controller._relay_host_mac(bytes.fromhex(request['key']), bootstrap._RESPONSE_DOMAIN,
                                                  (*fields, digest))}

    def test_exact_stopped_projection_promotes_floor_and_preserves_rows(self):
        result = self.manager.establish_relay_deny_policy()
        self.assertEqual(result['status'], 'activated')
        self.assertEqual(self.calls, 1)
        self.assertEqual(release.read_relay_recovery_floor(self.directory)['minimumProtocol'], 3)
        key = bootstrap.read_key(self.directory)
        self.assertEqual(relay_deny_policy.RelayDenyPolicy(self.directory, self.project, self.relay_id, key,
                         max_rows=100_000).current(self.generation, self.head)['rows'], self.rows)
        with self.assertRaisesRegex(ValueError, 'clean v2 Host authority'):
            self.manager.establish_relay_deny_policy()

    def test_v3_launch_requires_exact_retained_policy_and_current_host_head(self):
        self.manager.establish_relay_deny_policy()
        floor = release.read_relay_recovery_floor(self.directory)
        require = self.manager.relay_recovery.require_deny_policy_startup
        self.assertEqual(require(self.installed, self.binding, floor), self.head)

        for missing in (release.RELAY_DENY_POLICY_MARKER, release.RELAY_DENY_POLICY_FILE,
                        bootstrap.KEY_FILE):
            with self.subTest(missing=missing):
                path = self.directory / missing
                original = path.read_bytes()
                path.unlink()
                try:
                    with self.assertRaises(ValueError):
                        require(self.installed, self.binding, floor)
                finally:
                    path.write_bytes(original)

        for change in (
                lambda record: record['authority'].update(pending={
                    'revision': 2, 'operation': 'a' * 64, 'digest': 'b' * 64}),
                lambda record: record['authority']['committed'].update(digest='b' * 64),
                lambda record: record['authority'].update(genesisAvailable=True),
                lambda record: record['authority'].update(quarantined=True),
                lambda record: record['authority'].update(reset={'phase': 'ready'}),
                lambda record: record.update(minimumProtocol=2),
        ):
            with self.subTest(change=change):
                altered = release.read_relay_recovery_floor(self.directory)
                change(altered)
                config.save(self.manager.relay_recovery.path, altered)
                try:
                    with self.assertRaises(ValueError):
                        require(self.installed, self.binding, floor)
                finally:
                    config.save(self.manager.relay_recovery.path, floor)

    def test_key_only_partial_publication_closes_legacy_launch(self):
        (self.directory / bootstrap.KEY_FILE).write_bytes(b'0' * 64)
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertTrue(release.has_relay_deny_policy_evidence(self.directory))
        with self.assertRaisesRegex(ValueError, 'negotiated deny policy bridge'):
            release.require_legacy_relay_authority(self.directory, floor)

    @unittest.skipUnless(sys.platform == 'linux' and getattr(__import__('os'), 'geteuid', lambda: -1)() == 0,
                         'Linux root is required for the exact Relay socket')
    def test_v3_supervisor_holds_host_lock_through_qualified_launch(self):
        self.manager.establish_relay_deny_policy()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        runtime_root.chmod(0o700)
        self.assertEqual((runtime_root.stat().st_uid, runtime_root.stat().st_mode & 0o777), (0, 0o700))
        observed = []

        def launch(state, _config, directory, binding, **options):
            self.assertEqual(state, self.installed)
            self.assertEqual(binding['relayId'], self.relay_id)
            self.assertEqual(options, {})
            self.assertTrue((directory / 'authority.sock').is_socket())
            with self.assertRaises(ValueError):
                with config.lock(self.manager.relay_recovery.lock_file, timeout=0):
                    self.fail('supervisor released Host lock before launch')
            observed.append(binding['runtimeId'])

        with (patch.object(self.manager.runtime, 'start_relay', side_effect=launch, create=True),
              patch.object(self.manager.runtime, 'relay_process', return_value=nullcontext(object()), create=True),
              patch.object(self.manager.relay_recovery, 'serve_runtime_process')):
            self.manager.serve_relay_authority(runtime_root, self.relay_id)
        self.assertEqual(len(observed), 1)
        self.assertEqual(list(runtime_root.iterdir()), [])
        marker = self.directory / release.RELAY_DENY_POLICY_MARKER
        marker.unlink()
        with (patch.object(self.manager.runtime, 'start_relay', side_effect=launch, create=True) as denied,
              patch.object(self.manager.relay_recovery, 'runtime_socket') as socket):
            with self.assertRaises(ValueError):
                self.manager.serve_relay_authority(runtime_root, self.relay_id)
            socket.assert_not_called()
            denied.assert_not_called()

    def test_stale_host_head_or_corrupt_proof_does_not_activate(self):
        def move_head(_request):
            record = release.read_relay_recovery_floor(self.directory)
            record['authority']['pending'] = {'revision': 2, 'operation': '9' * 64, 'digest': 'a' * 64}
            config.save(self.manager.relay_recovery.path, record)
        self.mutate = move_head
        with self.assertRaisesRegex(ValueError, 'changed during deny policy bootstrap'):
            self.manager.establish_relay_deny_policy()
        self.assertFalse((self.directory / release.RELAY_DENY_POLICY_MARKER).exists())
        self.assertFalse((self.directory / bootstrap.KEY_FILE).exists())

    def test_exact_published_policy_resumes_floor_promotion_without_worker(self):
        self.manager.establish_relay_deny_policy()
        record = release.read_relay_recovery_floor(self.directory)
        record['minimumProtocol'] = 2
        config.save(self.manager.relay_recovery.path, record)
        self.assertEqual(self.manager.establish_relay_deny_policy()['status'], 'resumed')
        self.assertEqual(self.calls, 1)
        self.assertEqual(release.read_relay_recovery_floor(self.directory)['minimumProtocol'], 3)

    def test_native_cutover_evidence_blocks_deny_policy_resume_writer(self):
        self.manager.establish_relay_deny_policy()
        record = release.read_relay_recovery_floor(self.directory)
        record['minimumProtocol'] = 2
        config.save(self.manager.relay_recovery.path, record)
        before = self.manager.relay_recovery.path.read_bytes()
        (self.directory / release.RELAY_HOST_CUTOVER_FILE).write_bytes(b'partial cutover')
        with patch.object(controller, 'WINDOWS', True):
            with self.assertRaisesRegex(ValueError, 'native Host authority'):
                self.manager.establish_relay_deny_policy()
        self.assertEqual(self.manager.relay_recovery.path.read_bytes(), before)
        self.assertEqual(self.calls, 1)

    def test_partial_activation_marker_without_key_fails_closed(self):
        (self.directory / release.RELAY_DENY_POLICY_MARKER).write_text('partial')
        with self.assertRaisesRegex(ValueError, 'key is missing'):
            self.manager.establish_relay_deny_policy()
        self.assertEqual(self.calls, 0)
        self.assertEqual(release.read_relay_recovery_floor(self.directory)['minimumProtocol'], 2)

    def test_response_rejects_tamper_and_unordered_rows(self):
        request = bootstrap.make_request(self.binding, self.head, self.secret, nonce='a' * 64)
        response = self.run_relay_deny_bootstrap_worker(self.installed, request)
        self.assertEqual(bootstrap.verify_response(request, response, self.secret)['rows'], self.rows)
        for altered in (response | {'mac': '0' * 64}, response | {'rows': list(reversed(self.rows))},
                        response | {'head': self.head | {'digest': 'f' * 64}},
                        response | {'policyDigest': '0' * 64}):
            with self.assertRaises(ValueError):
                bootstrap.verify_response(request, altered, self.secret)

    def _runtime_request(self, operation, **extra):
        now = time.time_ns() // 1_000_000
        request = dict(self.binding, nonce='a' * 64, issuedAtMs=now, expiresAtMs=now + 4000,
                       version=1, **extra)
        fields = (*self.binding.values(), request['nonce'], '1', str(now), str(now + 4000))
        if operation == 'deny-policy-capabilities':
            fields += controller._relay_deny_head_fields(request['head'])
        else:
            fields += (request['policyDigest'], request['action'],
                       *controller._relay_deny_head_fields(request['predecessor']),
                       *controller._relay_deny_head_fields(request['successor']),
                       *controller._relay_deny_change_fields(request['change']))
        request['mac'] = controller._relay_host_mac(
            self.secret, f'pawtalk-relay-host-{operation}-request-v1', fields)
        return request

    def _runtime_exchange(self, operation, request):
        return self.manager.relay_recovery.deny_policy_runtime(
            operation, self.binding, request, self.secret, time.monotonic() + 4)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux installed Host identity')
    def test_available_v3_capability_can_witness_explicit_capacity_identity(self):
        self.directory.chmod(0o700)
        (self.directory / release.RELAY_PROVISIONED_FILE).unlink()
        self.manager.relay_recovery.path.unlink()
        self.manager.relay_recovery.provision(self.generation, 2, self.head, relay_id=self.relay_id)
        self.manager.establish_relay_deny_policy()
        request = self._runtime_request('deny-policy-capabilities', head=self.head)
        response = self._runtime_exchange('deny-policy-capabilities', request)
        class Process:
            live = True
            def require_live(self):
                if not self.live:
                    raise ValueError('process exited')
        process = Process()
        latch = LiveRelayFObservation(self.binding, self.secret, process)
        import json
        frame = json.dumps({'operation': 'deny-policy-capabilities', 'request': request},
                           separators=(',', ':')).encode()
        with self.assertRaises(CapacityUnavailable):
            latch.record_authenticated_exchange(frame, json.dumps(response | {'mac': '0' * 64}).encode())
        with self.assertRaises(CapacityUnavailable):
            latch.record_authenticated_exchange(frame, json.dumps(response | {'status': 'unavailable'}).encode())
        latch.record_authenticated_exchange(frame, json.dumps(response).encode())
        identity = latch.initialize_fresh(self.directory)
        self.assertEqual(identity.current_scope()['relayGeneration'], self.generation)
        with self.assertRaises(CapacityUnavailable):
            latch.initialize_fresh(self.directory)

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open') and os.geteuid() == 0,
                         'Linux root and pidfd are required for an exact Relay process')
    def test_v3_live_capability_socket_requires_fresh_pinned_process_and_policy(self):
        self.directory.chmod(0o700)
        (self.directory / release.RELAY_PROVISIONED_FILE).unlink()
        self.manager.relay_recovery.path.unlink()
        self.manager.relay_recovery.provision(self.generation, 2, self.head, relay_id=self.relay_id)
        self.manager.establish_relay_deny_policy()
        runtime_root = self.root / 'run'
        runtime_root.mkdir(mode=0o700)
        program = '''
import socket, struct, sys
directory = '/proc/self/fd/' + sys.argv[1]
for wire in sys.stdin:
    if wire.strip() == 'stop':
        break
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(3)
        peer.connect(directory + '/authority.sock')
        peer.sendall(bytes.fromhex(wire.strip()))
        peer.shutdown(socket.SHUT_WR)
        data = bytearray()
        while chunk := peer.recv(4096):
            data.extend(chunk)
    print(data.hex(), flush=True)
'''
        authority = self.manager.relay_recovery
        with authority.runtime_socket(runtime_root, 65532) as (directory, listener, secret):
            self.secret = secret
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                child = subprocess.Popen([sys.executable, '-B', '-c', program, str(directory_fd)],
                                         user=65532, group=65532, pass_fds=(directory_fd,),
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
                process = runtime.RelayRuntimeProcess(child.pid)
                try:
                    ticking = [0.0]
                    latch = LiveRelayFObservation(self.binding, self.secret, process,
                                                  clock=lambda: ticking[0])
                    authority._live_f_observer = latch
                    witness_recorded = Event()
                    witness_outcomes = []
                    original_record = latch.record_authenticated_exchange

                    def record_witness(request, response):
                        try:
                            result = original_record(request, response)
                            witness_outcomes.append('accepted')
                            return result
                        except (OSError, ValueError):
                            witness_outcomes.append('refused')
                            raise
                        finally:
                            witness_recorded.set()

                    self.enterContext(patch.object(latch, 'record_authenticated_exchange',
                                                   side_effect=record_witness))

                    def exchange(request, *, expect_witness=False):
                        wire = json.dumps({'operation': 'deny-policy-capabilities', 'request': request},
                                          separators=(',', ':')).encode()
                        witness_recorded.clear()
                        child.stdin.write((struct.pack('>I', len(wire)) + wire).hex() + '\n')
                        child.stdin.flush()
                        result = bytes.fromhex(child.stdout.readline().strip())
                        if not result:
                            return None
                        self.assertEqual(int.from_bytes(result[:4], 'big'), len(result) - 4)
                        if expect_witness:
                            self.assertTrue(witness_recorded.wait(2), 'Host did not finish live-F witness attempt')
                        return json.loads(result[4:])

                    with ThreadPoolExecutor(max_workers=1) as pool:
                        serving = pool.submit(authority.serve_runtime_process, listener, self.binding,
                                              self.secret, process)
                        try:
                            stale = self._runtime_request('deny-policy-capabilities', head=self.head)
                            stale['issuedAtMs'] -= 5000
                            stale['expiresAtMs'] -= 5000
                            fields = (*self.binding.values(), stale['nonce'], '1',
                                      str(stale['issuedAtMs']), str(stale['expiresAtMs']),
                                      *controller._relay_deny_head_fields(self.head))
                            stale['mac'] = controller._relay_host_mac(
                                self.secret, 'pawtalk-relay-host-deny-policy-capabilities-request-v1', fields)
                            self.assertIsNone(exchange(stale))
                            with self.assertRaises(CapacityUnavailable):
                                latch.initialize_fresh(self.directory)

                            short = self._runtime_request('deny-policy-capabilities', head=self.head)
                            short['nonce'] = 'b' * 64
                            short['expiresAtMs'] = short['issuedAtMs'] + 4000
                            fields = (*self.binding.values(), short['nonce'], '1',
                                      str(short['issuedAtMs']), str(short['expiresAtMs']),
                                      *controller._relay_deny_head_fields(self.head))
                            short['mac'] = controller._relay_host_mac(
                                self.secret, 'pawtalk-relay-host-deny-policy-capabilities-request-v1', fields)
                            self.assertEqual(exchange(short, expect_witness=True)['status'], 'available')
                            self.assertEqual(witness_outcomes[-1], 'accepted')
                            ticking[0] = 5.0
                            with self.assertRaises(CapacityUnavailable):
                                latch.initialize_fresh(self.directory)
                            self.assertFalse((self.directory.parent / 'pawtalk-host-identity').exists())

                            repeated = self._runtime_request('deny-policy-capabilities', head=self.head)
                            repeated['nonce'] = 'd' * 64
                            fields = (*self.binding.values(), repeated['nonce'], '1',
                                      str(repeated['issuedAtMs']), str(repeated['expiresAtMs']),
                                      *controller._relay_deny_head_fields(self.head))
                            repeated['mac'] = controller._relay_host_mac(
                                self.secret, 'pawtalk-relay-host-deny-policy-capabilities-request-v1', fields)
                            self.assertEqual(exchange(repeated, expect_witness=True)['status'], 'available')
                            self.assertEqual(witness_outcomes[-1], 'accepted')
                            policy_path = self.directory / release.RELAY_DENY_POLICY_FILE
                            original_policy = policy_path.read_bytes()
                            policy = relay_deny_policy.RelayDenyPolicy(
                                self.directory, self.project, self.relay_id,
                                bootstrap.read_key(self.directory), max_rows=100_000)
                            changed = policy._read()
                            changed['rows'] = [*changed['rows'], ['9' * 64, True, 1, 3000]]
                            policy._save(changed)
                            with self.assertRaises(CapacityUnavailable):
                                latch.initialize_fresh(self.directory)
                            policy_path.write_bytes(original_policy)
                            # The authority may sign a second discovery, but its
                            # nonce cannot re-arm a consumed identity witness.
                            self.assertEqual(exchange(repeated, expect_witness=True)['status'], 'available')
                            self.assertEqual(witness_outcomes[-1], 'refused')
                            with self.assertRaises(CapacityUnavailable):
                                latch.initialize_fresh(self.directory)

                            fresh = self._runtime_request('deny-policy-capabilities', head=self.head)
                            fresh['nonce'] = 'c' * 64
                            fields = (*self.binding.values(), fresh['nonce'], '1',
                                      str(fresh['issuedAtMs']), str(fresh['expiresAtMs']),
                                      *controller._relay_deny_head_fields(self.head))
                            fresh['mac'] = controller._relay_host_mac(
                                self.secret, 'pawtalk-relay-host-deny-policy-capabilities-request-v1', fields)
                            self.assertEqual(exchange(fresh, expect_witness=True)['status'], 'available')
                            self.assertEqual(witness_outcomes[-1], 'accepted')
                            identity = latch.initialize_fresh(self.directory)
                            self.assertEqual(identity.current_scope()['relayGeneration'], self.generation)
                        finally:
                            child.stdin.write('stop\n')
                            child.stdin.flush()
                            child.stdin.close()
                            child.wait(timeout=3)
                        serving.result(timeout=3)
                finally:
                    authority._live_f_observer = None
                    process.close()
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)
                    child.stdin.close()
                    child.stdout.close()
            finally:
                os.close(directory_fd)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux installed Host identity')
    def test_v3_capacity_identity_rejects_changed_or_missing_policy_after_witness(self):
        import json
        self.directory.chmod(0o700)
        (self.directory / release.RELAY_PROVISIONED_FILE).unlink()
        self.manager.relay_recovery.path.unlink()
        self.manager.relay_recovery.provision(self.generation, 2, self.head, relay_id=self.relay_id)
        self.manager.establish_relay_deny_policy()
        key = bootstrap.read_key(self.directory)
        policy = relay_deny_policy.RelayDenyPolicy(self.directory, self.project, self.relay_id,
                                                   key, max_rows=100_000)
        path = self.directory / release.RELAY_DENY_POLICY_FILE
        marker = self.directory / release.RELAY_DENY_POLICY_MARKER
        anchor = self.manager.relay_recovery.path
        originals = {item: item.read_bytes() for item in (path, marker, anchor)}

        def witness():
            request = self._runtime_request('deny-policy-capabilities', head=self.head)
            response = self._runtime_exchange('deny-policy-capabilities', request)
            class Process:
                def require_live(self):
                    return None
            latch = LiveRelayFObservation(self.binding, self.secret, Process())
            frame = json.dumps({'operation': 'deny-policy-capabilities', 'request': request}).encode()
            latch.record_authenticated_exchange(frame, json.dumps(response).encode())
            return latch

        latch = witness()
        changed = policy._read()
        changed['rows'] = [*changed['rows'], ['9' * 64, True, 1, 3000]]
        policy._save(changed)  # Valid Host MAC, but a different policy digest.
        with self.assertRaises(CapacityUnavailable):
            latch.initialize_fresh(self.directory)
        self.assertFalse((self.directory.parent / 'pawtalk-host-identity').exists())
        path.write_bytes(originals[path])

        for missing in (path, marker, anchor):
            with self.subTest(missing=missing.name):
                latch = witness()
                missing.unlink()
                try:
                    with self.assertRaises(CapacityUnavailable):
                        latch.initialize_fresh(self.directory)
                    self.assertFalse((self.directory.parent / 'pawtalk-host-identity').exists())
                finally:
                    missing.write_bytes(originals[missing])

    def test_positive_discovery_transition_and_exact_crash_retry(self):
        self.manager.establish_relay_deny_policy()
        first = self._runtime_request('deny-policy-capabilities', head=self.head)
        available = self._runtime_exchange('deny-policy-capabilities', first)
        self.assertEqual(available['status'], 'available')
        self.assertEqual(available['policyDigest'], relay_deny_policy.deny_policy_digest(self.rows))
        self.assertEqual(available['mac'], controller._relay_host_mac(
            self.secret, 'pawtalk-relay-host-deny-policy-capabilities-response-v1',
            (*self.binding.values(), first['nonce'], '1', str(first['issuedAtMs']),
             str(first['expiresAtMs']), *controller._relay_deny_head_fields(self.head),
             'available', available['policyDigest'])))
        change = {'profileId': '8' * 64, 'expectedRevision': 2, 'banned': True, 'changedAtMs': 3000}
        changed_rows = [self.rows[0], ['8' * 64, True, 3, 3000]]
        digest = relay_deny_policy.deny_policy_digest(changed_rows)
        successor = {'revision': 2, 'operation': '9' * 64, 'digest': 'a' * 64}
        prepared = self._runtime_request('deny-policy-transition', policyDigest=digest, action='prepare',
                                         predecessor=self.head, successor=successor, change=change)
        self.assertEqual(self._runtime_exchange('deny-policy-transition', prepared)['status'], 'prepared')
        self.assertEqual(self._runtime_exchange('deny-policy-transition', prepared)['status'], 'prepared')
        with self.assertRaises(ValueError):
            self._runtime_exchange('deny-policy-capabilities', first)
        self.assertEqual(release.read_relay_recovery_floor(self.directory)['authority']['pending'], successor)
        finalized = self._runtime_request('deny-policy-transition', policyDigest=digest, action='finalize',
                                          predecessor=self.head, successor=successor, change=change)
        with patch.object(relay_deny_policy.RelayDenyPolicy, 'reconcile_committed', side_effect=OSError('crash')):
            with self.assertRaisesRegex(OSError, 'crash'):
                self._runtime_exchange('deny-policy-transition', finalized)
        with self.assertRaises(ValueError):
            self._runtime_exchange('deny-policy-capabilities',
                                   self._runtime_request('deny-policy-capabilities', head=successor))
        self.assertEqual(self._runtime_exchange('deny-policy-transition', finalized)['status'], 'finalized')
        with self.assertRaisesRegex(ValueError, 'FINALIZE evidence changed'):
            self._runtime_exchange('deny-policy-transition', finalized)
        forged = self._runtime_request('deny-policy-transition', policyDigest=digest, action='finalize',
                                       predecessor=self.head | {'operation': 'b' * 64},
                                       successor=successor, change=change | {'changedAtMs': 4000})
        with self.assertRaisesRegex(ValueError, 'FINALIZE evidence changed'):
            self._runtime_exchange('deny-policy-transition', forged)
        self.assertEqual(self._runtime_exchange('deny-policy-capabilities',
                         self._runtime_request('deny-policy-capabilities', head=successor))['policyDigest'], digest)

    def test_partial_activation_cannot_stage_a_policy_transition(self):
        self.manager.establish_relay_deny_policy()
        record = release.read_relay_recovery_floor(self.directory)
        record['minimumProtocol'] = 2
        config.save(self.manager.relay_recovery.path, record)
        successor = {'revision': 2, 'operation': '9' * 64, 'digest': 'a' * 64}
        request = self._runtime_request('deny-policy-transition',
                                        policyDigest=relay_deny_policy.deny_policy_digest(self.rows),
                                        action='prepare', predecessor=self.head, successor=successor, change=None)
        with self.assertRaisesRegex(ValueError, 'not activated'):
            self._runtime_exchange('deny-policy-transition', request)
        key = bootstrap.read_key(self.directory)
        policy = relay_deny_policy.RelayDenyPolicy(self.directory, self.project, self.relay_id, key,
                                                  max_rows=100_000)
        self.assertEqual(policy.current(self.generation, self.head)['rows'], self.rows)

    def test_activated_floor_denies_missing_policy_evidence(self):
        self.manager.establish_relay_deny_policy()
        names = (release.RELAY_DENY_POLICY_MARKER, release.RELAY_DENY_POLICY_FILE, bootstrap.KEY_FILE)
        saved = {name: (self.directory / name).read_bytes() for name in names}
        request = self._runtime_request('deny-policy-capabilities', head=self.head)
        for missing in ((names[0],), (names[1],), (names[2],), names[:2]):
            with self.subTest(missing=missing):
                for name in names:
                    config.atomic(self.directory / name, saved[name])
                for name in missing:
                    (self.directory / name).unlink()
                with self.assertRaises(ValueError):
                    self._runtime_exchange('deny-policy-capabilities', request)


if __name__ == '__main__':
    unittest.main()
