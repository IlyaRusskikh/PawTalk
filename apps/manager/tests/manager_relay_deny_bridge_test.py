"""Compatibility and authentication tests for the inactive deny policy bridge."""
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import config, controller, relay_checkpoint_storage, relay_host_worker, release
from manager_relay_authority_test import fixture_mac, observation_mac, reset_mac, socket_frame, transition_mac


class RelayDenyBridgeTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.manager = controller.Controller(Path(temp.name))
        self.manager.directory.mkdir(parents=True)
        self.anchor = self.manager.relay_recovery
        self.binding = dict(project='pawtalk-' + '1' * 12, relayId='2' * 64, generation='3' * 64, runtimeId='4' * 32)
        self.key = bytes(range(32))
        self.first = self.head(1, '5')
        self.second = self.head(2, '6')
        self.activate_floor(2)
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {
            'compose': {'sha256:' + 'a' * 64: 3, 'sha256:' + 'c' * 64: 2},
            'windows': {'b' * 64: 3, 'd' * 64: 2},
        }))
        self.set_artifact(3)

    @staticmethod
    def head(revision, digit):
        return dict(revision=revision, operation=digit * 64, digest='f' * 64)

    def activate_floor(self, minimum, **overrides):
        scope = self.binding
        authority = {'relayId': scope['relayId'], 'generation': scope['generation'], 'committed': self.first, 'pending': None}
        config.save(self.manager.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': scope['project']})
        config.save(self.anchor.path, dict(schema=2, project=scope['project'], minimumProtocol=minimum,
                                           authority=authority | overrides))

    def set_artifact(self, protocol):
        image, binary = ('a', 'b') if protocol == 3 else ('c', 'd')
        config.save(self.manager.state_file, {'project': self.binding['project'],
                                             'image': release.IMAGE + '@sha256:' + image * 64,
                                             'windows': {'sha256': binary * 64}})

    def request(self, binding=None, **extra):
        now = time.time_ns() // 1_000_000
        return dict(self.binding if binding is None else binding, nonce='7' * 64,
                    issuedAtMs=now, expiresAtMs=now + 4000) | extra

    @staticmethod
    def head_fields(head):
        return str(head['revision']), head['operation'], head['digest']

    def base_fields(self, request):
        return (*(request[key] for key in ('project', 'relayId', 'generation', 'runtimeId', 'nonce')),
                str(request['version']), str(request['issuedAtMs']), str(request['expiresAtMs']))

    def signed(self, operation, request, *fields):
        request['mac'] = fixture_mac(self.key, (
            f'pawtalk-relay-host-{operation}-request-v1', *self.base_fields(request), *fields))
        return request

    def discovery(self, *, head=None, **extra):
        request = self.request(version=1, head=self.first if head is None else head, **extra)
        return self.signed('deny-policy-capabilities', request, *self.head_fields(request['head']))

    @staticmethod
    def wire(operation, request):
        return json.dumps({'operation': operation, 'request': request}, separators=(',', ':')).encode('utf-8')

    def exchange(self, operation, request, *, binding=None):
        return json.loads(self.anchor.handle_runtime_request(
            self.wire(operation, request), self.binding if binding is None else binding, self.key, time.monotonic() + 4))

    def expected_discovery(self, request):
        return {'version': 1, 'status': 'unavailable', 'mac': fixture_mac(self.key, (
            'pawtalk-relay-host-deny-policy-capabilities-response-v1', *self.base_fields(request),
            *self.head_fields(request['head']), 'unavailable'))}

    def test_discovery_rejects_unnegotiated_and_old_server_and_preserves_legacy_bytes(self):
        request = self.request(head=self.first)
        request['mac'] = observation_mac(self.key, 'request', request)
        self.assertEqual(self.exchange('observe', request), {'mac': observation_mac(self.key, 'response', request)})
        request = self.discovery()
        self.assertEqual(self.exchange('deny-policy-capabilities', request), self.expected_discovery(request))
        self.activate_floor(3)
        self.set_artifact(2)
        with self.assertRaisesRegex(ValueError, 'protocol floor'):
            self.exchange('deny-policy-capabilities', self.discovery())

    def test_discovery_binds_fresh_head_scope_version_and_mac(self):
        request = self.discovery()
        self.assertEqual(self.exchange('deny-policy-capabilities', request), self.expected_discovery(request))
        for change, text in (
            ({'version': True}, 'Unsupported'),
            ({'version': 2}, 'Unsupported'),
            ({'mac': '0' * 64}, 'authentication'),
            ({'expiresAtMs': request['issuedAtMs']}, 'time window'),
            ({'generation': '0' * 64}, 'request'),
            ({'runtimeId': '0' * 32}, 'request'),
            ({'extra': True}, 'request'),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, text):
                self.exchange('deny-policy-capabilities', request | change)
        with self.assertRaisesRegex(ValueError, 'current negotiated authority'):
            self.exchange('deny-policy-capabilities', self.discovery(head=self.second))
        self.activate_floor(2, pending=self.second)
        with self.assertRaisesRegex(ValueError, 'current negotiated authority'):
            self.exchange('deny-policy-capabilities', self.discovery())
        self.activate_floor(2, quarantined=True)
        with self.assertRaisesRegex(ValueError, 'quarantined'):
            self.exchange('deny-policy-capabilities', self.discovery())

    def test_transition_and_reset_page_parse_but_cannot_mutate_or_disclose(self):
        self.activate_floor(3)
        before = self.anchor.path.read_bytes()
        digest, profile, stamp = '8' * 64, '9' * 64, 1000
        delta = dict(profileId=profile, expectedRevision=0, banned=True, changedAtMs=stamp)
        transition = self.request(version=1, policyDigest=digest, action='prepare',
                                  predecessor=self.first, successor=self.second, change=delta)
        self.signed('deny-policy-transition', transition, digest, 'prepare', *self.head_fields(self.first),
                    *self.head_fields(self.second), 'moderate', profile, '0', 'ban', str(stamp))
        with self.assertRaisesRegex(ValueError, 'bridge is unavailable'):
            self.exchange('deny-policy-transition', transition)
        with self.assertRaisesRegex(ValueError, 'authentication'):
            self.exchange('deny-policy-transition', transition | {'change': delta | {'expectedRevision': 1}})
        with self.assertRaisesRegex(ValueError, 'change'):
            self.exchange('deny-policy-transition', transition | {'change': delta | {'expectedRevision': False}})
        target = self.binding | {'generation': 'a' * 64}
        target_head = self.head(1, 'b')
        previous, worker_nonce = self.binding['generation'], 'c' * 64
        page = self.request(target, version=1, policyDigest=digest, previousGeneration=previous,
                            previousHead=self.first, head=target_head, workerNonce=worker_nonce, afterProfileId=None)
        self.signed('deny-policy-reset-page', page, digest, previous, *self.head_fields(self.first),
                    *self.head_fields(target_head), worker_nonce, '')
        with self.assertRaisesRegex(ValueError, 'bridge is unavailable'):
            self.exchange('deny-policy-reset-page', page, binding=target)
        with self.assertRaisesRegex(ValueError, 'authentication'):
            self.exchange('deny-policy-reset-page', page | {'afterProfileId': profile}, binding=target)
        with self.assertRaisesRegex(ValueError, 'reset page scope'):
            self.exchange('deny-policy-reset-page', page | {'previousGeneration': target['generation']}, binding=target)
        self.assertEqual(self.anchor.path.read_bytes(), before)
        self.assertFalse((self.manager.directory / release.RELAY_DENY_POLICY_FILE).exists())
        self.assertFalse((self.manager.directory / release.RELAY_DENY_POLICY_MARKER).exists())

    def test_unversioned_lifecycle_command_and_floor_extension_fail_closed(self):
        self.activate_floor(3)
        before = self.anchor.path.read_bytes()
        request = self.request(version=1, head=self.first, commandId='8' * 64, action='reopen')
        with self.assertRaisesRegex(ValueError, 'envelope'):
            self.exchange('lifecycle-poll', request)
        self.assertEqual(self.anchor.path.read_bytes(), before)
        record = release.read_relay_recovery_floor(self.manager.directory)
        record['lifecycle'] = {'revision': 1, 'commandId': '8' * 64, 'action': 'reopen'}
        config.save(self.anchor.path, record)
        with self.assertRaisesRegex(ValueError, 'Invalid Relay recovery floor'):
            release.read_relay_recovery_floor(self.manager.directory)

    def test_legacy_cannot_advance_floor_after_policy_files_are_removed(self):
        self.activate_floor(3)
        for name in (release.RELAY_DENY_POLICY_FILE, release.RELAY_DENY_POLICY_MARKER):
            path = self.manager.directory / name
            config.atomic(path, b'fixture')
            path.unlink()
        before = self.anchor.path.read_bytes()
        for action in ('prepare', 'finalize'):
            request = self.request(action=action, predecessor=self.first, successor=self.second)
            request['mac'] = transition_mac(self.key, 'request', request)
            with self.assertRaisesRegex(ValueError, 'requires the negotiated deny policy bridge'):
                self.exchange('transition', request)
        request = self.request(head=self.first)
        request['mac'] = observation_mac(self.key, 'request', request)
        with self.assertRaisesRegex(ValueError, 'requires the negotiated deny policy bridge'):
            self.exchange('observe', request)
        self.assertEqual(self.anchor.path.read_bytes(), before)
        self.activate_floor(3, genesisAvailable=True)
        request = self.request(head=self.first)
        request['mac'] = observation_mac(self.key, 'request', request, protocol='genesis')
        with self.assertRaisesRegex(ValueError, 'requires the negotiated deny policy bridge'):
            self.exchange('genesis', request)
        self.assertIs(self.anchor.snapshot(self.binding['project'], self.binding['generation'])['genesisAvailable'], True)

    def test_activation_marker_closes_legacy_reset_and_linux_wipe_before_payload_work(self):
        self.activate_floor(2, quarantined=True)
        config.atomic(self.manager.directory / release.RELAY_DENY_POLICY_MARKER, b'partial activation')
        before = self.anchor.path.read_bytes()
        target = self.binding | {'generation': 'a' * 64}
        target_head = self.head(1, 'b')
        request = self.request(target, action='authorize', previousRelayId=self.binding['relayId'],
                               previousGeneration=self.binding['generation'], head=target_head)
        request['mac'] = reset_mac(self.key, 'request', request)
        with self.assertRaisesRegex(ValueError, 'requires the negotiated deny policy bridge'):
            self.exchange('reset', request, binding=target)
        with patch.object(relay_checkpoint_storage, '_docker_run') as invoke:
            with self.assertRaisesRegex(ValueError, 'requires the negotiated deny policy bridge'):
                relay_checkpoint_storage._read_stopped_wipe(self.manager, lambda: self.fail('unexpected stopped proof'))
            invoke.assert_not_called()
        self.assertEqual(self.anchor.path.read_bytes(), before)

    def test_windows_worker_shim_keeps_frame_limits_and_denies_legacy_dispatch(self):
        discovery = self.discovery()
        expires = (time.time_ns() // 1_000_000 + 3500).to_bytes(8, 'big')
        incoming = BytesIO(socket_frame(self.key + json.dumps(self.binding).encode()) +
                           socket_frame(expires + self.wire('deny-policy-capabilities', discovery)))
        outgoing = BytesIO()
        relay_host_worker._serve(self.manager, incoming, outgoing, lambda: None)
        outgoing.seek(0)
        self.assertEqual(relay_host_worker._read_frame(outgoing), b'ready')
        self.assertEqual(json.loads(relay_host_worker._read_frame(outgoing)), self.expected_discovery(discovery))
        self.assertFalse(outgoing.read())
        with self.assertRaisesRegex(ValueError, 'frame length'):
            relay_host_worker._read_frame(BytesIO((4105).to_bytes(4, 'big')))

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(socket, 'SO_PEERCRED'), 'Requires Linux peer credentials')
    def test_linux_unix_socket_authenticates_the_same_discovery(self):
        request = self.discovery()
        wire = socket_frame(self.wire('deny-policy-capabilities', request))
        expected = (os.getpid(), os.getuid(), os.getgid())
        for credentials, allowed in ((expected, True), ((expected[0] + 1, *expected[1:]), False)):
            with self.subTest(allowed=allowed):
                conn, peer = socket.socketpair(socket.AF_UNIX)
                with conn, peer:
                    peer.settimeout(2)
                    peer.sendall(wire)
                    peer.shutdown(socket.SHUT_WR)
                    self.anchor.serve_runtime_connection(conn, self.binding, self.key, credentials)
                    try:
                        body = peer.makefile('rb')
                        with body:
                            prefix = body.read(4)
                            result = body.read(int.from_bytes(prefix, 'big'))
                    except ConnectionResetError:
                        result = b''
                    if allowed:
                        self.assertEqual(json.loads(result), self.expected_discovery(request))
                    else:
                        self.assertEqual(result, b'')
