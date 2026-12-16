"""Focused synthetic contract tests for the inactive Linux neutral Host lane."""

import os
from pathlib import Path
import socket
import stat
import tempfile
from threading import Event, Thread
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pawtalk_manager.relay_capacity_records import ZERO_DIGEST
from pawtalk_manager.relay_capacity_observation import CapacityObservationCache
from pawtalk_manager.relay_capacity_wire import (
    CapacityWireError, NeutralCapacityWire, REQUEST_DOMAIN, SERVER_MOUNT,
    INTAKE_PAUSE_REQUEST_DOMAIN, RESTART_F_REQUEST_DOMAIN, RESPONSE_DOMAIN,
    _RESTART_F_RESPONSE_KEYS, _verify_signed,
    _read_frame, _signed, command_digest, neutral_capacity_listener, neutral_compose_mount,
    neutral_runtime_ids, serve_neutral_capacity_process,
)


RUNTIME = '1' * 64
SESSION = '2' * 64
OPERATION = '3' * 64
COMMAND = {'wireVersion': '1', 'commandRevision': '1', 'operationID': OPERATION,
           'desiredState': 'DRAIN', 'hostAuthorityID': '4' * 64,
           'authorityEpoch': '5' * 64, 'hostAuthorityHead': '6' * 64,
           'relayID': '7' * 64, 'relayGeneration': '8' * 64,
           'capacityRevision': '1', 'policyDigest': '9' * 64,
           'runtimeInstanceID': RUNTIME, 'sessionNonce': SESSION}
KEY = bytes(range(1, 33))
PEER = (1234, 65532, 65532)


class NeutralRuntimeBindingTest(unittest.TestCase):
    def test_exact_cross_language_derivation_and_rejection(self):
        binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                   'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.assertEqual(neutral_runtime_ids(binding, bytes(range(32))), (
            '829eaf5677e1cacd4feb16bc0a1df35dd7426e44eb05c48d9b83f7be9cb59415',
            '09fd5542ef0337276c2b7e600e86f41c74d1826781e1673ddcf7cf2139bc0c69'))
        self.assertNotEqual(neutral_runtime_ids(binding, bytes(range(32))),
                            neutral_runtime_ids(binding, bytes(range(1, 33))))
        for invalid in (dict(binding, runtimeId='bad'), dict(binding, project='foreign'),
                        {**binding, 'extra': '1'}):
            with self.assertRaises(CapacityWireError):
                neutral_runtime_ids(invalid, bytes(range(32)))

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'pidfd_open'), 'Linux pidfd required')
    def test_listener_rejects_foreign_peer_and_stops_with_owner(self):
        with tempfile.TemporaryDirectory() as root:
            endpoint = str(Path(root) / 'capacity.sock')
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            descriptor = os.pidfd_open(os.getpid())
            try:
                listener.bind(endpoint)
                listener.listen(2)
                process = SimpleNamespace(peer=(os.getpid() + 1, os.getuid(), os.getgid()),
                                          fileno=lambda: descriptor, require_live=lambda: None)
                wire = NeutralCapacityWire(KEY, lambda *_: True, lambda *_: False)
                stop = Event()
                errors = []
                def serve():
                    try:
                        serve_neutral_capacity_process(listener, wire, process, stop)
                    except Exception as error:
                        errors.append(error)
                with patch.object(wire, 'serve_connection') as exchange:
                    worker = Thread(target=serve)
                    worker.start()
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.connect(endpoint)
                    sleep(0.1)
                    exchange.assert_not_called()
                    process.peer = (os.getpid(), os.getuid(), os.getgid())
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.connect(endpoint)
                    deadline = monotonic() + 2
                    while exchange.call_count == 0 and monotonic() < deadline:
                        sleep(0.01)
                    self.assertEqual(exchange.call_count, 1)
                    stop.set()
                    worker.join(timeout=2)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])
            finally:
                listener.close()
                os.close(descriptor)


def request(kind, nonce, **fields):
    body = {'wireVersion': '1', 'kind': kind, 'runtimeInstanceID': RUNTIME,
            'requestNonce': nonce, 'commandRevision': '0',
            'commandDigest': ZERO_DIGEST, 'sessionNonce': SESSION,
            'operationID': ZERO_DIGEST, 'state': 'NONE'}
    body.update(fields)
    return _signed(body, KEY, REQUEST_DOMAIN)


class CapacityWireTest(unittest.TestCase):
    def setUp(self):
        self.active = RUNTIME
        self.session = SESSION
        self.authorized = True
        self.channel = NeutralCapacityWire(KEY, lambda runtime, session, peer:
                                           runtime == self.active and session == self.session and peer == PEER,
                                           lambda command: self.authorized)

    def test_intake_pause_requires_distinct_mac_and_live_provider(self):
        opened = dict(COMMAND, desiredState='OPEN')
        self.channel.publish(opened)
        body = {'wireVersion': '1', 'kind': 'GET_INTAKE_PAUSE', 'runtimeInstanceID': RUNTIME,
                'requestNonce': 'd' * 64, 'commandRevision': '1',
                'commandDigest': command_digest(opened), 'sessionNonce': SESSION,
                'operationID': OPERATION, 'state': 'OPEN',
                'observationNonce': 'e' * 64, 'observation': {}}
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(_signed(body, KEY, REQUEST_DOMAIN), PEER)
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(_signed(body, KEY, INTAKE_PAUSE_REQUEST_DOMAIN), PEER)

    def test_restart_f_requires_one_use_observation_and_exact_closed_response(self):
        scope = {'hostAuthorityID': COMMAND['hostAuthorityID'],
                 'authorityEpoch': COMMAND['authorityEpoch'],
                 'relayID': COMMAND['relayID'],
                 'relayGeneration': COMMAND['relayGeneration']}
        cache = CapacityObservationCache(lambda: scope)
        opened = dict(COMMAND, desiredState='OPEN')
        observation = {'scope': scope,
            'f': {'revision': '1', 'operation': 'a' * 64, 'digest': 'b' * 64},
            's': {'schemaVersion': '1', **scope, 'capacityRevision': '1',
                  'policyDigest': COMMAND['policyDigest'], 'capacityHeadDigest': 'c' * 64},
            'c': {'commandRevision': '1', 'commandDigest': command_digest(opened),
                  'command': opened}}
        result = {'phase': 'INTENT', 'sourceFRevision': '1',
                  'sourceFOperation': 'a' * 64, 'sourceFHead': 'b' * 64,
                  'sourceCRevision': '1', 'sourceCDigest': command_digest(opened),
                  'serverSDigest': 'd' * 64, 'brokerBudgetDigest': '1' * 64,
                  'renewOperationID': 'e' * 64,
                  'intentDigest': 'f' * 64}
        calls = []
        channel = NeutralCapacityWire(KEY, self.channel.current_runtime,
            lambda _: False, observation_cache=cache,
            restart_f_provider=lambda runtime, session, peer, checked, expiry:
                calls.append((runtime, session, peer, checked)) or result)
        body = {'wireVersion': '1', 'kind': 'GET_RESTART_F', 'runtimeInstanceID': RUNTIME,
                'requestNonce': 'a' * 64, 'commandRevision': '0',
                'commandDigest': ZERO_DIGEST, 'sessionNonce': SESSION,
                'operationID': ZERO_DIGEST, 'state': 'CLOSED',
                'observationNonce': cache.challenge(RUNTIME, SESSION, PEER),
                'observation': observation}
        with self.assertRaises(CapacityWireError):
            channel.exchange(_signed(body, KEY, REQUEST_DOMAIN), PEER)
        response = channel.exchange(_signed(body, KEY, RESTART_F_REQUEST_DOMAIN), PEER)
        _verify_signed(response, KEY, RESPONSE_DOMAIN, _RESTART_F_RESPONSE_KEYS)
        self.assertEqual(response['kind'], 'RESTART_F')
        self.assertEqual(response['restart'], result)
        self.assertEqual(calls[0][:3], (RUNTIME, SESSION, PEER))
        with self.assertRaises(CapacityWireError):
            channel.exchange(_signed(body, KEY, RESTART_F_REQUEST_DOMAIN), PEER)
        channel.publish(COMMAND)
        body['requestNonce'] = 'b' * 64
        body['observationNonce'] = cache.challenge(RUNTIME, SESSION, PEER)
        with self.assertRaises(CapacityWireError):
            channel.exchange(_signed(body, KEY, RESTART_F_REQUEST_DOMAIN), PEER)

    def test_exact_command_and_drain_ack(self):
        self.assertEqual(command_digest(COMMAND),
                         '332adc3a11c4f3a36b3cc5a62024e4865ac874f0c7b80031529867c465199664')
        self.channel.publish(COMMAND)
        poll = self.channel.exchange(request('POLL', 'a' * 64), PEER)
        self.assertEqual(poll['kind'], 'COMMAND')
        self.assertEqual(poll['command'], COMMAND)
        self.assertEqual(poll['commandDigest'], command_digest(COMMAND))
        self.assertFalse(self.channel.wait_drained(COMMAND, timeout=0.01))
        ack = self.channel.exchange(request('DRAINED', 'b' * 64,
                                            commandRevision='1', commandDigest=command_digest(COMMAND),
                                            operationID=OPERATION, state='CLOSED'), PEER)
        self.assertEqual(ack['kind'], 'ACCEPTED')
        self.assertTrue(self.channel.wait_drained(COMMAND, timeout=0.01))
        self.channel.publish(COMMAND)
        self.assertTrue(self.channel.wait_drained(COMMAND, timeout=0.01))

    def test_command_is_not_delivered_to_another_session_of_same_runtime(self):
        self.channel.publish(COMMAND)
        self.session = 'a' * 64
        response = self.channel.exchange(request('POLL', 'b' * 64,
            sessionNonce=self.session), PEER)
        self.assertEqual(response['kind'], 'IDLE')
        self.assertEqual(response['command'], {})
        self.assertFalse(self.channel.wait_drained(COMMAND, timeout=0.01))

    def test_stale_runtime_tamper_and_replay_rejected(self):
        self.channel.publish(COMMAND)
        poll = request('POLL', 'c' * 64)
        self.channel.exchange(poll, PEER)
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(poll, PEER)
        self.active = 'd' * 64
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(request('POLL', 'e' * 64), PEER)
        self.active = RUNTIME
        bad = request('POLL', 'f' * 64)
        bad['sessionNonce'] = 'f' * 64
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(bad, PEER)
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(request('POLL', '0' * 63 + '1', sessionNonce='f' * 64), PEER)

    def test_wrong_ack_does_not_close_or_clear_command(self):
        self.channel.publish(COMMAND)
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(request('DRAINED', 'a' * 64, commandRevision='1',
                                          commandDigest='b' * 64, operationID=OPERATION,
                                          state='CLOSED'), PEER)
        self.assertFalse(self.channel.wait_drained(COMMAND, timeout=0.01))
        with self.assertRaises(CapacityWireError):
            self.channel.clear(dict(COMMAND, operationID='c' * 64))

    def test_host_loss_blocks_exchange_and_drain_wait_is_bounded(self):
        self.channel.publish(COMMAND)
        self.active = None
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(request('POLL', 'a' * 64), PEER)
        started = monotonic()
        self.assertFalse(self.channel.wait_drained(COMMAND, timeout=0.02))
        self.assertLess(monotonic() - started, 1)

    def test_delayed_ack_wakes_waiter_without_manager_operation_lock(self):
        self.channel.publish(COMMAND)
        errors = []

        def finish():
            try:
                sleep(0.03)
                self.channel.exchange(request('DRAINED', 'b' * 64,
                                              commandRevision='1', commandDigest=command_digest(COMMAND),
                                              operationID=OPERATION, state='CLOSED'), PEER)
            except Exception as error:
                errors.append(error)

        worker = Thread(target=finish)
        worker.start()
        started = monotonic()
        self.assertTrue(self.channel.wait_drained(COMMAND, timeout=0.5))
        self.assertLess(monotonic() - started, 0.5)
        worker.join(timeout=1)
        self.assertFalse(errors)

    def test_partial_frame_cannot_extend_absolute_exchange_deadline(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b'\x00')
            started = monotonic()
            with self.assertRaises((OSError, CapacityWireError)):
                _read_frame(right, started + 0.02)
            self.assertLess(monotonic() - started, 0.5)

    def test_open_needs_fresh_authority_on_publish_and_delivery(self):
        opening = dict(COMMAND, desiredState='OPEN')
        self.authorized = False
        with self.assertRaises(CapacityWireError):
            self.channel.publish(opening)
        self.authorized = True
        self.channel.publish(opening)
        self.authorized = False
        with self.assertRaises(CapacityWireError):
            self.channel.exchange(request('POLL', 'a' * 64), PEER)

    def test_open_predicate_runs_outside_mailbox_lock(self):
        ownership = []
        self.channel.authorize_open = lambda command: ownership.append(
            self.channel._condition._is_owned()) or True
        opening = dict(COMMAND, desiredState='OPEN')
        self.channel.publish(opening)
        self.channel.exchange(request('POLL', 'b' * 64), PEER)
        self.assertEqual(ownership, [False, False])

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Linux root Host listener')
    def test_separate_neutral_listener_mount_and_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'run'
            root.mkdir(mode=0o700)
            with neutral_capacity_listener(root) as (mounted, listener, key):
                original_inode = mounted.stat().st_ino
                self.assertEqual(len(key), 32)
                self.assertTrue((mounted / 'capacity.sock').exists())
                self.assertEqual(stat.S_IMODE((mounted / 'runtime.key').stat().st_mode), 0o640)
                self.assertEqual(stat.S_IMODE((mounted / 'capacity.sock').stat().st_mode), 0o660)
                self.assertEqual(stat.S_IMODE(mounted.stat().st_mode), 0o750)
                self.assertEqual((mounted / 'runtime.key').stat().st_gid, 65532)
                self.assertEqual((mounted / 'capacity.sock').stat().st_gid, 65532)
                self.assertTrue(listener.fileno() >= 0)
                served = Thread(target=lambda: self.channel.serve_connection(listener.accept()[0]))
                served.start()
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(1)
                    client.connect(str(mounted / 'capacity.sock'))
                    self.assertEqual(client.recv(1), b'')  # root is not the Server uid
                served.join(timeout=1)
                self.assertFalse(served.is_alive())
                fragment = neutral_compose_mount(mounted)
                self.assertEqual(fragment['services']['server']['volumes'][0]['target'], SERVER_MOUNT)
                self.assertNotIn('command', fragment['services']['server'])
                self.assertTrue(fragment['services']['server']['volumes'][0]['read_only'])
            self.assertTrue(mounted.exists())
            self.assertFalse((mounted / 'capacity.sock').exists())
            self.assertFalse((mounted / 'runtime.key').exists())
            with neutral_capacity_listener(root) as (remounted, _, rotated_key):
                self.assertEqual(remounted.stat().st_ino, original_inode)
                self.assertNotEqual(rotated_key, key)
            self.assertEqual(mounted.stat().st_ino, original_inode)


if __name__ == '__main__':
    unittest.main()
