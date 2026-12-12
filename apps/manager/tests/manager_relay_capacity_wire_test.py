"""Focused synthetic contract tests for the inactive Linux neutral Host lane."""

import os
from pathlib import Path
import socket
import stat
import tempfile
from threading import Thread
from time import monotonic, sleep
import unittest

from pawtalk_manager.relay_capacity_records import ZERO_DIGEST
from pawtalk_manager.relay_capacity_wire import (
    CapacityWireError, NeutralCapacityWire, REQUEST_DOMAIN, SERVER_MOUNT,
    _read_frame, _signed, command_digest, neutral_capacity_listener, neutral_compose_mount,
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
