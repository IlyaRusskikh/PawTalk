import hashlib
import json
import os
from pathlib import Path
from queue import Queue
import socket
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager, ExitStack
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import cli, relay_checkpoint_operator as operator
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_checkpoint_wire import _read_frame, _send_frame
from pawtalk_manager.relay_status import relay_intake_head_token


@unittest.skipUnless(sys.platform == 'linux', 'private Linux authority transport')
class RelayRuntimeStatusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64, 'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.head = {'revision': 1, 'operation': '5' * 64, 'digest': '6' * 64}
        self.secret = b'a' * 32
        self.cancel = threading.Event()

    def run_observation(self, *, changed_scope=False, changed_head=False, wrong_peer=False, stale=False,
                        responder=True, legacy=False, partial=False, stale_disk=False, invalid_disk=False,
                        operations=False, unsupported=False, wrong_purpose=False, deadline=None, runtime_timeout=.25):
        directory = Path(tempfile.mkdtemp(dir=self.tmp.name))
        listening = Queue()
        self.offers = []
        head_reads = 0

        def exact_head(_):
            nonlocal head_reads
            head_reads += 1
            return self.head if not changed_head or head_reads == 1 else {**self.head, 'revision': 2}

        @contextmanager
        def listen():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                endpoint = str(directory / f'status-{len(self.offers)}.sock')
                listener.bind(endpoint)
                listener.listen(1)
                listener.setblocking(False)
                listening.put(endpoint)
                yield listener

        def reply():
            for attempt in range(2 if legacy else 1):
                endpoint = listening.get(timeout=1)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                    try:
                        peer.connect(endpoint)
                        deadline = time.monotonic() + 1
                        nonce = _read_frame(peer, 32, deadline)
                        marker = peer.recv(1)
                        self.offers.append(marker)
                        if unsupported or (legacy and attempt == 0):
                            continue
                        if partial:
                            peer.sendall(b'\x00')
                            return
                        now = time.time_ns() // 1_000_000 - (6000 if stale else 0)
                        document = {
                            'version': 1, 'serverId': '7' * 32, 'observedAtMs': now,
                            'desiredMode': 'running', 'appliedMode': None, 'health': 'unknown', 'pressure': 'unknown',
                            'metrics': {'profiles': {'value': 2}, 'connections': {'value': 1, 'limit': 3}},
                        }
                        if operations:
                            start = now - now % 60000
                            document = {'version': 1, 'observedAtMs': now, 'coverageStartedAtMs': now,
                                        'earlierWindowsUnavailable': False, 'metrics': {},
                                        'windows': [{'startMs': start, 'partial': True, 'counts': {'started': 1}}]}
                        elif marker:
                            document['disk'] = {'observedAtMs': now - 20, 'expiresAtMs': now if stale_disk else now + 2500,
                                                'freeBytes': False if invalid_disk else 0, 'minimum': 20, 'recovery': 40}
                        raw = json.dumps(document).encode()
                        scope = dict(self.binding, runtimeId='8' * 32) if changed_scope else self.binding
                        fields = (*scope.values(), str(self.head['revision']), self.head['operation'], self.head['digest'],
                                  (marker + nonce).hex(), hashlib.sha256(raw).hexdigest())
                        purpose = 'pawtalk-relay-operations-reply-v1' if operations and not wrong_purpose else 'pawtalk-relay-runtime-status-reply-v1'
                        mac = _relay_host_mac(self.secret, purpose, fields)
                        _send_frame(peer, bytes.fromhex(mac) + raw, deadline)
                    except (OSError, ValueError):
                        if not wrong_peer:
                            raise

        with ExitStack() as cleanup:
            fd = os.pidfd_open(os.getpid())
            cleanup.callback(os.close, fd)
            process = SimpleNamespace(peer=(os.getpid() + int(wrong_peer), os.getuid(), os.getgid()),
                                      require_live=lambda: None, fileno=lambda: fd)
            if responder:
                thread = threading.Thread(target=reply, daemon=True)
                thread.start()
                cleanup.callback(thread.join, 2)
            with patch.object(operator, '_RUNTIME_STATUS_TIMEOUT', runtime_timeout):
                return operator._observe_current_runtime(listen, process, self.binding, self.secret, exact_head, self.cancel,
                                                         operations=operations, deadline=deadline)

    def test_private_status_round_trip_projects_mode_separately_from_counters(self):
        status = self.run_observation()
        self.assertEqual(set(status), {'observedAtMs', 'metrics', 'disk', 'state'})
        self.assertEqual(status['state'], {'desiredMode': 'running', 'appliedMode': None,
                                          'health': 'unknown', 'pressure': 'unknown'})
        self.assertEqual(status['metrics'], {'profiles': {'value': 2}, 'connections': {'value': 1, 'limit': 3}})
        self.assertEqual({key: status['disk'][key] for key in ('freeBytes', 'minimum', 'recovery')},
                         {'freeBytes': 0, 'minimum': 20, 'recovery': 40})

    def test_intake_waits_for_exact_successor_and_never_uses_legacy_fallback(self):
        for scenario in ('confirmed', 'bound-status', 'old-server', 'stale-head'):
            with self.subTest(scenario=scenario), ExitStack() as cleanup:
                queue = Queue()
                pending = Queue()
                fd = os.pidfd_open(os.getpid())
                cleanup.callback(os.close, fd)
                process = SimpleNamespace(peer=(os.getpid(), os.getuid(), os.getgid()),
                                          require_live=lambda: None, fileno=lambda: fd)
                head = dict(self.head)

                @contextmanager
                def listen():
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                        path = str(Path(self.tmp.name) / f'intake-{scenario}.sock')
                        listener.bind(path)
                        listener.listen(1)
                        listener.setblocking(False)
                        queue.put(path)
                        yield listener

                def peer():
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                        connection.connect(queue.get(timeout=1))
                        deadline = time.monotonic() + 1
                        nonce = _read_frame(connection, 32, deadline)
                        tail = connection.makefile('rb').read(138)
                        command = tail[:1] + nonce + tail[1:]
                        pending.put(command)
                        if scenario == 'old-server':
                            return
                        operation = command[106:138].hex()
                        status = scenario == 'bound-status'
                        successor = dict(head) if status else dict(revision=head['revision'] + 1, operation=operation, digest='7' * 64)
                        raw = json.dumps(dict(mode='running' if status else 'paused-ingress', operation=operation, changed=not status,
                            revision=successor['revision'], headOperation=successor['operation'], digest=successor['digest'])).encode()
                        fields = (*self.binding.values(), str(successor['revision']), successor['operation'], successor['digest'],
                                  command.hex(), hashlib.sha256(raw).hexdigest())
                        digest = _relay_host_mac(self.secret, 'pawtalk-relay-intake-control-reply-v1', fields)
                        if scenario == 'confirmed':
                            head.update(successor)
                        _send_frame(connection, bytes.fromhex(digest) + raw, deadline)

                thread = threading.Thread(target=peer, daemon=True)
                thread.start()
                cleanup.callback(thread.join, 2)
                action = 'status' if scenario == 'bound-status' else 'pause'
                token = 'current' if action == 'status' else relay_intake_head_token(head) if scenario == 'confirmed' else None
                control = lambda: operator._control_current_intake(
                    listen, process, self.binding, self.secret, lambda _: dict(head), self.cancel, action, token)
                if scenario == 'confirmed':
                    self.assertEqual(control(), {'mode': 'paused-ingress', 'changed': True})
                elif scenario == 'bound-status':
                    self.assertEqual(control(), {'mode': 'running', 'changed': False, 'headToken': relay_intake_head_token(head)})
                else:
                    with self.assertRaises((OSError, ValueError)):
                        control()
                command = pending.get(timeout=1)
                self.assertEqual((len(command), command[0], command[33]), (170, 5, 2 if action == 'status' else 1))
                self.assertTrue(queue.empty())

    def test_confirmed_intake_rejects_replaced_head_before_opening_server_channel(self):
        old_token = relay_intake_head_token(self.head)
        current = self.head | {'revision': self.head['revision'] + 2, 'operation': '8' * 64}
        process = SimpleNamespace(require_live=lambda: None)

        def listen():
            self.fail('stale confirmation opened an operator connection')

        with self.assertRaisesRegex(ValueError, 'fresh authority observation'):
            operator._control_current_intake(listen, process, self.binding, self.secret,
                                            lambda _: current, self.cancel, 'resume', old_token)

    def test_operations_uses_its_own_authenticated_purpose_without_fallback(self):
        raw, head = self.run_observation(operations=True)
        self.assertEqual(head, self.head)
        observations = json.loads(raw)
        self.assertEqual(observations['windows'][0]['counts'], {'started': 1})
        self.assertEqual(self.offers, [b'\x03'])
        with self.assertRaisesRegex(ValueError, 'authenticate this request'):
            self.run_observation(operations=True, wrong_purpose=True)
        self.assertEqual(self.offers, [b'\x03'])
        with self.assertRaises(ValueError):
            self.run_observation(operations=True, unsupported=True)
        self.assertEqual(self.offers, [b'\x03'])

    def test_automatic_operations_use_the_shorter_budget_through_the_entire_exchange(self):
        for timeout, expected in ((operator._AUTOMATIC_OPERATIONS_TIMEOUT, operator._AUTOMATIC_OPERATIONS_TIMEOUT), (None, 2)):
            with self.subTest(timeout=timeout):
                started = time.monotonic()
                clock = SimpleNamespace(monotonic=lambda: started, time_ns=time.time_ns)
                with (patch.object(operator, 'time', clock),
                      patch.object(operator, 'accept_relay_checkpoint_peer', wraps=operator.accept_relay_checkpoint_peer) as accept,
                      patch.object(operator, '_send_frame', wraps=operator._send_frame) as send,
                      patch.object(operator, '_read_frame', wraps=operator._read_frame) as receive):
                    self.run_observation(operations=True, deadline=None if timeout is None else started + timeout,
                                         runtime_timeout=2)
                deadline = started + expected
                for exchange in (accept, send, receive):
                    exchange.assert_called_once()
                    self.assertEqual(exchange.call_args.args[-1], deadline)
        self.assertLess(operator._AUTOMATIC_OPERATIONS_TIMEOUT, 1)

    def test_only_clean_pre_response_close_falls_back_to_legacy(self):
        observed = self.run_observation(legacy=True)
        self.assertNotIn('disk', observed)
        self.assertIsNone(observed['state']['appliedMode'])
        self.assertEqual(self.offers, [b'\x02', b''])
        with self.assertRaises(ValueError):
            self.run_observation(partial=True)
        self.assertEqual(self.offers, [b'\x02'])

    def test_disk_timestamp_is_independent_and_invalid_disk_is_denied(self):
        self.assertNotIn('disk', self.run_observation(stale_disk=True))
        with self.assertRaises(ValueError):
            self.run_observation(invalid_disk=True)
        self.assertEqual(self.offers, [b'\x02'])

    def test_wrong_runtime_proof(self):
        with self.assertRaisesRegex(ValueError, 'authenticate this request'):
            self.run_observation(changed_scope=True)
        self.assertEqual(self.offers, [b'\x02'])

    def test_authority_changes_before_reply(self):
        with self.assertRaisesRegex(ValueError, 'authority changed'):
            self.run_observation(changed_head=True)

    def test_unqualified_peer_and_old_server_supply_no_observation(self):
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.run_observation(wrong_peer=True)
        # A previous build does not advertise an observation by opening the offer.
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.run_observation(responder=False)

    def test_old_signed_sample_is_not_published(self):
        with self.assertRaisesRegex(ValueError, 'authority changed'):
            self.run_observation(stale=True)

    def test_old_server_and_quarantine_keep_safe_ui(self):
        for state in ('checkpoint', 'quarantined'):
            for measured in (None, {'observedAtMs': time.time_ns() // 1_000_000, 'metrics': {'profiles': {'value': 2}}}):
                result = dict(hostState=state, supervisorState='active', startAllowed=state == 'checkpoint',
                              mailboxReadiness='unverified')
                if measured is not None:
                    result['runtimeObservation'] = measured
                snapshot, observation, wipe_review = cli._tui_relay_supervisor_read(lambda *_: (0, json.dumps(result)))
                self.assertEqual(snapshot[0], state)
                self.assertEqual(observation, measured if state == 'checkpoint' else None)
                self.assertIsNone(wipe_review)
