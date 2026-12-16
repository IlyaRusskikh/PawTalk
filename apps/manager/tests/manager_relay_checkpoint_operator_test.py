"""Exercise the separate root-only operator socket with a pinned peer."""

import os
import hashlib
import json
import socket
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from contextlib import nullcontext
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

from pawtalk_manager import relay_checkpoint_operator as relay_operator
from pawtalk_manager.config import lock
from pawtalk_manager.relay_operations import read_relay_operations, record_relay_operations
from pawtalk_manager.relay_checkpoint_operator import (
    RelayCheckpointOperator, observe_relay_checkpoint_operator, observe_relay_grant_inventory, request_relay_checkpoint,
    request_relay_capacity_identity,
    request_relay_capacity_observation,
    request_relay_capacity_first_policy,
    request_relay_capacity_empty_init,
)
from manager_relay_capacity_operator_plan_test import plan as exact_operator_plan


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0 and os.getegid() == 0,
                     'Requires a private Linux root fixture')
class LinuxRelayCheckpointOperatorTest(unittest.TestCase):
    def test_capture_requires_authenticated_pause_and_current_head(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            controller = SimpleNamespace(relay_recovery=SimpleNamespace(lock_file=root / 'host.lock'))
            operator = RelayCheckpointOperator(controller, root)
            binding = {'project': 'pawtalk-012345abcdef', 'relayId': 'a' * 64,
                       'generation': 'b' * 64, 'runtimeId': 'c' * 32}
            head = {'revision': 7, 'operation': 'd' * 64, 'digest': 'e' * 64}
            process = SimpleNamespace(require_live=lambda: None)
            cancelled = Event()
            listener = lambda: nullcontext(object())
            with patch.object(operator, '_observe', return_value=None) as pause, patch(
                    'pawtalk_manager.relay_checkpoint_operator.export_relay_process_recovery_pair') as export:
                self.assertEqual(operator._capture(listener, listener, process, binding, b'key', 'f' * 64,
                                                   cancelled), {'status': 'not-ready'})
                pause.assert_called_once()
                export.assert_not_called()
            with (patch.object(operator, '_observe', return_value={'mode': 'paused-ingress'}),
                  patch.object(operator, '_current_observation_head_locked', side_effect=[head, head]),
                  patch('pawtalk_manager.relay_checkpoint_operator.export_relay_process_recovery_pair') as export):
                def capture(*args, **kwargs):
                    request = SimpleNamespace(binding=tuple(binding[key] for key in (
                        'project', 'relayId', 'generation', 'runtimeId')),
                        head=(head['revision'], head['operation'], head['digest']), state_binding='f' * 64)
                    kwargs['require_paused'](request)
                    return root / ('relay-room-' + '1' * 32) / 'checkpoint'
                export.side_effect = capture
                self.assertEqual(operator._capture(listener, listener, process, binding, b'key', 'f' * 64,
                                                   cancelled)['status'], 'published')
                export.assert_called_once()
            changed = head | {'revision': head['revision'] + 1}
            with (patch.object(operator, '_observe', return_value={'mode': 'paused-ingress'}),
                  patch.object(operator, '_current_observation_head_locked', side_effect=[head, changed]),
                  patch('pawtalk_manager.relay_checkpoint_operator.export_relay_process_recovery_pair') as export):
                export.side_effect = capture
                self.assertEqual(operator._capture(listener, listener, process, binding, b'key', 'f' * 64,
                                                   cancelled), {'status': 'unconfirmed'})

    def test_empty_capacity_init_uses_only_exact_root_supervisor(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None)
            with (patch('pawtalk_manager.relay_capacity_installed_bootstrap.initialize_installed_empty_capacity',
                        return_value={'status': 'ready'}) as initialize,
                  patch.object(operator, '_capture') as capture,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation,
                                        capacity_wire=object())
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        request_relay_capacity_empty_init(root, os.getpid() + 1, binding['runtimeId'])
                    self.assertEqual(request_relay_capacity_empty_init(root, os.getpid(), 'c' * 32),
                                     {'status': 'runtime-changed'})
                    initialize.assert_not_called()
                    self.assertEqual(request_relay_capacity_empty_init(root, os.getpid(), binding['runtimeId']),
                                     {'status': 'ready'})
                    initialize.assert_called_once_with(root, process, binding, unittest.mock.ANY)
                    capture.assert_not_called()
                finally:
                    cancellation.set()
                    running.result(timeout=3)

    def test_first_capacity_policy_refuses_unqualified_installed_coordinator(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None, peer=(123, 65532, 65532))
            request = {'runtimeId': binding['runtimeId'], 'relayId': '4' * 64,
                       'generation': '5' * 64, 'limits': {'maxProfiles': '50',
                       'maxConnections': '25', 'maxAttachmentBytes': '2000000000',
                       'maxQueuedBytes': '128000000', 'messageTTLMs': '1209600000'},
                       'schemaVersion': '2', 'operatorPlan': exact_operator_plan(),
                       'operationId': '9' * 64, 'openOperationId': 'a' * 64,
                       'expectedRevision': 0, 'commandRevision': 1}
            with (patch.object(operator, '_capture') as capture,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation)
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        request_relay_capacity_first_policy(root, os.getpid() + 1, request)
                    self.assertEqual(request_relay_capacity_first_policy(root, os.getpid(), request),
                                     {'status': 'unavailable'})
                    capture.assert_not_called()
                finally:
                    cancellation.set()
                    running.result(timeout=3)

    def test_capacity_observation_is_exact_process_diagnostic_only(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None, peer=(123, 65532, 65532))
            snapshots = []
            fresh = [True]
            cache = SimpleNamespace(snapshot=lambda *args: snapshots.append(args) or
                                    ({'f': 'seen'} if fresh[0] else None))
            wire = SimpleNamespace(key=b'k' * 32, observation_cache=cache)
            with (patch('pawtalk_manager.relay_capacity_wire.neutral_runtime_ids',
                        return_value=('1' * 64, '2' * 64)),
                  patch.object(operator, '_capture') as capture,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation,
                                        capacity_wire=wire)
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        request_relay_capacity_observation(root, os.getpid() + 1, binding['runtimeId'])
                    self.assertEqual(request_relay_capacity_observation(root, os.getpid(), 'c' * 32),
                                     {'status': 'runtime-changed'})
                    self.assertEqual(request_relay_capacity_observation(root, os.getpid(), binding['runtimeId']),
                                     {'status': 'observed'})
                    fresh[0] = False
                    self.assertEqual(request_relay_capacity_observation(root, os.getpid(), binding['runtimeId']),
                                     {'status': 'unavailable'})
                    self.assertEqual(snapshots, [('1' * 64, '2' * 64, process.peer)] * 2)
                    capture.assert_not_called()
                finally:
                    cancellation.set()
                    running.result(timeout=3)

    def test_capacity_identity_requires_exact_root_supervisor_runtime_and_one_live_operation(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            created = []

            def create_identity():
                if created:
                    raise ValueError('First identity already exists')
                created.append(True)

            controller = SimpleNamespace(directory=root,
                                         initialize_installed_capacity_identity_from_live_f=create_identity)
            operator = RelayCheckpointOperator(controller, root)
            cancellation = Event()
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None)
            with (patch.object(operator, '_capture') as capture,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation)
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        request_relay_capacity_identity(root, os.getpid() + 1, binding['runtimeId'])
                    with self.assertRaisesRegex(ValueError, 'Exact Relay runtime'):
                        request_relay_capacity_identity(root, os.getpid(), 'invalid')
                    self.assertEqual(request_relay_capacity_identity(root, os.getpid(), 'c' * 32),
                                     {'status': 'runtime-changed'})
                    self.assertEqual(created, [])
                    self.assertEqual(request_relay_capacity_identity(root, os.getpid(), binding['runtimeId']),
                                     {'status': 'created'})
                    self.assertEqual(request_relay_capacity_identity(root, os.getpid(), binding['runtimeId']),
                                     {'status': 'unavailable'})
                    self.assertEqual(created, [True])
                    capture.assert_not_called()
                finally:
                    cancellation.set()
                    running.result(timeout=3)

    def test_inventory_uses_only_the_pinned_root_operator_and_forwards_cursor(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            page = {'version': 1, 'observedAtMs': time.time_ns() // 1_000_000, 'entries': []}
            listener, process = object(), object()
            binding = {'runtimeId': 'b' * 32}
            with (patch.object(operator, '_observe', return_value=json.dumps(page).encode()) as observe,
                  patch.object(operator, '_capture') as capture, ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation, status_listener=listener)
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        observe_relay_grant_inventory(root, os.getpid() + 1)
                    with self.assertRaisesRegex(ValueError, 'cursor'):
                        observe_relay_grant_inventory(root, os.getpid(), 'invalid!')
                    observe.assert_not_called()
                    self.assertEqual(observe_relay_grant_inventory(root, os.getpid(), 'cursor_ok'), page)
                    observe.assert_called_once_with(listener, process, binding, b'', '', cancellation, inventory_cursor='cursor_ok')
                    observe.return_value = None
                    with self.assertRaisesRegex(ValueError, 'first page'):
                        observe_relay_grant_inventory(root, os.getpid())
                    capture.assert_not_called()
                finally:
                    cancellation.set()
                    running.result(timeout=3)

    def test_due_operations_sample_precedes_a_queued_operator_request(self):
        with tempfile.TemporaryDirectory() as runtime, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as queued:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            binding = {'runtimeId': 'b' * 32}
            status_listener = object()
            calls = []
            clock = [0]

            def read_status():
                if not calls:
                    queued.connect(str(root / 'checkpoint-operator.sock'))
                    queued.sendall(relay_operator._STATUS)
                    clock[0] = 181
                calls.append('status')

            process = SimpleNamespace(require_live=read_status)
            with (patch.object(relay_operator, 'time', SimpleNamespace(monotonic=lambda: clock[0])),
                  patch.object(operator, '_collect_operations', side_effect=lambda *_, **__: calls.append('collect')) as collect,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation,
                                        status_listener=status_listener)
                try:
                    operator.require_ready()
                    self.assertEqual(observe_relay_checkpoint_operator(root, os.getpid()), binding['runtimeId'])
                    queued.settimeout(1)
                    self.assertEqual(queued.recv(64), binding['runtimeId'].encode())
                    self.assertEqual(calls, ['status', 'collect', 'status'])
                    collect.assert_called_once_with(status_listener, process, binding, b'', '', cancellation,
                                                    timeout=relay_operator._AUTOMATIC_OPERATIONS_TIMEOUT)
                finally:
                    cancellation.set()
                    running.result(timeout=3)

    def test_operations_commit_exact_head_and_current_process_without_waiting(self):
        now = 1800000000000
        binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64, 'generation': '3' * 64, 'runtimeId': '4' * 32}
        head = {'revision': 1, 'operation': '5' * 64, 'digest': '6' * 64}
        raw = json.dumps({'version': 1, 'observedAtMs': now, 'coverageStartedAtMs': now, 'metrics': {},
                          'earlierWindowsUnavailable': False,
                          'windows': [{'startMs': now, 'partial': True, 'counts': {'started': 1}}]}).encode()

        for case in ('committed', 'automatic-committed', 'changed-head', 'retired-process', 'cancelled-before-save',
                     'expired-before-save', 'busy-authority', 'busy-journal'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as runtime, ExitStack() as stack:
                root = Path(runtime)
                cancellation = Event()
                clock = [0.0]
                timeout = relay_operator._AUTOMATIC_OPERATIONS_TIMEOUT if case in (
                    'automatic-committed', 'expired-before-save') else None
                host_lock = root / 'host.lock'
                installed = root / 'installed.json'
                installed.write_bytes(b'{}')
                state_binding = hashlib.sha256(installed.read_bytes()).hexdigest()
                authority = {'relayId': binding['relayId'], 'generation': binding['generation'],
                             'pending': None, 'committed': head if case != 'changed-head' else head | {'revision': 2}}
                controller = SimpleNamespace(directory=root, state_file=installed,
                                             relay_recovery=SimpleNamespace(lock_file=host_lock),
                                             _qualified_relay_authority_locked=lambda **_: (binding, authority))
                operator = RelayCheckpointOperator(controller, root)
                if case == 'busy-authority':
                    stack.enter_context(lock(host_lock))
                if case == 'busy-journal':
                    stack.enter_context(lock(root / 'relay-operations.lock'))

                def require_live():
                    if case == 'retired-process':
                        raise ValueError('Retired process')

                def record(*args, **kwargs):
                    if case == 'cancelled-before-save':
                        cancellation.set()
                    if case == 'expired-before-save':
                        clock[0] += 1.0
                    self.assertEqual(kwargs['lock_timeout'], 0)
                    return record_relay_operations(*args, **kwargs)

                process = SimpleNamespace(require_live=require_live)
                def remaining(deadline, purpose):
                    self.assertEqual(purpose, 'automatic operations collection')
                    self.assertEqual(deadline, timeout)
                    if clock[0] >= deadline:
                        raise ValueError('Expired sample')
                    return deadline - clock[0]

                committed = case in ('committed', 'automatic-committed')
                with (patch.object(relay_operator, 'time', SimpleNamespace(monotonic=lambda: clock[0], time_ns=lambda: now * 1000000)),
                      patch.object(relay_operator, '_remaining_relay_host_window', side_effect=remaining),
                      patch.object(operator, '_observe', return_value=(raw, head)),
                      patch('pawtalk_manager.relay_operations.record_relay_operations', side_effect=record)):
                    self.assertEqual(operator._collect_operations(object(), process, binding, b'', state_binding, cancellation,
                                                                 timeout=timeout), committed)
                if committed:
                    self.assertEqual(read_relay_operations(root, now_ms=now)[0]['counts'], {'started': 1})
                else:
                    self.assertFalse((root / 'relay-operations.json').exists())

    def test_wrong_supervisor_pid_does_not_trigger_a_capture(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            outcome = {'status': 'published', 'checkpointOperation': 'a' * 32}
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None)
            with (patch.object(operator, '_capture', side_effect=[{'status': 'not-ready'}, outcome]) as capture,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation)
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        request_relay_checkpoint(root, os.getpid() + 1)
                    self.assertEqual(observe_relay_checkpoint_operator(root, os.getpid()), binding['runtimeId'])
                    self.assertEqual(request_relay_checkpoint(root, os.getpid(), expected_runtime='c' * 32),
                                     {'status': 'runtime-changed'})
                    capture.assert_not_called()
                    self.assertEqual(request_relay_checkpoint(root, os.getpid()), {'status': 'not-ready'})
                    self.assertTrue((root / 'checkpoint-operator.sock').is_socket())
                    self.assertEqual(request_relay_checkpoint(root, os.getpid(), expected_runtime=binding['runtimeId']), outcome)
                    running.result(timeout=2)
                    self.assertEqual(capture.call_count, 2)
                    self.assertFalse((root / 'checkpoint-operator.sock').exists())
                finally:
                    cancellation.set()
