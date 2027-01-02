"""Isolated Host A→P→M→H coordinator and crash-boundary tests."""

import os
import signal
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pawtalk_manager import controller, release
from pawtalk_manager.config import lock, save
from pawtalk_manager.relay_capacity_anchor import CapacityAnchorJournal
from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal, restart_server_s_digest
from pawtalk_manager.relay_capacity_coordinator import CapacityCoordinator
from pawtalk_manager.relay_capacity_identity import CapacityHostIdentity
from pawtalk_manager.relay_capacity_installed_observer import installed_closed_observer_factory
from pawtalk_manager.relay_capacity_operator_plan import broker_budget_digest
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST, canonical_bytes, head_digest
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityStore, CapacityUnavailable
from pawtalk_manager.relay_capacity_wire import (CapacityWireError, NeutralCapacityWire, REQUEST_DOMAIN,
    _signed, command_digest)
from pawtalk_manager.relay_checkpoint_operator import RelayCheckpointOperator, request_relay_capacity_first_policy
from pawtalk_manager.relay_operator_launch_plan import stage_plan
from apps.manager.tests.manager_relay_capacity_operator_plan_test import plan as operator_plan


PROJECT = 'pawtalk-' + '1' * 12
RELAY, GENERATION = '4' * 64, '5' * 64
HOST_ID, EPOCH = '1' * 64, '2' * 64
F = {'revision': 7, 'operation': '6' * 64, 'digest': '3' * 64}
RUNTIME, SESSION, OPERATION, OPEN_OPERATION = '7' * 64, '8' * 64, '9' * 64, 'a' * 64
LIMITS = {'maxProfiles': '50', 'maxConnections': '25', 'maxAttachmentBytes': '2000000000',
          'maxQueuedBytes': '128000000', 'messageTTLMs': '1209600000'}
KEY = bytes(range(1, 33))
PEER = (1234, 65532, 65532)
PINNED_BUDGETS = {'state': 'PINNED', 'device': {
    'streamID': 'PAWTALK_MAILBOX_' + 'a' * 64, 'maxRecords': '1000', 'maxBytes': '123846400',
    'payloadOverheadBytes': '512', 'markerBytes': '512'}, 'firstContact': {
    'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000', 'maxReservations': '100',
    'maxRetainedReservations': '100', 'resolutions': '1'}}


@unittest.skipUnless(os.name == 'posix', 'Linux Host coordinator only')
class CapacityCoordinatorTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.manager = controller.Controller(root)
        self.control = self.manager.directory
        self.control.mkdir(parents=True)
        self.control.chmod(0o700)
        image_digest, windows_digest = 'sha256:' + 'b' * 64, 'c' * 64
        save(self.manager.state_file, {'project': PROJECT,
            'image': release.IMAGE + '@' + image_digest,
            'windows': {'sha256': windows_digest}})
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {image_digest: 2}, 'windows': {windows_digest: 2}}))
        self.floor = self.manager.relay_recovery
        self.floor.provision(GENERATION, 2, F, relay_id=RELAY)
        self.host_identity = CapacityHostIdentity.initialize(self.control, PROJECT)
        self.commands = CapacityCommandJournal.initialize(self.control, PROJECT, self.host_identity)
        witness = self.control.parent / 'pawtalk-relay-capacity-witness'
        witness.mkdir(mode=0o700)
        self.store = CapacityStore.initialize(self.control, witness)
        self.anchors = CapacityAnchorJournal.initialize(self.control, self.store.key)
        self.runtime_ok = True
        self.f_ok = True
        self.server_c = ('0', ZERO_DIGEST)
        self.server_s = None
        self.wire = NeutralCapacityWire(KEY, lambda runtime, session, peer:
            self.runtime_ok and (runtime, session, peer) == (RUNTIME, SESSION, PEER),
            lambda command: self.runtime_ok)
        self.coordinator = CapacityCoordinator(self.floor, self.store, self.anchors,
            self.wire, PROJECT, PEER, self.host_identity, self.commands,
            lambda command, peer: self.runtime_ok and peer == PEER and
                (command['runtimeInstanceID'], command['sessionNonce']) == (RUNTIME, SESSION),
            lambda command, head, peer: self.f_ok and peer == PEER and head == F,
            lambda command, revision, digest: (str(revision), digest) == self.server_c,
            lambda command, projection: projection == self.server_s,
            lambda command, head, peer: PINNED_BUDGETS if self.f_ok and peer == PEER and head == F else None,
            runtime_epoch=('1' * 64, 1234, '2026-12-17T12:34:56.123456789Z'))
        self.wire.proof_provider = self.coordinator.proof_provider

    def apply_async(self, *, post_drain_observe=None):
        result = {}

        def run():
            try:
                result['opened'] = self.coordinator.apply_after_drain(RELAY, GENERATION,
                    LIMITS, 0, OPERATION, OPEN_OPERATION, 1, RUNTIME, SESSION, timeout=2,
                    post_drain_observe=post_drain_observe)
            except Exception as error:
                result['error'] = error

        worker = Thread(target=run)
        worker.start()
        deadline = monotonic() + 2
        while monotonic() < deadline:
            with self.wire._condition:
                command = self.wire._command
            if command is not None:
                return worker, result, command
            sleep(0.005)
        worker.join(timeout=2)
        self.fail(f'DRAIN command not published: {result!r}')

    def ack(self, command, nonce='d' * 64):
        body = {'wireVersion': '1', 'kind': 'DRAINED', 'runtimeInstanceID': RUNTIME,
                'requestNonce': nonce, 'commandRevision': command['commandRevision'],
                'commandDigest': command_digest(command), 'sessionNonce': SESSION,
                'operationID': command['operationID'], 'state': 'CLOSED'}
        return self.wire.exchange(_signed(body, KEY, REQUEST_DOMAIN), PEER)

    def test_root_operator_forwards_exact_first_policy_to_real_coordinator(self):
        if os.geteuid() != 0 or os.getegid() != 0:
            self.skipTest('Root-only supervisor operator fixture')
        with TemporaryDirectory() as runtime:
            operator = RelayCheckpointOperator(SimpleNamespace(directory=self.control), Path(runtime))
            cancellation = Event()
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None, peer=PEER)
            self.wire.observation_cache = SimpleNamespace(snapshot=lambda *_: {'f': F})
            request = {'runtimeId': binding['runtimeId'], 'relayId': RELAY,
                       'generation': GENERATION, 'limits': LIMITS, 'operationId': OPERATION,
                       'openOperationId': OPEN_OPERATION, 'expectedRevision': 0,
                       'commandRevision': 1, 'schemaVersion': '2',
                       'operatorPlan': operator_plan(PINNED_BUDGETS)}
            stage_plan(self.control, canonical_bytes({'schemaVersion': '2', 'relayID': RELAY,
                'relayGeneration': GENERATION, 'limits': LIMITS,
                'operatorPlan': request['operatorPlan'], 'brokerBudgets': PINNED_BUDGETS}))

            def acknowledge_first_drain():
                deadline = monotonic() + 5
                while monotonic() < deadline:
                    with self.wire._condition:
                        command = self.wire._command
                    if command is not None and command['desiredState'] == 'DRAIN':
                        self.ack(command)
                        return
                    sleep(0.005)
                raise AssertionError('First capacity DRAIN was not published')

            with (patch('pawtalk_manager.relay_capacity_wire.neutral_runtime_ids',
                        return_value=(RUNTIME, SESSION)),
                  ThreadPoolExecutor(max_workers=2) as worker):
                serving = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation,
                                        capacity_wire=self.wire, capacity_coordinator=self.coordinator)
                try:
                    operator.require_ready()
                    drained = worker.submit(acknowledge_first_drain)
                    self.assertEqual(request_relay_capacity_first_policy(Path(runtime), os.getpid(), request),
                                     {'status': 'intent-published'})
                    drained.result(timeout=5)
                    self.assertEqual(self.store.read()['status'], 'ready')
                    self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
                    state = self.store.read()
                    opened = self.commands.read()[-1]['command']
                    proof = {'policyDigest': state['policy']['policyDigest'],
                             'capacityRevision': state['policy']['capacityRevision']}
                    supplied = self.coordinator.operator_plan_provider(opened, proof, PEER,
                        {'brokerBudgets': PINNED_BUDGETS})
                    self.assertEqual(supplied['operatorPlan'], request['operatorPlan'])
                    with self.assertRaises(CapacityWireError):
                        self.coordinator.operator_plan_provider(opened, proof, PEER,
                            {'brokerBudgets': {**PINNED_BUDGETS, 'device':
                                {**PINNED_BUDGETS['device'], 'maxBytes': '160000001'}}})
                finally:
                    cancellation.set()
                    serving.result(timeout=3)

    def test_live_refresh_reobserves_only_after_exact_drain(self):
        refreshed = []
        def reobserve():
            refreshed.append(True)
            self.f_ok = True
        worker, result, drain = self.apply_async(post_drain_observe=reobserve)
        self.assertEqual(refreshed, [])
        # The old snapshot expires while Server handles DRAIN. A new snapshot
        # must be installed before the second Host F/S/C check.
        self.f_ok = False
        self.ack(drain)
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertNotIn('error', result)
        self.assertEqual(refreshed, [True])
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    def test_missing_post_drain_observation_keeps_relay_closed(self):
        def reobserve():
            raise CapacityUnavailable('Fresh Server observation after DRAIN is unavailable')
        worker, result, drain = self.apply_async(post_drain_observe=reobserve)
        self.ack(drain)
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertIsInstance(result.get('error'), CapacityUnavailable)
        self.assertEqual(self.commands.read()[-1]['phase'], 'DRAIN_INTENT')
        self.assertEqual(self.wire._command, drain)
        self.assertEqual(self.store.read()['status'], 'empty')

    def test_exact_drain_then_atomic_host_commit_and_open_command(self):
        worker, result, drain = self.apply_async()
        self.assertEqual(drain['desiredState'], 'DRAIN')
        self.assertEqual(self.store.read()['status'], 'empty')
        # If the coordinator held operation.lock while waiting for ACK, this
        # nonblocking acquisition would fail before the worker can commit.
        with lock(self.control / 'operation.lock', timeout=0):
            self.assertEqual(self.ack(drain)['kind'], 'ACCEPTED')
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertNotIn('error', result)
        opened = result['opened']
        self.assertEqual(opened['desiredState'], 'OPEN')
        self.assertEqual(opened['commandRevision'], '2')
        self.assertEqual(self.store.read()['status'], 'ready')
        self.assertEqual(len(self.anchors.read()), 1)
        self.assertEqual(self.wire._command, opened)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        with self.assertRaises(CapacityQuarantined):
            self.coordinator.apply_after_drain(RELAY, GENERATION, LIMITS, 1,
                'b' * 64, 'c' * 64, 3, RUNTIME, SESSION, timeout=0.01)
        callbacks = (self.coordinator.verified_live_server_f,
                     self.coordinator.verified_server_c, self.coordinator.verified_server_s)
        bootstrap = self.coordinator.proof_provider(opened, 'd' * 64, PEER, callbacks)
        self.assertEqual(bootstrap['commandDigest'], command_digest(opened))
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        self.server_c = (opened['commandRevision'], command_digest(opened))
        with self.assertRaises(CapacityUnavailable):
            self.coordinator.proof_provider(opened, 'f' * 64, PEER, callbacks)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        state = self.store.read()
        self.server_s = {'schemaVersion': '1', 'hostAuthorityID': state['policy']['hostAuthorityID'],
            'authorityEpoch': state['policy']['authorityEpoch'], 'relayID': RELAY,
            'relayGeneration': GENERATION, 'capacityRevision': '1',
            'policyDigest': state['policy']['policyDigest'],
            'capacityHeadDigest': head_digest(state['head'])}
        proof = self.coordinator.proof_provider(opened, 'e' * 64, PEER, callbacks)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_CONFIRMED')
        self.assertEqual(self.commands.read()[-1]['containerID'], '1' * 64)
        self.assertEqual(proof['commandDigest'], command_digest(opened))
        repeated = self.coordinator.proof_provider(opened, '1' * 64, PEER, callbacks)
        self.assertEqual(repeated['commandDigest'], command_digest(opened))
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_CONFIRMED')
        # The proof callback is still gated by independent Host identity.
        self.host_identity.path.unlink()
        with self.assertRaises((ValueError, CapacityUnavailable)):
            self.coordinator.proof_provider(opened, 'e' * 64, PEER,
                (self.coordinator.verified_live_server_f,
                 self.coordinator.verified_server_c, self.coordinator.verified_server_s))

    def prepare_closed_restart(self):
        worker, result, drain = self.apply_async()
        self.ack(drain)
        worker.join(timeout=3)
        self.assertNotIn('error', result)
        old_open = result['opened']
        old_digest = command_digest(old_open)
        self.server_c = ('2', old_digest)
        state = self.store.read()
        self.server_s = {'schemaVersion': '1', 'hostAuthorityID': state['policy']['hostAuthorityID'],
            'authorityEpoch': state['policy']['authorityEpoch'], 'relayID': RELAY,
            'relayGeneration': GENERATION, 'capacityRevision': '1',
            'policyDigest': state['policy']['policyDigest'],
            'capacityHeadDigest': head_digest(state['head'])}
        self.coordinator.confirm_open(old_open)
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_retire_intent_locked()
            self.commands.append_retired_locked(lambda _epoch: True)
        next_f = {'revision': F['revision'] + 1, 'operation': 'b' * 64, 'digest': 'c' * 64}
        new_runtime, new_session = 'd' * 64, 'e' * 64
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_restart_f_intent_locked(new_runtime, new_session,
                F, restart_server_s_digest(self.server_s), next_f['operation'],
                ('2' * 64, 2345, '2026-12-17T12:35:56Z'),
                verified_new_runtime=lambda runtime, session: (runtime, session) ==
                    (new_runtime, new_session),
                verified_host_policy=lambda _command, f: f == F,
                verified_server_fsc=lambda *_: True)
        # Model the already qualified Server F transition; this test targets
        # only Host capacity continuation from its durable successor.
        with lock(self.floor.lock_file, timeout=5):
            record = self.floor._read(PROJECT, GENERATION)
            before = deepcopy(record)
            record['authority']['committed'] = next_f
            self.floor._lineage_commit(before, record, 'ADVANCE')
            self.floor._save_floor(record)
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_restart_closed_locked(new_runtime, new_session,
                next_f, restart_server_s_digest(self.server_s), '2', old_digest,
                verified_old_runtime_closed=lambda retired: retired['phase'] == 'RETIRED',
                verified_new_runtime=lambda runtime, session: (runtime, session) ==
                    (new_runtime, new_session),
                verified_host_policy=lambda _command, f: f == next_f,
                verified_server_fsc=lambda *_: True)
        new_wire = NeutralCapacityWire(KEY, lambda runtime, session, peer:
            (runtime, session, peer) == (new_runtime, new_session, PEER),
            lambda _command: True)
        next_coordinator = CapacityCoordinator(self.floor, self.store, self.anchors,
            new_wire, PROJECT, PEER, self.host_identity, self.commands,
            lambda command, peer: peer == PEER and
                (command['runtimeInstanceID'], command['sessionNonce']) == (new_runtime, new_session),
            lambda _command, head, peer: peer == PEER and head == next_f,
            lambda _command, revision, digest: (str(revision), digest) == self.server_c,
            lambda _command, projection: projection == self.server_s,
            lambda _command, head, peer: PINNED_BUDGETS if head == next_f and peer == PEER else None,
            runtime_epoch=('2' * 64, 2345, '2026-12-17T13:34:56Z'))
        return next_coordinator, new_wire, new_runtime, new_session

    def test_retired_restart_extends_policy_and_confirms_exact_new_open(self):
        next_coordinator, new_wire, new_runtime, new_session = self.prepare_closed_restart()
        result = {}

        def renew():
            try:
                result['opened'] = next_coordinator.apply_after_drain(RELAY, GENERATION,
                    LIMITS, 1, 'f' * 64, '1' * 64, 3, new_runtime, new_session, timeout=2)
            except Exception as error:
                result['error'] = error

        thread = Thread(target=renew)
        thread.start()
        deadline = monotonic() + 2
        while monotonic() < deadline:
            with new_wire._condition:
                pending = new_wire._command
            if pending is not None:
                break
            sleep(0.005)
        else:
            thread.join(timeout=3)
            self.fail(f'Restart DRAIN not published: {result!r}')
        body = {'wireVersion': '1', 'kind': 'DRAINED', 'runtimeInstanceID': new_runtime,
                'requestNonce': '2' * 64, 'commandRevision': pending['commandRevision'],
                'commandDigest': command_digest(pending), 'sessionNonce': new_session,
                'operationID': pending['operationID'], 'state': 'CLOSED'}
        new_wire.exchange(_signed(body, KEY, REQUEST_DOMAIN), PEER)
        thread.join(timeout=3)
        self.assertNotIn('error', result)
        new_open = result['opened']
        self.assertEqual(new_open['commandRevision'], '4')
        self.assertEqual(self.store.read()['revision'], 2)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        self.server_c = ('4', command_digest(new_open))
        state = self.store.read()
        self.server_s = {**self.server_s, 'capacityRevision': '2',
            'policyDigest': state['policy']['policyDigest'],
            'capacityHeadDigest': head_digest(state['head'])}
        callbacks = (next_coordinator.verified_live_server_f,
                     next_coordinator.verified_server_c, next_coordinator.verified_server_s)
        proof = next_coordinator.proof_provider(new_open, '3' * 64, PEER, callbacks)
        self.assertEqual(proof['commandDigest'], command_digest(new_open))
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_CONFIRMED')
        self.assertEqual(self.commands.read()[-1]['containerID'], '2' * 64)

    def restart_attempt(self, coordinator, wire, runtime, session, *, resume=False,
                        acknowledge=True, nonce='4' * 64, timeout=0.15):
        result = {}
        def run():
            try:
                result['opened'] = coordinator.apply_after_drain(RELAY, GENERATION,
                    LIMITS, 1, 'f' * 64, '1' * 64, 3, runtime, session,
                    timeout=timeout, resume=resume)
            except Exception as error:
                result['error'] = error
        thread = Thread(target=run)
        thread.start()
        if acknowledge:
            deadline = monotonic() + 2
            while monotonic() < deadline:
                with wire._condition:
                    pending = wire._command
                if pending is not None and pending['desiredState'] == 'DRAIN':
                    break
                if result:
                    break
                sleep(0.005)
            else:
                self.fail(f'Restart DRAIN not published: {result!r}')
            if pending is not None and pending['desiredState'] == 'DRAIN':
                wire.exchange(_signed({'wireVersion': '1', 'kind': 'DRAINED',
                    'runtimeInstanceID': runtime, 'requestNonce': nonce,
                    'commandRevision': pending['commandRevision'],
                    'commandDigest': command_digest(pending), 'sessionNonce': session,
                    'operationID': pending['operationID'], 'state': 'CLOSED'}, KEY, REQUEST_DOMAIN), PEER)
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive(), 'Restart coordinator did not terminate')
        return result

    def test_restart_reconciles_exact_drain_after_ack_timeout(self):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        first = self.restart_attempt(coordinator, wire, runtime, session, acknowledge=False)
        self.assertIsInstance(first.get('error'), CapacityUnavailable)
        drain = self.commands.read()[-1]['command']
        self.assertEqual(self.commands.read()[-1]['phase'], 'DRAIN_INTENT')
        original_bytes = self.commands.path.read_bytes()
        with self.assertRaises(CapacityQuarantined):
            coordinator.apply_after_drain(RELAY, GENERATION, LIMITS, 1,
                'e' * 64, '1' * 64, 3, runtime, session, timeout=0.1, resume=True)
        self.assertEqual(self.commands.path.read_bytes(), original_bytes)
        second = self.restart_attempt(coordinator, wire, runtime, session,
            resume=True, nonce='5' * 64)
        self.assertNotIn('error', second)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        self.assertEqual(self.commands.read()[-4]['command'], drain)
        self.assertEqual(self.store.read()['revision'], 2)

    def test_restart_reconciles_torn_policy_with_same_operation(self):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        original = self.store._append
        def fail_once(kind, record):
            if kind == 'witness':
                raise CapacityUnavailable('simulated crash after durable P')
            return original(kind, record)
        self.store._append = fail_once
        first = self.restart_attempt(coordinator, wire, runtime, session)
        self.assertIsInstance(first.get('error'), CapacityUnavailable)
        self.assertEqual(self.commands.read()[-1]['phase'], 'DRAINED')
        self.assertEqual(self.store.read()['status'], 'pending-policy')
        self.store._append = original
        second = self.restart_attempt(coordinator, wire, runtime, session,
            resume=True, nonce='5' * 64)
        self.assertNotIn('error', second)
        self.assertEqual(self.store.read()['revision'], 2)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    def fresh_installed_wire(self, runtime, session):
        scope = {**self.host_identity.current(), 'relayID': RELAY,
                 'relayGeneration': GENERATION}
        class ConfirmedSchema:
            def __init__(self, *_args):
                pass
            def read(self):
                return [{'phase': 'SCHEMA_PREPARED'},
                        {'phase': 'SCHEMA_CONFIRMED', 'relayID': RELAY,
                         'relayGeneration': GENERATION}]
            _records_locked = read
        class Process:
            peer = PEER
            compose_epoch = ('2' * 64, PEER[0], '2026-12-17T13:34:56Z')
            def require_live(self):
                return None
        binding = {'project': PROJECT, 'relayId': RELAY,
                   'generation': GENERATION, 'runtimeId': 'd' * 32}
        transport_key = KEY
        with (patch('pawtalk_manager.relay_capacity_installed_observer.InstalledCapacityHostIdentity',
                    return_value=self.host_identity),
              patch.object(self.host_identity, 'current_scope', lambda: scope, create=True),
              patch('pawtalk_manager.relay_capacity_installed_observer.CapacitySchemaJournal',
                    ConfirmedSchema),
              patch('pawtalk_manager.relay_capacity_installed_observer.neutral_runtime_ids',
                    return_value=(runtime, session))):
            fresh = installed_closed_observer_factory(self.control)(
                Process(), binding, transport_key, runtime, session)
        self.assertIsNone(fresh._command)
        self.assertIsNotNone(fresh.installed_coordinator)
        self.assertTrue(callable(fresh.restart_driver))
        successor = {'revision': str(F['revision'] + 1), 'operation': 'b' * 64,
                     'digest': 'c' * 64}
        old_open = self.commands.read()[4]['command']
        fresh.observation_cache.snapshot = lambda *_: {'f': successor,
            's': self.server_s,
            'c': {'commandRevision': '2', 'commandDigest': command_digest(old_open),
                  'command': old_open}, 'brokerBudgets': PINNED_BUDGETS}
        return fresh

    def test_fresh_installed_host_wire_reconciles_torn_policy(self):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        original = self.store._append
        def fail_witness(kind, record):
            if kind == 'witness':
                raise CapacityUnavailable('simulated crash after durable P')
            return original(kind, record)
        self.store._append = fail_witness
        first = self.restart_attempt(coordinator, wire, runtime, session)
        self.assertIsInstance(first.get('error'), CapacityUnavailable)
        self.assertEqual(self.commands.read()[-1]['phase'], 'DRAINED')
        self.assertEqual(self.store.read()['status'], 'pending-policy')
        self.store._append = original
        fresh = self.fresh_installed_wire(runtime, session)
        second = self.restart_attempt(fresh.installed_coordinator, fresh,
            runtime, session, resume=True, nonce='5' * 64)
        self.assertNotIn('error', second)
        self.assertEqual(self.store.read()['revision'], 2)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    def kill_host_and_resume_restart(self, stage):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        pid = os.fork()
        if pid == 0:
            if stage in ('policy', 'witness', 'head'):
                original = self.store._append
                def kill_after_store(kind, record):
                    original(kind, record)
                    if kind == stage:
                        os.kill(os.getpid(), signal.SIGKILL)
                self.store._append = kill_after_store
            elif stage == 'anchor':
                original = self.anchors.append_before_policy_locked
                def kill_after_anchor(*args, **kwargs):
                    original(*args, **kwargs)
                    os.kill(os.getpid(), signal.SIGKILL)
                self.anchors.append_before_policy_locked = kill_after_anchor
            else:
                original = self.commands.append_locked
                def kill_after_command(phase, *args, **kwargs):
                    result = original(phase, *args, **kwargs)
                    if phase == stage:
                        os.kill(os.getpid(), signal.SIGKILL)
                    return result
                self.commands.append_locked = kill_after_command
            self.restart_attempt(coordinator, wire, runtime, session)
            os._exit(97)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status), f'Host child exited without signal: {status}')
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        expected_phase = {'anchor': 'DRAINED', 'policy': 'DRAINED',
            'witness': 'DRAINED', 'head': 'DRAINED'}.get(stage, stage)
        self.assertEqual(self.commands.read()[-1]['phase'], expected_phase)
        expected_status = {'policy': 'pending-policy', 'witness': 'pending-head',
            'head': 'ready'}.get(stage)
        if expected_status is not None:
            self.assertEqual(self.store.read()['status'], expected_status)
        fresh = self.fresh_installed_wire(runtime, session)
        second = self.restart_attempt(fresh.installed_coordinator, fresh,
            runtime, session, resume=True, nonce='5' * 64,
            acknowledge=stage != 'OPEN_INTENT')
        self.assertNotIn('error', second)
        self.assertEqual(self.store.read()['revision'], 2)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_drain_intent(self):
        self.kill_host_and_resume_restart('DRAIN_INTENT')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_anchor(self):
        self.kill_host_and_resume_restart('anchor')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_policy(self):
        self.kill_host_and_resume_restart('policy')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_witness(self):
        self.kill_host_and_resume_restart('witness')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_head(self):
        self.kill_host_and_resume_restart('head')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_policy_committed(self):
        self.kill_host_and_resume_restart('POLICY_COMMITTED')

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires process fork')
    def test_host_process_kill_after_open_intent(self):
        self.kill_host_and_resume_restart('OPEN_INTENT')

    def test_restart_reconciles_anchor_before_policy_without_new_intent(self):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        original = self.store._append
        def fail_policy(kind, record):
            if kind == 'policy':
                raise CapacityUnavailable('simulated crash after durable F anchor')
            return original(kind, record)
        self.store._append = fail_policy
        first = self.restart_attempt(coordinator, wire, runtime, session)
        self.assertIsInstance(first.get('error'), CapacityUnavailable)
        self.assertEqual(self.commands.read()[-1]['phase'], 'DRAINED')
        self.assertEqual(self.store.read()['revision'], 1)
        self.assertEqual(len(self.anchors.read()), 2)
        self.store._append = original
        second = self.restart_attempt(coordinator, wire, runtime, session,
            resume=True, nonce='5' * 64)
        self.assertNotIn('error', second)
        self.assertEqual(self.store.read()['revision'], 2)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    def test_restart_reconciles_committed_policy_and_unpublished_open(self):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        original = self.commands.append_locked
        def fail_open(phase, *args, **kwargs):
            if phase == 'OPEN_INTENT':
                raise CapacityUnavailable('simulated crash after policy commit')
            return original(phase, *args, **kwargs)
        self.commands.append_locked = fail_open
        first = self.restart_attempt(coordinator, wire, runtime, session)
        self.assertIsInstance(first.get('error'), CapacityUnavailable)
        self.assertEqual(self.commands.read()[-1]['phase'], 'POLICY_COMMITTED')
        self.commands.append_locked = original
        second = self.restart_attempt(coordinator, wire, runtime, session,
            resume=True, nonce='5' * 64)
        self.assertNotIn('error', second)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    def test_restart_republishes_exact_open_after_lost_handoff(self):
        coordinator, wire, runtime, session = self.prepare_closed_restart()
        original = wire.clear
        def fail_clear(_command):
            raise CapacityUnavailable('simulated crash before OPEN publication')
        wire.clear = fail_clear
        first = self.restart_attempt(coordinator, wire, runtime, session)
        self.assertIsInstance(first.get('error'), CapacityUnavailable)
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        opened = self.commands.read()[-1]['command']
        wire.clear = original
        second = self.restart_attempt(coordinator, wire, runtime, session,
            resume=True, acknowledge=False)
        self.assertNotIn('error', second)
        self.assertEqual(second['opened'], opened)
        self.assertEqual(wire._command, opened)

    def test_torn_policy_retry_and_ram_command_restart_stays_closed(self):
        original = self.store._append

        def fail_after_policy(kind, record):
            if kind == 'witness':
                raise CapacityUnavailable('simulated crash after durable P')
            return original(kind, record)

        self.store._append = fail_after_policy
        worker, result, drain = self.apply_async()
        self.ack(drain)
        worker.join(timeout=3)
        self.assertIsInstance(result.get('error'), CapacityUnavailable)
        self.assertEqual(self.store.read()['status'], 'pending-policy')
        self.assertEqual(len(self.anchors.read()), 1)
        self.assertEqual(self.wire._command, drain)
        self.store._append = original
        # Host restart loses the RAM mailbox and never turns a retained P into OPEN.
        replacement = NeutralCapacityWire(KEY, self.wire.current_runtime, lambda _: True)
        self.assertIsNone(replacement._command)
        self.assertEqual(self.store.read()['status'], 'pending-policy')
        # A previous RAM ACK cannot be converted into a new OPEN after restart.
        with self.assertRaises(CapacityQuarantined):
            self.coordinator.apply_after_drain(RELAY, GENERATION, LIMITS, 0,
                OPERATION, OPEN_OPERATION, 1, RUNTIME, SESSION, timeout=0.1)
        self.assertEqual(self.commands.read()[-1]['phase'], 'DRAINED')

    def test_stale_host_or_unverified_live_server_never_publishes_open(self):
        self.coordinator.host_identity = lambda: {'hostAuthorityID': HOST_ID, 'authorityEpoch': ZERO_DIGEST}
        with self.assertRaises((ValueError, CapacityUnavailable)):
            self.coordinator.apply_after_drain(RELAY, GENERATION, LIMITS, 0,
                OPERATION, OPEN_OPERATION, 1, RUNTIME, SESSION, timeout=0.01)
        self.assertIsNone(self.wire._command)
        self.coordinator.host_identity = self.host_identity.current
        self.f_ok = False
        with self.assertRaises(CapacityUnavailable):
            self.coordinator.apply_after_drain(RELAY, GENERATION, LIMITS, 0,
                OPERATION, OPEN_OPERATION, 1, RUNTIME, SESSION, timeout=0.01)
        self.assertIsNone(self.wire._command)

    def test_clear_republish_same_drain_cannot_reuse_old_ack_ticket(self):
        original = self.coordinator.current_runtime
        calls = [0]

        def replay_during_commit(command, peer):
            calls[0] += 1
            if calls[0] == 2:
                self.wire.clear(command)
                self.wire.publish(command)
                self.ack(command, nonce='e' * 64)
            return original(command, peer)

        self.coordinator.current_runtime = replay_during_commit
        worker, result, drain = self.apply_async()
        self.ack(drain)
        worker.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertIsInstance(result.get('error'), CapacityQuarantined)
        self.assertNotIn('opened', result)
        self.assertEqual(self.store.read()['status'], 'empty')
        self.assertEqual(self.anchors.read(), [])

    def test_concurrent_clear_cannot_interrupt_durable_host_write(self):
        entered, release, clear_done = Event(), Event(), Event()
        original = self.store._append

        def pause_policy_write(kind, record):
            if kind == 'policy':
                entered.set()
                if not release.wait(2):
                    raise TimeoutError('test did not release Host write')
            return original(kind, record)

        self.store._append = pause_policy_write
        worker, result, drain = self.apply_async()
        self.ack(drain)
        self.assertTrue(entered.wait(2))

        def try_clear():
            try:
                self.wire.clear(drain)
            except ValueError:
                pass  # The coordinator may have already published OPEN.
            finally:
                clear_done.set()

        clearer = Thread(target=try_clear)
        clearer.start()
        self.assertFalse(clear_done.wait(0.05), 'clear interrupted A→P→M→H lease')
        release.set()
        worker.join(timeout=3)
        clearer.join(timeout=3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(clearer.is_alive())
        self.assertEqual(self.store.read()['status'], 'ready')
        self.assertEqual(len(self.anchors.read()), 1)
        # A concurrent administrative clear may prevent OPEN, but cannot
        # split the already authenticated and drained Host policy commit.
        self.assertTrue('opened' in result or isinstance(result.get('error'), ValueError))


if __name__ == '__main__':
    unittest.main()
