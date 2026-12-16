"""Installed Linux Manager binding for the inert EAR-23 Host identity."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from pawtalk_manager import controller, release
from pawtalk_manager.config import lock, save
from pawtalk_manager.relay_capacity_anchor import CapacityAnchorJournal
from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal, canonical_command_root
from pawtalk_manager.relay_capacity_identity import COMMAND_VIRGIN, canonical_schema_root
from pawtalk_manager.relay_capacity_installed_identity import InstalledCapacityHostIdentity
from pawtalk_manager.relay_capacity_installed_bootstrap import initialize_installed_empty_capacity
from pawtalk_manager.relay_capacity_installed_observer import installed_closed_observer_factory
from pawtalk_manager.relay_capacity_schema_journal import CapacitySchemaJournal, SCHEMA_DDL_DIGEST
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityUnavailable
from pawtalk_manager.relay_capacity_store import CapacityStore
from pawtalk_manager.relay_capacity_wire import (CapacityWireError, REQUEST_DOMAIN, SCHEMA_REQUEST_DOMAIN,
                                                 _EMPTY, _signed, command_digest, neutral_runtime_ids)


PROJECT = 'pawtalk-' + 'a' * 12
OTHER = 'pawtalk-' + 'b' * 12
RELAY, GENERATION = '4' * 64, '5' * 64
F = {'revision': 7, 'operation': '6' * 64, 'digest': '3' * 64}
PINNED_BUDGETS = {'state': 'PINNED', 'device': {
    'streamID': 'PAWTALK_MAILBOX_' + 'a' * 64, 'maxRecords': '1000', 'maxBytes': '160000000',
    'payloadOverheadBytes': '512', 'markerBytes': '512'}, 'firstContact': {
    'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000', 'maxReservations': '100',
    'maxRetainedReservations': '100', 'resolutions': '1'}}


@unittest.skipUnless(os.name == 'posix', 'Linux Host identity only')
class InstalledCapacityIdentityTest(unittest.TestCase):
    def test_explicit_empty_capacity_init_resumes_clean_phases_but_not_partial_store(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        journal = CapacitySchemaJournal(self.control, PROJECT, identity)
        with lock(self.control / 'operation.lock', timeout=5):
            prepared = journal.prepare_locked(RELAY, GENERATION, '8' * 64,
                runtime_id, session, {'revision': str(F['revision']),
                'operation': F['operation'], 'digest': F['digest']},
                verified_current_f=lambda _: True, verified_schema_absent=lambda _: True)
            journal.confirm_locked(prepared, verified_current_f=lambda _: True,
                                   verified_schema_empty=lambda _: True)
        class Process:
            peer = (1234, 65532, 65532)
            def require_live(self):
                return None
        process = Process()
        wire = installed_closed_observer_factory(self.control)(process, binding, key, runtime_id, session)
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None}
        with self.assertRaises(CapacityUnavailable):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse(canonical_command_root(self.control).exists())
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None,
            'brokerBudgets': {'state': 'ABSENT', 'device': {}}}
        with self.assertRaises(CapacityUnavailable):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse(canonical_command_root(self.control).exists())
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None,
            'brokerBudgets': {'state': 'ABSENT'}}
        # The first call creates every empty phase; the next call resumes it.
        self.assertFalse(canonical_command_root(self.control).exists())
        self.assertEqual(initialize_installed_empty_capacity(self.control, process, binding, wire),
                         {'status': 'ready'})
        command = CapacityCommandJournal(self.control, PROJECT, identity)
        self.assertEqual(command.read(), [])
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None,
            'brokerBudgets': PINNED_BUDGETS}
        self.assertEqual(initialize_installed_empty_capacity(self.control, process, binding, wire),
                         {'status': 'ready'})
        store = CapacityStore.open(self.control, self.control.parent / 'pawtalk-relay-capacity-witness')
        self.assertEqual(store.read()['status'], 'empty')
        self.assertEqual(CapacityAnchorJournal(self.control, store.key).read(), [])
        self.assertEqual(command.read(), [])
        self.assertFalse(wire.authorize_open({}))

    def test_empty_capacity_init_resumes_complete_store_and_anchor_phases(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        journal = CapacitySchemaJournal(self.control, PROJECT, identity)
        with lock(self.control / 'operation.lock', timeout=5):
            prepared = journal.prepare_locked(RELAY, GENERATION, '8' * 64,
                runtime_id, session, {'revision': str(F['revision']),
                'operation': F['operation'], 'digest': F['digest']},
                verified_current_f=lambda _: True, verified_schema_absent=lambda _: True)
            journal.confirm_locked(prepared, verified_current_f=lambda _: True,
                                   verified_schema_empty=lambda _: True)
        class Process:
            peer = (1234, 65532, 65532)
            def require_live(self):
                return None
        process = Process()
        wire = installed_closed_observer_factory(self.control)(process, binding, key, runtime_id, session)
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None,
            'brokerBudgets': PINNED_BUDGETS}
        command = CapacityCommandJournal.initialize(self.control, PROJECT, identity)
        witness = self.control.parent / 'pawtalk-relay-capacity-witness'
        witness.mkdir(mode=0o700)
        store = CapacityStore.initialize(self.control, witness)
        self.assertEqual(initialize_installed_empty_capacity(self.control, process, binding, wire),
                         {'status': 'ready'})
        anchor = CapacityAnchorJournal(self.control, store.key)
        self.assertEqual(anchor.read(), [])
        self.assertEqual(initialize_installed_empty_capacity(self.control, process, binding, wire),
                         {'status': 'ready'})
        self.assertEqual(command.read(), [])
        self.assertEqual(store.read()['status'], 'empty')

    def test_empty_capacity_init_rejects_torn_store_and_stale_server_f(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        journal = CapacitySchemaJournal(self.control, PROJECT, identity)
        with lock(self.control / 'operation.lock', timeout=5):
            prepared = journal.prepare_locked(RELAY, GENERATION, '8' * 64,
                runtime_id, session, {'revision': str(F['revision']),
                'operation': F['operation'], 'digest': F['digest']},
                verified_current_f=lambda _: True, verified_schema_absent=lambda _: True)
            journal.confirm_locked(prepared, verified_current_f=lambda _: True,
                                   verified_schema_empty=lambda _: True)
        class Process:
            peer = (1234, 65532, 65532)
            def require_live(self):
                return None
        process = Process()
        wire = installed_closed_observer_factory(self.control)(process, binding, key, runtime_id, session)
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': '6',
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None}
        with self.assertRaises(CapacityUnavailable):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse(canonical_command_root(self.control).exists())
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': {'foreign': True}, 'c': {'foreign': True}}
        with self.assertRaises(CapacityUnavailable):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse(canonical_command_root(self.control).exists())
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None}
        partial_command = canonical_command_root(self.control)
        partial_command.mkdir(mode=0o700)
        with self.assertRaises((CapacityUnavailable, CapacityQuarantined)):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        partial_command.rmdir()
        CapacityCommandJournal.initialize(self.control, PROJECT, identity)
        witness = self.control.parent / 'pawtalk-relay-capacity-witness'
        witness.mkdir(mode=0o700)
        (self.control / 'relay-capacity.key').write_bytes(b'x' * 32)
        (self.control / 'relay-capacity.key').chmod(0o600)
        with self.assertRaises(CapacityUnavailable):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse((self.control / 'relay-capacity-policy.journal').exists())

    def test_empty_capacity_init_refuses_used_or_ambiguous_first_command_witness(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        journal = CapacitySchemaJournal(self.control, PROJECT, identity)
        with lock(self.control / 'operation.lock', timeout=5):
            prepared = journal.prepare_locked(RELAY, GENERATION, '8' * 64,
                runtime_id, session, {'revision': str(F['revision']),
                'operation': F['operation'], 'digest': F['digest']},
                verified_current_f=lambda _: True, verified_schema_absent=lambda _: True)
            journal.confirm_locked(prepared, verified_current_f=lambda _: True,
                                   verified_schema_empty=lambda _: True)
        class Process:
            peer = (1234, 65532, 65532)
            def require_live(self):
                return None
        process = Process()
        wire = installed_closed_observer_factory(self.control)(process, binding, key, runtime_id, session)
        wire.observation_cache.snapshot = lambda *_: {'f': {'revision': str(F['revision']),
            'operation': F['operation'], 'digest': F['digest']}, 's': None, 'c': None}
        command = CapacityCommandJournal.initialize(self.control, PROJECT, identity)
        marker = canonical_schema_root(self.control) / COMMAND_VIRGIN
        marker.unlink()
        with self.assertRaises((CapacityUnavailable, CapacityQuarantined)):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse((self.control / 'relay-capacity.key').exists())
        marker.write_bytes(b'm' * 32)
        marker.chmod(0o600)
        command.path.write_bytes(b'nonempty ambiguous command')
        with self.assertRaises((CapacityUnavailable, CapacityQuarantined)):
            initialize_installed_empty_capacity(self.control, process, binding, wire)
        self.assertFalse((self.control / 'relay-capacity.key').exists())

    def test_confirmed_schema_and_complete_empty_host_journals_attach_exact_coordinator(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        journal = CapacitySchemaJournal(self.control, PROJECT, identity)
        with lock(self.control / 'operation.lock', timeout=5):
            prepared = journal.prepare_locked(RELAY, GENERATION, '8' * 64,
                runtime_id, session, {'revision': str(F['revision']),
                'operation': F['operation'], 'digest': F['digest']},
                verified_current_f=lambda _: True, verified_schema_absent=lambda _: True)
            journal.confirm_locked(prepared, verified_current_f=lambda _: True,
                                   verified_schema_empty=lambda _: True)
        commands = CapacityCommandJournal.initialize(self.control, PROJECT, identity)
        witness = self.control.parent / 'pawtalk-relay-capacity-witness'
        witness.mkdir(mode=0o700)
        store = CapacityStore.initialize(self.control, witness)
        CapacityAnchorJournal.initialize(self.control, store.key)

        class Process:
            peer = (1234, 65532, 65532)
            compose_epoch = ('1' * 64, 1234, '2026-12-17T12:34:56.123456789Z')
            def require_live(self):
                return None

        wire = installed_closed_observer_factory(self.control)(Process(), binding, key, runtime_id, session)
        self.assertIsNotNone(wire.installed_coordinator)
        self.assertIs(wire.installed_coordinator.wire, wire)
        self.assertIsNotNone(wire.proof_provider)
        class NoEpochProcess:
            peer = Process.peer
            def require_live(self):
                return None
        no_epoch = installed_closed_observer_factory(self.control)(
            NoEpochProcess(), binding, key, runtime_id, session)
        self.assertFalse(hasattr(no_epoch, 'installed_coordinator'))
        class ForeignEpochProcess(NoEpochProcess):
            compose_epoch = ('1' * 64, 4321, '2026-12-17T12:34:56.123456789Z')
        foreign_epoch = installed_closed_observer_factory(self.control)(
            ForeignEpochProcess(), binding, key, runtime_id, session)
        self.assertFalse(hasattr(foreign_epoch, 'installed_coordinator'))
        self.assertFalse(wire.authorize_open({
            'runtimeInstanceID': runtime_id, 'sessionNonce': session,
            'hostAuthorityHead': F['digest'], 'policyDigest': '9' * 64,
            'capacityRevision': '1'}))
        self.assertEqual(commands.read(), [])
        wire.observation_cache.snapshot = lambda *_: {
            'f': {'revision': str(F['revision']), 'operation': F['operation'], 'digest': F['digest']},
            's': None, 'c': None}
        limits = {'maxProfiles': '50', 'maxConnections': '25',
                  'maxAttachmentBytes': '2000000000', 'maxQueuedBytes': '128000000',
                  'messageTTLMs': '1209600000'}
        with self.assertRaises(CapacityUnavailable):
            wire.installed_coordinator.apply_after_drain(
                RELAY, GENERATION, limits, 0, '9' * 64, 'a' * 64, 1,
                runtime_id, session, timeout=0.01)
        self.assertEqual(commands.read(), [])
        wire.observation_cache.snapshot = lambda *_: {
            'f': {'revision': str(F['revision']), 'operation': F['operation'], 'digest': F['digest']},
            's': None, 'c': None, 'brokerBudgets': PINNED_BUDGETS}
        with self.assertRaises(CapacityUnavailable):
            wire.installed_coordinator.apply_after_drain(
                RELAY, GENERATION, dict(limits, maxQueuedBytes='1000000000'), 0,
                '9' * 64, 'a' * 64, 1, runtime_id, session, timeout=0.01)
        self.assertEqual(commands.read(), [])
        outcome = {}
        def transition():
            try:
                outcome['command'] = wire.installed_coordinator.apply_after_drain(
                    RELAY, GENERATION, limits, 0, '9' * 64, 'a' * 64, 1, runtime_id, session, timeout=3)
            except Exception as error:
                outcome['error'] = error
        worker = Thread(target=transition)
        worker.start()
        deadline = monotonic() + 3
        drain = None
        while monotonic() < deadline:
            with wire._condition:
                drain = wire._command
            if drain is not None:
                break
            sleep(0.005)
        self.assertIsNotNone(drain, outcome)
        receipt = {'wireVersion': '1', 'kind': 'DRAINED', 'runtimeInstanceID': runtime_id,
                   'requestNonce': 'c' * 64, 'commandRevision': drain['commandRevision'],
                   'commandDigest': command_digest(drain), 'sessionNonce': session,
                   'operationID': drain['operationID'], 'state': 'CLOSED'}
        wire.exchange(_signed(receipt, key, REQUEST_DOMAIN), Process.peer)
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertNotIn('error', outcome)
        opened = outcome['command']
        self.assertEqual(commands.read()[-1]['phase'], 'OPEN_INTENT')
        self.assertTrue(wire.authorize_open(opened))
        self.assertFalse(wire.authorize_open(dict(opened, operationID='f' * 64)))
        restarted = installed_closed_observer_factory(self.control)(Process(), binding, key, runtime_id, session)
        self.assertIsNotNone(restarted.installed_coordinator)
        self.assertTrue(restarted.authorize_open(opened))
        self.assertFalse(restarted.authorize_open(dict(opened, hostAuthorityHead='e' * 64)))
        (self.control / 'relay-capacity-authority-anchor.journal').unlink()
        degraded = installed_closed_observer_factory(self.control)(Process(), binding, key, runtime_id, session)
        self.assertFalse(hasattr(degraded, 'installed_coordinator'))
        self.assertFalse(degraded.authorize_open({}))

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        manager = controller.Controller(Path(temporary.name))
        self.control = manager.directory
        self.control.mkdir(parents=True, mode=0o700)
        image = 'sha256:' + 'b' * 64
        save(self.control / 'installed.json', {'project': PROJECT,
             'image': release.IMAGE + '@' + image})
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {image: 2}, 'windows': {}}))
        manager.relay_recovery.provision(GENERATION, 2, F, relay_id=RELAY)
        self.verify_f = lambda floor, head: floor['project'] == PROJECT and head == F

    def test_explicit_installed_creation_and_command_binding(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        first = identity.current()
        self.assertEqual(identity.current_scope(), {**first,
            'relayID': RELAY, 'relayGeneration': GENERATION})
        self.assertEqual(InstalledCapacityHostIdentity(self.control).current(), first)
        journal = CapacityCommandJournal.initialize(self.control, PROJECT, identity)
        self.assertEqual(journal.read(), [])
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        save(self.control / 'installed.json', {'project': OTHER})
        with self.assertRaises(CapacityUnavailable):
            identity.current()
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity(self.control)
        with self.assertRaises(CapacityUnavailable):
            journal.read()
        save(self.control / 'installed.json', {'project': PROJECT})
        self.assertEqual(InstalledCapacityHostIdentity(self.control).current(), first)

    def test_command_witness_rejects_partial_creation(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        marker = canonical_schema_root(self.control) / COMMAND_VIRGIN
        self.assertEqual(len(marker.read_bytes()), 32)
        command_root = canonical_command_root(self.control)
        command_root.mkdir(mode=0o700)
        with self.assertRaises(CapacityQuarantined):
            identity.current()
        command_root.rmdir()
        journal = CapacityCommandJournal.initialize(self.control, PROJECT, identity)
        self.assertEqual(journal.read(), [])
        self.assertEqual(len(marker.read_bytes()), 32)

    def test_existing_identity_can_observe_but_never_authorize_open(self):
        with self.assertRaises(CapacityUnavailable):
            installed_closed_observer_factory(self.control)
        InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        factory = installed_closed_observer_factory(self.control)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        live = [True]
        class Process:
            peer = (1234, 65532, 65532)
            def require_live(self):
                if not live[0]:
                    raise ValueError('process exited')
        wire = factory(Process(), binding, key, runtime_id, session)
        self.assertTrue(wire.current_runtime(runtime_id, session, Process.peer))
        self.assertFalse(wire.current_runtime('0' * 64, session, Process.peer))
        self.assertFalse(wire.authorize_open({}))
        self.assertIsNotNone(wire.observation_cache)
        live[0] = False
        self.assertFalse(wire.current_runtime(runtime_id, session, Process.peer))
        with self.assertRaises(CapacityUnavailable):
            factory(Process(), dict(binding, generation='9' * 64), key, runtime_id, session)

    def test_pinned_schema_only_exchange_consumes_first_intent(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        factory = installed_closed_observer_factory(self.control)
        binding = {'project': PROJECT, 'relayId': RELAY, 'generation': GENERATION,
                   'runtimeId': '7' * 32}
        key = bytes(range(32))
        runtime_id, session = neutral_runtime_ids(binding, key)
        class Process:
            peer = (1234, 65532, 65532)
            def require_live(self):
                return None
        wire = factory(Process(), binding, key, runtime_id, session)
        base = {'wireVersion': '1', 'runtimeInstanceID': runtime_id,
                'sessionNonce': session, 'operationID': '8' * 64,
                'fRevision': str(F['revision']), 'fOperation': F['operation'],
                'fDigest': F['digest'], 'ddlDigest': SCHEMA_DDL_DIGEST,
                'preparedDigest': '0' * 64}
        def signed(kind, state, nonce, **changes):
            return _signed(dict(base, kind=kind, state=state,
                                requestNonce=nonce, **changes), key, SCHEMA_REQUEST_DOMAIN)
        def challenge(nonce):
            return wire.exchange(_signed({'wireVersion': '1', 'kind': 'OBSERVE_CHALLENGE',
                'runtimeInstanceID': runtime_id, 'requestNonce': nonce,
                'sessionNonce': session, 'state': 'NONE', **_EMPTY}, key, REQUEST_DOMAIN), Process.peer)
        with self.assertRaises(CapacityWireError):
            challenge('a' * 64)
        with self.assertRaises(CapacityUnavailable):
            wire.exchange(signed('SCHEMA_PREPARE', 'ABSENT', '9' * 64,
                                 fDigest='a' * 64), Process.peer)
        prepared = wire.exchange(signed('SCHEMA_PREPARE', 'ABSENT', 'b' * 64), Process.peer)
        self.assertEqual(prepared['kind'], 'SCHEMA_PREPARED')
        self.assertEqual(len(CapacitySchemaJournal(self.control, PROJECT, identity).read()), 1)
        with self.assertRaises(CapacityWireError):
            challenge('c' * 64)
        with self.assertRaises(CapacityWireError):
            wire.exchange(signed('SCHEMA_PREPARE', 'ABSENT', 'b' * 64), Process.peer)
        with self.assertRaises(CapacityQuarantined):
            wire.exchange(signed('SCHEMA_PREPARE', 'ABSENT', 'c' * 64), Process.peer)
        confirmed = wire.exchange(signed('SCHEMA_CONFIRM', 'EMPTY', 'd' * 64,
                                         preparedDigest=prepared['recordDigest']), Process.peer)
        self.assertEqual(confirmed['kind'], 'SCHEMA_CONFIRMED')
        self.assertEqual(len(CapacitySchemaJournal(self.control, PROJECT, identity).read()), 2)
        self.assertEqual(challenge('e' * 64)['kind'], 'CHALLENGE')
        self.assertFalse(wire.authorize_open({}))

    def test_missing_or_foreign_installed_state_never_creates_identity(self):
        (self.control / 'installed.json').unlink()
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        self.assertFalse((self.control.parent / 'pawtalk-host-identity').exists())
        save(self.control / 'installed.json', {'project': 'unsafe'})
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        save(self.control / 'installed.json', {'project': PROJECT,
             'image': release.IMAGE + '@' + 'sha256:' + 'b' * 64})
        # A retained recovery floor from a different installed room cannot
        # become authority for a new identity, even with no capacity policy.
        floor = release.read_relay_recovery_floor(self.control)
        floor['project'] = OTHER
        save(self.control / 'relay-recovery-floor.json', floor)
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        self.assertFalse((self.control.parent / 'pawtalk-host-identity').exists())

    def test_surviving_capacity_artifacts_block_new_identity(self):
        cases = ((self.control, 'relay-capacity-policy.journal'),
                 (self.control.parent / 'pawtalk-relay-capacity-witness', 'relay-capacity-witness.journal'),
                 (self.control.parent, 'pawtalk-relay-capacity-command'),
                 (self.control.parent, 'pawtalk-relay-capacity-schema'))
        for root, name in cases:
            with self.subTest(name=name):
                root.mkdir(mode=0o700, exist_ok=True)
                (root / name).write_bytes(b'') if name.endswith('.journal') else (root / name).mkdir(mode=0o700)
                with self.assertRaises(CapacityUnavailable):
                    InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
                self.assertFalse((self.control.parent / 'pawtalk-host-identity').exists())
                (root / name).unlink() if name.endswith('.journal') else (root / name).rmdir()
                if root != self.control and root != self.control.parent:
                    root.rmdir()

    def test_empty_or_dangling_independent_root_blocks_new_identity(self):
        for name in ('pawtalk-relay-capacity-witness', 'pawtalk-relay-capacity-command',
                     'pawtalk-relay-capacity-schema'):
            with self.subTest(root=name):
                root = self.control.parent / name
                root.mkdir(mode=0o700)
                try:
                    with self.assertRaises(CapacityUnavailable):
                        InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
                    self.assertFalse((self.control.parent / 'pawtalk-host-identity').exists())
                finally:
                    root.rmdir()
                root.symlink_to(self.control.parent / 'missing-target', target_is_directory=True)
                try:
                    with self.assertRaises(CapacityUnavailable):
                        InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
                    self.assertFalse((self.control.parent / 'pawtalk-host-identity').exists())
                finally:
                    root.unlink()

    def test_missing_dirty_or_unverified_f_cannot_seed_identity(self):
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, None)
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, lambda _floor, _head: False)
        floor = release.read_relay_recovery_floor(self.control)
        floor['authority']['quarantined'] = True
        save(self.control / 'relay-recovery-floor.json', floor)
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        # A retained identity may be inspected, but cannot supply an eligible
        # observation scope while the Host recovery floor is quarantined.
        # No identity was created in this test, so scope opening fails too.
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity(self.control)
        floor['authority'].pop('quarantined')
        save(self.control / 'relay-recovery-floor.json', floor)
        (self.control / 'relay-recovery-floor.json').unlink()
        with self.assertRaises(CapacityUnavailable):
            InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        self.assertFalse((self.control.parent / 'pawtalk-host-identity').exists())

    def test_existing_identity_refuses_missing_recovery_floor(self):
        identity = InstalledCapacityHostIdentity.initialize_fresh(self.control, self.verify_f)
        floor = release.read_relay_recovery_floor(self.control)
        floor['authority']['quarantined'] = True
        save(self.control / 'relay-recovery-floor.json', floor)
        with self.assertRaises(CapacityUnavailable):
            identity.current_scope()
        floor['authority'].pop('quarantined')
        save(self.control / 'relay-recovery-floor.json', floor)
        (self.control / 'relay-recovery-floor.json').unlink()
        with self.assertRaises(CapacityUnavailable):
            identity.current()


if __name__ == '__main__':
    unittest.main()
