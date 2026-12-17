"""Closed Host command barrier before any installed Relay restart continuation."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pawtalk_manager.config import lock
from pawtalk_manager.relay_capacity_command_journal import (CapacityCommandJournal,
    _validate_record, record_digest, restart_server_s_digest)
from pawtalk_manager.relay_capacity_identity import CapacityHostIdentity
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST
from pawtalk_manager.relay_capacity_store import (CapacityQuarantined, CapacityUnavailable,
    _frame)
from pawtalk_manager.relay_capacity_wire import command_digest


@unittest.skipUnless(os.name == 'posix', 'Linux Host journal only')
class RestartClosedBarrierTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name) / 'pawtalk-manager'
        self.control.mkdir(mode=0o700)
        self.identity = CapacityHostIdentity.initialize(self.control, 'pawtalk-' + 'a' * 12)
        self.journal = CapacityCommandJournal.initialize(self.control, 'pawtalk-' + 'a' * 12,
                                                         self.identity)
        host = self.identity.current()
        self.drain = {'wireVersion': '1', 'commandRevision': '1', 'operationID': '3' * 64,
                      'desiredState': 'DRAIN', **host, 'hostAuthorityHead': '4' * 64,
                      'relayID': '5' * 64, 'relayGeneration': '6' * 64,
                      'capacityRevision': '1', 'policyDigest': '7' * 64,
                      'runtimeInstanceID': '8' * 64, 'sessionNonce': '9' * 64}
        self.open = dict(self.drain, commandRevision='2', operationID='a' * 64,
                         desiredState='OPEN')
        self.new_runtime, self.new_session = 'b' * 64, 'c' * 64
        self.f = {'revision': '4', 'operation': 'd' * 64, 'digest': 'e' * 64}
        self.source_f = {'revision': '3', 'operation': 'f' * 64, 'digest': 'a' * 64}
        self.s_digest = restart_server_s_digest({'schemaVersion': '1',
            'hostAuthorityID': host['hostAuthorityID'],
            'authorityEpoch': host['authorityEpoch'], 'relayID': self.open['relayID'],
            'relayGeneration': self.open['relayGeneration'], 'capacityRevision': '1',
            'policyDigest': self.open['policyDigest'], 'capacityHeadDigest': 'f' * 64})

    def append(self, phase, command, revision='0', digest=ZERO_DIGEST, epoch=None):
        with lock(self.control / 'operation.lock', timeout=5):
            return self.journal.append_locked(phase, command, revision, digest,
                verified_server_c=lambda *_: True, runtime_epoch=epoch)

    def old_open(self, confirmed):
        self.append('DRAIN_INTENT', self.drain)
        self.append('DRAINED', self.drain)
        self.append('POLICY_COMMITTED', self.drain)
        self.append('OPEN_INTENT', self.open)
        if confirmed:
            self.append('OPEN_CONFIRMED', self.open, '2', command_digest(self.open),
                        epoch=('1' * 64, 1234, '2026-12-17T12:34:56.123456789Z'))

    def barrier(self, revision, digest, s_digest, **predicates):
        callbacks = {'verified_old_runtime_closed': lambda _: True,
                     'verified_new_runtime': lambda r, s: (r, s) ==
                         (self.new_runtime, self.new_session),
                     'verified_host_policy': lambda _command, f: f == self.f,
                     'verified_server_fsc': lambda r, s, f, sd, cr, cd:
                         (r, s, f, sd, cr, cd) ==
                         (self.new_runtime, self.new_session, self.f, s_digest, revision, digest)}
        callbacks.update(predicates)
        with lock(self.control / 'operation.lock', timeout=5):
            return self.journal.append_restart_closed_locked(
                self.new_runtime, self.new_session, self.f, s_digest, revision, digest,
                **callbacks)

    def f_intent(self, *, epoch=('2' * 64, 2345, '2026-12-17T12:35:56Z'), **predicates):
        callbacks = {'verified_new_runtime': lambda r, s: (r, s) ==
                         (self.new_runtime, self.new_session),
                     'verified_host_policy': lambda _command, f: f == self.source_f,
                     'verified_server_fsc': lambda *_: True}
        callbacks.update(predicates)
        with lock(self.control / 'operation.lock', timeout=5):
            return self.journal.append_restart_f_intent_locked(
                self.new_runtime, self.new_session, self.source_f, self.s_digest,
                self.f['operation'], epoch,
                **callbacks)

    def test_confirmed_open_closes_with_exact_sc_and_retry_is_idempotent(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            intent = self.journal.append_retire_intent_locked()
            self.assertEqual(self.journal.append_retire_intent_locked(), intent)
            with self.assertRaises(CapacityUnavailable):
                self.journal.append_retired_locked(lambda _epoch: False)
            retired = self.journal.append_retired_locked(
                lambda epoch: epoch == ('1' * 64, 1234, '2026-12-17T12:34:56.123456789Z'))
            self.assertEqual(self.journal.append_retired_locked(lambda _epoch: True), retired)
        self.assertEqual(intent['containerID'], '1' * 64)
        with self.assertRaises(CapacityQuarantined):
            self.barrier('2', command_digest(self.open), self.s_digest)
        self.f_intent()
        self.assertEqual(self.f_intent(), self.journal.read()[-1])
        c_digest = command_digest(self.open)
        barrier = self.barrier('2', c_digest, self.s_digest)
        self.assertEqual(barrier['phase'], 'RESTART_CLOSED')
        self.assertEqual(barrier['restartFHead'], self.f['digest'])
        self.assertEqual(barrier['restartRuntimeInstanceID'], self.new_runtime)
        self.assertEqual(self.journal.read()[-3]['containerPID'], '1234')
        self.assertEqual(self.barrier('2', c_digest, self.s_digest), barrier)
        reopened = CapacityCommandJournal(self.control, self.journal.project, self.identity)
        self.assertEqual(len(reopened.read()), 9)
        # A stale proof requires OPEN_INTENT/OPEN_CONFIRMED at the journal tail.
        self.assertNotIn(reopened.read()[-1]['phase'], ('OPEN_INTENT', 'OPEN_CONFIRMED'))
        with self.assertRaises(CapacityQuarantined):
            self.append('OPEN_CONFIRMED', self.open, '2', c_digest)
        with self.assertRaises(CapacityQuarantined):
            self.barrier('2', c_digest, '1' * 64)

    def test_unconfirmed_first_open_cannot_retire_without_container_epoch(self):
        self.old_open(False)
        with lock(self.control / 'operation.lock', timeout=5), self.assertRaises(CapacityUnavailable):
            self.journal.append_retire_intent_locked()
        with self.assertRaises(CapacityQuarantined):
            self.barrier('0', ZERO_DIGEST, ZERO_DIGEST)

    def test_rollback_foreign_runtime_and_missing_evidence_are_rejected(self):
        self.old_open(True)
        with self.assertRaises(CapacityQuarantined):
            self.barrier('2', command_digest(self.open), self.s_digest)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        self.f_intent()
        c_digest = command_digest(self.open)
        original = self.journal.path.read_bytes()
        for revision, digest, s_digest in (('0', ZERO_DIGEST, ZERO_DIGEST),
                                            ('2', '1' * 64, self.s_digest),
                                            ('2', c_digest, ZERO_DIGEST)):
            with self.subTest(revision=revision, digest=digest, s=s_digest):
                with self.assertRaises(CapacityQuarantined):
                    self.barrier(revision, digest, s_digest)
                self.assertEqual(self.journal.path.read_bytes(), original)
        with self.assertRaises(CapacityUnavailable):
            self.barrier('2', c_digest, self.s_digest,
                         verified_old_runtime_closed=lambda _: False)
        with self.assertRaises(CapacityUnavailable):
            self.barrier('2', c_digest, self.s_digest,
                         verified_server_fsc=lambda *_: False)
        with self.assertRaises(CapacityUnavailable):
            self.barrier('2', c_digest, self.s_digest,
                         verified_host_policy=lambda *_: False)
        self.new_runtime = self.open['runtimeInstanceID']
        with self.assertRaises(CapacityUnavailable):
            self.barrier('2', c_digest, self.s_digest)
        self.assertEqual(self.journal.path.read_bytes(), original)

    def test_restart_f_intent_is_single_use_and_binds_successor(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        with self.assertRaises(CapacityUnavailable):
            self.f_intent(verified_server_fsc=lambda *_: False)
        intent = self.f_intent()
        self.assertEqual(intent['schemaVersion'], '3')
        self.assertEqual((intent['restartContainerID'], intent['restartContainerPID'],
                          intent['restartContainerStartedAt']),
                         ('2' * 64, '2345', '2026-12-17T12:35:56Z'))
        original = self.journal.path.read_bytes()
        with self.assertRaises(CapacityQuarantined):
            self.f_intent(epoch=('3' * 64, 2345, '2026-12-17T12:35:56Z'))
        legacy = {key: value for key, value in intent.items() if key not in
                  ('restartContainerID', 'restartContainerPID', 'restartContainerStartedAt')}
        legacy['schemaVersion'] = '2'
        legacy['recordDigest'] = record_digest(legacy)
        _validate_record(legacy, self.journal.project, self.journal.identity,
                         intent['previousRecordDigest'])
        self.journal._validate_candidate(self.journal.read()[:-1], legacy)
        with lock(self.control / 'operation.lock', timeout=5), self.assertRaises(CapacityQuarantined):
            self.journal.append_restart_f_intent_locked(
                self.new_runtime, self.new_session, self.source_f, self.s_digest,
                '1' * 64, ('2' * 64, 2345, '2026-12-17T12:35:56Z'),
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
        self.assertEqual(self.journal.path.read_bytes(), original)
        changed_f = dict(self.f, operation='1' * 64)
        with lock(self.control / 'operation.lock', timeout=5), self.assertRaises(CapacityQuarantined):
            self.journal.append_restart_closed_locked(self.new_runtime, self.new_session,
                changed_f, self.s_digest, '2', command_digest(self.open),
                verified_old_runtime_closed=lambda *_: True,
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
        self.assertEqual(self.journal.path.read_bytes(), original)

    def test_interrupted_f_intent_requires_exact_successor_exit_before_relaunch(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        intent = self.f_intent()
        original = self.journal.path.read_bytes()
        with lock(self.control / 'operation.lock', timeout=5):
            with self.assertRaises(CapacityUnavailable):
                self.journal.append_restart_f_retired_locked(lambda _epoch: False)
            self.assertEqual(self.journal.path.read_bytes(), original)
            retired = self.journal.append_restart_f_retired_locked(
                lambda epoch: epoch == ('2' * 64, 2345, '2026-12-17T12:35:56Z'))
            self.assertEqual(retired['phase'], 'RESTART_F_RETIRED')
            self.assertEqual(retired['previousRecordDigest'], intent['recordDigest'])
            self.assertEqual(self.journal.append_restart_f_retired_locked(
                lambda epoch: epoch == ('2' * 64, 2345, '2026-12-17T12:35:56Z')),
                retired)
        self.assertEqual(self.journal.read()[-1], retired)
        with lock(self.control / 'operation.lock', timeout=5):
            successor = self.journal.append_restart_f_intent_locked(
                '6' * 64, '5' * 64, self.source_f, self.s_digest, '9' * 64,
                ('3' * 64, 3456, '2026-12-17T12:36:56Z'),
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
        self.assertEqual(successor['previousRecordDigest'], retired['recordDigest'])
        self.assertEqual(successor['restartSourceFOperation'], self.source_f['operation'])

    def test_interrupted_f_commit_can_only_be_superseded_from_exact_successor(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        self.f_intent()
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_restart_f_retired_locked(lambda _epoch: True)
            original = self.journal.path.read_bytes()
            foreign = dict(self.f, operation='1' * 64)
            with self.assertRaises(CapacityQuarantined):
                self.journal.append_restart_f_intent_locked(
                    '6' * 64, '5' * 64, foreign, self.s_digest, '9' * 64,
                    ('3' * 64, 3456, '2026-12-17T12:36:56Z'),
                    verified_new_runtime=lambda *_: True,
                    verified_host_policy=lambda *_: True,
                    verified_server_fsc=lambda *_: True)
            self.assertEqual(self.journal.path.read_bytes(), original)
            successor = self.journal.append_restart_f_intent_locked(
                '6' * 64, '5' * 64, self.f, self.s_digest, '9' * 64,
                ('3' * 64, 3456, '2026-12-17T12:36:56Z'),
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
            renewed = {'revision': '5', 'operation': '9' * 64, 'digest': '1' * 64}
            barrier = self.journal.append_restart_closed_locked(
                '6' * 64, '5' * 64, renewed, self.s_digest, '2', command_digest(self.open),
                verified_old_runtime_closed=lambda record: record['phase'] == 'RESTART_F_RETIRED',
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
        self.assertEqual(barrier['previousRecordDigest'], successor['recordDigest'])
        self.assertEqual(self.journal.read()[-1], barrier)

    def test_closed_barrier_after_process_death_cannot_return_to_old_f(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        self.f_intent()
        self.barrier('2', command_digest(self.open), self.s_digest)
        with lock(self.control / 'operation.lock', timeout=5):
            retired = self.journal.append_restart_f_retired_locked(lambda _epoch: True)
            self.assertEqual(retired['previousRecordDigest'],
                             self.journal._records_locked()[-2]['recordDigest'])
            with self.assertRaises(CapacityQuarantined):
                self.journal.append_restart_f_intent_locked(
                    '6' * 64, '5' * 64, self.source_f, self.s_digest, '9' * 64,
                    ('3' * 64, 3456, '2026-12-17T12:36:56Z'),
                    verified_new_runtime=lambda *_: True,
                    verified_host_policy=lambda *_: True,
                    verified_server_fsc=lambda *_: True)
            successor = self.journal.append_restart_f_intent_locked(
                '6' * 64, '5' * 64, self.f, self.s_digest, '9' * 64,
                ('3' * 64, 3456, '2026-12-17T12:36:56Z'),
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
        self.assertEqual(successor['previousRecordDigest'], retired['recordDigest'])

    def test_legacy_restart_intent_is_readable_but_has_no_retirement_proof(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        before = self.journal.path.read_bytes()
        modern = self.f_intent()
        legacy = {key: value for key, value in modern.items() if key not in
                  ('restartContainerID', 'restartContainerPID', 'restartContainerStartedAt')}
        legacy['schemaVersion'] = '2'
        legacy['recordDigest'] = record_digest(legacy)
        self.journal.path.write_bytes(before + _frame('command', legacy, self.journal.key))
        reopened = CapacityCommandJournal(self.control, self.journal.project, self.identity)
        self.assertEqual(reopened.read()[-1], legacy)
        with lock(self.control / 'operation.lock', timeout=5), self.assertRaises(CapacityQuarantined):
            reopened.append_restart_f_retired_locked(lambda _epoch: True)

    def test_repeated_retirement_requires_a_new_operation_and_container(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        self.f_intent()
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_restart_f_retired_locked(lambda _epoch: True)
            first_retry = self.journal.append_restart_f_intent_locked(
                '6' * 64, '5' * 64, self.source_f, self.s_digest, '9' * 64,
                ('3' * 64, 3456, '2026-12-17T12:36:56Z'),
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
            second_retired = self.journal.append_restart_f_retired_locked(lambda _epoch: True)
            self.assertEqual(second_retired['previousRecordDigest'], first_retry['recordDigest'])
            with self.assertRaises(CapacityUnavailable):
                self.journal.append_restart_f_intent_locked(
                    '4' * 64, '7' * 64, self.source_f, self.s_digest, '9' * 64,
                    ('4' * 64, 4567, '2026-12-17T12:37:56Z'),
                    verified_new_runtime=lambda *_: True,
                    verified_host_policy=lambda *_: True,
                    verified_server_fsc=lambda *_: True)
            latest = self.journal.append_restart_f_intent_locked(
                '4' * 64, '7' * 64, self.source_f, self.s_digest, '1' * 64,
                ('4' * 64, 4567, '2026-12-17T12:37:56Z'),
                verified_new_runtime=lambda *_: True,
                verified_host_policy=lambda *_: True,
                verified_server_fsc=lambda *_: True)
        self.assertEqual(latest['previousRecordDigest'], second_retired['recordDigest'])
        self.assertEqual(self.journal.read()[-1], latest)

    def test_confirmed_open_rejects_malformed_container_epoch(self):
        self.old_open(False)
        original = self.journal.path.read_bytes()
        for epoch in (('1' * 64, 1234, 'not-a-time'),
                      ('1' * 64, 0, '2026-12-17T12:34:56Z'),
                      ('x' * 64, 1234, '2026-12-17T12:34:56Z')):
            with self.subTest(epoch=epoch), self.assertRaises((CapacityQuarantined, ValueError)):
                self.append('OPEN_CONFIRMED', self.open, '2', command_digest(self.open), epoch=epoch)
            self.assertEqual(self.journal.path.read_bytes(), original)

    def test_restart_drain_requires_exact_closed_runtime_and_new_policy_revision(self):
        self.old_open(True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.journal.append_retire_intent_locked()
            self.journal.append_retired_locked(lambda _epoch: True)
        self.f_intent()
        self.barrier('2', command_digest(self.open), self.s_digest)
        drain = dict(self.open, desiredState='DRAIN', commandRevision='3',
                     operationID='f' * 64, capacityRevision='2',
                     policyDigest='a' * 64, hostAuthorityHead=self.f['digest'],
                     runtimeInstanceID=self.new_runtime, sessionNonce=self.new_session)
        original = self.journal.path.read_bytes()
        for changed in ({'runtimeInstanceID': 'd' * 64}, {'sessionNonce': 'd' * 64},
                        {'hostAuthorityHead': 'd' * 64}, {'capacityRevision': '3'}):
            with self.subTest(changed=changed), self.assertRaises(CapacityQuarantined):
                self.append('DRAIN_INTENT', {**drain, **changed}, '2', command_digest(self.open))
            self.assertEqual(self.journal.path.read_bytes(), original)
        accepted = self.append('DRAIN_INTENT', drain, '2', command_digest(self.open))
        self.assertEqual(accepted['phase'], 'DRAIN_INTENT')
        self.assertEqual(self.journal.read()[-1], accepted)


if __name__ == '__main__':
    unittest.main()
