"""Relay reset orchestration with a real host journal and a fake container worker."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli, controller, release
from pawtalk_manager.config import save

from manager_relay_authority_test import fixture_mac, observation_mac, reset_mac, reset_worker_receipt


@unittest.skipUnless(sys.platform == 'linux', 'Linux host reset locks are required')
class RelayResetOperationTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = Mock()
        self.manager = controller.Controller(self.root, self.runtime)
        self.manager.directory.mkdir(parents=True)
        self.authority = self.manager.relay_recovery
        self.journal = self.manager.directory / 'relay-reset-operation.json'
        self.result_path = self.manager.directory / 'relay-reset-result.json'
        self.previous_relay_id = 'a' * 64
        self.previous_generation = 'b' * 64
        self.relay_id = self.previous_relay_id
        self.generation = 'c' * 64
        self.args = (self.previous_relay_id, self.previous_generation, self.relay_id)
        self.project = 'pawtalk-' + '1' * 12
        digest = 'sha256:' + 'd' * 64
        self.installed = dict(project=self.project, image=release.IMAGE + '@' + digest, volume=self.project,
                              identity='fictional-room-identity', dataSchema=2, version='1.2.3', managerVersion='1.2.3')
        self.config = {'fixture': 'settings'}
        save(self.manager.state_file, self.installed)
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {digest: 2}, 'windows': {}}))
        self.enterContext(patch.object(self.manager, 'config', return_value=self.config))
        self.new_generation = self.enterContext(patch.object(
            self.manager, '_new_relay_generation', side_effect=lambda: self.generation))
        old = dict(revision=1, operation='e' * 64, digest='f' * 64)
        self.authority.provision(self.previous_generation, 2, old, relay_id=self.previous_relay_id)
        floor = self.read_floor()
        floor['authority'].update(relayId=self.previous_relay_id, quarantined=True)
        save(self.authority.path, floor)
        self.old_floor = floor
        self.events = []
        self.plans = []
        self.bootstraps = []
        self.restore_operations = []
        self.actions = []
        self.running = True
        self.worker_failed = False
        self.worker_exited = False
        self.cleanup_uncertain = False
        self.daemon_open = False
        self.unbound_restore_receipt = None
        self.runtime.relay_reset_daemon.side_effect = self.daemon_guard
        self.runtime.relay_reset_plan.side_effect = self.plan
        self.runtime.relay_reset_room.side_effect = lambda _state, _config: self.running
        self.runtime.container.side_effect = lambda *_: {
            'State': {'Running': self.running, 'Health': {'Status': 'healthy' if self.running else 'unhealthy'}}
        }
        self.runtime.stop.side_effect = self.stop_room
        self.runtime.assert_no_reset_worker = Mock(side_effect=self.check_worker_cleanup)
        self.runtime.run_relay_reset_worker.side_effect = self.run_worker
        self.runtime.start.side_effect = self.start_room
        self.runtime.healthy.return_value = self.installed['identity']

    def read_floor(self):
        return json.loads(self.authority.path.read_text(encoding='utf-8'))

    def assert_reset_result(self):
        result = json.loads(self.result_path.read_bytes())
        recorded_at = result.get('recordedAtMs')
        self.assertIs(type(recorded_at), int)
        self.assertGreater(recorded_at, 0)
        self.assertEqual(result, {
            'schema': 1, 'project': self.project, 'relayId': self.relay_id, 'generation': self.generation,
            'operationId': self.plans[0], 'recordedAtMs': recorded_at,
        })
        return self.result_path.read_bytes()

    def read_restore_receipt(self):
        return json.loads(self.manager.relay_restore_receipt.read_text(encoding='utf-8'))

    def restore_fixture(self):
        archive = self.root / 'fixture-backup'
        archive.write_bytes(b'synthetic backup')
        meta = dict(state=self.installed, sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                    template=base64.b64encode(b'fixture compose template').decode(),
                    config={'PAWTALK_PUBLIC_IP': '192.0.2.10'})
        return meta, archive

    def interrupted_reset(self, *, resume=True):
        head = dict(revision=1, operation='7' * 64, digest='9' * 64)
        journal = dict(schema=1, project=self.project, image=self.installed['image'], volume=self.installed['volume'],
                       previousRelayId=self.previous_relay_id, previousGeneration=self.previous_generation,
                       relayId=self.relay_id, generation=self.generation, head=head, resume=resume)
        save(self.journal, journal)
        self.running = False
        return journal

    def watchdog(self, now=1000):
        with controller.lock(self.authority.lock_file, timeout=0):
            return self.manager.watchdog(now=now)

    def assert_no_watchdog_relay_effects(self):
        self.runtime.stop.assert_not_called()
        self.runtime.relay_reset_plan.assert_not_called()
        self.runtime.run_relay_reset_worker.assert_not_called()
        self.runtime.start_relay.assert_not_called()
        self.runtime.compose.assert_not_called()
        self.assertEqual(self.actions, [])

    @contextmanager
    def daemon_guard(self):
        self.assertFalse(self.daemon_open)
        self.daemon_open = True
        try:
            yield
        finally:
            self.daemon_open = False

    def plan(self, state, relay_id, generation, operation):
        self.assertEqual((state, relay_id, generation), (self.installed, self.relay_id, self.generation))
        self.assertIsNotNone(re.fullmatch(r'[a-f0-9]{64}', operation))
        self.plans.append(operation)
        return json.dumps(dict(revision=1, operation=operation, digest='9' * 64), separators=(',', ':')).encode()

    def stop_room(self, state, config):
        self.assertEqual((state, config), (self.installed, self.config))
        journal = json.loads(self.journal.read_text(encoding='utf-8'))
        self.assertEqual((journal['project'], journal['previousRelayId'], journal['previousGeneration'],
                          journal['relayId'], journal['generation'], journal['head']['operation'], journal['resume']),
                         (self.project, *self.args, self.generation, self.plans[0], True))
        self.events.append('stop')
        self.running = False

    def check_worker_cleanup(self, state):
        self.assertEqual(state, self.installed)
        self.events.append('check-worker')
        if self.worker_exited and self.cleanup_uncertain:
            raise RuntimeError('fixture cannot confirm worker cleanup')

    def start_room(self, state, config):
        self.assertEqual((state, config), (self.installed, self.config))
        self.assertTrue(self.daemon_open)
        self.assert_lifetime_leases_held()
        self.events.append('start')
        self.running = True

    def assert_lifetime_leases_held(self):
        for path in (self.authority.reset_lock_file, self.manager.directory / 'relay-supervisor.lock'):
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with controller.lock(path, timeout=0):
                    self.fail(f'{path.name} released before worker cleanup and room resume')

    def assert_worker_leases(self):
        self.assert_lifetime_leases_held()
        # The narrow authority lock must be available while the worker pipe
        # is open, because the Manager drives several authority transactions.
        with controller.lock(self.authority.lock_file, timeout=0):
            pass

    def run_worker(self, state, bootstrap, drive):
        self.events.append('worker-enter')
        self.assertEqual(state, self.installed)
        self.assertTrue(self.daemon_open)
        self.assertFalse(self.running)
        self.assertTrue(self.journal.is_file())
        self.assert_worker_leases()
        if isinstance(bootstrap, bytes):
            bootstrap = json.loads(bootstrap)
        binding, head = bootstrap['binding'], bootstrap['head']
        prior = (bootstrap['previousRelayId'], bootstrap['previousGeneration'])
        self.assertEqual(prior, self.args[:2])
        self.assertEqual((binding['project'], binding['relayId'], binding['generation']),
                         (self.project, self.relay_id, self.generation))
        self.assertEqual(head['operation'], self.plans[0])
        self.assertNotIn(bootstrap['key'].encode(), self.journal.read_bytes())
        self.bootstraps.append(head.copy())
        restore_operation = bootstrap.get('restoreOperation')
        self.restore_operations.append(restore_operation)
        self.assertEqual(restore_operation, json.loads(self.journal.read_bytes()).get('restoreOperation'))
        if self.worker_failed:
            raise OSError('fixture worker failed before sending isolation')

        nonce, secret = bootstrap['nonce'], bytes.fromhex(bootstrap['key'])
        now = time.time_ns() // 1_000_000
        base = dict(binding, head=head, issuedAtMs=now, expiresAtMs=now + 5000)
        def receipt(operation):
            if restore_operation is None or operation == self.unbound_restore_receipt:
                return reset_worker_receipt(secret, operation, binding, nonce, *prior, head)
            fields = (f'pawtalk-relay-reset-{operation}-v1', binding['project'], binding['relayId'],
                      binding['generation'], binding['runtimeId'], nonce, *prior,
                      str(head['revision']), head['operation'], head['digest'], restore_operation)
            return {'operation': operation, 'mac': fixture_mac(secret, fields)}

        isolated, complete = receipt('isolated'), receipt('complete')
        current = self.read_floor()['authority']
        if current['generation'] == self.generation:
            observation = dict(base, nonce='4' * 64)
            observation['mac'] = observation_mac(secret, 'request', observation)
            commands = [{'operation': 'observe', 'request': observation}]
        else:
            commands = []
            for index, action in enumerate(('authorize', 'finalize'), start=1):
                request = dict(base, action=action, previousRelayId=prior[0], previousGeneration=prior[1],
                               nonce=str(index) * 64)
                request['mac'] = reset_mac(secret, 'request', request)
                commands.append({'operation': 'reset', 'request': request})
        frames = iter([isolated, *commands, complete])
        replies = []

        def read_frame():
            self.assert_worker_leases()
            frame = next(frames, None)
            if frame and frame['operation'] in ('reset', 'observe'):
                self.actions.append(frame['request'].get('action', 'observe'))
            return frame

        def write_frame(frame):
            self.assert_worker_leases()
            replies.append(frame)

        drive(read_frame, write_frame)
        self.assertEqual(replies[0], {'ready': True})
        self.assertEqual(len(replies), 1 + len(commands))
        self.assertTrue(all(set(reply) == {'mac'} for reply in replies[1:]))
        self.assert_worker_leases()
        self.events.append('worker-exit')
        self.worker_exited = True

    def test_proposal_is_read_only_and_confirms_exact_isolated_reset(self):
        supervisor = lambda: {'state': 'inactive', 'pid': 0, 'epoch': 1}
        proposal = self.manager.propose_relay_reset(supervisor)
        self.assertEqual(proposal, self.manager.propose_relay_reset(supervisor))
        self.assertEqual(proposal['previousGeneration'], self.previous_generation)
        self.assertEqual(proposal['mode'], 'new')
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.result_path.exists())
        self.assertEqual(self.read_floor(), self.old_floor)
        self.new_generation.assert_not_called()
        self.assertEqual(self.runtime.mock_calls, [])
        self.assert_no_watchdog_relay_effects()

        self.manager.confirm_relay_reset(proposal['proposal'], supervisor)
        self.assert_reset_result()
        self.assertEqual(self.read_floor()['authority']['generation'], self.generation)
        self.assertFalse(self.journal.exists())
        self.runtime.healthy.assert_called_once_with(self.installed, self.config, self.installed['identity'])

    def test_confirmation_rechecks_exact_host_supervisor_and_pending_transaction(self):
        supervisor = {'state': 'inactive', 'pid': 0, 'epoch': 1}
        witness = lambda: supervisor.copy()
        proposal = self.manager.propose_relay_reset(witness)['proposal']
        for change in ('supervisor', 'state', 'authority', 'reset-journal', 'manager-transaction', 'unavailable'):
            with self.subTest(change=change):
                if change == 'supervisor':
                    supervisor['epoch'] = 2
                elif change == 'state':
                    save(self.manager.state_file, {**self.installed, 'version': '2.3.4'})
                elif change == 'authority':
                    authority = self.old_floor['authority'] | {'pending': {'revision': 2, 'operation': '4' * 64, 'digest': '5' * 64}}
                    save(self.authority.path, self.old_floor | {'authority': authority})
                elif change == 'reset-journal':
                    self.interrupted_reset()
                elif change == 'manager-transaction':
                    save(self.manager.journal, {'state': 'synthetic pending restore'})
                callback = witness if change != 'unavailable' else Mock(side_effect=ValueError('not stopped'))
                with self.assertRaises(controller.RelayResetProposalChanged):
                    self.manager.confirm_relay_reset(proposal, callback)
                self.new_generation.assert_not_called()
                self.assert_no_watchdog_relay_effects()
                self.assertFalse(self.result_path.exists())
                supervisor['epoch'] = 1
                save(self.manager.state_file, self.installed)
                save(self.authority.path, self.old_floor)
                self.journal.unlink(missing_ok=True)
                self.manager.journal.unlink(missing_ok=True)

    def test_reset_proposal_reuses_only_an_exact_pending_reset(self):
        operation = self.interrupted_reset()
        supervisor = lambda: {'state': 'inactive', 'pid': 0}
        proposal = self.manager.propose_relay_reset(supervisor)
        self.assertEqual(proposal['mode'], 'resume')
        self.assertEqual(json.loads(self.journal.read_bytes()), operation)
        self.new_generation.assert_not_called()
        self.runtime.recover_relay_reset_worker.assert_not_called()
        self.journal.unlink()
        save(self.authority.path, self.old_floor | {'authority': {key: value for key, value in self.old_floor['authority'].items() if key != 'quarantined'}})
        with self.assertRaisesRegex(ValueError, 'No eligible'):
            self.manager.propose_relay_reset(supervisor)

    def test_success_restarts_only_after_worker_exit_and_confirmed_cleanup(self):
        save(self.result_path, {
            'schema': 1, 'project': self.project, 'relayId': self.previous_relay_id,
            'generation': self.previous_generation, 'operationId': self.old_floor['authority']['committed']['operation'],
            'recordedAtMs': 1,
        })
        self.manager.reset_relay_authority(*self.args)
        self.assertFalse(self.daemon_open)
        self.assertEqual(self.actions, ['authorize', 'finalize'])
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.read_floor()['authority'], {'relayId': self.relay_id, 'generation': self.generation,
                                                          'committed': self.bootstraps[0], 'pending': None})
        self.assert_reset_result()
        worker_exit = self.events.index('worker-exit')
        self.assertIn('check-worker', self.events[worker_exit + 1:self.events.index('start')])
        self.runtime.stop.assert_called_once_with(self.installed, self.config)
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.runtime.healthy.assert_called_once_with(self.installed, self.config, self.installed['identity'])
        for path in (self.authority.reset_lock_file, self.manager.directory / 'relay-supervisor.lock'):
            with controller.lock(path, timeout=0):
                pass

    def test_cleanup_uncertainty_does_not_restart_and_retry_only_observes(self):
        self.cleanup_uncertain = True
        with self.assertRaisesRegex(RuntimeError, 'cannot confirm worker cleanup'):
            self.manager.reset_relay_authority(*self.args)
        self.assertTrue(self.journal.is_file())
        self.assertFalse(self.result_path.exists())
        self.assertFalse(self.running)
        self.runtime.start.assert_not_called()
        self.runtime.healthy.assert_not_called()
        self.assertEqual(self.read_floor()['authority']['generation'], self.generation)
        with self.assertRaisesRegex(ValueError, 'pending Relay generation reset'):
            self.manager.registered_relay_id()
        self.cleanup_uncertain = False
        self.worker_exited = False
        self.manager.reset_relay_authority(*self.args)
        self.assertEqual(self.actions, ['authorize', 'finalize', 'observe'])
        self.assertEqual(self.bootstraps[0], self.bootstraps[1])
        self.assertEqual(len(set(self.plans)), 1)
        self.new_generation.assert_called_once_with()
        self.runtime.recover_relay_reset_worker.assert_called_once_with(self.installed, self.bootstraps[0])
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.assertFalse(self.journal.exists())
        self.assert_reset_result()

    def test_new_reset_rejects_caller_selected_generations(self):
        for generation, message in ((self.previous_generation, 'Invalid managed Linux Relay reset scope'),
                                    ('7' * 64, 'Manager selects the generation')):
            with self.subTest(generation=generation), self.assertRaisesRegex(ValueError, message):
                self.manager.reset_relay_authority(*self.args, generation)
        self.new_generation.assert_not_called()
        self.runtime.relay_reset_plan.assert_not_called()
        self.runtime.stop.assert_not_called()
        self.runtime.run_relay_reset_worker.assert_not_called()
        self.assertEqual(self.read_floor(), self.old_floor)
        self.assertFalse(self.journal.exists())

    def test_worker_failure_retains_exact_retry_and_rejects_other_intent(self):
        def mint_generation():
            self.assert_lifetime_leases_held()
            with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'):
                with controller.lock(self.authority.lock_file, timeout=0):
                    self.fail('Authority lock released before generation selection')
            return self.generation

        self.new_generation.side_effect = mint_generation
        self.worker_failed = True
        with self.assertRaisesRegex(OSError, 'worker failed before sending isolation'):
            self.manager.reset_relay_authority(*self.args)
        previous_journal = self.journal.read_bytes()
        self.assertFalse(self.result_path.exists())
        operation = json.loads(previous_journal)
        self.assertFalse(operation['resume'])
        self.assertEqual(operation['generation'], self.generation)
        self.assertEqual(self.read_floor(), self.old_floor)
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.runtime.healthy.assert_called_once_with(self.installed, self.config, self.installed['identity'])
        self.assertTrue(self.running)
        with self.assertRaises((ValueError, RuntimeError)):
            self.manager.reset_relay_authority(*self.args, '7' * 64)
        self.assertEqual(self.journal.read_bytes(), previous_journal)
        self.runtime.run_relay_reset_worker.assert_called_once()
        self.worker_failed = False
        self.manager.reset_relay_authority(*self.args, self.generation)
        self.assertEqual(self.bootstraps[0], self.bootstraps[1])
        self.assertEqual(self.plans, [operation['head']['operation']])
        self.new_generation.assert_called_once_with()
        self.runtime.recover_relay_reset_worker.assert_called_once_with(self.installed, self.bootstraps[0])
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.runtime.stop.call_count, 2)
        self.assertEqual(self.runtime.start.call_count, 2)

    def test_verified_reset_result_survives_community_health_failure_and_exact_retry(self):
        def unhealthy(state, config, identity):
            self.assertEqual((state, config, identity), (self.installed, self.config, self.installed['identity']))
            self.assertTrue(self.worker_exited)
            self.assertTrue(self.journal.exists())
            self.assert_reset_result()
            raise RuntimeError('fixture Community health failure')

        self.runtime.healthy.side_effect = unhealthy
        with self.assertRaisesRegex(RuntimeError, 'fixture Community health failure'):
            self.manager.reset_relay_authority(*self.args)
        first_result = self.assert_reset_result()
        self.assertTrue(json.loads(self.journal.read_bytes())['resume'])

        self.runtime.healthy.side_effect = None
        self.manager.reset_relay_authority(*self.args, self.generation)
        self.assertEqual(self.actions, ['authorize', 'finalize', 'observe'])
        self.assertEqual(self.assert_reset_result(), first_result)
        self.assertFalse(self.journal.exists())

    def test_reset_result_write_failure_leaves_exact_journal_and_still_resumes_community(self):
        def fail_result_save(path, data):
            if path == self.result_path:
                self.assertTrue(self.worker_exited)
                self.assertTrue(self.journal.exists())
                raise OSError('fixture reset result write failure')
            save(path, data)

        with (patch.object(controller, 'save', side_effect=fail_result_save),
              self.assertRaisesRegex(OSError, 'fixture reset result write failure')):
            self.manager.reset_relay_authority(*self.args)
        self.assertFalse(self.result_path.exists())
        self.assertTrue(self.running)
        self.runtime.healthy.assert_called_once()
        operation = json.loads(self.journal.read_bytes())
        self.assertEqual((operation['generation'], operation['head']), (self.generation, self.bootstraps[0]))

        self.manager.reset_relay_authority(*self.args, self.generation)
        self.assertEqual(self.actions, ['authorize', 'finalize', 'observe'])
        self.assert_reset_result()
        self.assertFalse(self.journal.exists())

    def test_changed_host_checkpoint_after_worker_exit_produces_no_result(self):
        def settle_wrong_head(state, bootstrap, drive):
            self.run_worker(state, bootstrap, drive)
            with controller.lock(self.authority.lock_file, timeout=0):
                floor = self.read_floor()
                floor['authority']['committed']['digest'] = '8' * 64
                save(self.authority.path, floor)

        self.runtime.run_relay_reset_worker.side_effect = settle_wrong_head
        # A conflicting Host head is now rejected by the independent witness
        # before the older worker-head comparison can run.
        with self.assertRaisesRegex(ValueError, 'Host floor diverged from authority witness'):
            self.manager.reset_relay_authority(*self.args)
        self.assertTrue(self.worker_exited)
        self.assertEqual(self.actions, ['authorize', 'finalize'])
        self.assertEqual(json.loads(self.journal.read_bytes())['head'], self.bootstraps[0])
        self.assertTrue(self.running)
        self.assertFalse(self.result_path.exists())

    def test_stop_failure_after_stopping_still_restores_community(self):
        def stop_then_fail(state, config):
            self.stop_room(state, config)
            raise OSError('fixture stop reported failure after stopping')

        self.runtime.stop.side_effect = stop_then_fail
        with self.assertRaisesRegex(OSError, 'fixture stop reported failure'):
            self.manager.reset_relay_authority(*self.args)
        self.assertTrue(self.running)
        self.runtime.run_relay_reset_worker.assert_not_called()
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.runtime.healthy.assert_called_once_with(self.installed, self.config, self.installed['identity'])
        self.assertEqual(self.read_floor(), self.old_floor)
        journal = json.loads(self.journal.read_text(encoding='utf-8'))
        self.assertEqual(journal['head']['operation'], self.plans[0])
        self.assertFalse(journal['resume'])

    def test_restore_waits_for_stranded_worker_and_invalidates_exact_retry_before_import(self):
        self.cleanup_uncertain = True
        with self.assertRaisesRegex(RuntimeError, 'cannot confirm worker cleanup'):
            self.manager.reset_relay_authority(*self.args)
        snapshot, archive = self.restore_fixture()

        def check_import(meta, source, *, resume, volume, restore_operation):
            self.assertEqual((meta, source.read(), resume), (snapshot, archive.read_bytes(), True))
            self.assertFalse(self.journal.exists())
            self.assertTrue(self.read_floor()['authority']['quarantined'])
            self.assertEqual(self.read_restore_receipt()['phase'], 'prepared')
            self.assertEqual(self.read_restore_receipt()['restoreOperation'], restore_operation)
            restored = {**self.installed, 'volume': volume}
            save(self.manager.state_file, restored)
            return restored

        with patch.object(self.manager, '_import_snapshot', side_effect=check_import) as import_snapshot:
            with controller.lock(self.authority.lock_file, timeout=0):
                with self.assertRaisesRegex(RuntimeError, 'cannot confirm worker cleanup'):
                    self.manager._restore_snapshot(snapshot, archive, resume=True)
                self.assertTrue(self.journal.is_file())
                self.assertEqual(self.read_floor()['authority']['generation'], self.generation)
                import_snapshot.assert_not_called()
                self.cleanup_uncertain = False
                restored = self.manager._restore_snapshot(snapshot, archive, resume=True)
            import_snapshot.assert_called_once()
        receipt = self.read_restore_receipt()
        self.assertEqual((receipt['phase'], receipt['volume'], receipt['previousGeneration']),
                         ('complete', restored['volume'], self.generation))

    def test_managed_restore_receipt_tracks_archive_and_only_completes_after_installation(self):
        meta, archive = self.restore_fixture()

        def import_backup(restored, source, *, restore_operation):
            self.assertTrue(self.daemon_open)
            self.assertEqual(source.read(), archive.read_bytes())
            self.assertEqual(self.manager.state(), self.installed)
            receipt = self.read_restore_receipt()
            self.assertEqual(receipt, dict(schema=1, phase='prepared', project=self.project, image=self.installed['image'],
                                          volume=restored['volume'], archiveSha256=meta['sha256'],
                                          previousRelayId=self.previous_relay_id,
                                          previousGeneration=self.previous_generation,
                                          restoreOperation=restore_operation))
            self.assertRegex(receipt['restoreOperation'], r'^[a-f0-9]{64}$')
            self.assertEqual(self.manager.relay_restore_receipt.stat().st_mode & 0o777, 0o600)

        self.runtime.import_backup.side_effect = import_backup
        with controller.lock(self.authority.lock_file, timeout=0):
            restored = self.manager._restore_snapshot(meta, archive, resume=False)
        self.assertNotEqual(restored['volume'], self.installed['volume'])
        self.assertEqual(self.manager.state(), restored)
        self.assertEqual(self.read_restore_receipt()['phase'], 'complete')
        self.runtime.verify_restored_volume.assert_called_once_with(restored, self.read_restore_receipt()['restoreOperation'])

        # A failed candidate check after extraction invalidates the prior
        # receipt without selecting or starting the new Community volume.
        prior = self.read_restore_receipt()
        config = (self.manager.etc / 'config.env').read_bytes()
        template = self.manager.template.read_bytes()
        self.runtime.import_backup.side_effect = ValueError('Managed Relay data volume is in use')
        with controller.lock(self.authority.lock_file, timeout=0), self.assertRaisesRegex(ValueError, 'volume is in use'):
            self.manager._restore_snapshot(meta, archive, resume=True)
        receipt = self.read_restore_receipt()
        self.assertEqual(receipt['phase'], 'prepared')
        self.assertNotEqual(receipt['restoreOperation'], prior['restoreOperation'])
        self.assertEqual(self.manager.state(), restored)
        self.assertEqual((self.manager.etc / 'config.env').read_bytes(), config)
        self.assertEqual(self.manager.template.read_bytes(), template)
        self.assertTrue(self.read_floor()['authority']['quarantined'])
        self.runtime.start.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'does not match a completed import'):
            self.manager.reset_relay_authority(*self.args)
        self.runtime.run_relay_reset_worker.assert_not_called()

    def test_managed_restore_requires_verified_archive_digest_and_exact_receipt_scope(self):
        meta, archive = self.restore_fixture()
        with controller.lock(self.authority.lock_file, timeout=0):
            for sha in (None, '0' * 64):
                with self.subTest(sha=sha), self.assertRaisesRegex(ValueError, 'Backup integrity check failed'):
                    self.manager._restore_snapshot({**meta, 'sha256': sha}, archive, resume=False)
            self.runtime.import_backup.assert_not_called()
            self.assertFalse(self.manager.relay_restore_receipt.exists())
            self.installed = self.manager._restore_snapshot(meta, archive, resume=False)
        receipt = self.read_restore_receipt()
        updated = {**self.installed, 'image': release.IMAGE + '@sha256:' + '7' * 64}
        self.assertEqual(self.manager._relay_restore_for_reset(updated, self.args[0], self.args[1], None), receipt)
        with self.assertRaisesRegex(ValueError, 'does not match a completed import'):
            self.manager._relay_restore_for_reset({**updated, 'relayRoomRestoreOperation': '0' * 64},
                                                  self.args[0], self.args[1], None)
        for change in (dict(image='unsupported-image'), dict(volume=self.project+'-restore-'+'a'*12),
                       dict(previousGeneration='0'*64), dict(restoreOperation='invalid')):
            with self.subTest(change=change):
                save(self.manager.relay_restore_receipt, {**receipt, **change})
                with self.assertRaisesRegex(ValueError, '[Mm]anaged Relay restore receipt'):
                    self.manager.reset_relay_authority(*self.args)
        self.runtime.relay_reset_plan.assert_not_called()
        self.runtime.stop.assert_not_called()

        save(self.manager.relay_restore_receipt, receipt)
        self.runtime.verify_restored_volume.side_effect = ValueError('Fixture restored volume was replaced')
        with self.assertRaisesRegex(ValueError, 'restored volume was replaced'):
            self.manager.reset_relay_authority(*self.args)
        self.runtime.relay_reset_plan.assert_not_called()
        self.runtime.stop.assert_not_called()

    def test_incomplete_receipt_denies_reset_even_when_its_volume_is_already_selected(self):
        meta, archive = self.restore_fixture()
        self.runtime.verify_restored_volume.side_effect = OSError('fixture volume inspection failed')
        with (controller.lock(self.authority.lock_file, timeout=0),
              self.assertRaisesRegex(OSError, 'volume inspection failed')):
            self.manager._restore_snapshot(meta, archive, resume=False)
        receipt = self.read_restore_receipt()
        self.assertEqual(receipt['phase'], 'prepared')
        self.assertEqual(receipt['volume'], self.manager.state()['volume'])
        with self.assertRaisesRegex(ValueError, 'does not match a completed import'):
            self.manager.reset_relay_authority(*self.args)
        self.runtime.relay_reset_plan.assert_not_called()
        self.runtime.stop.assert_not_called()

    def test_restored_reset_requires_bound_receipts_and_durable_exact_retry(self):
        meta, archive = self.restore_fixture()
        with controller.lock(self.authority.lock_file, timeout=0):
            self.installed = self.manager._restore_snapshot(meta, archive, resume=False)
        receipt = self.read_restore_receipt()
        restore_operation = receipt['restoreOperation']

        self.unbound_restore_receipt = 'isolated'
        with self.assertRaisesRegex(ValueError, 'reset worker isolated receipt'):
            self.manager.reset_relay_authority(*self.args)
        self.assertEqual(self.actions, [])
        self.assertEqual(self.read_floor(), self.old_floor)
        self.assertEqual(json.loads(self.journal.read_bytes())['restoreOperation'], restore_operation)

        self.unbound_restore_receipt = 'complete'
        with self.assertRaisesRegex(ValueError, 'reset worker complete receipt'):
            self.manager.reset_relay_authority(*self.args)
        self.assertEqual(self.actions, ['authorize', 'finalize'])
        self.assertEqual(self.read_restore_receipt()['phase'], 'complete')
        self.assertTrue(self.journal.exists())
        self.assertFalse(self.result_path.exists())

        self.manager.relay_restore_receipt.unlink()
        with self.assertRaisesRegex(ValueError, 'Missing managed Relay restore receipt'):
            self.manager.reset_relay_authority(*self.args)
        save(self.manager.relay_restore_receipt, {**receipt, 'restoreOperation': '0' * 64})
        with self.assertRaisesRegex(ValueError, 'does not match a completed import'):
            self.manager.reset_relay_authority(*self.args)

        self.unbound_restore_receipt = None
        save(self.manager.relay_restore_receipt, receipt)
        with (patch.object(controller, 'remove', side_effect=OSError('fixture journal removal failed')),
              self.assertRaisesRegex(OSError, 'journal removal failed')):
            self.manager.reset_relay_authority(*self.args)
        self.assertEqual(self.read_restore_receipt()['phase'], 'consumed')
        self.assertTrue(self.journal.exists())
        self.manager.reset_relay_authority(*self.args)
        self.assertEqual(self.actions, ['authorize', 'finalize', 'observe', 'observe'])
        self.assertEqual(self.restore_operations, [restore_operation] * 4)
        self.assertEqual(len(self.plans), 1)
        self.assertEqual(self.read_restore_receipt(), {**receipt, 'phase': 'consumed'})
        self.assertFalse(self.journal.exists())
        self.assertTrue(self.running)

        # A later quarantine on the same volume follows normal exact-scope reset.
        with controller.lock(self.authority.lock_file, timeout=0):
            self.authority._quarantine_restore_locked()
            self.previous_generation, self.generation = self.generation, '8' * 64
            self.args = (self.previous_relay_id, self.previous_generation, self.relay_id)
            _, _, operation, _ = self.manager._prepare_relay_reset_locked(*self.args)
        self.assertNotIn('restoreOperation', operation)

    def test_wrong_previous_scope_does_not_stop_or_start_room(self):
        for args in (('7' * 64, *self.args[1:]), (self.previous_relay_id, '7' * 64, *self.args[2:])):
            with self.subTest(args=args), self.assertRaises((ValueError, RuntimeError)):
                self.manager.reset_relay_authority(*args)
        self.runtime.stop.assert_not_called()
        self.runtime.start.assert_not_called()
        self.runtime.run_relay_reset_worker.assert_not_called()
        self.assertEqual(self.read_floor(), self.old_floor)
        self.assertFalse(self.journal.exists())

    def test_stopped_room_remains_stopped_after_successful_reset(self):
        self.running = False
        self.manager.reset_relay_authority(*self.args)
        self.assertFalse(self.journal.exists())
        self.runtime.stop.assert_not_called()
        self.runtime.start.assert_not_called()
        self.runtime.healthy.assert_not_called()

    def test_reset_requires_an_installed_room(self):
        self.manager.state_file.unlink()
        with self.assertRaisesRegex(ValueError, 'installed room'):
            self.manager.reset_relay_authority(*self.args)
        self.runtime.relay_reset_plan.assert_not_called()
        self.runtime.stop.assert_not_called()
        self.runtime.run_relay_reset_worker.assert_not_called()
        self.runtime.start.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_watchdog_recovers_only_community_and_retains_quarantined_reset(self):
        journal = self.interrupted_reset()
        self.authority.stage_reset(self.project, *self.args, self.generation, journal['head'], lambda: None)
        floor = self.authority.path.read_bytes()

        def recover_worker(state, head):
            self.assertTrue(self.daemon_open)
            self.assert_lifetime_leases_held()
            self.assertEqual((state, head), (self.installed, journal['head']))
            self.events.append('recover-worker')

        def healthy(state, config, identity):
            self.assertTrue(self.running)
            self.assert_lifetime_leases_held()
            self.assertEqual((state, config, identity), (self.installed, self.config, self.installed['identity']))
            self.assertEqual(json.loads(self.journal.read_bytes()), journal)
            self.events.append('health')

        self.runtime.recover_relay_reset_worker.side_effect = recover_worker
        self.runtime.healthy.side_effect = healthy
        self.assertEqual(self.watchdog(), 'recovered Community after interrupted Relay reset')
        self.assertEqual(self.events, ['recover-worker', 'check-worker', 'start', 'health'])
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.assertEqual(json.loads((self.manager.directory / 'health.json').read_bytes()), {'attempts': 0, 'next': 0})
        self.assertEqual(self.authority.path.read_bytes(), floor)
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_exact_finalized_host_checks_restore_volume_without_restarting_healthy_room(self):
        meta, archive = self.restore_fixture()
        with controller.lock(self.authority.lock_file, timeout=0):
            self.installed = self.manager._restore_snapshot(meta, archive, resume=False)
        receipt = self.read_restore_receipt()
        journal = {**self.interrupted_reset(), 'restoreOperation': receipt['restoreOperation']}
        save(self.journal, journal)
        floor = self.read_floor()
        before = json.loads(json.dumps(floor))
        floor['authority'] = dict(relayId=self.relay_id, generation=self.generation, committed=journal['head'], pending=None)
        # Model the exact durable Host transition that the real reset writer
        # records before replacing F; a raw floor rewrite is a rollback attack.
        self.authority._lineage_commit(before, floor, 'RESET')
        save(self.authority.path, floor)
        self.running = True
        self.runtime.verify_restored_volume.reset_mock()
        self.assertEqual(self.watchdog(), 'recovered Community after interrupted Relay reset')
        self.runtime.verify_restored_volume.assert_called_once_with(self.installed, receipt['restoreOperation'])
        self.runtime.recover_relay_reset_worker.assert_called_once_with(self.installed, journal['head'])
        self.runtime.start.assert_not_called()
        self.runtime.healthy.assert_called_once_with(self.installed, self.config, self.installed['identity'])
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.assertEqual(self.read_restore_receipt(), receipt)
        self.assertEqual(self.read_floor(), floor)
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_keeps_intentionally_stopped_community_stopped(self):
        journal = self.interrupted_reset(resume=False)
        self.assertEqual(self.watchdog(), 'stopped; inspect Docker restart policy or start manually')
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.runtime.start.assert_not_called()
        self.runtime.healthy.assert_not_called()
        self.runtime.recover_relay_reset_worker.assert_not_called()
        self.assert_no_watchdog_relay_effects()

    def test_confirmed_community_stop_cancels_only_its_exact_resume_intent(self):
        journal = self.interrupted_reset()
        with controller.lock(self.authority.lock_file, timeout=0):
            self.manager.cancel_relay_reset_community_resume({**self.installed, 'volume': self.project+'-restore-'+'4'*12})
            self.assertEqual(json.loads(self.journal.read_bytes()), journal)
            self.manager.cancel_relay_reset_community_resume(self.installed)
        self.assertEqual(self.watchdog(), 'stopped; inspect Docker restart policy or start manually')
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.assertEqual(self.read_floor(), self.old_floor)
        self.runtime.start.assert_not_called()
        self.assert_no_watchdog_relay_effects()

    def test_confirmed_cli_stop_cancels_resume_before_refusing_stranded_worker(self):
        journal = self.interrupted_reset()
        self.worker_exited = True
        self.cleanup_uncertain = True
        args = ['--root', str(self.root), '--lang', 'en', 'stop']
        with (patch.object(cli, 'Controller', return_value=self.manager), patch.object(cli, 'admin', return_value=True),
              patch.object(cli.sys.stdin, 'isatty', return_value=False)):
            with redirect_stderr(io.StringIO()) as output:
                self.assertEqual(cli.main(args), 1)
            self.assertIn('Explicit --yes confirmation required', output.getvalue())
            self.assertEqual(json.loads(self.journal.read_bytes()), journal)
            self.runtime.assert_no_reset_worker.assert_not_called()

            with redirect_stderr(io.StringIO()) as output:
                self.assertEqual(cli.main([*args, '--yes']), 1)
            self.assertIn('cannot confirm worker cleanup', output.getvalue())
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.assertEqual(self.read_floor(), self.old_floor)
        self.cleanup_uncertain = False
        self.assertEqual(self.watchdog(), 'stopped; inspect Docker restart policy or start manually')
        self.runtime.start.assert_not_called()
        self.assert_no_watchdog_relay_effects()

    def test_restore_carries_only_exact_pending_community_resume_to_new_volume(self):
        self.manager.template.parent.mkdir(parents=True)
        self.manager.template.write_bytes(b'fixture template')
        self.runtime.start.side_effect = None
        for matching_scope in (True, False):
            with self.subTest(matching_scope=matching_scope):
                journal = self.interrupted_reset()
                if not matching_scope:
                    save(self.journal, {**journal, 'volume': self.project+'-restore-'+'4'*12})
                meta, archive = self.restore_fixture()

                def backup(entry, *, resume):
                    self.assertFalse(self.running)
                    self.assertFalse(resume)
                    self.assertIs(entry['resume'], matching_scope)
                    self.assertEqual(json.loads(self.manager.journal.read_bytes()), entry)

                with (patch.object(self.manager, 'snapshot', return_value=(meta, archive)),
                      patch.object(self.manager, 'backup', side_effect=backup),
                      controller.lock(self.authority.lock_file, timeout=0)):
                    self.manager.restore('fixture-backup')
                selected = self.manager.state()
                self.assertNotEqual(selected['volume'], self.installed['volume'])
                self.assertFalse(self.manager.journal.exists())
                self.assertFalse(self.journal.exists())
                if matching_scope:
                    self.runtime.start.assert_called_once_with(selected, meta['config'])
                    self.runtime.healthy.assert_called_once_with(selected, meta['config'], self.installed['identity'])
                else:
                    self.runtime.start.assert_not_called()
                    self.runtime.healthy.assert_not_called()
                self.runtime.start.reset_mock()
                self.runtime.healthy.reset_mock()
                self.installed = selected

    def test_explicit_cli_start_can_recover_after_corrupt_automatic_backoff(self):
        journal = self.interrupted_reset()
        health = self.manager.directory / 'health.json'
        health.write_bytes(b'{')
        with self.assertRaisesRegex(ValueError, 'Unable to read Community health state'):
            self.watchdog()
        self.runtime.start.assert_not_called()
        with (patch.object(cli, 'Controller', return_value=self.manager), patch.object(cli, 'admin', return_value=True),
              redirect_stdout(io.StringIO())):
            self.assertEqual(cli.main(['--root', str(self.root), '--lang', 'en', 'start']), 0)
        self.runtime.recover_relay_reset_worker.assert_called_once_with(self.installed, journal['head'])
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.runtime.healthy.assert_called_once_with(self.installed, self.config, self.installed['identity'])
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.assertEqual(json.loads(health.read_bytes()), {'attempts': 0, 'next': 0})
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_denies_missing_room_identity_before_restart(self):
        journal = self.interrupted_reset()
        del self.installed['identity']
        save(self.manager.state_file, self.installed)
        with self.assertRaisesRegex(ValueError, 'identity'):
            self.watchdog()
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.runtime.start.assert_not_called()
        self.runtime.healthy.assert_not_called()
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_denies_foreign_journal_and_foreign_finalized_head(self):
        journal = self.interrupted_reset()
        with (self.subTest('foreign volume'), self.assertRaisesRegex(ValueError, 'different managed room or scope')):
            save(self.journal, {**journal, 'volume': self.project+'-restore-'+'4'*12})
            self.watchdog()
        save(self.journal, journal)
        floor = self.read_floor()
        floor['authority'] = dict(relayId=self.relay_id, generation=self.generation,
                                  committed={**journal['head'], 'digest': '8' * 64}, pending=None)
        save(self.authority.path, floor)
        with (self.subTest('foreign committed head'), self.assertRaisesRegex(ValueError,
                'Host floor diverged from authority witness')):
            self.watchdog()
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.assertEqual(self.read_floor(), floor)
        self.runtime.recover_relay_reset_worker.assert_not_called()
        self.runtime.start.assert_not_called()
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_denies_replaced_restore_volume_before_worker_cleanup(self):
        meta, archive = self.restore_fixture()
        with controller.lock(self.authority.lock_file, timeout=0):
            self.installed = self.manager._restore_snapshot(meta, archive, resume=False)
        receipt = self.read_restore_receipt()
        journal = {**self.interrupted_reset(), 'restoreOperation': receipt['restoreOperation']}
        save(self.journal, journal)
        self.runtime.verify_restored_volume.side_effect = ValueError('fixture restored volume was replaced')
        with self.assertRaisesRegex(ValueError, 'restored volume was replaced'):
            self.watchdog()
        self.runtime.recover_relay_reset_worker.assert_not_called()
        self.runtime.start.assert_not_called()
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.assertEqual(self.read_restore_receipt(), receipt)
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_denies_ambiguous_worker_and_competing_relay_leases(self):
        journal = self.interrupted_reset()
        for path in (self.authority.reset_lock_file, self.manager.directory / 'relay-supervisor.lock'):
            with (self.subTest(lock=path.name), controller.lock(path, timeout=0),
                  self.assertRaisesRegex(ValueError, 'Another PawTalk operation')):
                self.watchdog()
        self.runtime.recover_relay_reset_worker.assert_not_called()
        self.worker_exited = True
        self.cleanup_uncertain = True
        with self.assertRaisesRegex(RuntimeError, 'cannot confirm worker cleanup'):
            self.watchdog()
        self.runtime.recover_relay_reset_worker.assert_called_once_with(self.installed, journal['head'])
        self.runtime.start.assert_not_called()
        self.runtime.healthy.assert_not_called()
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.assertEqual(self.read_floor(), self.old_floor)
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_health_failure_is_bounded_and_retains_resume_intent(self):
        journal = self.interrupted_reset()
        health = self.manager.directory / 'health.json'
        self.runtime.healthy.side_effect = RuntimeError('fixture Community identity was unavailable')
        for attempt, (now, next_attempt) in enumerate(((1000, 1300), (1300, 1900), (1900, 3100)), 1):
            with self.subTest(attempt=attempt):
                with self.assertRaisesRegex(RuntimeError, 'identity was unavailable'):
                    self.watchdog(now)
                self.assertEqual(json.loads(health.read_bytes()),
                                 dict(attempts=attempt, next=next_attempt, relayResetResume=journal['head']['operation']))
                self.assertEqual(self.watchdog(next_attempt - 1), 'backoff; run pawtalkctl doctor')
                self.assertEqual(self.runtime.healthy.call_count, attempt)
                self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.assertEqual(self.watchdog(3100), 'backoff; run pawtalkctl doctor')
        self.assertEqual(self.runtime.healthy.call_count, 3)
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.assertEqual(self.read_floor(), self.old_floor)
        self.assert_no_watchdog_relay_effects()

        self.runtime.healthy.side_effect = None
        with controller.lock(self.authority.lock_file, timeout=0):
            self.assertEqual(self.manager.resume_interrupted_relay_community(3100, explicit=True),
                             'recovered Community after interrupted Relay reset')
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.runtime.start.assert_called_once_with(self.installed, self.config)

    def test_watchdog_backoff_is_validated_and_scoped_to_the_exact_operation(self):
        journal = self.interrupted_reset()
        health = self.manager.directory / 'health.json'
        save(health, dict(attempts=True, next=10000, relayResetResume=journal['head']['operation']))
        with self.assertRaisesRegex(ValueError, 'Invalid Community recovery backoff'):
            self.watchdog()
        self.runtime.recover_relay_reset_worker.assert_not_called()
        self.runtime.start.assert_not_called()
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)

        save(health, dict(attempts=3, next=10000, relayResetResume='8' * 64))
        self.assertEqual(self.watchdog(), 'recovered Community after interrupted Relay reset')
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.assert_no_watchdog_relay_effects()

    def test_watchdog_recovers_ordinary_journal_only_after_excluding_stranded_worker(self):
        journal = self.interrupted_reset()
        ordinary = {'phase': 'committed'}
        save(self.manager.journal, ordinary)
        self.worker_exited = True
        self.cleanup_uncertain = True
        with self.assertRaisesRegex(RuntimeError, 'cannot confirm worker cleanup'):
            self.watchdog()
        self.assertEqual(json.loads(self.manager.journal.read_bytes()), ordinary)
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.runtime.start.assert_not_called()

        self.cleanup_uncertain = False
        self.assertEqual(self.watchdog(1300), 'recovered Community after interrupted Relay reset')
        self.assertFalse(self.manager.journal.exists())
        self.assertEqual(json.loads(self.journal.read_bytes()), {**journal, 'resume': False})
        self.runtime.start.assert_called_once_with(self.installed, self.config)
        self.assert_no_watchdog_relay_effects()

    def test_pending_community_resume_blocks_new_transactions_except_explicit_restore(self):
        journal = self.interrupted_reset()
        self.manager.template.parent.mkdir(parents=True)
        self.manager.template.write_bytes(b'fixture template')
        with controller.lock(self.authority.lock_file, timeout=0):
            with self.assertRaisesRegex(ValueError, 'Resume or stop Community'):
                self.manager.transaction(self.installed, self.config, 'backup')
            self.assertFalse(self.manager.journal.exists())
            restore = self.manager.transaction(self.installed, self.config, 'restore')
        self.assertEqual(json.loads(self.manager.journal.read_bytes()), restore)
        self.assertEqual(json.loads(self.journal.read_bytes()), journal)
        self.assert_no_watchdog_relay_effects()


class RelayResetCLITests(unittest.TestCase):
    options = ('--previous-relay-id', 'a' * 64, '--previous-generation', 'b' * 64,
               '--relay-id', 'a' * 64)
    resume_option = ('--generation', 'c' * 64)

    def test_stopped_supervisor_requires_exact_loaded_service_and_empty_processes(self):
        evidence = dict(LoadState='loaded', ActiveState='inactive', MainPID='0', ControlPID='0',
                        InvocationID='a' * 32, StateChangeTimestampMonotonic='12345')
        def encoded(fields):
            return ''.join(f'{key}={value}\n' for key, value in fields.items()).encode()
        with patch.object(cli, '_registered_relay_unit', return_value=(Path('/unit'), b'synthetic')), patch.object(cli, 'run') as command:
            command.return_value = encoded(evidence)
            self.assertEqual(cli._relay_stopped_supervisor(None)['InvocationID'], 'a' * 32)
            for change in (dict(MainPID='42'), dict(ControlPID='42'), dict(ActiveState='activating'),
                           dict(LoadState='not-found'), dict(InvocationID='unknown'), dict(StateChangeTimestampMonotonic='-1')):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    command.return_value = encoded(evidence | change)
                    cli._relay_stopped_supervisor(None)
            with self.assertRaises(ValueError):
                command.return_value = encoded(evidence) + b'MainPID=0\n'
                cli._relay_stopped_supervisor(None)

    def test_confirmed_reset_command_requires_proposal_and_explicit_confirmation(self):
        proposal = 'a' * 64
        prefix = ('relay-authority', 'reset-confirmed')
        for options in (('--yes',), ('--proposal', proposal)):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.arguments([*prefix, *options])
        self.assertEqual(cli.arguments([*prefix,'--proposal',proposal,'--yes']).proposal, proposal)

    def test_reset_parser_requires_predecessor_relay_and_confirmation(self):
        args = cli.arguments(['relay-authority', 'reset', *self.options, '--yes'])
        self.assertEqual((args.action, args.previous_relay_id, args.previous_generation, args.relay_id, args.generation),
                         ('reset', *self.options[1::2], None))
        self.assertTrue(args.yes)
        resumed = cli.arguments(['relay-authority', 'reset', *self.options, *self.resume_option, '--yes'])
        self.assertEqual(resumed.generation, self.resume_option[1])
        missing_scope_options = [
            (*self.options[:index], *self.options[index + 2:], '--yes')
            for index in range(0, len(self.options), 2)
        ]
        for rest in (self.options, *missing_scope_options, (*self.options, '--yes', '--worker', '/tmp/override')):
            with self.subTest(rest=rest), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.arguments(['relay-authority', 'reset', *rest])

    def test_reset_dispatch_requires_local_linux_root_and_never_calls_systemd(self):
        args = cli.arguments(['--root', '/', 'relay-authority', 'reset', *self.options, '--yes'])
        target = SimpleNamespace(root=Path('/'), reset_relay_authority=Mock())
        for platform, is_admin, root in (('win32', True, '/'), ('linux', False, '/'), ('linux', True, '/elsewhere')):
            with (
                self.subTest(platform=platform, is_admin=is_admin, root=root),
                patch.object(cli.sys, 'platform', platform), patch.object(cli, 'WINDOWS', platform == 'win32'),
                patch.object(cli, 'admin', return_value=is_admin), patch.object(cli, 'run') as run,
            ):
                target.root = Path(root)
                with self.assertRaises(ValueError):
                    cli.relay_authority_command(target, args)
                target.reset_relay_authority.assert_not_called()
                run.assert_not_called()
        target.root = Path('/')
        with (patch.object(cli.sys, 'platform', 'linux'), patch.object(cli, 'WINDOWS', False),
              patch.object(cli, 'admin', return_value=True), patch.object(cli, 'run') as run,
              patch.object(cli, 'atomic') as atomic):
            self.assertEqual(cli.relay_authority_command(target, args), 0)
            run.assert_not_called()
            atomic.assert_not_called()
        target.reset_relay_authority.assert_called_once_with(*self.options[1::2], None)


if __name__ == '__main__':
    unittest.main()
