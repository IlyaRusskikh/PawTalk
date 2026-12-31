"""Verify read-only deny pages behind an issued, isolated Host reset permit."""
from dataclasses import replace
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import (config, controller, relay_deny_policy, relay_deny_policy_reset,
                             relay_preaccept_reset, release, runtime)
from manager_relay_authority_test import fixture_mac


class RelayDenyResetWorkerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.manager = controller.Controller(Path(temporary.name))
        self.manager.directory.mkdir(parents=True)
        self.windows = sys.platform == 'win32'
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        image, binary = 'sha256:' + 'a' * 64, 'b' * 64
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {
            'compose': {image: 4}, 'windows': {binary: 4},
        }))
        project, relay_id = 'pawtalk-' + '1' * 12, '2' * 64
        self.binding = dict(project=project, relayId=relay_id, generation='3' * 64, runtimeId='4' * 32)
        self.rows = [[f'{i:064x}', i % 2 == 0, i, 100 + i] for i in range(1, 21)]
        digest = relay_deny_policy.deny_policy_digest(self.rows)
        self.plan = relay_deny_policy_reset.RelayDenyPolicyResetPlan(
            '5' * 64, self.head(4, '6'), self.head(1, '7'), digest, '8' * 64,
            retirement_digest='9' * 64 if self.windows else None)
        self.key = bytes(range(32))
        self.policy = relay_deny_policy.RelayDenyPolicy(
            self.manager.directory, project, relay_id, bytes(reversed(range(32))), max_rows=64)
        self.installed = {'project': project, 'volume': project, 'image': release.IMAGE + '@' + image,
                          'windows': {'sha256': binary}}
        config.save(self.manager.state_file, self.installed)
        self.floor = {'schema': 2, 'project': project, 'minimumProtocol': 3,
                      'authority': {'relayId': relay_id, 'generation': self.plan.previous_generation,
                                    'committed': self.plan.previous_head, 'pending': None}}
        config.save(self.manager.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': project})
        self.host_file = self.manager.relay_recovery.path
        config.save(self.host_file, self.floor)
        self.policy.establish_verified(self.plan.previous_generation, self.plan.previous_head, self.rows, digest)
        self.floor['authority']['quarantined'] = True
        config.save(self.host_file, self.floor)
        self.policy.prepare_reset(self.plan.previous_generation, self.plan.previous_head, self.binding['generation'],
                                  self.plan.head, digest)
        self.floor['authority']['reset'] = {'relayId': relay_id, 'generation': self.binding['generation'],
                                            'head': self.plan.head, 'phase': 'issued'}
        config.save(self.host_file, self.floor)
        self.operation = {'schema': 1, 'project': project, 'volume': project, 'image': self.installed['image'],
                          'previousRelayId': relay_id, 'previousGeneration': self.plan.previous_generation,
                          'relayId': relay_id, 'generation': self.binding['generation'], 'head': self.plan.head,
                          'resume': False}
        self.save_operation()

    @staticmethod
    def head(revision, digit):
        return {'revision': revision, 'operation': digit * 64, 'digest': 'f' * 64}

    def save_operation(self):
        if self.windows:
            self.operation['windowsConsent'] = {'proposal': 'a' * 64, 'witness': {
                'fence': {'volumeSerial': 'a'}, 'room': {'fileIndex': 'b'}, 'server': 'c' * 64,
                'installed': hashlib.sha256(self.manager.state_file.read_bytes()).hexdigest(),
            }}
        config.save(self.manager.relay_reset_journal, self.operation)

    def isolated(self, *, legacy=False):
        fields = ('pawtalk-relay-reset-isolated-v1', *self.binding.values(), self.plan.worker_nonce,
                  self.binding['relayId'], self.plan.previous_generation, *self.head_fields(self.plan.head))
        if self.plan.restore_operation is not None:
            fields += (self.plan.restore_operation,)
        if self.plan.retirement_digest is not None:
            fields += ('windows-ntfs-retirement', self.plan.retirement_digest)
        if not legacy:
            fields += ('relay-deny-policy', str(self.plan.protocol),
                       *self.head_fields(self.plan.previous_head), self.plan.policy_digest)
        return {'operation': 'isolated', 'mac': fixture_mac(self.key, fields)}

    @staticmethod
    def head_fields(head):
        return str(head['revision']), head['operation'], head['digest']

    @staticmethod
    def page_fields(request):
        return (*(request[name] for name in ('project', 'relayId', 'generation', 'runtimeId', 'nonce')),
                str(request['version']), str(request['issuedAtMs']), str(request['expiresAtMs']), request['policyDigest'],
                request['previousGeneration'], *RelayDenyResetWorkerTests.head_fields(request['previousHead']),
                *RelayDenyResetWorkerTests.head_fields(request['head']), request['workerNonce'], request['afterProfileId'] or '')

    def page(self, after=None, **changes):
        now = time.time_ns() // 1_000_000
        request = dict(self.binding, nonce='a' * 64, version=1, issuedAtMs=now, expiresAtMs=now + 4000,
                       policyDigest=self.plan.policy_digest, previousGeneration=self.plan.previous_generation,
                       previousHead=self.plan.previous_head, head=self.plan.head, workerNonce=self.plan.worker_nonce,
                       afterProfileId=after) | changes
        request['mac'] = fixture_mac(self.key, ('pawtalk-relay-host-deny-policy-reset-page-request-v1',
                                               *self.page_fields(request)))
        return {'operation': 'deny-policy-reset-page', 'request': request}

    def serve(self, frames, output, **options):
        controls = {'deadline': time.monotonic() + 8, 'require_live': lambda: None, 'verify_isolation': lambda: None}
        read_frame = frames if callable(frames) else lambda: next(frames, None)
        relay_deny_policy_reset.serve_relay_deny_policy_reset_pages(
            self.manager, self.policy, self.binding, self.plan, self.key, read_frame, output.append, **(controls | options))

    def test_publishes_exact_ordered_rows_from_host_without_changing_permit(self):
        first = self.page()
        last = self.page(self.rows[15][0])
        output = []
        prior = {path: path.read_bytes() for path in
                 (self.host_file, self.policy._path, self.policy._marker, self.manager.relay_reset_journal)}
        self.serve(iter((self.isolated(), first, last)), output)
        self.assertEqual(len(output), 3)
        self.assertEqual(output[0], {'ready': True})
        for reply, request, rows, cursor in ((output[1], first, self.rows[:16], self.rows[15][0]),
                                             (output[2], last, self.rows[16:], None)):
            encoded = json.dumps(rows, separators=(',', ':'))
            expected = fixture_mac(self.key, ('pawtalk-relay-host-deny-policy-reset-page-response-v1',
                                              *self.page_fields(request['request']), cursor or '', encoded))
            self.assertEqual(reply, {'version': 1, 'rows': rows, 'nextAfterProfileId': cursor, 'mac': expected})
        for path, data in prior.items():
            self.assertEqual(path.read_bytes(), data)

    def test_isolated_worker_reuses_current_thread_reset_lease(self):
        output = []
        with self.manager.relay_recovery.reset_runtime_lease():
            self.serve(iter((self.isolated(), self.page(), self.page(self.rows[15][0]))), output)
        self.assertEqual(output[1]['rows'] + output[2]['rows'], self.rows)

    def test_v4_worker_requires_v4_floor_and_protocol_bound_receipt(self):
        self.plan = replace(self.plan, protocol=4)
        output = []
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), self.page())), output)
        self.assertEqual(output, [])
        self.floor['minimumProtocol'] = 4
        config.save(self.host_file, self.floor)
        (self.manager.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'v4 migration fence')
        self.serve(iter((self.isolated(), self.page(), self.page(self.rows[15][0]))), output)
        self.assertEqual(output[1]['rows'] + output[2]['rows'], self.rows)
        self.floor['minimumProtocol'] = 3
        config.save(self.host_file, self.floor)
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), self.page())), [])

    def test_v4_bootstrap_preserves_exact_protocol_and_rejects_unknown(self):
        bootstrap = {'binding': self.binding, 'previousRelayId': self.binding['relayId'],
                     'previousGeneration': self.plan.previous_generation, 'head': self.plan.head,
                     'nonce': self.plan.worker_nonce, 'key': self.key.hex(),
                     'denyPolicy': {'protocol': 4, 'previousHead': self.plan.previous_head,
                                    'policyDigest': self.plan.policy_digest}}
        canonical = runtime._canonical_relay_reset_bootstrap(self.installed, bootstrap)
        self.assertEqual(canonical['denyPolicy']['protocol'], 4)
        for protocol in (5, 6):
            promoted = runtime._canonical_relay_reset_bootstrap(self.installed, bootstrap | {
                'denyPolicy': bootstrap['denyPolicy'] | {'protocol': protocol}})
            self.assertEqual(promoted['denyPolicy']['protocol'], protocol)
        with self.assertRaises(ValueError):
            runtime._canonical_relay_reset_bootstrap(self.installed, bootstrap | {
                'denyPolicy': bootstrap['denyPolicy'] | {'protocol': 7}})

    def test_v4_stopped_reset_stage_and_exact_issued_retry(self):
        self.floor['minimumProtocol'] = 4
        self.floor['authority'].pop('reset')
        config.save(self.host_file, self.floor)
        (self.manager.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'v4 migration fence')
        protected = self.policy._read()
        protected['pending'] = None
        self.policy._save(protected)
        self.manager.relay_reset_journal.unlink()
        config.atomic(self.manager.directory / release.RELAY_DENY_POLICY_KEY, self.policy._key.hex().encode('ascii'))
        generation, operation_id = self.binding['generation'], self.plan.head['operation']
        def exact_plan(state, relay_id, new_generation, operation, projection):
            self.assertEqual((state, relay_id, new_generation, operation),
                             (self.installed, self.binding['relayId'], generation, operation_id))
            self.assertEqual(projection['rows'], self.rows)
            return self.plan.head
        with (patch.object(self.manager.runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(self.manager.runtime, 'relay_reset_room', return_value=False),
              patch.object(self.manager.runtime, 'assert_no_reset_worker'),
              patch.object(self.manager.runtime, 'relay_preaccept_reset_plan', side_effect=exact_plan),
              patch.object(self.manager, 'config', return_value={'fixture': True}),
              patch.object(relay_preaccept_reset.secrets, 'token_hex',
                           side_effect=(generation, operation_id, generation, operation_id,
                                        generation, operation_id)),
              patch.object(self.manager.runtime, 'recover_relay_reset_worker'),
              patch.object(self.manager.runtime, 'run_relay_reset_worker') as worker):
            staged = self.manager.stage_relay_preaccept_reset()
            self.assertEqual(staged['head'], self.plan.head)
            self.assertEqual(self.floor['authority']['committed'], self.plan.previous_head)
            self.assertEqual(self.policy._read()['pending']['policyDigest'], self.plan.policy_digest)
            current = release.read_relay_recovery_floor(self.manager.directory)
            self.assertEqual(current['authority']['reset']['phase'], 'ready')
            current['authority']['reset']['phase'] = 'issued'
            config.save(self.host_file, current)
            self.assertEqual(self.manager.stage_relay_preaccept_reset(), staged)
            with self.assertRaisesRegex(ValueError, 'did not commit the exact Host head'):
                self.manager.complete_relay_preaccept_reset()
            worker.assert_called_once()
            self.assertTrue(self.manager.relay_reset_journal.exists())
            self.assertEqual(release.read_relay_recovery_floor(self.manager.directory)['authority']['reset']['phase'],
                             'issued')
            def finish_exact_worker(*_args):
                committed = release.read_relay_recovery_floor(self.manager.directory)
                committed['authority'] = {'relayId': self.binding['relayId'],
                                          'generation': generation, 'committed': self.plan.head, 'pending': None}
                config.save(self.host_file, committed)
            worker.side_effect = finish_exact_worker
            finished = self.manager.complete_relay_preaccept_reset()
            self.assertEqual(finished['head'], self.plan.head)
            self.assertFalse(self.manager.relay_reset_journal.exists())
            self.assertEqual(self.policy._read()['pending'], None)
            self.assertEqual(self.policy._read()['generation'], generation)
            self.assertEqual(self.policy._read()['head'], self.plan.head)
            self.assertEqual(controller.read_relay_reset_result(self.manager.directory)['operationId'], operation_id)

    def test_f5_stopped_reset_binds_schema2_predecessor_and_issued_retry(self):
        self.floor['minimumProtocol'] = 5
        self.floor['authority'].pop('reset')
        config.save(self.host_file, self.floor)
        for marker in (release.RELAY_PREACCEPT_MARKER, release.RELAY_DECISION_MARKER):
            (self.manager.directory / marker).write_bytes(b'protected migration fence')
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {
            'compose': {'sha256:' + 'a' * 64: 5}, 'windows': {'b' * 64: 5},
        }))
        protected = self.policy._read()
        protected['pending'] = None
        self.policy._save(protected)
        self.manager.relay_reset_journal.unlink()
        config.atomic(self.manager.directory / release.RELAY_DENY_POLICY_KEY, self.policy._key.hex().encode('ascii'))
        generation, operation_id = self.binding['generation'], self.plan.head['operation']

        def exact_plan(state, relay_id, new_generation, operation, projection):
            self.assertEqual((state, relay_id, new_generation, operation),
                             (self.installed, self.binding['relayId'], generation, operation_id))
            self.assertEqual(projection['rows'], self.rows)
            return self.plan.head

        with (patch.object(self.manager.runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(self.manager.runtime, 'relay_reset_room', return_value=False),
              patch.object(self.manager.runtime, 'assert_no_reset_worker'),
              patch.object(self.manager.runtime, 'relay_preaccept_reset_plan', side_effect=exact_plan),
              patch.object(self.manager, 'config', return_value={'fixture': True}),
              patch.object(relay_preaccept_reset.secrets, 'token_hex',
                           side_effect=(generation, operation_id, generation, operation_id)),
              patch.object(self.manager.runtime, 'recover_relay_reset_worker'),
              patch.object(self.manager.runtime, 'run_relay_reset_worker') as worker):
            staged = self.manager.stage_relay_preaccept_reset()
            operation = self.manager._read_relay_reset_operation()
            self.assertEqual((operation['schema'], operation['resetProtocol'], operation['previousHead']),
                             (2, 5, self.plan.previous_head))
            current = release.read_relay_recovery_floor(self.manager.directory)
            current['authority']['reset']['phase'] = 'issued'
            config.save(self.host_file, current)
            self.assertEqual(self.manager.stage_relay_preaccept_reset(), staged)
            with self.assertRaisesRegex(ValueError, 'did not commit the exact Host head'):
                self.manager.complete_relay_preaccept_reset()
            worker.assert_called_once()
            bootstrap = worker.call_args.args[1]
            self.assertEqual(bootstrap['denyPolicy']['protocol'], 5)
            self.assertEqual(bootstrap['denyPolicy']['previousHead'], self.plan.previous_head)
            operation['previousHead'] = self.head(4, 'a')
            config.save(self.manager.relay_reset_journal, operation)
            with self.assertRaisesRegex(ValueError, 'journal changed'):
                self.manager.stage_relay_preaccept_reset()

    def test_f5_worker_requires_exact_schema2_host_permit(self):
        self.floor['minimumProtocol'] = 5
        config.save(self.host_file, self.floor)
        for marker in (release.RELAY_PREACCEPT_MARKER, release.RELAY_DECISION_MARKER):
            (self.manager.directory / marker).write_bytes(b'protected migration fence')
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {
            'compose': {'sha256:' + 'a' * 64: 5}, 'windows': {'b' * 64: 5},
        }))
        self.plan = replace(self.plan, protocol=5)
        self.operation.update(schema=2, resetProtocol=5, previousHead=self.plan.previous_head)
        self.save_operation()
        output = []
        self.serve(iter((self.isolated(), self.page(), self.page(self.rows[15][0]))), output)
        self.assertEqual(output[1]['rows'] + output[2]['rows'], self.rows)
        self.operation['previousHead'] = self.head(4, 'a')
        self.save_operation()
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), self.page())), [])
        self.operation['previousHead'] = self.plan.previous_head
        self.operation['schema'] = 1
        self.save_operation()
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), self.page())), [])

    def test_v4_restore_requires_retained_clean_policy_and_no_reset(self):
        self.floor['minimumProtocol'] = 4
        self.floor['authority'].pop('reset')
        config.save(self.host_file, self.floor)
        (self.manager.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'v4 migration fence')
        config.atomic(self.manager.directory / release.RELAY_DENY_POLICY_KEY, self.policy._key.hex().encode('ascii'))
        protected = self.policy._read()
        protected['pending'] = None
        self.policy._save(protected)
        self.manager.relay_reset_journal.unlink()
        self.assertTrue(relay_preaccept_reset.require_restore_ready(self.manager, self.installed, self.floor))
        self.floor['authority']['reset'] = {'relayId': self.binding['relayId'],
                                            'generation': self.binding['generation'],
                                            'head': self.plan.head, 'phase': 'issued'}
        config.save(self.host_file, self.floor)
        with self.assertRaisesRegex(ValueError, 'pending Relay v4 authority'):
            relay_preaccept_reset.require_restore_ready(self.manager, self.installed, self.floor)
        self.floor['authority'].pop('reset')
        config.save(self.host_file, self.floor)
        protected['pending'] = {'generation': self.binding['generation'], 'head': self.plan.head,
                                'policyDigest': self.plan.policy_digest, 'change': None}
        self.policy._save(protected)
        with self.assertRaisesRegex(ValueError, 'policy differs'):
            relay_preaccept_reset.require_restore_ready(self.manager, self.installed, self.floor)

    def test_f5_restore_requires_retained_clean_policy_and_no_reset(self):
        self.floor['minimumProtocol'] = 5
        self.floor['authority'].pop('reset')
        config.save(self.host_file, self.floor)
        for marker in (release.RELAY_PREACCEPT_MARKER, release.RELAY_DECISION_MARKER):
            (self.manager.directory / marker).write_bytes(b'protected migration fence')
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {
            'compose': {'sha256:' + 'a' * 64: 5}, 'windows': {'b' * 64: 5},
        }))
        config.atomic(self.manager.directory / release.RELAY_DENY_POLICY_KEY, self.policy._key.hex().encode('ascii'))
        protected = self.policy._read()
        protected['pending'] = None
        self.policy._save(protected)
        self.manager.relay_reset_journal.unlink()
        self.assertTrue(relay_preaccept_reset.require_restore_ready(self.manager, self.installed, self.floor))
        self.floor['authority']['reset'] = {'relayId': self.binding['relayId'],
                                            'generation': self.binding['generation'],
                                            'head': self.plan.head, 'phase': 'issued'}
        config.save(self.host_file, self.floor)
        with self.assertRaisesRegex(ValueError, 'pending Relay v4 authority'):
            relay_preaccept_reset.require_restore_ready(self.manager, self.installed, self.floor)

    def test_v4_managed_restore_retains_host_policy_and_completes_receipt(self):
        self.floor['minimumProtocol'] = 4
        self.floor['authority'].pop('reset')
        self.floor['authority'].pop('quarantined')
        config.save(self.host_file, self.floor)
        (self.manager.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'v4 migration fence')
        config.atomic(self.manager.directory / release.RELAY_DENY_POLICY_KEY, self.policy._key.hex().encode('ascii'))
        protected = self.policy._read()
        protected['pending'] = None
        self.policy._save(protected)
        self.manager.relay_reset_journal.unlink()
        archive = self.manager.directory / 'fixture-backup.tar'
        archive.write_bytes(b'fixed archive bytes')
        meta = {'state': self.installed, 'sha256': hashlib.sha256(archive.read_bytes()).hexdigest()}
        def exact_import(_meta, source, *, resume, volume, restore_operation):
            self.assertEqual(source.read(), archive.read_bytes())
            self.assertFalse(resume)
            restored = {**self.installed, 'volume': volume, 'relayRoomRestoreOperation': restore_operation}
            config.save(self.manager.state_file, restored)
            return restored
        with (patch.object(self.manager, 'require_compatible_server'),
              patch.object(self.manager.runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(self.manager.runtime, 'assert_no_reset_worker'),
              patch.object(self.manager.runtime, 'verify_restored_volume') as verify_volume,
              patch.object(self.manager, '_import_snapshot', side_effect=exact_import)):
            with controller.lock(self.manager.relay_recovery.lock_file, timeout=0):
                restored = self.manager._restore_snapshot(meta, archive, resume=False)
        receipt = self.manager._relay_restore_for_reset(restored, self.binding['relayId'],
                                                        self.plan.previous_generation, None)
        self.assertEqual(receipt['phase'], 'complete')
        self.assertTrue(release.read_relay_recovery_floor(self.manager.directory)['authority']['quarantined'])
        self.assertEqual(self.policy._read(), protected)
        verify_volume.assert_called_once_with(restored, receipt['restoreOperation'])

    def test_ready_or_mismatched_host_permit_cannot_publish(self):
        for change in ({'phase': 'ready'}, {'generation': 'a' * 64}, {'head': self.head(1, 'a')}):
            floor = self.floor | {'authority': self.floor['authority'] | {
                'reset': self.floor['authority']['reset'] | change,
            }}
            config.save(self.host_file, floor)
            output = []
            with self.subTest(change=change), self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
                self.serve(iter((self.isolated(), self.page())), output)
            self.assertEqual(output, [])

    def test_wrong_isolation_receipt_or_expired_session_cannot_publish(self):
        for receipt, options in ((self.isolated() | {'mac': '0' * 64}, {}), (self.isolated(legacy=True), {}),
                                 (self.isolated(), {'deadline': time.monotonic() - 1})):
            output = []
            with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
                self.serve(iter((receipt, self.page())), output, **options)
            self.assertEqual(output, [])

    def test_wrong_restore_proof_or_installed_room_cannot_publish(self):
        self.plan = replace(self.plan, restore_operation='a' * 64)
        output = []
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), self.page())), output)
        self.assertEqual(output, [])
        self.plan = replace(self.plan, restore_operation=None)
        config.save(self.manager.state_file, self.installed | {'volume': self.binding['project'] + '-foreign'})
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), self.page())), output)
        self.assertEqual(output, [])

    def test_exact_selected_import_uses_host_projection_even_if_server_is_unavailable(self):
        project = self.binding['project']
        volume, restore = project + '-restore-' + 'b' * 12, 'a' * 64
        self.plan = replace(self.plan, restore_operation=restore)
        config.save(self.manager.state_file, self.installed | {'volume': volume, 'relayRoomRestoreOperation': restore})
        config.save(self.manager.relay_restore_receipt, {
            'schema': 1, 'phase': 'complete', 'project': project, 'volume': volume, 'image': self.installed['image'],
            'previousRelayId': self.binding['relayId'], 'previousGeneration': self.plan.previous_generation,
            'restoreOperation': restore, 'archiveSha256': 'c' * 64,
        })
        self.operation.update(volume=volume, restoreOperation=restore)
        self.save_operation()
        output = []
        self.serve(iter((self.isolated(), self.page(), self.page(self.rows[15][0]))), output)
        self.assertEqual(output[1]['rows'] + output[2]['rows'], self.rows)
        self.assertEqual(output[2]['nextAfterProfileId'], None)

    def test_validly_signed_wrong_head_nonce_digest_or_stale_cursor_is_refused(self):
        for change in ({'workerNonce': 'a' * 64}, {'previousHead': self.head(4, 'a')},
                       {'policyDigest': 'a' * 64}, {'head': self.head(1, 'a')}):
            output = []
            with self.subTest(change=change), self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
                self.serve(iter((self.isolated(), self.page(**change))), output)
            self.assertEqual(output, [{'ready': True}])
        output = []
        request = self.page()
        with self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
            self.serve(iter((self.isolated(), request, request)), output)
        self.assertEqual(len(output), 2)

    def test_loss_of_policy_or_permit_after_ready_prevents_first_page(self):
        for path in (self.policy._path, self.manager.relay_reset_journal):
            data = path.read_bytes()
            frames = iter((self.isolated(), self.page()))
            output = []

            def read_frame():
                frame = next(frames)
                if frame['operation'] == 'deny-policy-reset-page':
                    path.unlink()
                return frame

            with self.subTest(path=path.name), self.assertRaises(relay_deny_policy_reset.RelayDenyPolicyResetDenied):
                self.serve(read_frame, output)
            self.assertEqual(output, [{'ready': True}])
            config.atomic(path, data)
