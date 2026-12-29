"""Verify read-only deny pages behind an issued, isolated Host reset permit."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import config, controller, relay_deny_policy, relay_deny_policy_reset, release, runtime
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
        with self.assertRaises(ValueError):
            runtime._canonical_relay_reset_bootstrap(self.installed, bootstrap | {
                'denyPolicy': bootstrap['denyPolicy'] | {'protocol': 5}})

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
