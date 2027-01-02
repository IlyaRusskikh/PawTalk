"""The F7 stopped cutover must not finalize without a physical broker checkpoint."""

from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import hashlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import (config, controller, relay_deny_policy,
                             relay_deny_policy_bootstrap, relay_v2_budget_wire,
                             release)
from pawtalk_manager.relay_capacity_store import CapacityStore
from pawtalk_manager import relay_v2_budget_migration
from pawtalk_manager import relay_v2_budget_broker_checkpoint
from pawtalk_manager import relay_capacity_records, relay_capacity_operator_plan


class V2BudgetStoppedHostTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.manager = controller.Controller(self.root, runtime=self)
        self.directory = self.manager.directory
        self.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.relay_id, self.generation = 'a' * 64, 'b' * 64
        self.head = {'revision': 6, 'operation': 'c' * 64, 'digest': 'd' * 64}
        self.operation = 'e' * 64
        self.successor = {'revision': 7, 'operation': self.operation, 'digest': 'f' * 64}
        self.installed = {'project': self.project, 'volume': self.project + '-data',
                          'image': release.IMAGE + '@sha256:' + 'a' * 64,
                          'windows': {'sha256': 'b' * 64}}
        self.commit_count = 0
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(controller.sys, 'platform', 'linux'))
        self.enterContext(patch.object(controller, 'WINDOWS', False))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                               {'compose': {'sha256:' + 'a' * 64: 7}, 'windows': {}}))
        self.enterContext(patch.object(self.manager, 'config', return_value={'fixture': True}))
        config.save(self.manager.state_file, self.installed)
        config.save(self.directory / release.RELAY_PROVISIONED_FILE,
                    {'schema': 1, 'project': self.project})
        for name in (release.RELAY_PREACCEPT_MARKER, release.RELAY_DECISION_MARKER,
                     release.RELAY_SUCCESSOR_PREKEY_MARKER):
            (self.directory / name).write_bytes(b'F6 retained fence')
        config.save(self.manager.relay_recovery.path, {'schema': 2, 'project': self.project,
                    'minimumProtocol': 6, 'authority': {'relayId': self.relay_id,
                    'generation': self.generation, 'committed': self.head, 'pending': None}})
        scope = (self.relay_id, self.generation)
        def stream(v2):
            domain = 'pawtalk-mailbox-v2-stream' if v2 else 'pawtalk-mailbox-stream'
            prefix = 'PAWTALK_MAILBOX_V2_' if v2 else 'PAWTALK_MAILBOX_'
            return prefix + hashlib.sha256('\x00'.join((domain, *scope)).encode()).hexdigest()
        v1 = {'streamID': stream(False), 'maxRecords': '12', 'maxBytes': '1200',
              'payloadOverheadBytes': '10', 'markerBytes': '8'}
        self.policy = {'previousV1': v1, 'nextV1': dict(v1),
                       'v2': {'streamID': stream(True), 'maxRecords': '4', 'maxBytes': '400',
                              'payloadOverheadBytes': '10', 'markerBytes': '8'},
                       'mailboxBytes': '1600', 'queueMaxReservations': '10',
                       'queueMaxRetainedReservations': '16', 'queueMaxReservedBytes': '600',
                       'firstContactBytes': '200', 'totalStoreBytes': '1800',
                       'authorityEvidenceBytes': '0'}

    def relay_reset_daemon(self):
        return nullcontext()

    def _receipt(self, request, domain):
        receipt = {name: request[name] for name in
                   ('version', 'binding', 'head', 'operation', 'nonce', 'policyDigest')}
        receipt['successor'] = self.successor
        receipt['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']), domain,
                         relay_v2_budget_wire._fields(request, self.successor))
        return receipt

    def run_relay_v2_budget_plan_worker(self, state, request):
        self.assertEqual(state, self.installed)
        self.assertEqual(request['head'], self.head)
        self.assertEqual(request['policy'], self.policy)
        return self._receipt(request, 'pawtalk-relay-v2-budget-plan-response-v1')

    def run_relay_v2_budget_commit_worker(self, state, request):
        self.assertEqual(state, self.installed)
        self.assertEqual(request['successor'], self.successor)
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['authority']['pending'], self.successor)
        self.commit_count += 1
        return self._receipt(request, 'pawtalk-relay-v2-budget-commit-response-v1')

    def run_relay_v2_budget_broker_prepare_worker(self, state, request):
        self.assertEqual(state, self.installed)
        self.assertEqual(request['maxEnvelopeBytes'], '900')
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['authority']['pending'], self.successor)
        receipt = self._receipt(request, 'pawtalk-relay-v2-budget-broker-response-v1')
        receipt['maxEnvelopeBytes'] = request['maxEnvelopeBytes']
        fields = (*relay_v2_budget_wire._fields(request, self.successor), request['maxEnvelopeBytes'])
        receipt['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                         'pawtalk-relay-v2-budget-broker-response-v1', fields)
        return receipt

    def run_relay_v2_budget_verify_head_worker(self, state, request):
        self.assertEqual(state, self.installed)
        self.assertEqual(request['head'], self.successor)
        receipt = {name: request[name] for name in ('version', 'binding', 'head', 'operation', 'nonce')}
        binding = request['binding']
        fields = (*(binding[name] for name in ('project', 'relayId', 'generation', 'runtimeId')),
                  request['nonce'], '1', '7', self.successor['operation'], self.successor['digest'],
                  self.successor['operation'])
        receipt['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                         'pawtalk-relay-v2-budget-verify-head-response-v1', fields)
        return receipt

    def run_relay_v2_budget_broker_verify_worker(self, state, request):
        self.assertEqual(state, self.installed)
        self.assertEqual(request['head'], self.successor)
        self.assertEqual(request['maxEnvelopeBytes'], '900')
        self.assertEqual(request['expectedPhysicalDigest'],
                         relay_v2_budget_broker_checkpoint.physical_digest(
                             request['policyDigest'], request['maxEnvelopeBytes']))
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['minimumProtocol'], 7)
        receipt = {name: request[name] for name in
                   ('version', 'binding', 'head', 'nonce', 'policyDigest', 'maxEnvelopeBytes')}
        receipt.update(physicalDigest=request['expectedPhysicalDigest'], manifestDigest='8' * 64,
                       brokerReady=True)
        fields = (*relay_v2_budget_wire._broker_verify_fields(request), '8' * 64, '1')
        receipt['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                         'pawtalk-relay-v2-broker-verify-response-v1', fields)
        return receipt

    def test_missing_broker_checkpoint_preserves_exact_prepared_intent(self):
        key = b'K' * 32
        policy_state = {'generation': self.generation, 'head': self.head,
                        'policyDigest': '9' * 64, 'pending': None}
        def current(generation, head):
            self.assertEqual((generation, head), (self.generation, self.head))
            return {'policyDigest': '9' * 64}
        def prepare(generation, prior, successor, digest, *, change=None):
            policy_state['pending'] = {'generation': generation, 'head': successor,
                                       'policyDigest': digest, 'change': None}
        deny = SimpleNamespace(current=current, prepare=prepare, _read=lambda: policy_state,
                               _require_confirmed_anchor=lambda generation, head: None,
                               reconcile_committed=lambda generation, head:
                               policy_state.update(head=head, pending=None))
        capacity_state = {'status': 'ready', 'policy': {'relayID': self.relay_id,
                         'relayGeneration': self.generation}}
        capacity = SimpleNamespace(key=key, read=lambda: capacity_state,
                                   _state_locked=lambda: capacity_state)
        with (patch.object(relay_deny_policy_bootstrap, 'read_key', return_value=key),
              patch.object(relay_deny_policy, 'RelayDenyPolicy', return_value=deny),
              patch.object(CapacityStore, 'open', return_value=capacity),
              patch.object(relay_v2_budget_migration, '_retained_envelope', return_value='900')):
            with patch.object(self, 'run_relay_v2_budget_broker_prepare_worker', None):
                for attempt in range(2):
                    with self.assertRaisesRegex(ValueError, 'broker checkpoint is unavailable'):
                        self.manager.establish_relay_v2_budget_migration(self.policy, self.operation)
                    floor = release.read_relay_recovery_floor(self.directory)
                    self.assertEqual(floor['minimumProtocol'], 6)
                    self.assertEqual(floor['authority']['committed'], self.head)
                    self.assertEqual(floor['authority']['pending'], self.successor)
                    self.assertTrue(release.has_relay_v2_budget_evidence(self.directory))
                    self.assertEqual(self.commit_count, attempt + 1)
            with self.assertRaises(ValueError):
                self.manager.establish_relay_v2_budget_migration(dict(self.policy, mailboxBytes='1601'),
                                                                    self.operation)
            self.assertEqual(self.commit_count, 2)
            result = self.manager.establish_relay_v2_budget_migration(self.policy, self.operation)
            self.assertEqual(result['status'], 'migrated-closed')
            self.assertEqual(self.commit_count, 3)
            floor = release.read_relay_recovery_floor(self.directory)
            self.assertEqual(floor['minimumProtocol'], 7)
            self.assertEqual(floor['authority']['committed'], self.successor)
            self.assertIsNone(floor['authority']['pending'])
            checkpoint = relay_v2_budget_broker_checkpoint.read_checkpoint(self.directory, key)
            self.assertEqual(checkpoint['predecessor'], self.head)
            self.assertEqual(checkpoint['successor'], self.successor)
            self.assertEqual(checkpoint['maxEnvelopeBytes'], '900')
            self.assertEqual(self.manager.establish_relay_v2_budget_migration(self.policy, self.operation)['status'],
                             'migrated-closed')
            config.save(self.directory / release.RELAY_SUCCESSOR_PREKEY_MARKER,
                        {'schema': 1, 'project': self.project, 'relayId': self.relay_id,
                         'generation': self.generation, 'image': self.installed['image'],
                         'predecessor': {'revision': 5, 'operation': '4' * 64, 'digest': '5' * 64},
                         'successor': self.head, 'policyDigest': '9' * 64})
            with config.lock(self.manager.relay_recovery.lock_file, timeout=5):
                self.assertEqual(self.manager.relay_recovery.require_deny_policy_startup(
                    self.installed, {'project': self.project, 'relayId': self.relay_id,
                                     'generation': self.generation}, floor), self.successor)
            (self.directory / relay_v2_budget_broker_checkpoint.FILE).unlink()
            with self.assertRaisesRegex(ValueError, 'broker checkpoint'):
                self.manager.establish_relay_v2_budget_migration(self.policy, self.operation)
            with config.lock(self.manager.relay_recovery.lock_file, timeout=5):
                with self.assertRaisesRegex(ValueError, 'broker checkpoint'):
                    self.manager.relay_recovery.require_deny_policy_startup(
                        self.installed, {'project': self.project, 'relayId': self.relay_id,
                                         'generation': self.generation}, floor)

    def test_f7_floor_rejects_missing_marker_and_older_server(self):
        floor = release.read_relay_recovery_floor(self.directory)
        floor['minimumProtocol'] = 7
        config.save(self.manager.relay_recovery.path, floor)
        with self.assertRaisesRegex(ValueError, 'v2 budget Host migration is incomplete'):
            release.read_relay_recovery_floor(self.directory)
        (self.directory / release.RELAY_V2_BUDGET_MARKER).write_bytes(b'partial F7 fence')
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {'sha256:' + 'a' * 64: 6}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'does not meet the Relay recovery protocol floor'):
                release.require_relay_recovery_artifact(
                    release.read_relay_recovery_floor(self.directory), self.installed, windows=False)

    def test_retained_device_envelope_uses_signed_queue_and_v1_budget(self):
        active = {'policy': {'limits': {'maxQueuedBytes': '10000'},
                             'operatorPlan': {'friendRequest': {'maxReservedBytes': '100',
                                                                'maxEnvelopeBytes': '1'}}}}
        with (patch.object(relay_capacity_records, 'validate_limits'),
              patch.object(relay_capacity_operator_plan, 'validate_operator_plan')):
            self.assertEqual(relay_v2_budget_migration._retained_envelope(active, self.policy), '1190')
            changed = {**self.policy, 'previousV1': {**self.policy['previousV1'], 'maxBytes': '1000'}}
            self.assertEqual(relay_v2_budget_migration._retained_envelope(active, changed), '990')


if __name__ == '__main__':
    unittest.main()
