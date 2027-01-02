"""A stopped F8 Host migration cannot turn an ambiguous broker result into Relay access."""

from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import (config, controller, relay_deny_policy,
                             relay_deny_policy_bootstrap, release)
from pawtalk_manager import relay_f7_lease_marker_migration as migration
from pawtalk_manager import relay_f7_lease_marker_wire as wire
from pawtalk_manager import relay_v2_budget_wire


class F7LeaseMarkerMigrationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.manager = controller.Controller(self.root, runtime=self)
        self.directory = self.manager.directory
        self.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.relay_id, self.generation = 'a' * 64, 'b' * 64
        self.prior = {'revision': 7, 'operation': 'c' * 64, 'digest': 'd' * 64}
        self.successor = {'revision': 8, 'operation': 'e' * 64, 'digest': 'f' * 64}
        self.installed = {'project': self.project, 'volume': self.project + '-data',
                          'image': release.IMAGE + '@sha256:' + '1' * 64}
        self.key = b'K' * 32
        self.original = {'successor': self.prior}
        self.checkpoint = {'physicalDigest': '3' * 64}
        self.approved = {'policy': {'fixture': True}}
        self.manifest = '4' * 64
        self.commit_count = 0
        self.broker_ready = False
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(controller.sys, 'platform', 'linux'))
        self.enterContext(patch.object(controller, 'WINDOWS', False))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                               {'compose': {'sha256:' + '1' * 64: 8}, 'windows': {}}))
        self.enterContext(patch.object(self.manager, 'config', return_value={'fixture': True}))
        self.enterContext(patch.object(migration, '_source', return_value=(
            self.original, self.approved, self.key, '900', self.checkpoint)))
        self.enterContext(patch.object(migration, 'verify_stopped_broker_checkpoint',
                                       return_value=self.manifest))
        self.enterContext(patch.object(migration, 'make_broker_verify_request',
                                       side_effect=self.broker_request))
        self.enterContext(patch.object(relay_deny_policy_bootstrap, 'read_key', return_value=self.key))
        self.deny_state = {'generation': self.generation, 'head': self.prior,
                           'policyDigest': '5' * 64, 'pending': None}
        deny = SimpleNamespace(current=lambda generation, head: {'policyDigest': '5' * 64},
            prepare=self.prepare, reconcile_committed=self.reconcile)
        self.enterContext(patch.object(relay_deny_policy, 'RelayDenyPolicy', return_value=deny))
        config.save(self.manager.state_file, self.installed)
        config.save(self.directory / release.RELAY_PROVISIONED_FILE,
                    {'schema': 1, 'project': self.project})
        for name in (release.RELAY_PREACCEPT_MARKER, release.RELAY_DECISION_MARKER,
                     release.RELAY_SUCCESSOR_PREKEY_MARKER, release.RELAY_V2_BUDGET_MARKER):
            (self.directory / name).write_bytes(b'retained Host fence')
        config.save(self.manager.relay_recovery.path, {'schema': 2, 'project': self.project,
                    'minimumProtocol': 7, 'authority': {'relayId': self.relay_id,
                    'generation': self.generation, 'committed': self.prior, 'pending': None}})

    def relay_reset_daemon(self):
        return nullcontext()

    def prepare(self, generation, prior, successor, digest, *, change=None):
        self.assertEqual((generation, prior, successor, digest),
                         (self.generation, self.prior, self.successor, '5' * 64))
        self.deny_state['pending'] = successor

    def reconcile(self, generation, head):
        self.assertEqual((generation, head), (self.generation, self.successor))
        self.deny_state.update(head=head, pending=None)

    def _reply(self, request, kind, successor=None):
        reply = {name: request[name] for name in ('version', 'binding', 'head', 'operation', 'nonce')}
        if successor is not None:
            reply['successor'] = successor
        fields = (wire._head_fields(request) if kind == 'verify-head' else
                  wire._fields(request, successor))
        reply['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
            'pawtalk-relay-f7-lease-marker-' + kind + '-response-v1', fields)
        return reply

    def broker_request(self, binding, head, policy, max_envelope, physical, secret, *, protocol):
        self.assertEqual((head, max_envelope, physical, protocol),
                         (getattr(self, 'expected_broker_head', self.successor), '900', '3' * 64, 8))
        return {'version': 1, 'binding': binding, 'head': head, 'nonce': '1' * 64,
                'key': secret.hex(), 'policy': policy, 'policyDigest': '6' * 64,
                'maxEnvelopeBytes': max_envelope, 'expectedPhysicalDigest': physical,
                'mac': '7' * 64}

    def run_relay_f7_lease_marker_plan_worker(self, state, request):
        self.assertEqual((state, request['head']), (self.installed, self.prior))
        self.assertEqual(request['operation'], self.successor['operation'])
        return self._reply(request, 'plan', self.successor)

    def run_relay_f7_lease_marker_commit_worker(self, state, request):
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual((floor['authority']['pending'], request['successor']),
                         (self.successor, self.successor))
        self.commit_count += 1
        return self._reply(request, 'commit', self.successor)

    def run_relay_f7_lease_marker_verify_head_worker(self, state, request):
        self.assertEqual(request['head'], self.successor)
        return self._reply(request, 'verify-head')

    def run_relay_f7_lease_marker_broker_verify_worker(self, state, request):
        self.assertEqual(request['head'], getattr(self, 'expected_broker_head', self.successor))
        reply = {name: request[name] for name in
                 ('version', 'binding', 'head', 'nonce', 'policyDigest', 'maxEnvelopeBytes')}
        reply.update(physicalDigest=request['expectedPhysicalDigest'],
                     manifestDigest=self.manifest if self.broker_ready else '0' * 64,
                     brokerReady=True)
        fields = (*relay_v2_budget_wire._broker_verify_fields(request),
                  reply['manifestDigest'], '1')
        reply['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
            'pawtalk-relay-f7-lease-marker-broker-verify-response-v1', fields)
        return reply

    def test_broker_mismatch_retains_f8_floor_and_retry_requires_exact_manifest(self):
        with self.assertRaisesRegex(ValueError, 'broker continuity changed'):
            self.manager.establish_relay_f7_lease_marker_migration(self.successor['operation'])
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['minimumProtocol'], 8)
        self.assertEqual(floor['authority']['committed'], self.successor)
        self.assertIsNone(floor['authority']['pending'])
        self.assertEqual(self.commit_count, 1)
        self.broker_ready = True
        result = self.manager.establish_relay_f7_lease_marker_migration(self.successor['operation'])
        self.assertEqual(result['status'], 'migrated-closed')
        self.assertEqual(self.commit_count, 1)
        (self.directory / release.RELAY_F7_LEASE_MARKER).unlink()
        with self.assertRaisesRegex(ValueError, 'migration is incomplete'):
            release.read_relay_recovery_floor(self.directory)

    def test_live_marker_requires_exact_ancestor_in_independent_journal(self):
        from pawtalk_manager.relay_capacity_store import CapacityQuarantined
        self.broker_ready = True
        self.manager.establish_relay_f7_lease_marker_migration(self.successor['operation'])
        floor = release.read_relay_recovery_floor(self.directory)
        next_head = {'revision': self.successor['revision'] + 1,
                     'operation': 'a' * 64, 'digest': 'b' * 64}
        current = {**floor, 'authority': {**floor['authority'], 'committed': next_head}}
        with config.lock(self.directory / 'operation.lock', timeout=5):
            with self.assertRaisesRegex(ValueError, 'lineage unavailable'):
                migration.qualified_host_marker(self.directory, self.installed, current, live=True)
            lineage = self.manager.relay_recovery.lineage
            lineage.initialize_new(floor)
            lineage.append_transition(floor, current, 'ADVANCE')
            marker, *_ = migration.qualified_host_marker(self.directory, self.installed, current, live=True)
            self.assertEqual(marker['successor'], self.successor)
            self.expected_broker_head = next_head
            self.assertEqual(migration.verify_stopped_f8_broker(
                self.manager, self.installed, current, marker, self.approved, '900', self.checkpoint),
                self.manifest)
            self.broker_ready = False
            with self.assertRaisesRegex(ValueError, 'broker continuity changed'):
                migration.verify_stopped_f8_broker(
                    self.manager, self.installed, current, marker, self.approved, '900', self.checkpoint)
            with self.assertRaisesRegex(ValueError, 'marker changed'):
                migration.qualified_host_marker(self.directory, self.installed, current)
            fork = {**current, 'authority': {**current['authority'],
                    'committed': {**next_head, 'digest': 'c' * 64}}}
            with self.assertRaises(CapacityQuarantined):
                migration.qualified_host_marker(self.directory, self.installed, fork, live=True)
        with self.assertRaisesRegex(ValueError, 'marker changed'):
            migration.qualified_host_marker(self.directory, self.installed, current, live=True)

    def test_retained_physical_digest_change_blocks_reentry(self):
        self.broker_ready = True
        self.manager.establish_relay_f7_lease_marker_migration(self.successor['operation'])
        self.checkpoint['physicalDigest'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'Host lineage changed'):
            self.manager.establish_relay_f7_lease_marker_migration(self.successor['operation'])
        self.assertEqual(self.commit_count, 1)
