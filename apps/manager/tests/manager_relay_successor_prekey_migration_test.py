"""A stopped F5-to-F6 cutover keeps an independent Host fence on every retry."""

from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import (config, controller, relay_successor_prekey_plan, relay_deny_policy,
                             relay_deny_policy_bootstrap, release)


class SuccessorPreKeyStoppedHostTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.manager = controller.Controller(self.root, runtime=self)
        self.directory = self.manager.directory
        self.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.relay_id, self.generation = '2' * 64, '3' * 64
        self.head = {'revision': 7, 'operation': '4' * 64, 'digest': '5' * 64}
        self.installed = {'project': self.project, 'volume': self.project + '-data',
                          'image': release.IMAGE + '@sha256:' + 'a' * 64,
                          'windows': {'sha256': 'b' * 64}}
        self.commit_mutate = None
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(controller.sys, 'platform', 'linux'))
        self.enterContext(patch.object(controller, 'WINDOWS', False))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                               {'compose': {'sha256:' + 'a' * 64: 6}, 'windows': {}}))
        self.enterContext(patch.object(self.manager, 'config', return_value={'fixture': True}))
        config.save(self.manager.state_file, self.installed)
        config.save(self.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': self.project})
        (self.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'F5 migration fence')
        (self.directory / release.RELAY_DECISION_MARKER).write_bytes(b'F5 migration fence')
        config.save(self.manager.relay_recovery.path, {'schema': 2, 'project': self.project,
                    'minimumProtocol': 5, 'authority': {'relayId': self.relay_id, 'generation': self.generation,
                                                        'committed': self.head, 'pending': None}})

    def relay_reset_daemon(self):
        return nullcontext()

    def run_relay_successor_prekey_plan_worker(self, state, request):
        self.assertEqual(state, self.installed)
        successor = {'revision': request['head']['revision'] + 1,
                     'operation': request['operation'], 'digest': '9' * 64}
        fields = (*relay_successor_prekey_plan._fields(request['binding'], request['head'],
                                              request['operation'], request['nonce']),
                  str(successor['revision']), successor['operation'], successor['digest'])
        response = {key: request[key] for key in ('version', 'binding', 'head', 'operation', 'nonce')}
        response['successor'] = successor
        response['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                                                    relay_successor_prekey_plan._RESPONSE_DOMAIN, fields)
        return response

    def run_relay_successor_prekey_commit_worker(self, state, request):
        self.assertEqual(state, self.installed)
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['authority']['pending'], request['successor'])
        self.assertTrue(release.has_relay_successor_prekey_evidence(self.directory))
        response = {key: request[key] for key in ('version', 'binding', 'head', 'operation', 'nonce', 'successor')}
        response['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                                                    'pawtalk-relay-successor-prekey-commit-response-v1',
                                                    relay_successor_prekey_plan._commit_fields(request))
        if self.commit_mutate:
            self.commit_mutate(response)
        return response

    def test_exact_qualified_artifact_and_resumable_fenced_commit(self):
        key = bytes.fromhex('01' + '00' * 31)
        state = {'project': self.project, 'relayId': self.relay_id, 'generation': self.generation,
                 'head': self.head, 'pending': None}
        policy_digest = 'c' * 64
        def current(generation, head):
            self.assertEqual((generation, head), (self.generation, self.head))
            return {'policyDigest': policy_digest}
        def prepare(generation, prior, successor, digest, *, change=None):
            self.assertEqual((generation, prior, digest, change),
                             (self.generation, self.head, policy_digest, None))
            state['pending'] = {'generation': generation, 'head': successor,
                                'policyDigest': digest, 'change': None}
        def reconcile(generation, head):
            state.update(head=head, pending=None)
        policy = SimpleNamespace(current=current, prepare=prepare, _read=lambda: state,
                                 reconcile_committed=reconcile)
        with (patch.object(relay_deny_policy_bootstrap, 'read_key', return_value=key),
              patch.object(relay_deny_policy, 'RelayDenyPolicy', return_value=policy)):
            planned = self.manager.plan_relay_successor_prekey_migration('a' * 64)
            self.assertEqual(planned['predecessor'], self.head)
            self.assertFalse(release.has_relay_successor_prekey_evidence(self.directory))
            self.commit_mutate = lambda response: response.update(mac='0' * 64)
            with self.assertRaisesRegex(ValueError, 'proof changed'):
                self.manager.establish_relay_successor_prekey_migration('a' * 64)
            pending = release.read_relay_recovery_floor(self.directory)
            self.assertEqual(pending['minimumProtocol'], 5)
            self.assertEqual(pending['authority']['pending'], state['pending']['head'])
            self.commit_mutate = None
            result = self.manager.establish_relay_successor_prekey_migration('a' * 64)
            self.assertEqual(result['status'], 'migrated-closed')
            self.assertEqual(self.manager.establish_relay_successor_prekey_migration('a' * 64), result)
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['minimumProtocol'], 6)
        self.assertEqual(floor['authority']['committed'], state['head'])
        with self.assertRaisesRegex(ValueError, 'startup is not qualified'):
            release.require_compatible_relay_server(self.directory, self.installed, windows=False)
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaises(ValueError):
                self.manager.plan_relay_successor_prekey_migration('b' * 64)

    def test_f6_floor_requires_retained_marker_and_exact_artifact(self):
        floor = release.read_relay_recovery_floor(self.directory)
        floor['minimumProtocol'] = 6
        config.save(self.manager.relay_recovery.path, floor)
        with self.assertRaisesRegex(ValueError, 'successor-prekey Host migration is incomplete'):
            release.read_relay_recovery_floor(self.directory)
        (self.directory / release.RELAY_SUCCESSOR_PREKEY_MARKER).write_bytes(b'F6 migration fence')
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {'sha256:' + 'a' * 64: 5}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'does not meet the Relay recovery protocol floor'):
                release.require_relay_recovery_artifact(
                    release.read_relay_recovery_floor(self.directory), self.installed, windows=False)


if __name__ == '__main__':
    unittest.main()
