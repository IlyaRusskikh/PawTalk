"""The stopped v4 plan is authenticated but never activates Relay."""

from pathlib import Path
from contextlib import nullcontext
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import config, controller, relay_preaccept_plan, release
from pawtalk_manager.controller import _relay_host_mac


class PreacceptPlanTests(unittest.TestCase):
    def test_exact_stopped_successor_and_replay_scope(self):
        binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': 'a' * 64,
                   'generation': 'b' * 64, 'runtimeId': 'c' * 32}
        prior = {'revision': 7, 'operation': 'd' * 64, 'digest': 'e' * 64}
        secret = bytes.fromhex('01' + '00' * 31)
        request = relay_preaccept_plan.make_request(binding, prior, 'f' * 64, secret, nonce='0' * 64)
        successor = {'revision': 8, 'operation': 'f' * 64, 'digest': '1' * 64}
        fields = (*relay_preaccept_plan._fields(binding, prior, request['operation'], request['nonce']),
                  '8', successor['operation'], successor['digest'])
        response = {key: request[key] for key in ('version', 'binding', 'head', 'operation', 'nonce')}
        response['successor'] = successor
        response['mac'] = _relay_host_mac(secret, relay_preaccept_plan._RESPONSE_DOMAIN, fields)
        self.assertEqual(relay_preaccept_plan.verify_response(request, response, secret), successor)
        for field, altered in (('operation', '2' * 64), ('nonce', '3' * 64)):
            bad = dict(response, **{field: altered})
            with self.subTest(field=field), self.assertRaises(ValueError):
                relay_preaccept_plan.verify_response(request, bad, secret)
        bad = dict(response, successor=dict(successor, digest='2' * 64))
        with self.assertRaisesRegex(ValueError, 'proof changed'):
            relay_preaccept_plan.verify_response(request, bad, secret)
        bad = dict(response, successor=dict(successor, revision=9))
        with self.assertRaisesRegex(ValueError, 'successor changed'):
            relay_preaccept_plan.verify_response(request, bad, secret)


class PreacceptStoppedHostTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.manager = controller.Controller(self.root, runtime=self)
        self.directory = self.manager.directory
        self.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.relay_id = '2' * 64
        self.generation = '3' * 64
        self.head = {'revision': 7, 'operation': '4' * 64, 'digest': '5' * 64}
        self.installed = {'project': self.project, 'volume': self.project + '-data',
                          'image': release.IMAGE + '@sha256:' + 'a' * 64,
                          'windows': {'sha256': 'b' * 64}}
        self.mutate = None
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(controller.sys, 'platform', 'linux'))
        self.enterContext(patch.object(controller, 'WINDOWS', False))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                               {'compose': {'sha256:' + 'a' * 64: 4}, 'windows': {}}))
        self.enterContext(patch.object(self.manager, 'config', return_value={'fixture': True}))
        config.save(self.manager.state_file, self.installed)
        config.save(self.directory / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': self.project})
        config.save(self.manager.relay_recovery.path, {'schema': 2, 'project': self.project,
                    'minimumProtocol': 3, 'authority': {'relayId': self.relay_id, 'generation': self.generation,
                                                        'committed': self.head, 'pending': None}})

    def relay_reset_daemon(self):
        return nullcontext()

    def run_relay_preaccept_plan_worker(self, state, request):
        self.assertEqual(state, self.installed)
        successor = {'revision': request['head']['revision'] + 1,
                     'operation': request['operation'], 'digest': '9' * 64}
        fields = (*relay_preaccept_plan._fields(request['binding'], request['head'],
                                               request['operation'], request['nonce']),
                  str(successor['revision']), successor['operation'], successor['digest'])
        response = {key: request[key] for key in ('version', 'binding', 'head', 'operation', 'nonce')}
        response['successor'] = successor
        response['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                                                     relay_preaccept_plan._RESPONSE_DOMAIN, fields)
        if self.mutate:
            self.mutate(response)
        return response

    def test_exact_v4_artifact_and_signed_plan_without_host_mutation(self):
        before = self.manager.relay_recovery.path.read_bytes()
        result = self.manager.plan_relay_preaccept_migration('a' * 64)
        self.assertEqual(result['predecessor'], self.head)
        self.assertEqual(result['successor']['operation'], 'a' * 64)
        self.assertEqual(self.manager.relay_recovery.path.read_bytes(), before)
        self.assertFalse(release.has_relay_preaccept_evidence(self.directory))
        self.mutate = lambda response: response['successor'].update(digest='f' * 64)
        with self.assertRaisesRegex(ValueError, 'proof changed'):
            self.manager.plan_relay_preaccept_migration('a' * 64)
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.manager.plan_relay_preaccept_migration('a' * 64)


if __name__ == '__main__':
    unittest.main()
