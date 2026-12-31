"""The stopped v4 plan is authenticated but never activates Relay."""

from pathlib import Path
from contextlib import nullcontext
import json
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import (config, controller, relay_deny_policy, relay_deny_policy_bootstrap,
                             relay_preaccept_plan, release, runtime)
from pawtalk_manager.controller import _relay_host_mac


class PreacceptPlanTests(unittest.TestCase):
    def test_stopped_reset_plan_sends_exact_host_rows_without_volume(self):
        runner = object.__new__(runtime.Runtime)
        installed = {'project': 'pawtalk-' + '1' * 12}
        rows = [['1' * 64, True, 1, 1000]]
        digest = relay_deny_policy.deny_policy_digest(rows)
        projection = {'rows': rows, 'policyDigest': digest}
        head = {'revision': 1, 'operation': 'a' * 64, 'digest': 'b' * 64}
        def fake_docker(*args, **options):
            self.assertIn('relay-preaccept-reset-plan', args)
            self.assertNotIn('--mount', args)
            self.assertEqual(options['input'], relay_deny_policy._encoded(rows).encode('ascii'))
            self.assertEqual(args[-1], digest)
            return json.dumps(head, separators=(',', ':')).encode('ascii')
        with (patch.object(runtime.Runtime, '_relay_reset_image', return_value=('pinned-image', {'minimumProtocol': 4})),
              patch.object(runtime.Runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(runtime, '_docker_run', side_effect=fake_docker)):
            self.assertEqual(runner.relay_preaccept_reset_plan(installed, '2' * 64, '3' * 64,
                                                               head['operation'], projection), head)
            with self.assertRaises(ValueError):
                runner.relay_preaccept_reset_plan(installed, '2' * 64, '3' * 64,
                                                  head['operation'], {'rows': rows, 'policyDigest': '0' * 64})

    def test_decision_reset_plan_uses_distinct_f5_server_command(self):
        runner = object.__new__(runtime.Runtime)
        installed = {'project': 'pawtalk-' + '1' * 12}
        rows = [['1' * 64, True, 1, 1000]]
        digest = relay_deny_policy.deny_policy_digest(rows)
        head = {'revision': 1, 'operation': 'a' * 64, 'digest': 'b' * 64}

        def fake_docker(*args, **options):
            self.assertIn('relay-decision-reset-plan', args)
            self.assertNotIn('relay-preaccept-reset-plan', args)
            self.assertNotIn('--mount', args)
            self.assertEqual(options['input'], relay_deny_policy._encoded(rows).encode('ascii'))
            return json.dumps(head, separators=(',', ':')).encode('ascii')

        with (patch.object(runtime.Runtime, '_relay_reset_image', return_value=('pinned-image', {'minimumProtocol': 5})),
              patch.object(runtime.Runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(runtime, '_docker_run', side_effect=fake_docker)):
            self.assertEqual(runner.relay_preaccept_reset_plan(installed, '2' * 64, '3' * 64,
                                                               head['operation'], {'rows': rows, 'policyDigest': digest}),
                             head)

    def test_successor_reset_plan_uses_distinct_f6_server_command(self):
        runner = object.__new__(runtime.Runtime)
        installed = {'project': 'pawtalk-' + '1' * 12}
        rows = [['1' * 64, True, 1, 1000]]
        digest = relay_deny_policy.deny_policy_digest(rows)
        head = {'revision': 1, 'operation': 'a' * 64, 'digest': 'b' * 64}

        def fake_docker(*args, **options):
            self.assertIn('relay-successor-prekey-reset-plan', args)
            self.assertNotIn('relay-decision-reset-plan', args)
            self.assertNotIn('--mount', args)
            self.assertEqual(options['input'], relay_deny_policy._encoded(rows).encode('ascii'))
            return json.dumps(head, separators=(',', ':')).encode('ascii')

        with (patch.object(runtime.Runtime, '_relay_reset_image', return_value=('pinned-image', {'minimumProtocol': 6})),
              patch.object(runtime.Runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(runtime, '_docker_run', side_effect=fake_docker)):
            self.assertEqual(runner.relay_preaccept_reset_plan(installed, '2' * 64, '3' * 64,
                                                               head['operation'], {'rows': rows, 'policyDigest': digest}),
                             head)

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

        commit = relay_preaccept_plan.make_commit_request(binding, prior, successor, secret, nonce='2' * 64)
        receipt = {key: commit[key] for key in ('version', 'binding', 'head', 'operation', 'nonce', 'successor')}
        receipt['mac'] = _relay_host_mac(secret, 'pawtalk-relay-preaccept-commit-response-v1',
                                         relay_preaccept_plan._commit_fields(commit))
        self.assertEqual(relay_preaccept_plan.verify_commit_response(commit, receipt, secret), successor)
        tampered = dict(receipt, successor=dict(successor, digest='3' * 64))
        with self.assertRaisesRegex(ValueError, 'receipt changed'):
            relay_preaccept_plan.verify_commit_response(commit, tampered, secret)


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
        self.commit_mutate = None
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

    def run_relay_preaccept_commit_worker(self, state, request):
        self.assertEqual(state, self.installed)
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['authority']['pending'], request['successor'])
        self.assertTrue(release.has_relay_preaccept_evidence(self.directory))
        response = {key: request[key] for key in ('version', 'binding', 'head', 'operation', 'nonce', 'successor')}
        response['mac'] = controller._relay_host_mac(bytes.fromhex(request['key']),
                                                     'pawtalk-relay-preaccept-commit-response-v1',
                                                     relay_preaccept_plan._commit_fields(request))
        if self.commit_mutate:
            self.commit_mutate(response)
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

    def test_v4_host_startup_proves_retained_policy_but_launch_stays_closed(self):
        key = bytes.fromhex('01' + '00' * 31)
        floor = release.read_relay_recovery_floor(self.directory)
        floor['minimumProtocol'] = 4
        (self.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'partial v4 activation fence')
        config.save(self.manager.relay_recovery.path, floor)
        binding = {'project': self.project, 'relayId': self.relay_id, 'generation': self.generation}
        protected = {'generation': self.generation, 'head': self.head, 'pending': None}
        policy = SimpleNamespace(_read=lambda: protected,
                                 _require_confirmed_anchor=lambda generation, head: self.assertEqual(
                                     (generation, head), (self.generation, self.head)))
        with (patch.object(relay_deny_policy_bootstrap, 'read_key', return_value=key),
              patch.object(relay_deny_policy, 'RelayDenyPolicy', return_value=policy)):
            self.assertEqual(self.manager.relay_recovery.require_deny_policy_startup(
                self.installed, binding, floor), self.head)
        with self.assertRaisesRegex(ValueError, 'startup is not qualified'):
            release.require_compatible_relay_server(self.directory, self.installed, windows=False)

    def test_v5_host_startup_checks_both_migration_fences_and_policy(self):
        key = bytes.fromhex('01' + '00' * 31)
        floor = release.read_relay_recovery_floor(self.directory)
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                               {'compose': {'sha256:' + 'a' * 64: 5}, 'windows': {}}))
        floor['minimumProtocol'] = 5
        for marker in (release.RELAY_PREACCEPT_MARKER, release.RELAY_DECISION_MARKER):
            (self.directory / marker).write_bytes(b'protected migration fence')
        config.save(self.manager.relay_recovery.path, floor)
        binding = {'project': self.project, 'relayId': self.relay_id, 'generation': self.generation}
        protected = {'generation': self.generation, 'head': self.head, 'pending': None}
        policy = SimpleNamespace(_read=lambda: protected,
                                 _require_confirmed_anchor=lambda generation, head: self.assertEqual(
                                     (generation, head), (self.generation, self.head)))
        with (patch.object(relay_deny_policy_bootstrap, 'read_key', return_value=key),
              patch.object(relay_deny_policy, 'RelayDenyPolicy', return_value=policy)):
            self.assertEqual(self.manager.relay_recovery.require_deny_policy_startup(
                self.installed, binding, floor), self.head)
            (self.directory / release.RELAY_DECISION_MARKER).unlink()
            with self.assertRaises(ValueError):
                self.manager.relay_recovery.require_deny_policy_startup(self.installed, binding, floor)
        with self.assertRaises(ValueError):
            release.require_compatible_relay_server(self.directory, self.installed, windows=False)

    def test_v4_host_transition_keeps_exact_pending_head(self):
        floor = release.read_relay_recovery_floor(self.directory)
        floor['minimumProtocol'] = 4
        (self.directory / release.RELAY_PREACCEPT_MARKER).write_bytes(b'v4 migration fence')
        config.save(self.manager.relay_recovery.path, floor)
        successor = {'revision': 8, 'operation': 'a' * 64, 'digest': 'b' * 64}
        policy_digest = 'c' * 64
        state = {'project': self.project, 'relayId': self.relay_id, 'generation': self.generation,
                 'head': self.head, 'pending': None}
        def prepare(generation, prior, next_head, digest, *, change=None):
            self.assertEqual((generation, prior, next_head, digest, change),
                             (self.generation, self.head, successor, policy_digest, None))
            state['pending'] = {'generation': generation, 'head': next_head,
                                'policyDigest': digest, 'change': change}
        policy = SimpleNamespace(prepare=prepare, _read=lambda: state,
                                 reconcile_committed=lambda generation, head: state.update(head=head, pending=None))
        request = {'action': 'prepare', 'predecessor': self.head, 'successor': successor,
                   'policyDigest': policy_digest, 'change': None}
        recovery = self.manager.relay_recovery
        recovery._deny_policy_transition_runtime(policy, request, bytes.fromhex('01' + '00' * 31),
                                                  ('bound',), self.project, self.relay_id, self.generation,
                                                  time.monotonic() + 5, None)
        prepared = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(prepared['authority']['pending'], successor)
        request['action'] = 'finalize'
        recovery._deny_policy_transition_runtime(policy, request, bytes.fromhex('01' + '00' * 31),
                                                  ('bound',), self.project, self.relay_id, self.generation,
                                                  time.monotonic() + 5, None)
        completed = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(completed['authority']['committed'], successor)
        self.assertIsNone(completed['authority']['pending'])

    def test_stopped_migration_stages_host_and_remains_closed(self):
        key = bytes.fromhex('01' + '00' * 31)
        state = {'project': self.project, 'relayId': self.relay_id, 'generation': self.generation,
                 'head': self.head, 'pending': None}
        policy_digest = 'c' * 64
        def current(generation, head):
            self.assertEqual((generation, head), (self.generation, self.head))
            self.assertIsNone(state['pending'])
            return {'policyDigest': policy_digest}
        def prepare(generation, prior, successor, digest, *, change=None):
            self.assertEqual((generation, prior, digest, change),
                             (self.generation, self.head, policy_digest, None))
            expected = {'generation': generation, 'head': successor, 'policyDigest': digest, 'change': None}
            self.assertIn(state['pending'], (None, expected))
            state['pending'] = expected
        def reconcile(generation, head):
            self.assertEqual((generation, head), (self.generation, state['pending']['head']))
            state.update(head=head, pending=None)
        policy = SimpleNamespace(current=current, prepare=prepare, _read=lambda: state,
                                 reconcile_committed=reconcile)
        with (patch.object(relay_deny_policy_bootstrap, 'read_key', return_value=key),
              patch.object(relay_deny_policy, 'RelayDenyPolicy', return_value=policy)):
            self.commit_mutate = lambda response: response.update(mac='0' * 64)
            with self.assertRaisesRegex(ValueError, 'proof changed'):
                self.manager.establish_relay_preaccept_migration('a' * 64)
            pending_floor = release.read_relay_recovery_floor(self.directory)
            self.assertEqual(pending_floor['minimumProtocol'], 3)
            self.assertEqual(pending_floor['authority']['pending'], state['pending']['head'])
            with self.assertRaisesRegex(ValueError, 'startup is not qualified'):
                release.require_compatible_relay_server(self.directory, self.installed, windows=False)
            self.commit_mutate = None
            result = self.manager.establish_relay_preaccept_migration('a' * 64)
        self.assertEqual(result['status'], 'migrated-closed')
        self.assertEqual(result['head'], state['head'])
        floor = release.read_relay_recovery_floor(self.directory)
        self.assertEqual(floor['minimumProtocol'], 4)
        self.assertEqual(floor['authority']['committed'], state['head'])
        self.assertIsNone(floor['authority']['pending'])
        with self.assertRaisesRegex(ValueError, 'startup is not qualified'):
            release.require_compatible_relay_server(self.directory, self.installed, windows=False)


if __name__ == '__main__':
    unittest.main()
