"""Pinned image, process and volume checks for the Host snapshot verifier."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.relay_community_disclosure_verify import verify_live_projection


class Process:
    compose_epoch = ('a' * 64, 4321, '2026-12-29T12:00:00Z')

    def __init__(self):
        self.checks = 0

    def require_live(self):
        self.checks += 1


class Runtime:
    def __init__(self, process):
        self.process = process
        self.volume_checks = 0
        self.image = 'sha256:' + 'b' * 64

    def check_volume(self, state):
        self.volume_checks += 1

    def pinned_image(self, state):
        return 'pawtalk@example@' + self.image

    def container(self, state, config):
        return {'Id': self.process.compose_epoch[0], 'Image': self.image,
                'State': {'Pid': self.process.compose_epoch[1],
                          'StartedAt': self.process.compose_epoch[2],
                          'Running': True, 'Restarting': False, 'Paused': False},
                'Mounts': [{'Destination': '/data', 'Type': 'volume', 'Name': state['volume']}]}


class CommunityDisclosureVerifyTests(unittest.TestCase):
    def setUp(self):
        self.process = Process()
        self.runtime = Runtime(self.process)
        self.binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                        'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.scope = {'project': self.binding['project'], 'serverId': '5' * 32,
                      'cutoverDigest': '6' * 64, 'relayId': self.binding['relayId'],
                      'generationId': self.binding['generation']}
        self.head = {'sequence': 1, 'operationId': '7' * 64, 'authorityDigest': '8' * 64}
        self.state = {'project': self.binding['project'], 'volume': 'pawtalk-room'}
        self.calls = []

    def docker(self, *args, **options):
        self.calls.append(args)
        if args[:2] == ('image', 'inspect'):
            return (self.runtime.image + '\n').encode('ascii')
        if args[:2] != ('exec', '-i'):
            raise AssertionError('Unexpected Docker operation')
        request = json.loads(options['input'])
        schema = 2 if args[-1] == 'relay-community-disclosure-verify-legacy' else 1
        return json.dumps({'schema': schema, 'nonce': request['nonce'],
                           'head': request['head']}).encode('ascii')

    def verify(self, **overrides):
        inputs = dict(runtime=self.runtime, state=self.state, config={}, process=self.process,
                      binding=self.binding, scope=self.scope, head=self.head, action='observe')
        inputs.update(overrides)
        with patch('pawtalk_manager.relay_community_disclosure_verify._docker_run', self.docker):
            return verify_live_projection(**inputs)

    def test_exact_pinned_process_and_independent_worker(self):
        self.assertIs(self.verify(), True)
        self.assertEqual(self.process.checks, 4)
        self.assertEqual(self.runtime.volume_checks, 2)
        self.assertEqual(self.calls[1][:5], ('exec', '-i', 'a' * 64, '/pawtalk', 'serve'))

    def test_legacy_worker_is_distinct_and_receipt_schema_is_bound_to_migration(self):
        self.assertIs(self.verify(action='beginMigration'), True)
        self.assertEqual(self.calls[-1][-1], 'relay-community-disclosure-verify-legacy')
        self.calls.clear()
        def wrong_schema(*args, **options):
            if args[0] == 'image':
                return (self.runtime.image + '\n').encode('ascii')
            request = json.loads(options['input'])
            return json.dumps({'schema': 1, 'nonce': request['nonce'], 'head': request['head']}).encode('ascii')
        with patch('pawtalk_manager.relay_community_disclosure_verify._docker_run', wrong_schema):
            with self.assertRaisesRegex(ValueError, 'response changed'):
                verify_live_projection(self.runtime, self.state, {}, self.process,
                                       self.binding, self.scope, self.head, 'beginMigration')

    def test_wrong_scope_epoch_image_or_volume_never_reaches_worker(self):
        for changed in ({'scope': {**self.scope, 'generationId': '9' * 64}},
                        {'action': 'prepare'}, {'binding': {**self.binding, 'relayId': '9' * 64}}):
            self.calls.clear()
            with self.assertRaises(ValueError):
                self.verify(**changed)
            self.assertEqual(self.calls, [])
        original = self.runtime.container
        for mutation in ({'Image': 'sha256:' + 'c' * 64},
                         {'Mounts': [{'Destination': '/data', 'Type': 'bind', 'Name': self.state['volume']}]},
                         {'Id': 'c' * 64}):
            self.calls.clear()
            self.runtime.container = lambda state, config, mutation=mutation: {**original(state, config), **mutation}
            with self.assertRaises(ValueError):
                self.verify()
            self.assertEqual(len(self.calls), 1)  # image inspect only
        self.runtime.container = original

    def test_replayed_or_malformed_worker_receipt_fails_closed(self):
        def replay(*args, **options):
            if args[0] == 'image':
                return (self.runtime.image + '\n').encode('ascii')
            return json.dumps({'schema': 1, 'nonce': '0' * 64,
                               'head': self.head}).encode('ascii')
        with patch('pawtalk_manager.relay_community_disclosure_verify._docker_run', replay):
            with self.assertRaisesRegex(ValueError, 'response changed'):
                verify_live_projection(self.runtime, self.state, {}, self.process,
                                       self.binding, self.scope, self.head, 'observe')

    def test_restart_or_mount_change_after_worker_fails_closed(self):
        original = self.runtime.container
        for mutation in ({'Id': 'c' * 64}, {'Image': 'sha256:' + 'c' * 64},
                         {'Mounts': [{'Destination': '/data', 'Type': 'volume', 'Name': 'wrong'}]}):
            calls = 0
            def container(state, config):
                nonlocal calls
                calls += 1
                current = original(state, config)
                return current if calls == 1 else {**current, **mutation}
            self.runtime.container = container
            with self.assertRaisesRegex(ValueError, 'process changed'):
                self.verify()
            self.assertEqual(calls, 2)
        self.runtime.container = original

    def test_pinned_server_exits_after_worker_fails_closed(self):
        original = self.process.require_live
        def exit_after_worker():
            original()
            if self.process.checks == 3:
                raise ValueError('Relay Server process exited')
        self.process.require_live = exit_after_worker
        with self.assertRaisesRegex(ValueError, 'exited'):
            self.verify()


if __name__ == '__main__':
    unittest.main()
