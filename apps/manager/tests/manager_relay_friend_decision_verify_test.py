"""Pinned live v5 decision worker and exact receipt checks."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.relay_friend_decision_verify import verify_live_friend_decision


class Process:
    compose_epoch = ('a' * 64, 4321, '2026-12-29T12:00:00Z')

    def __init__(self):
        self.checks = 0

    def require_live(self):
        self.checks += 1


class Runtime:
    def __init__(self, process):
        self.process = process
        self.image = 'sha256:' + 'b' * 64
        self.volume_checks = 0

    def check_volume(self, _state):
        self.volume_checks += 1

    def pinned_image(self, _state):
        return 'pawtalk@example@' + self.image

    def container(self, state, _config):
        return {'Id': self.process.compose_epoch[0], 'Image': self.image,
                'State': {'Pid': self.process.compose_epoch[1],
                          'StartedAt': self.process.compose_epoch[2],
                          'Running': True, 'Restarting': False, 'Paused': False},
                'Mounts': [{'Destination': '/data', 'Type': 'volume', 'Name': state['volume']}]}


class FriendDecisionVerifyTests(unittest.TestCase):
    def setUp(self):
        self.process = Process()
        self.runtime = Runtime(self.process)
        self.binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                        'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.scope = {'project': self.binding['project'], 'serverId': '5' * 32,
                      'cutoverDigest': '6' * 64, 'relayId': self.binding['relayId'],
                      'generationId': self.binding['generation']}
        self.head = {'revision': 3, 'operation': '7' * 64, 'digest': '8' * 64}
        self.state = {'project': self.binding['project'], 'volume': 'pawtalk-room'}
        self.decision = {'requesterId': '9' * 64, 'requestId': 'a' * 64,
                         'friendRequestDigest': 'b' * 64, 'recipientId': 'c' * 64,
                         'currentDeviceId': 'd' * 64, 'epoch': 1, 'headDigest': 'e' * 64,
                         'phase': 'ACTIVE', 'pendingDigest': '', 'ackDigest': '', 'closedAtMs': 0}
        self.client_nonce = 'f' * 64
        self.calls = []

    def docker(self, *args, **options):
        self.calls.append(args)
        if args[:2] == ('image', 'inspect'):
            return (self.runtime.image + '\n').encode('ascii')
        request = json.loads(options['input'])
        return json.dumps({'schema': 1, 'nonce': request['nonce'],
                           'clientNonce': request['clientNonce'], 'head': request['head'],
                           'decision': self.decision}).encode('ascii')

    def verify(self, docker=None, **overrides):
        inputs = dict(runtime=self.runtime, state=self.state, config={}, process=self.process,
                      binding=self.binding, scope=self.scope, head=self.head,
                      requester_id=self.decision['requesterId'], request_id=self.decision['requestId'],
                      request_digest=self.decision['friendRequestDigest'], client_nonce=self.client_nonce)
        inputs.update(overrides)
        with patch('pawtalk_manager.relay_friend_decision_verify._docker_run', docker or self.docker):
            return verify_live_friend_decision(**inputs)

    def test_exact_pinned_process_and_worker_row(self):
        self.assertEqual(self.verify(), self.decision)
        self.assertEqual(self.calls[1][:5], ('exec', '-i', 'a' * 64, '/pawtalk', 'serve'))
        self.assertEqual(self.calls[1][-1], 'relay-friend-decision-verify')
        self.assertEqual(self.runtime.volume_checks, 2)
        self.assertEqual(self.process.checks, 4)

    def test_v6_uses_distinct_worker_and_requires_schema2_receipt(self):
        def worker(*args, **options):
            self.calls.append(args)
            if args[0] == 'image':
                return (self.runtime.image + '\n').encode('ascii')
            request = json.loads(options['input'])
            return json.dumps({'schema': 2, 'nonce': request['nonce'],
                               'clientNonce': request['clientNonce'], 'head': request['head'],
                               'decision': self.decision}).encode('ascii')
        self.assertEqual(self.verify(docker=worker, version=2), self.decision)
        self.assertEqual(self.calls[1][-1], 'relay-friend-decision-verify-v6')
        with self.assertRaises(ValueError):
            self.verify(version=2)

    def test_v7_uses_distinct_worker_and_requires_schema3_receipt(self):
        def worker(*args, **options):
            self.calls.append(args)
            if args[0] == 'image':
                return (self.runtime.image + '\n').encode('ascii')
            request = json.loads(options['input'])
            return json.dumps({'schema': 3, 'nonce': request['nonce'],
                               'clientNonce': request['clientNonce'], 'head': request['head'],
                               'decision': self.decision}).encode('ascii')
        self.assertEqual(self.verify(docker=worker, version=3), self.decision)
        self.assertEqual(self.calls[1][-1], 'relay-friend-decision-verify-v7')
        with self.assertRaises(ValueError):
            self.verify(version=3)

    def test_v8_uses_distinct_worker_and_requires_schema4_receipt(self):
        def worker(*args, **options):
            self.calls.append(args)
            if args[0] == 'image':
                return (self.runtime.image + '\n').encode('ascii')
            request = json.loads(options['input'])
            return json.dumps({'schema': 4, 'nonce': request['nonce'],
                               'clientNonce': request['clientNonce'], 'head': request['head'],
                               'decision': self.decision}).encode('ascii')
        self.assertEqual(self.verify(docker=worker, version=4), self.decision)
        self.assertEqual(self.calls[1][-1], 'relay-friend-decision-verify-v8')
        with self.assertRaises(ValueError):
            self.verify(version=4)

    def test_wrong_scope_mount_or_worker_row_fails_closed(self):
        with self.assertRaises(ValueError):
            self.verify(scope={**self.scope, 'generationId': '0' * 64})
        self.assertEqual(self.calls, [])
        original = self.runtime.container
        self.runtime.container = lambda state, config: {**original(state, config), 'Image': 'sha256:' + '0' * 64}
        with self.assertRaises(ValueError):
            self.verify()
        self.assertEqual(len(self.calls), 1)
        self.runtime.container = original
        self.decision = {**self.decision, 'epoch': 0}
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_request_or_replayed_nonce_fails_closed(self):
        with self.assertRaises(ValueError):
            self.verify(request_id='0' * 64)
        self.calls.clear()
        def replay(*args, **options):
            if args[0] == 'image':
                return (self.runtime.image + '\n').encode('ascii')
            request = json.loads(options['input'])
            return json.dumps({'schema': 1, 'nonce': '0' * 64,
                               'clientNonce': request['clientNonce'], 'head': request['head'],
                               'decision': self.decision}).encode('ascii')
        with self.assertRaises(ValueError):
            self.verify(docker=replay)


if __name__ == '__main__':
    unittest.main()
