"""Pinned installed Server F7 holder receipt checks."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))
from manager_relay_friend_decision_verify_test import Process, Runtime
from manager_relay_friend_decision_holder_lease_test import fixture
from pawtalk_manager.relay_friend_decision_holder_lease_verify import (
    verify_live_friend_decision_batch, verify_live_friend_decision_holder)


class FriendDecisionHolderLeaseVerifyTests(unittest.TestCase):
    def setUp(self):
        self.value = fixture()
        self.process = Process()
        self.runtime = Runtime(self.process)
        self.binding = {'project': self.value['scope']['project'],
                        'relayId': self.value['scope']['relayId'],
                        'generation': self.value['scope']['generationId'],
                        'runtimeId': 'a' * 32}
        self.state = {'project': self.binding['project'], 'volume': 'pawtalk-room'}
        self.calls = []

    def docker(self, *args, **options):
        self.calls.append(args)
        if args[:2] == ('image', 'inspect'):
            return (self.runtime.image + '\n').encode('ascii')
        request = json.loads(options['input'])
        return json.dumps({'schema': 1, 'nonce': request['nonce'],
                           'clientNonce': request['clientNonce'], 'head': request['head'],
                           'decision': self.value['decision'], 'holder': self.value['holder'],
                           'audienceCount': self.value['budget']['audienceCount'],
                           'expiresAtMs': self.value['expiresAtMs']}).encode('ascii')

    def verify(self, docker=None, **changes):
        inputs = dict(runtime=self.runtime, state=self.state, config={}, process=self.process,
                      binding=self.binding, scope=self.value['scope'], head=self.value['head'],
                      requester_id=self.value['decision']['requesterId'],
                      request_id=self.value['decision']['requestId'],
                      request_digest=self.value['decision']['friendRequestDigest'],
                      genesis_bytes=b'{}', holder_device_id=self.value['holder']['deviceId'],
                      client_nonce=self.value['clientNonce'], now_ms=self.value['issuedAtMs'])
        inputs.update(changes)
        with patch('pawtalk_manager.relay_friend_decision_holder_lease_verify._docker_run', docker or self.docker):
            return verify_live_friend_decision_holder(**inputs)

    def verify_batch(self, docker=None, **changes):
        decision = self.value['decision']
        inputs = dict(runtime=self.runtime, state=self.state, config={}, process=self.process,
                      binding=self.binding, scope=self.value['scope'], head=self.value['head'],
                      issuer_key=self.value['holder']['deviceKey'], requester_id=decision['requesterId'],
                      request_id=decision['requestId'], request_digest=decision['friendRequestDigest'],
                      genesis_bytes=b'{"version":2,"originProtocol":7}', client_nonce='9' * 64,
                      expires_at_ms=self.value['expiresAtMs'], now_ms=self.value['issuedAtMs'],
                      holders=[{'recipientDeviceId': key * 64, 'capabilityDigest': key * 64,
                                'clientNonce': key * 64} for key in ('1', '2')])
        inputs.update(changes)
        with patch('pawtalk_manager.relay_friend_decision_holder_lease_verify._docker_run',
                   docker or self.batch_docker):
            return verify_live_friend_decision_batch(**inputs)

    def batch_docker(self, *args, **options):
        if args[0] == 'image':
            return self.docker(*args, **options)
        self.assertEqual(args[-1], 'relay-friend-decision-holder-batch-verify-v8')
        request = json.loads(options['input'])
        self.assertEqual(request['genesisRaw'], '{"version":2,"originProtocol":7}')
        self.assertNotIn('opaqueBearer', options['input'].decode())
        return json.dumps({'verified': True, 'workerNonce': request['workerNonce'],
                           'requestClientNonce': request['requestClientNonce'],
                           'successor': request['expectedSuccessor'],
                           'audienceCount': len(request['holders']), 'markerDigest': 'a' * 64}).encode()

    def test_batch_verifier_rechecks_exact_process_and_all_markers(self):
        self.assertEqual(self.verify_batch(), 'a' * 64)
        self.assertEqual(self.process.checks, 4)
        self.assertEqual(self.runtime.volume_checks, 2)
        for field, altered in [('workerNonce', 'e' * 64), ('requestClientNonce', 'e' * 64),
                               ('verified', 1), ('audienceCount', 1), ('markerDigest', ''),
                               ('successor', {**self.value['head'], 'digest': 'e' * 64})]:
            def wrong(*args, **options):
                result = self.batch_docker(*args, **options)
                return json.dumps({**json.loads(result), field: altered}).encode() if args[0] == 'exec' else result
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify_batch(docker=wrong)
        with self.assertRaises(ValueError):
            self.verify_batch(holders=[{'opaqueBearer': 'x'}])

    def test_exact_pinned_worker_and_holder(self):
        decision, holder, audience, expiry = self.verify()
        self.assertEqual(decision, self.value['decision'])
        self.assertEqual(holder, self.value['holder'])
        self.assertEqual(audience, self.value['budget']['audienceCount'])
        self.assertEqual(expiry, self.value['expiresAtMs'])
        self.assertEqual(self.calls[1][-1], 'relay-friend-decision-holder-verify-v7')
        self.assertEqual(self.process.checks, 4)
        self.assertEqual(self.runtime.volume_checks, 2)

    def test_wrong_holder_or_changed_pinned_process_fails(self):
        def altered(*args, **options):
            answer = self.docker(*args, **options)
            if args[0] == 'exec':
                value = json.loads(answer)
                value['holder']['deviceId'] = 'f' * 64
                return json.dumps(value).encode()
            return answer
        with self.assertRaises(ValueError):
            self.verify(docker=altered)
        original = self.runtime.container(self.state, {})
        self.process.compose_epoch = ('f' * 64, 4321, '2026-12-29T12:00:00Z')
        self.runtime.container = lambda _state, _config: original
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
