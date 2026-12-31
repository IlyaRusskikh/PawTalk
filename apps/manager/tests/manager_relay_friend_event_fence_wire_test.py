"""The F7 Host must not sign a stale, replayed or incomplete fence read."""

from copy import deepcopy
from pathlib import Path
import json
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_friend_event_fence_wire import (_DOMAIN, _fields, decode_response,
                                                            encode_request, make_request, verify_response)
from pawtalk_manager.relay_friend_event_fence_live import begin, finish


class EventFenceWireTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(1, 33))
        self.binding = {'project': 'pawtalk-012345abcdef', 'relayId': 'a' * 64,
                        'generation': 'b' * 64, 'runtimeId': 'c' * 32}
        self.scope = {'project': self.binding['project'], 'serverId': 'd' * 32,
                      'cutoverDigest': 'e' * 64, 'relayId': self.binding['relayId'],
                      'generationId': self.binding['generation']}
        self.head = {'revision': 10, 'operation': 'f' * 64, 'digest': '1' * 64}
        self.lineage = {
            'predecessorHead': {'revision': 8, 'operation': '2' * 64, 'digest': '3' * 64},
            'transitionHead': {'revision': 9, 'operation': '4' * 64, 'digest': '5' * 64},
            'approvalDigest': '6' * 64}
        self.now = 1800000000000

    def request(self):
        return make_request(self.binding, self.scope, self.head, self.lineage,
                            '7' * 64, '8' * 64, '9' * 64, self.key, self.now,
                            nonce='0' * 64)

    def reply(self, request):
        reply = {key: value for key, value in request.items() if key != 'key'}
        reply.update(decisionHeadDigest='a' * 64, currentDecisionHeadDigest='b' * 64,
                     audienceDigest='c' * 64, phase='COMPLETE', receiptCount=2,
                     receiptsRoot='d' * 64, evidenceDigest='e' * 64)
        reply['mac'] = _relay_host_mac(self.key, _DOMAIN + 'response-v1', _fields(reply, True))
        return reply

    def test_exact_complete_and_one_use_nonce(self):
        request = self.request()
        reply = self.reply(request)
        self.assertTrue(encode_request(request).endswith(b'\n'))
        self.assertEqual(decode_response(json.dumps(reply).encode() + b'\n'), reply)
        self.assertEqual(request['mac'], '1833b5cc24b0673641895871c3085719dbeab6f959d98be283cc2e77b599b51e')
        self.assertEqual(reply['mac'], '7aee5084adcdf440eb912cae1e581c8e1e762f6bd716029e89ccb060c35535fa')
        pending = {request['nonce']}

        def consume(nonce):
            if nonce not in pending:
                return False
            pending.remove(nonce)
            return True

        self.assertEqual(verify_response(request, reply, self.key, self.now + 1, consume)['phase'],
                         'COMPLETE')
        with self.assertRaises(ValueError):
            verify_response(request, reply, self.key, self.now + 2, consume)

    def test_rejects_stale_incomplete_and_changed_scope(self):
        request = self.request()
        reply = self.reply(request)
        for change in (lambda r: r.update(phase='PENDING'),
                       lambda r: r.update(phase='CLOSED'),
                       lambda r: r.update(audienceDigest='f' * 64),
                       lambda r: r['scope'].update(serverId='f' * 32),
                       lambda r: r.update(key=self.key.hex())):
            changed = deepcopy(reply)
            change(changed)
            with self.assertRaises(ValueError):
                verify_response(request, changed, self.key, self.now + 1, lambda _: True)
        with self.assertRaises(ValueError):
            verify_response(request, reply, self.key, request['expiresAtMs'], lambda _: True)
        duplicate = json.dumps(reply).replace('"phase": "COMPLETE"',
                                              '"phase": "COMPLETE", "phase": "COMPLETE"')
        with self.assertRaises(ValueError):
            decode_response(duplicate.encode() + b'\n')

    def test_live_challenge_exact_vector_and_replay(self):
        opening = self.request()
        opening.pop('key')
        opening['mac'] = _relay_host_mac(self.key,
            'pawtalk-relay-friend-event-fence-live-begin-request-v1', _fields(opening))
        self.assertEqual(opening['mac'], '033025ab19f44946cd10400031eea0c389f8cdb03ed83159f9ee0d4dcfc3f3b1')
        answer, pending = begin(opening, self.key, self.now, challenge='2' * 64)
        self.assertEqual(answer['expiresAtMs'], self.now + 4000)
        self.assertEqual(answer['mac'], 'f3b2d0b7cf32244b3801d7d9c882c1b47b98ebd29e08ee57146333e4acf4d663')
        closing = self.reply(opening)
        closing['challenge'] = answer['challenge']
        closing['expiresAtMs'] = answer['expiresAtMs']
        fields = _fields(closing, True)
        fields = (*fields[:-7], closing['challenge'], *fields[-7:])
        closing['mac'] = _relay_host_mac(self.key,
            'pawtalk-relay-friend-event-fence-live-finish-request-v1', fields)
        self.assertEqual(closing['mac'], 'fc9403c57a04bdf998f7bc4fe58a16aec0aaf840b4ed8281fb4d65842be0666a')
        evidence, receipt = finish(closing, pending, self.key, self.now + 1)
        self.assertEqual(evidence['phase'], 'COMPLETE')
        self.assertEqual(receipt['mac'], '7cafcde0c912da446f40714c4e0e3150d14c8e9d9f257118e2283ff3a41a4eed')
        with self.assertRaises(ValueError):
            finish(closing, pending, self.key, self.now + 2)
        _, second = begin(opening, self.key, self.now, challenge='2' * 64)
        foreign = deepcopy(closing)
        foreign['eventDigest'] = 'f' * 64
        fields = _fields(foreign, True)
        fields = (*fields[:-7], foreign['challenge'], *fields[-7:])
        foreign['mac'] = _relay_host_mac(self.key,
            'pawtalk-relay-friend-event-fence-live-finish-request-v1', fields)
        with self.assertRaises(ValueError):
            finish(foreign, second, self.key, self.now + 1)
        with self.assertRaises(ValueError):
            finish(closing, second, self.key, self.now + 2)


if __name__ == '__main__':
    unittest.main()
