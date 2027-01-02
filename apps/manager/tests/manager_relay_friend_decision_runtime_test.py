"""Clean v5 Host floor and authenticated friend decision observation."""

import hmac
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.controller import RelayRecoveryAuthority, _relay_host_mac, _decode_relay_host_request
from pawtalk_manager.relay_friend_decision_runtime import (REQUEST_DOMAIN, RESPONSE_DOMAIN,
    REQUEST_DOMAIN_V2, RESPONSE_DOMAIN_V2, REQUEST_DOMAIN_V3, RESPONSE_DOMAIN_V3,
    REQUEST_DOMAIN_V4, RESPONSE_DOMAIN_V4, request_fields, response)


class FriendDecisionRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.authority = RelayRecoveryAuthority(Path(self.temporary.name))
        self.authority._require_admin = lambda: None
        self.binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                        'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.scope = {'project': self.binding['project'], 'serverId': '5' * 32,
                      'cutoverDigest': '6' * 64, 'relayId': self.binding['relayId'],
                      'generationId': self.binding['generation']}
        self.head = {'revision': 3, 'operation': '7' * 64, 'digest': '8' * 64}
        self.floor = {'minimumProtocol': 5, 'authority': {'committed': self.head,
                      'pending': None, 'generation': self.binding['generation'],
                      'relayId': self.binding['relayId']}}
        self.authority._read = lambda *args, **kwargs: self.floor
        self.secret = b'k' * 32
        self.now = 1800000000000
        self.decision = {'requesterId': '9' * 64, 'requestId': 'a' * 64,
                         'friendRequestDigest': 'b' * 64, 'recipientId': 'c' * 64,
                         'currentDeviceId': 'd' * 64, 'epoch': 1, 'headDigest': 'e' * 64,
                         'phase': 'ACTIVE', 'pendingDigest': '', 'ackDigest': '', 'closedAtMs': 0}
        self.calls = []
        self.policy_changed = False
        self.authority._friend_decision_verifier = self.verify_row
        self.authority._friend_decision_signer = self.sign

    def verify_row(self, *args):
        self.calls.append('verify')
        self.assertEqual(args, (self.scope, self.head, self.decision['requesterId'],
                                self.decision['requestId'], self.decision['friendRequestDigest'], 'f' * 64))
        return self.decision

    def sign(self, scope, head, decision, nonce, expires):
        self.calls.append('sign')
        return {'schema': 1, 'scope': scope, 'head': head, 'decision': decision,
                'clientNonce': nonce, 'expiresAtMs': expires,
                'issuerKeyId': '0' * 64, 'signature': 'A' * 86}

    def request(self):
        req = {'version': 1, 'binding': self.binding, 'scope': self.scope, 'head': self.head,
               'requesterId': self.decision['requesterId'], 'requestId': self.decision['requestId'],
               'friendRequestDigest': self.decision['friendRequestDigest'], 'clientNonce': 'f' * 64,
               'nonce': '0' * 64, 'issuedAtMs': self.now, 'expiresAtMs': self.now + 4000}
        fields = (*self.binding.values(), self.scope['serverId'], self.scope['cutoverDigest'],
                  '3', self.head['operation'], self.head['digest'], req['requesterId'],
                  req['requestId'], req['friendRequestDigest'], req['clientNonce'], req['nonce'],
                  str(req['issuedAtMs']), str(req['expiresAtMs']))
        req['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN, fields)
        return req, fields

    def observe(self, request=None):
        req, fields = self.request()
        if request is not None:
            req = request
        class Policy:
            def _read(_self):
                return {'generation': self.binding['generation'], 'head': self.head,
                        'pending': self.head if self.policy_changed else None}
            def _require_confirmed_anchor(_self, generation, head):
                self.assertEqual((generation, head), (self.binding['generation'], self.head))
        with patch('pawtalk_manager.relay_deny_policy_bootstrap.read_key', return_value=b'k' * 32), \
             patch('pawtalk_manager.relay_deny_policy.RelayDenyPolicy', return_value=Policy()):
            result = self.authority.observe_friend_decision_runtime(self.binding, req, self.secret,
                self.now, _require_live=lambda: self.calls.append('live'))
        return result, fields

    def test_clean_v5_checks_live_row_before_signing(self):
        result, fields = self.observe()
        self.assertEqual(result['version'], 1)
        self.assertEqual(result['attestation']['decision'], self.decision)
        self.assertTrue(hmac.compare_digest(result['mac'], _relay_host_mac(self.secret,
            RESPONSE_DOMAIN, (*fields, result['attestation']['signature']))))
        self.assertLess(self.calls.index('verify'), self.calls.index('sign'))
        self.assertGreaterEqual(self.calls.count('live'), 3)

    def test_v8_codec_requires_distinct_domain_and_signed_lineage(self):
        request, fields = self.request()
        lineage = {'predecessorHead': {'revision': 1, 'operation': '1' * 64, 'digest': '2' * 64},
                   'transitionHead': {'revision': 2, 'operation': '3' * 64, 'digest': '4' * 64},
                   'approvalDigest': '5' * 64}
        request['version'] = 4
        request['lineage'] = lineage
        fields = (*fields[:9], '1', '1' * 64, '2' * 64, '2', '3' * 64, '4' * 64,
                  '5' * 64, *fields[9:])
        request['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN_V4, fields)
        scope, head, checked = request_fields(self.binding, request, self.secret, self.now)
        self.assertEqual((scope, head, checked), (self.scope, self.head, fields))
        attestation = {'schema': 4, 'scope': scope, 'head': head, 'lineage': lineage,
                       'decision': self.decision, 'clientNonce': request['clientNonce'],
                       'expiresAtMs': request['expiresAtMs'], 'issuerKeyId': '0' * 64,
                       'signature': 'A' * 86}
        result = response(request, fields, self.secret, attestation)
        self.assertEqual(result['mac'], _relay_host_mac(self.secret, RESPONSE_DOMAIN_V4,
                                                       (*fields, attestation['signature'])))
        with self.assertRaises(ValueError):
            request_fields(self.binding, {**request, 'version': 3}, self.secret, self.now)
        without_hint = {key: value for key, value in request.items() if key != 'lineage'}
        with self.assertRaises(ValueError):
            request_fields(self.binding, without_hint, self.secret, self.now)
        # Live Go requests omit this hint. The MAC covers the exact shorter
        # frame and the Host's response must still carry its signed lineage.
        short_fields = (*fields[:9], *fields[16:])
        without_hint['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN_V4, short_fields)
        self.assertEqual(request_fields(self.binding, without_hint, self.secret, self.now),
                         (self.scope, self.head, short_fields))
        signed = response(without_hint, short_fields, self.secret, attestation)
        self.assertEqual(signed['attestation']['lineage'], lineage)
        with self.assertRaises(ValueError):
            response(without_hint, short_fields, self.secret,
                     {key: value for key, value in attestation.items() if key != 'lineage'})
        with self.assertRaises(ValueError):
            response(request, fields, self.secret, {**attestation, 'schema': 3})
        with self.assertRaises(ValueError):
            response(request, fields, self.secret,
                     {key: value for key, value in attestation.items() if key != 'lineage'})

    def test_clean_v6_requires_v2_mac_worker_and_signature(self):
        request, fields = self.request()
        request['version'] = 2
        request['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN_V2, fields)
        self.assertEqual(_decode_relay_host_request(json.dumps(
            {'operation': 'friend-decision-observe-v6', 'request': request}).encode())[0],
            'friend-decision-observe-v6')
        self.floor = {**self.floor, 'minimumProtocol': 6}
        self.authority._friend_decision_verifier = lambda *args: self.decision if args[-1] == 2 else None
        self.authority._friend_decision_signer = lambda scope, head, decision, nonce, expires, version: {
            'schema': version, 'scope': scope, 'head': head, 'decision': decision,
            'clientNonce': nonce, 'expiresAtMs': expires, 'issuerKeyId': '0' * 64,
            'signature': 'A' * 86}
        result, _ = self.observe(request)
        self.assertEqual(result['version'], 2)
        self.assertEqual(result['attestation']['schema'], 2)
        self.assertEqual(result['mac'], _relay_host_mac(self.secret, RESPONSE_DOMAIN_V2,
            (*fields, result['attestation']['signature'])))
        request['version'] = 1
        request['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN, fields)
        with self.assertRaises(ValueError):
            self.observe(request)

    def test_clean_v7_requires_host_retained_lineage_and_v3_mac(self):
        request, fields = self.request()
        request['version'] = 3
        request['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN_V3, fields)
        self.assertEqual(_decode_relay_host_request(json.dumps(
            {'operation': 'friend-decision-observe-v7', 'request': request}).encode())[0],
            'friend-decision-observe-v7')
        self.floor = {**self.floor, 'minimumProtocol': 7}
        prior = {'revision': 2, 'operation': '1' * 64, 'digest': '2' * 64}
        lineage = {'predecessorHead': prior, 'transitionHead': self.head,
                   'approvalDigest': '3' * 64}
        marker = {'predecessor': prior, 'successor': self.head,
                  'approvalDigest': lineage['approvalDigest']}
        self.authority._friend_decision_verifier = lambda *args: self.decision if args[-1] == 3 else None
        self.authority._friend_decision_signer = lambda scope, head, decision, nonce, expires, version, retained: {
            'schema': version, 'scope': scope, 'head': head, 'lineage': retained,
            'decision': decision, 'clientNonce': nonce, 'expiresAtMs': expires,
            'issuerKeyId': '0' * 64, 'signature': 'A' * 86}
        with self.assertRaisesRegex(ValueError, 'not qualified'):
            self.observe(request)
        with patch('pawtalk_manager.controller._F7_FRIEND_DECISION_HOST_QUALIFIED', True), \
             patch('pawtalk_manager.controller.read_relay_installation',
                   return_value={'project': self.scope['project']}), \
             patch('pawtalk_manager.relay_v2_budget_migration.qualified_host_checkpoint',
                   return_value=(marker, {}, b'key', '1024', {'successor': self.head})):
            result, _ = self.observe(request)
            self.assertEqual(result['version'], 3)
            self.assertEqual(result['attestation']['lineage'], lineage)
            self.assertEqual(result['mac'], _relay_host_mac(self.secret, RESPONSE_DOMAIN_V3,
                (*fields, result['attestation']['signature'])))
            request['lineage'] = {**lineage, 'approvalDigest': '4' * 64}
            lineage_fields = (*fields[:9], str(prior['revision']), prior['operation'], prior['digest'],
                              str(self.head['revision']), self.head['operation'], self.head['digest'],
                              '4' * 64, *fields[9:])
            request['mac'] = _relay_host_mac(self.secret, REQUEST_DOMAIN_V3, lineage_fields)
            with self.assertRaises(ValueError):
                self.observe(request)

    def test_dirty_host_or_bad_mac_never_signs(self):
        request, _ = self.request()
        request['mac'] = '0' * 64
        with self.assertRaises(ValueError):
            self.observe(request)
        self.assertNotIn('sign', self.calls)
        for mutation in ({'minimumProtocol': 4}, {'authority': {**self.floor['authority'], 'pending': self.head}},
                         {'authority': {**self.floor['authority'], 'quarantined': True}}):
            self.calls.clear()
            prior = self.floor
            self.floor = {**prior, **mutation}
            with self.assertRaises(ValueError):
                self.observe()
            self.assertNotIn('sign', self.calls)
            self.floor = prior

    def test_policy_change_between_worker_and_response_is_rejected(self):
        original = self.sign
        def changed(*args):
            artifact = original(*args)
            self.policy_changed = True
            return artifact
        self.authority._friend_decision_signer = changed
        with self.assertRaisesRegex(ValueError, 'policy changed'):
            self.observe()


if __name__ == '__main__':
    unittest.main()
