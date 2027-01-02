"""Authenticated F7 lease framing remains separate from live Host authority."""

import base64
import json
from unittest.mock import patch
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))
from pawtalk_manager.controller import _decode_relay_host_request, _relay_host_mac
from pawtalk_manager.relay_friend_decision_holder_lease_runtime import (
    BATCH_REQUEST_DOMAIN, BATCH_RESPONSE_DOMAIN, REQUEST_DOMAIN, _genesis_bytes, batch_response, request_fields)
from manager_relay_friend_decision_holder_lease_test import fixture


class FriendDecisionHolderLeaseRuntimeTests(unittest.TestCase):
    def test_batch_authenticates_all_seventeen_holders_without_widening_other_operations(self):
        value = fixture()
        scope, head, decision = value['scope'], value['head'], value['decision']
        binding = {'project': scope['project'], 'relayId': scope['relayId'],
                   'generation': scope['generationId'], 'runtimeId': 'a' * 32}
        secret = bytes(range(1, 33))
        holders = [{'recipientDeviceId': f'{index:064x}', 'capabilityDigest': f'{index + 17:064x}',
                    'clientNonce': f'{index + 34:064x}'} for index in range(1, 18)]
        now = value['issuedAtMs']
        request = {'version': 1, 'binding': binding, 'scope': scope, 'head': head,
                   'requesterId': decision['requesterId'], 'requestId': decision['requestId'],
                   'friendRequestDigest': decision['friendRequestDigest'], 'holders': holders,
                   'genesisBytes': 'e30', 'clientNonce': 'a' * 64, 'nonce': 'b' * 64,
                   'issuedAtMs': now, 'expiresAtMs': now + 5000, 'leaseExpiresAtMs': now + 30000}
        fields = (binding['project'], binding['relayId'], binding['generation'], binding['runtimeId'],
                  scope['serverId'], scope['cutoverDigest'], str(head['revision']), head['operation'],
                  head['digest'], request['requesterId'], request['requestId'], request['friendRequestDigest'],
                  request['genesisBytes'], '17', *(field for item in holders for field in item.values()),
                  request['clientNonce'], request['nonce'], str(now), str(now + 5000), str(now + 30000))
        request['mac'] = _relay_host_mac(secret, BATCH_REQUEST_DOMAIN, fields)
        wire = json.dumps({'operation': 'friend-decision-holder-batch-v8', 'request': request}).encode()
        self.assertGreater(len(wire), 4096)
        self.assertEqual(_decode_relay_host_request(wire)[1], request)
        with self.assertRaises(ValueError):
            _decode_relay_host_request(wire.replace(b'holder-batch-v8', b'holder-lease-v7'))
        with patch('pawtalk_manager.relay_friend_decision_holder_lease_issue.attest_committed_holder_batch',
                   return_value={'signature': 'a' * 86}) as attest:
            response = batch_response(None, binding, request, secret, now, 0, None, None)
            self.assertEqual(response['mac'], _relay_host_mac(secret, BATCH_RESPONSE_DOMAIN,
                                                               (*fields, 'a' * 86)))
            for change in ({'holders': holders[:-1]}, {'leaseExpiresAtMs': now + 40000},
                           {'clientNonce': 'c' * 64}, {'nonce': 'd' * 64}):
                with self.assertRaises(ValueError):
                    batch_response(None, binding, {**request, **change}, secret, now, 0, None, None)
            attest.assert_called_once()

    def test_exact_mac_binds_holder_genesis_and_capability(self):
        value = fixture()
        secret = bytes(range(1, 33))
        binding = {'project': value['scope']['project'], 'relayId': value['scope']['relayId'],
                   'generation': value['scope']['generationId'], 'runtimeId': 'a' * 32}
        request = {'version': 1, 'binding': binding, 'scope': value['scope'], 'head': value['head'],
                   'requesterId': value['decision']['requesterId'],
                   'requestId': value['decision']['requestId'],
                   'friendRequestDigest': value['decision']['friendRequestDigest'],
                   'genesisBytes': base64.urlsafe_b64encode(b'{}').rstrip(b'=').decode(),
                   'holderDeviceId': value['holder']['deviceId'],
                   'capabilityDigest': value['capabilityDigest'],
                   'clientNonce': value['clientNonce'], 'nonce': 'c' * 64,
                   'issuedAtMs': value['issuedAtMs'], 'expiresAtMs': value['issuedAtMs'] + 5000,
                   'mac': '0' * 64}
        fields = (binding['project'], binding['relayId'], binding['generation'], binding['runtimeId'],
                  value['scope']['serverId'], value['scope']['cutoverDigest'], '7',
                  value['head']['operation'], value['head']['digest'], request['requesterId'],
                  request['requestId'], request['friendRequestDigest'], request['genesisBytes'],
                  request['holderDeviceId'], request['capabilityDigest'], request['clientNonce'],
                  request['nonce'], str(request['issuedAtMs']), str(request['expiresAtMs']))
        request['mac'] = _relay_host_mac(secret, REQUEST_DOMAIN, fields)
        self.assertEqual(request_fields(binding, request, secret, request['issuedAtMs'])[2], fields)
        for field, altered in (('holderDeviceId', 'f' * 64),
                               ('capabilityDigest', 'f' * 64),
                               ('genesisBytes', base64.urlsafe_b64encode(b'{ }').rstrip(b'=').decode()),
                               ('expiresAtMs', request['expiresAtMs'] - 1)):
            changed = {**request, field: altered}
            with self.assertRaises(ValueError):
                request_fields(binding, changed, secret, request['issuedAtMs'])
        with self.assertRaises(ValueError):
            _genesis_bytes('not+base64')


if __name__ == '__main__':
    unittest.main()
