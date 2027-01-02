"""Authenticated F7 lease framing remains separate from live Host authority."""

import base64
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_friend_decision_holder_lease_runtime import (
    REQUEST_DOMAIN, _genesis_bytes, request_fields)
from manager_relay_friend_decision_holder_lease_test import fixture


class FriendDecisionHolderLeaseRuntimeTests(unittest.TestCase):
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
