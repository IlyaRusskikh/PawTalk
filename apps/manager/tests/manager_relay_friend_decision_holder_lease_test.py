"""Exact type-neutral F7 Host lease frame and protected signer."""

import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))
from pawtalk_manager.relay_community_disclosure_attestation import provision_host_key
from pawtalk_manager.relay_friend_decision_holder_lease import (
    committed_batch_frame, lease_frame, sign_committed_batch, sign_holder_lease)


def fixture():
    device = bytes([0x72] * 32)
    holder = {'deviceId': hashlib.sha256(device).hexdigest(),
              'deviceKey': base64.urlsafe_b64encode(device).rstrip(b'=').decode(),
              'rosterHead': '0' * 64,
              'signalPublicKey': base64.urlsafe_b64encode(b'\x05' + bytes(32)).rstrip(b'=').decode(),
              'grantCommitment': '1' * 64}
    head = {'revision': 7, 'operation': '5' * 64, 'digest': '6' * 64}
    lineage = {'predecessorHead': {'revision': 6, 'operation': '7' * 64, 'digest': '8' * 64},
               'transitionHead': head, 'approvalDigest': '9' * 64}
    return {'schema': 1,
            'scope': {'project': 'pawtalk-012345abcdef', 'serverId': '1' * 32,
                      'cutoverDigest': '2' * 64, 'relayId': '3' * 64,
                      'generationId': '4' * 64},
            'head': head, 'lineage': lineage,
            'decision': {'requesterId': 'a' * 64, 'requestId': 'b' * 64,
                         'friendRequestDigest': 'c' * 64, 'recipientId': 'd' * 64,
                         'currentDeviceId': 'e' * 64, 'epoch': 2, 'headDigest': 'f' * 64,
                         'phase': 'ACTIVE', 'pendingDigest': '', 'ackDigest': '', 'closedAtMs': 0},
            'holder': holder, 'capabilityDigest': '2' * 64, 'clientNonce': '3' * 64,
            'budget': {'audienceCount': 2, 'maxCapabilitiesPerRequest': 7,
                       'maxEventsPerCapability': 16, 'maxEnvelopeBytes': 3072,
                       'maxReservedBytes': 1048576, 'maxCapabilityLifetimeMs': 900000},
            'issuedAtMs': 1800000000000, 'expiresAtMs': 1800000029999,
            'issuerKeyId': '4' * 64}


class FriendDecisionHolderLeaseTests(unittest.TestCase):
    def test_type_neutral_frame_rejects_changed_holder_and_expiry(self):
        value = fixture()
        frame = lease_frame(value)
        self.assertEqual(hashlib.sha256(frame).hexdigest(),
                         'df9a0d8fb18d1275907f16610aa5c16a2b112e774d0f2f1ca8967ce81b283915')
        self.assertIn(b'pawtalk-friend-decision-holder-lease-v1', frame)
        self.assertNotIn(b'withdraw', frame)
        self.assertNotIn(b'deadline', frame)
        changed = dict(value)
        changed['holder'] = {**value['holder'], 'grantCommitment': '5' * 64}
        self.assertNotEqual(lease_frame(changed), frame)
        with self.assertRaises(ValueError):
            lease_frame({**value, 'expiresAtMs': value['issuedAtMs'] + 30001})
        with self.assertRaises(ValueError):
            lease_frame({**value, 'holder': {**value['holder'], 'deviceId': '5' * 64}})
        with self.assertRaises(ValueError):
            lease_frame({**value, 'budget': {**value['budget'], 'maxCapabilitiesPerRequest': 38}})
        with self.assertRaises(ValueError):
            lease_frame({**value, 'budget': {**value['budget'], 'maxReservedBytes': 1 << 31}})


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('node'), 'requires Linux Host signer and Node')
class FriendDecisionHolderLeaseSignerTests(unittest.TestCase):
    def test_committed_batch_signature_binds_the_exact_markers_and_successor(self):
        value = fixture()
        with TemporaryDirectory() as home:
            identity = provision_host_key(home)
            decision = value['decision']
            artifact = sign_committed_batch(home, identity, value['scope'], value['head'],
                decision['requesterId'], decision['requestId'], decision['friendRequestDigest'],
                'a' * 64, 'b' * 64, 2, time.time_ns() // 1_000_000 + 5000)
            signature = artifact.pop('signature')
            frames = [committed_batch_frame(artifact), committed_batch_frame({**artifact, 'markerDigest': 'c' * 64}),
                      committed_batch_frame({**artifact, 'head': {**artifact['head'], 'digest': 'd' * 64}})]
            script = """
              const {createPublicKey, verify} = require('node:crypto');
              const {frames, key, signature} = JSON.parse(require('node:fs').readFileSync(0));
              const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(key, 'base64url')]);
              const publicKey = createPublicKey({key: der, format: 'der', type: 'spki'});
              const matches = frames.map(frame => verify(null, Buffer.from(frame, 'base64'),
                publicKey, Buffer.from(signature, 'base64url')));
              if (matches.join(',') !== 'true,false,false') process.exit(1);
            """
            payload = json.dumps({'frames': [base64.b64encode(frame).decode() for frame in frames],
                                  'key': identity['publicKey'], 'signature': signature}).encode()
            result = subprocess.run(['node', '-e', script], input=payload, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_existing_host_key_signs_exact_holder_frame(self):
        value = fixture()
        with TemporaryDirectory() as home:
            identity = provision_host_key(home)
            artifact = sign_holder_lease(home, value['scope'], value['head'], value['lineage'],
                                         value['decision'], value['holder'], value['budget'], value['capabilityDigest'],
                                         value['clientNonce'], value['issuedAtMs'], value['expiresAtMs'],
                                         now_ms=value['issuedAtMs'])
            self.assertEqual(artifact['issuerKeyId'], identity['issuerKeyId'])
            self.assertEqual(sorted(path.name for path in Path(home).iterdir()),
                             ['relay-community-disclosure-key.pem'])
            script = """
              const fs = require('node:fs');
              const { createPublicKey, verify } = require('node:crypto');
              const { frame, publicKey, signature } = JSON.parse(fs.readFileSync(0, 'utf8'));
              const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'),
                Buffer.from(publicKey, 'base64url')]);
              if (!verify(null, Buffer.from(frame, 'base64'),
                  createPublicKey({ key: der, format: 'der', type: 'spki' }),
                  Buffer.from(signature, 'base64url'))) process.exit(1);
            """
            payload = json.dumps({'frame': base64.b64encode(lease_frame({
                key: item for key, item in artifact.items() if key != 'signature'})).decode(),
                'publicKey': identity['publicKey'], 'signature': artifact['signature']}).encode()
            result = subprocess.run(['node', '-e', script], input=payload,
                                    capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))


if __name__ == '__main__':
    unittest.main()
