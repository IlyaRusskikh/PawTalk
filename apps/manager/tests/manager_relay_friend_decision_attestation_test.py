"""Actual protected Host issuer signs bytes accepted by the Windows Client."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'apps/manager/linux'))
from pawtalk_manager.relay_community_disclosure_attestation import provision_host_key
from pawtalk_manager.relay_friend_decision_attestation import attestation_frame, sign_attestation


class FriendDecisionAttestationFrameTests(unittest.TestCase):
    def test_v6_frame_has_separate_domain(self):
        artifact = {'schema': 1,
                    'scope': {'project': 'pawtalk-' + '1' * 12, 'serverId': '2' * 32,
                              'cutoverDigest': '3' * 64, 'relayId': '4' * 64,
                              'generationId': '5' * 64},
                    'head': {'revision': 7, 'operation': '6' * 64, 'digest': '7' * 64},
                    'decision': {'requesterId': '8' * 64, 'requestId': '9' * 64,
                                 'friendRequestDigest': 'a' * 64, 'recipientId': 'b' * 64,
                                 'currentDeviceId': 'c' * 64, 'epoch': 1,
                                 'headDigest': 'd' * 64, 'phase': 'ACTIVE',
                                 'pendingDigest': '', 'ackDigest': '', 'closedAtMs': 0},
                    'clientNonce': 'e' * 64, 'expiresAtMs': 5000,
                    'issuerKeyId': 'f' * 64}
        old = attestation_frame(artifact)
        new = attestation_frame({**artifact, 'schema': 2})
        self.assertNotEqual(old, new)
        self.assertIn(b'pawtalk-friend-decision-host-attestation-v1', old)
        self.assertIn(b'pawtalk-friend-decision-host-attestation-v2', new)

        lineage = {'predecessorHead': {'revision': 6, 'operation': '1' * 64,
                                        'digest': '2' * 64},
                   'transitionHead': artifact['head'], 'approvalDigest': '3' * 64}
        v7 = attestation_frame({**artifact, 'schema': 3, 'lineage': lineage})
        self.assertIn(b'pawtalk-friend-decision-host-attestation-v3', v7)
        self.assertNotEqual(v7, new)
        with self.assertRaises(ValueError):
            attestation_frame({**artifact, 'schema': 3})
        with self.assertRaises(ValueError):
            attestation_frame({**artifact, 'schema': 2, 'lineage': lineage})


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('node'), 'requires Linux Host signer and Node')
class FriendDecisionAttestationTests(unittest.TestCase):
    def test_existing_host_key_signs_exact_client_frame(self):
        scope = {'project': 'pawtalk-' + '1' * 12, 'serverId': '2' * 32,
                 'cutoverDigest': '3' * 64, 'relayId': '4' * 64, 'generationId': '5' * 64}
        head = {'revision': 7, 'operation': '6' * 64, 'digest': '7' * 64}
        decision = {'requesterId': '8' * 64, 'requestId': '9' * 64,
                    'friendRequestDigest': 'a' * 64, 'recipientId': 'b' * 64,
                    'currentDeviceId': 'c' * 64, 'epoch': 1, 'headDigest': 'd' * 64,
                    'phase': 'ACTIVE', 'pendingDigest': '', 'ackDigest': '', 'closedAtMs': 0}
        with TemporaryDirectory() as home:
            identity = provision_host_key(home)
            artifact = sign_attestation(home, scope, head, decision, 'e' * 64, 5000,
                                        now_ms=1000)
            self.assertEqual(artifact['issuerKeyId'], identity['issuerKeyId'])
            self.assertEqual(sorted(path.name for path in Path(home).iterdir()),
                             ['relay-community-disclosure-key.pem'])
            script = """
              const fs = require('node:fs');
              const { verifyFriendDecisionHostProof } = require(process.argv[1]);
              const { artifact, publicKey } = JSON.parse(fs.readFileSync(0, 'utf8'));
              const input = { artifact, pinnedPublicKey: Buffer.from(publicKey, 'base64url'),
                expectedScope: artifact.scope, expectedRequesterId: artifact.decision.requesterId,
                expectedRequestId: artifact.decision.requestId,
                expectedRequestDigest: artifact.decision.friendRequestDigest,
                expectedClientNonce: artifact.clientNonce, nowMs: 1000 };
              if (!verifyFriendDecisionHostProof(input)) process.exit(1);
              if (verifyFriendDecisionHostProof({ ...input, artifact: { ...artifact,
                decision: { ...artifact.decision, currentDeviceId: 'f'.repeat(64) } } })) process.exit(2);
            """
            module = ROOT / 'apps/client/windows/electron/friends-decision-host-proof.cjs'
            payload = json.dumps({'artifact': artifact, 'publicKey': identity['publicKey']}).encode()
            result = subprocess.run(['node', '-e', script, str(module)], input=payload,
                                    capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            lineage = {'predecessorHead': {'revision': 6, 'operation': '1' * 64,
                                            'digest': '2' * 64},
                       'transitionHead': head, 'approvalDigest': '3' * 64}
            artifact = sign_attestation(home, scope, head, decision, 'e' * 64, 5000,
                                        now_ms=1000, schema=3, lineage=lineage)
            v7_script = """
              const fs = require('node:fs');
              const { verifyFriendDecisionHostProof } = require(process.argv[1]);
              const { artifact, publicKey } = JSON.parse(fs.readFileSync(0, 'utf8'));
              const input = { artifact, pinnedPublicKey: Buffer.from(publicKey, 'base64url'),
                expectedScope: artifact.scope, expectedRequesterId: artifact.decision.requesterId,
                expectedRequestId: artifact.decision.requestId,
                expectedRequestDigest: artifact.decision.friendRequestDigest,
                expectedClientNonce: artifact.clientNonce, expectedSchema: 3,
                expectedLineage: artifact.lineage, nowMs: 1000 };
              if (!verifyFriendDecisionHostProof(input)) process.exit(1);
              if (verifyFriendDecisionHostProof({ ...input,
                expectedLineage: { ...artifact.lineage, approvalDigest: '4'.repeat(64) } })) process.exit(2);
            """
            payload = json.dumps({'artifact': artifact, 'publicKey': identity['publicKey']}).encode()
            result = subprocess.run(['node', '-e', v7_script, str(module)], input=payload,
                                    capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))


if __name__ == '__main__':
    unittest.main()
