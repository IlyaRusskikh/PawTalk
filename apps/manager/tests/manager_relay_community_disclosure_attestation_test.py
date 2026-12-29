"""Exact cross-language Host attestation and Linux signer checks."""

import base64
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.relay_community_disclosure_attestation import (
    attestation_frame, provision_host_key, read_host_key_identity, sign_attestation,
)


class CommunityDisclosureAttestationTests(unittest.TestCase):
    def setUp(self):
        self.scope = {'project': 'pawtalk-012345abcdef', 'serverId': '1' * 32,
                      'cutoverDigest': '2' * 64, 'relayId': '3' * 64, 'generationId': '4' * 64}
        self.head = {'sequence': 4, 'operationId': '5' * 64, 'authorityDigest': '6' * 64}

    def test_strict_frame_and_scope_binding(self):
        artifact = {'schema': 1, 'scope': self.scope, 'head': self.head,
                    'requestDigest': '7' * 64, 'proofNonce': '8' * 64,
                    'expiresAtMs': 1700000030000, 'issuerKeyId': '9' * 64}
        frame = attestation_frame(artifact)
        self.assertNotEqual(frame, attestation_frame({**artifact, 'scope': {**self.scope, 'relayId': 'a' * 64}}))
        self.assertNotEqual(frame, attestation_frame({**artifact, 'proofNonce': 'a' * 64}))
        for invalid in ({**artifact, 'unknown': True}, {**artifact, 'expiresAtMs': True},
                        {**artifact, 'issuerKeyId': 'A' * 64},
                        {**artifact, 'scope': {**self.scope, 'other': 'x'}}):
            with self.assertRaises(ValueError):
                attestation_frame(invalid)

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('openssl'), 'Linux OpenSSL required')
    def test_explicit_key_provisioning_never_replaces_existing_identity(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            identity = provision_host_key(root)
            self.assertEqual(set(identity), {'issuerKeyId', 'publicKey'})
            raw = base64.urlsafe_b64decode(identity['publicKey'] + '==')
            self.assertEqual(len(raw), 32)
            self.assertEqual(identity['issuerKeyId'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(read_host_key_identity(root), identity)
            key = root / 'relay-community-disclosure-key.pem'
            original = key.read_bytes()
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                provision_host_key(root)
            self.assertEqual(key.read_bytes(), original)
            self.assertEqual(list(root.glob('.disclosure-key-*')), [])
            os.chmod(root, 0o777)
            with self.assertRaisesRegex(ValueError, 'Unprotected'):
                provision_host_key(root)
            with self.assertRaisesRegex(ValueError, 'Unprotected'):
                read_host_key_identity(root)

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('openssl'), 'Linux OpenSSL required')
    def test_fixed_vector_signs_without_exporting_private_key(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            # PKCS#8 Ed25519 key from the same fixed seed as the Server vector.
            private_der = bytes.fromhex('302e020100300506032b657004220420') + bytes([0x71] * 32)
            (root / 'seed.der').write_bytes(private_der)
            key = root / 'relay-community-disclosure-key.pem'
            subprocess.run(['openssl', 'pkey', '-inform', 'DER', '-in', str(root / 'seed.der'),
                            '-out', str(key)], check=True, capture_output=True, timeout=5)
            os.chmod(key, 0o600)
            (root / 'seed.der').unlink()
            artifact = sign_attestation(root, self.scope, self.head, '7' * 64,
                                        '8' * 64, 1700000030000, now_ms=1700000029000)
            self.assertEqual(hashlib.sha256(attestation_frame({key: value for key, value in artifact.items()
                                                               if key != 'signature'})).hexdigest(),
                             'd99c4a9af3ea992029ef6833783d5c50f95fe9cfd48170e7c59acba5555a45b8')
            self.assertEqual(artifact['signature'],
                             'PdjtAVjBTRtCp_gwDtgsDLZL77gYJPZlinXNjxH0zFr0v3rQIbJE_rDZK__SQoU0dvlLYFXGaUrNSM_jm4WAAA')
            self.assertEqual(len(base64.urlsafe_b64decode(artifact['signature'] + '==')), 64)
            os.chmod(key, 0o644)
            with self.assertRaisesRegex(ValueError, 'Unprotected'):
                sign_attestation(root, self.scope, self.head, '7' * 64, '8' * 64,
                                 1700000030000, now_ms=1700000029000)


if __name__ == '__main__':
    unittest.main()
