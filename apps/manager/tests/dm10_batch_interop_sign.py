"""Local QA bridge: sign an actual Go marker snapshot with the fixed test key.

Run inside the Linux test image. The private key is written only to a
restricted temporary directory; the output contains public evidence only.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from pawtalk_manager.relay_community_disclosure_attestation import read_host_key_identity
from pawtalk_manager.relay_friend_decision_holder_lease import sign_committed_batch


def main(source, target):
    value = json.loads(Path(source).read_text())
    # This seed is the existing Go test fixture's Ed25519 issuer, never a
    # production key. No private bytes cross the Go/Manager/Client fixture.
    fixture_pkcs8 = bytes.fromhex('302e020100300506032b657004220420') + bytes([0x74]) * 32
    with TemporaryDirectory(prefix='pawtalk-dm10-host-') as name:
        directory = Path(name)
        os.chmod(directory, 0o700)
        result = subprocess.run(['/usr/bin/openssl', 'pkey', '-inform', 'DER', '-outform', 'PEM'],
                                input=fixture_pkcs8, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True, timeout=5)
        key_path = directory / 'relay-community-disclosure-key.pem'
        descriptor = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(descriptor, result.stdout)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        identity = read_host_key_identity(directory)
        if any(lease['issuerKeyId'] != identity['issuerKeyId'] for lease in value['leases']):
            raise ValueError('Go marker signer differs from temporary Host key')
        artifact = sign_committed_batch(directory, identity, value['scope'], value['committedHead'],
                                        value['requesterId'], value['requestId'], value['requestDigest'],
                                        'c' * 64, value['markerDigest'], len(value['leases']),
                                        int(time.time() * 1000) + 5000)
    output = {'fixture': value, 'hostPublicKey': identity['publicKey'], 'artifact': artifact}
    with Path(target).open('x', encoding='utf-8') as stream:
        json.dump(output, stream, separators=(',', ':'))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: dm10_batch_interop_sign.py PUBLIC_GO_JSON PUBLIC_SIGNED_JSON')
    main(sys.argv[1], sys.argv[2])
