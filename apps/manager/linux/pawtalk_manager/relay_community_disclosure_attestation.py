"""Bounded Host signature for one exact shared-Community disclosure proof.

This module does not provision a key or enable the public route. The caller
must first authenticate a pinned Server process and verify the independent
Host authority head in the same live exchange.
"""

import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from .relay_community_disclosure_authority import _head
from .platforms import sync_directory


DOMAIN = 'pawtalk-community-disclosure-client-attestation-v1'
SCOPE_FIELDS = ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')
PUBLIC_DER_PREFIX = bytes.fromhex('302a300506032b6570032100')
OPENSSL = Path('/usr/bin/openssl')
HEX64 = re.compile(r'[a-f0-9]{64}\Z')
HEX32 = re.compile(r'[a-f0-9]{32}\Z')
PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}\Z')


def _scope(value):
    if (type(value) is not dict or set(value) != set(SCOPE_FIELDS)
            or type(value['project']) is not str or not PROJECT.fullmatch(value['project'])
            or type(value['serverId']) is not str or not HEX32.fullmatch(value['serverId'])
            or any(type(value[key]) is not str or not HEX64.fullmatch(value[key])
                   for key in ('cutoverDigest', 'relayId', 'generationId'))):
        raise ValueError('Invalid Community disclosure attestation scope')
    return dict(value)


def _frame(fields):
    result = bytearray()
    for field in fields:
        raw = field.encode('utf-8')
        if len(raw) > 4096:
            raise ValueError('Community disclosure attestation field too large')
        result.extend(len(raw).to_bytes(4, 'big'))
        result.extend(raw)
    return bytes(result)


def attestation_frame(attestation):
    if (type(attestation) is not dict or set(attestation) !=
            {'schema', 'scope', 'head', 'requestDigest', 'proofNonce',
             'expiresAtMs', 'issuerKeyId'} or type(attestation['schema']) is not int
            or attestation['schema'] != 1):
        raise ValueError('Invalid Community disclosure attestation')
    scope = _scope(attestation['scope'])
    head = _head(attestation['head'])
    if (type(attestation['requestDigest']) is not str or not HEX64.fullmatch(attestation['requestDigest'])
            or type(attestation['proofNonce']) is not str or not HEX64.fullmatch(attestation['proofNonce'])
            or type(attestation['issuerKeyId']) is not str or not HEX64.fullmatch(attestation['issuerKeyId'])
            or type(attestation['expiresAtMs']) is not int
            or not 1 <= attestation['expiresAtMs'] <= 2**53 - 1):
        raise ValueError('Invalid Community disclosure attestation fields')
    return _frame((DOMAIN, *(scope[key] for key in SCOPE_FIELDS),
                   str(head['sequence']), head['operationId'], head['authorityDigest'],
                   attestation['requestDigest'], attestation['proofNonce'],
                   str(attestation['expiresAtMs']), attestation['issuerKeyId']))


def _host_private_key(directory, name):
    if sys.platform != 'linux':
        raise ValueError('Linux Community disclosure signer unavailable')
    root = Path(directory)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError('Invalid Community disclosure Host key directory')
    root_stat = root.stat()
    if (root_stat.st_uid != os.geteuid() or root_stat.st_mode & 0o022
            or type(name) is not str or name != 'relay-community-disclosure-key.pem'):
        raise ValueError('Unprotected Community disclosure Host key directory')
    path = root / name
    key_stat = path.lstat()
    if (not stat.S_ISREG(key_stat.st_mode) or key_stat.st_nlink != 1
            or key_stat.st_uid != os.geteuid() or key_stat.st_mode & 0o077):
        raise ValueError('Unprotected Community disclosure Host key')
    return path


def _openssl(args, *, input=None):
    executable = OPENSSL.lstat()
    if (not stat.S_ISREG(executable.st_mode) or executable.st_uid != 0
            or executable.st_mode & 0o022):
        raise ValueError('Untrusted Community disclosure Host signer binary')
    result = subprocess.run([str(OPENSSL), *args], input=input, capture_output=True, timeout=5,
                            check=False)
    if result.returncode:
        raise ValueError('Community disclosure Host signing failed')
    return result.stdout


def provision_host_key(directory):
    """Create one non-overwritable Host issuer key; return only its public identity.

    This is an explicit provisioning operation, never a signer fallback. A
    partial or missing key after activation requires operator recovery.
    """
    if sys.platform != 'linux':
        raise ValueError('Linux Community disclosure key provisioning unavailable')
    root = Path(directory)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError('Invalid Community disclosure Host key directory')
    root_stat = root.stat()
    if root_stat.st_uid != os.geteuid() or root_stat.st_mode & 0o022:
        raise ValueError('Unprotected Community disclosure Host key directory')
    name = 'relay-community-disclosure-key.pem'
    target = root / name
    temporary = root / ('.disclosure-key-' + secrets.token_hex(16))
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        try:
            executable = OPENSSL.lstat()
            if not stat.S_ISREG(executable.st_mode) or executable.st_uid != 0 or executable.st_mode & 0o022:
                raise ValueError('Untrusted Community disclosure Host signer binary')
            result = subprocess.run([str(OPENSSL), 'genpkey', '-algorithm', 'ED25519'],
                                    stdout=descriptor, stderr=subprocess.DEVNULL, timeout=5, check=False)
            if result.returncode:
                raise ValueError('Community disclosure Host key generation failed')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        # Hard-link publication is create-only. A concurrent or restored key
        # cannot be silently replaced by this operation.
        os.link(temporary, target, follow_symlinks=False)
        temporary.unlink()
        sync_directory(root)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return read_host_key_identity(root)


def read_host_key_identity(directory):
    """Read the protected issuer's public identity without changing key bytes."""
    root = Path(directory)
    key = _host_private_key(root, 'relay-community-disclosure-key.pem')
    public = _openssl(['pkey', '-in', str(key), '-pubout', '-outform', 'DER'])
    if len(public) != 44 or not public.startswith(PUBLIC_DER_PREFIX):
        raise ValueError('Invalid Community disclosure Host signing key')
    raw = public[len(PUBLIC_DER_PREFIX):]
    return {'issuerKeyId': hashlib.sha256(raw).hexdigest(),
            'publicKey': base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')}


def sign_attestation(directory, scope, head, request_digest, proof_nonce, expires_at_ms, *, now_ms=None):
    """Sign only an already-authorized exact proof using a preprovisioned key."""
    current = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    if (type(current) is not int or type(expires_at_ms) is not int
            or not current < expires_at_ms <= current + 5000):
        raise ValueError('Community disclosure Host proof expired')
    key = _host_private_key(directory, 'relay-community-disclosure-key.pem')
    public = _openssl(['pkey', '-in', str(key), '-pubout', '-outform', 'DER'])
    if len(public) != 44 or not public.startswith(PUBLIC_DER_PREFIX):
        raise ValueError('Invalid Community disclosure Host signing key')
    issuer = hashlib.sha256(public[len(PUBLIC_DER_PREFIX):]).hexdigest()
    artifact = {'schema': 1, 'scope': scope, 'head': head, 'requestDigest': request_digest,
                'proofNonce': proof_nonce, 'expiresAtMs': expires_at_ms, 'issuerKeyId': issuer}
    framed = attestation_frame(artifact)
    with TemporaryDirectory(prefix='.disclosure-sign-', dir=directory) as temporary:
        frame_path = Path(temporary) / 'frame'
        descriptor = os.open(frame_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(framed)
        signature = _openssl(['pkeyutl', '-sign', '-inkey', str(key), '-rawin', '-in', str(frame_path)])
    if len(signature) != 64:
        raise ValueError('Invalid Community disclosure Host signature')
    if now_ms is None and time.time_ns() // 1_000_000 >= expires_at_ms:
        raise ValueError('Community disclosure Host proof expired')
    artifact['signature'] = base64.urlsafe_b64encode(signature).rstrip(b'=').decode('ascii')
    return artifact


__all__ = ['attestation_frame', 'provision_host_key', 'read_host_key_identity', 'sign_attestation']
