"""Verify a stopped Server's exact v2 deny projection before Host activation."""

import hmac
import json
import os
import secrets
import stat
import sys
from pathlib import Path

from .config import atomic
from .controller import (_relay_authority_head, _relay_host_binding_scope, _relay_host_mac,
                         _require_relay_host_secret)
from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS, _rows, deny_policy_digest
from .release import RELAY_DENY_POLICY_KEY


KEY_FILE = RELAY_DENY_POLICY_KEY
FRAME_LIMIT = 16 << 20
_REQUEST_DOMAIN = 'pawtalk-relay-deny-policy-bootstrap-request-v1'
_RESPONSE_DOMAIN = 'pawtalk-relay-deny-policy-bootstrap-response-v1'


def _fields(binding, head, nonce):
    scope = _relay_host_binding_scope(binding, 'deny policy bootstrap')
    head = _relay_authority_head(head)
    if not isinstance(nonce, str) or len(nonce) != 64 or any(c not in '0123456789abcdef' for c in nonce):
        raise ValueError('Invalid Relay deny policy bootstrap nonce')
    return (*scope, nonce, '1', str(head['revision']), head['operation'], head['digest'])


def make_request(binding, head, secret, *, nonce=None):
    _require_relay_host_secret(secret, 'deny policy bootstrap')
    nonce = nonce or secrets.token_hex(32)
    fields = _fields(binding, head, nonce)
    checked = _relay_authority_head(head)
    ordered_head = {key: checked[key] for key in ('revision', 'operation', 'digest')}
    return {'version': 1, 'binding': dict(binding), 'head': ordered_head, 'nonce': nonce,
            'key': secret.hex(), 'mac': _relay_host_mac(secret, _REQUEST_DOMAIN, fields)}


def verify_response(request, response, secret):
    """Accept only the canonical complete rows bound to the stopped v2 head."""
    _require_relay_host_secret(secret, 'deny policy bootstrap')
    if (type(response) is not dict or response.keys() !=
            {'version', 'binding', 'head', 'nonce', 'policyDigest', 'rows', 'mac'}
            or type(response['version']) is not int or response['version'] != 1
            or response['binding'] != request['binding'] or response['head'] != request['head']
            or response['nonce'] != request['nonce']):
        raise ValueError('Relay deny policy bootstrap scope changed')
    rows = _rows(response['rows'], _MAX_ROWS)
    digest = deny_policy_digest(rows)
    if (response['policyDigest'] != digest or not isinstance(response['mac'], str)
            or not hmac.compare_digest(response['mac'], _relay_host_mac(
                secret, _RESPONSE_DOMAIN, (*_fields(request['binding'], request['head'], request['nonce']), digest)))):
        raise ValueError('Relay deny policy bootstrap proof changed')
    if len(json.dumps(response, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')) + 1 > FRAME_LIMIT:
        raise ValueError('Relay deny policy bootstrap proof is too large')
    return {'policyDigest': digest, 'rows': rows}


def read_key(directory):
    path = Path(directory) / KEY_FILE
    if sys.platform == 'win32':
        # Windows has no POSIX owner/mode contract. Pin the exact local NTFS
        # file and every protected Manager ancestor while checking the
        # System/Administrators/LocalService owner and DACL contract.
        from .windows_relay_archive_handles import open_windows_relay_evidence
        try:
            with open_windows_relay_evidence(directory, (KEY_FILE,)) as stream:
                raw = stream.read(65)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as error:
            raise ValueError('Relay deny policy key unavailable') from error
        if len(raw) != 64 or any(c not in b'0123456789abcdef' for c in raw):
            raise ValueError('Invalid Relay deny policy key')
        key = bytes.fromhex(raw.decode('ascii'))
        _require_relay_host_secret(key, 'deny policy')
        return key
    try:
        details = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(details.st_mode) or details.st_nlink != 1 or details.st_uid != 0
            or stat.S_IMODE(details.st_mode) != 0o600):
        raise ValueError('Unsafe Relay deny policy key')
    try:
        with path.open('rb') as stream:
            if not os.path.samestat(details, os.fstat(stream.fileno())):
                raise ValueError('Relay deny policy key changed')
            raw = stream.read(65)
        if len(raw) != 64 or any(c not in b'0123456789abcdef' for c in raw):
            raise ValueError('Invalid Relay deny policy key')
        key = bytes.fromhex(raw.decode('ascii'))
        _require_relay_host_secret(key, 'deny policy')
        return key
    except (OSError, ValueError) as error:
        raise ValueError('Relay deny policy key unavailable') from error


def establish_verified(directory, project, relay_id, generation, head, projection):
    """Create the durable key only after an exact stopped export was verified."""
    key = read_key(directory)
    if key is None:
        key = secrets.token_bytes(32)
        _require_relay_host_secret(key, 'deny policy')
        atomic(Path(directory) / KEY_FILE, key.hex().encode('ascii'))
    policy = RelayDenyPolicy(directory, project, relay_id, key, max_rows=_MAX_ROWS)
    policy.establish_verified(generation, head, projection['rows'], projection['policyDigest'])
    return policy
