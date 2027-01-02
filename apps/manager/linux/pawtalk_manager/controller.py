"""Durable room transactions. All callers hold the same exclusive host lock."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Event
from time import monotonic
from .config import atomic, lock, read_config, remove, save, validate, write_config
from .release import (DIGEST, FLOOR_FILE, IMAGE, RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL,
                      RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL, RELAY_V2_BUDGET_PROTOCOL,
                      RELAY_F7_LEASE_PROTOCOL,
                      RELAY_PROVISIONED_FILE,
                      _read_relay_file, _read_relay_record, has_relay_capacity_evidence, has_relay_native_host_evidence,
                      has_relay_recovery_evidence, loads, read_relay_installation,
                      read_relay_provisioning_marker, read_relay_recovery_floor, require_compatible_relay_server,
                      require_legacy_relay_authority, require_relay_recovery_artifact, semver, supports_protected_server)
from .runtime import (RELAY_CAPACITY_FALLBACK_MARKER, RelayCapacityPrelaunchUnavailable,
                      Runtime, run)
from .platforms import WINDOWS, admin, secure, sync_directory


_MANAGER_UNIT_NAMES = frozenset({
    'pawtalk-update.service', 'pawtalk-update.timer',
    'pawtalk-health.service', 'pawtalk-health.timer',
})
_MANAGER_TIMER_NAMES = ('pawtalk-health.timer', 'pawtalk-update.timer')

# A retained stopped F7 checkpoint is not a live physical broker attestation.
# Keep the v7 issuer closed until that runtime qualification is implemented.
_F7_FRIEND_DECISION_HOST_QUALIFIED = False
_F8_FRIEND_DECISION_HOST_QUALIFIED = False
_F8_LIVE_BROKER_STATUS_QUALIFIED = False
_F8_HOLDER_LEASE_QUALIFIED = False
_F8_LIVE_BUDGET_READ_QUALIFIED = False


def _selected_friend_decision_issuer(directory, floor, authority, disclosure_plan):
    protocol = floor['minimumProtocol']
    if protocol not in (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                        RELAY_F7_LEASE_PROTOCOL) or authority['pending'] is not None:
        return None
    from .relay_community_disclosure_attestation import read_host_key_identity
    try:
        issuer = read_host_key_identity(directory)['publicKey']
    except (OSError, ValueError):
        return None
    if protocol == RELAY_F7_LEASE_PROTOCOL and (
            disclosure_plan is None or disclosure_plan.get('issuerPublicKey') != issuer):
        return None
    return issuer


def _manager_timer_snapshot():
    """Record host timer state before an update mutates systemd."""
    snapshot = {}
    for name in _MANAGER_TIMER_NAMES:
        enabled = subprocess.run(['systemctl', 'is-enabled', name], capture_output=True, timeout=10)
        active = subprocess.run(['systemctl', 'is-active', name], capture_output=True, timeout=10)
        if enabled.returncode == 0 and enabled.stdout.strip() == b'enabled':
            state = 'enabled'
        elif enabled.returncode == 1 and enabled.stdout.strip() == b'disabled':
            state = 'disabled'
        elif enabled.returncode == 1 and enabled.stdout.strip() in (b'', b'not-found'):
            state = 'missing'
        else:
            raise ValueError('Unable to verify Manager timer enablement')
        if active.returncode == 0 and active.stdout.strip() == b'active':
            running = True
        elif active.returncode == 3 and active.stdout.strip() == b'inactive':
            running = False
        else:
            raise ValueError('Unable to verify Manager timer activity')
        snapshot[name] = {'enabled': state, 'active': running}
    return snapshot


def _validate_manager_timer_snapshot(snapshot):
    if (type(snapshot) is not dict or set(snapshot) != set(_MANAGER_TIMER_NAMES)
            or any(type(value) is not dict or set(value) != {'enabled', 'active'}
                   or value['enabled'] not in ('enabled', 'disabled', 'missing')
                   or type(value['active']) is not bool for value in snapshot.values())):
        raise ValueError('Invalid saved Manager timer state')


def _quiesce_manager_timers(snapshot):
    _validate_manager_timer_snapshot(snapshot)
    for name in _MANAGER_TIMER_NAMES:
        # Stop the newly installed timer while its unit file still exists.
        # Once the old snapshot removes that file, systemctl disable may fail.
        if (Path('/etc/systemd/system')/name).exists():
            run(['systemctl', 'stop', name])
            if snapshot[name]['enabled'] != 'enabled':
                run(['systemctl', 'disable', name])


def _restore_manager_timers(snapshot):
    _validate_manager_timer_snapshot(snapshot)
    for name in _MANAGER_TIMER_NAMES:
        state = snapshot[name]
        if state['enabled'] == 'enabled':
            run(['systemctl', 'enable', name])
        if state['active']:
            run(['systemctl', 'start', name])
        else:
            # A unit with no recorded failure may return nonzero here. The
            # final authoritative snapshot decides whether recovery succeeded.
            subprocess.run(['systemctl', 'reset-failed', name], capture_output=True, timeout=10)
    if _manager_timer_snapshot() != snapshot:
        raise RuntimeError('Manager timer state changed during recovery')


def checksum(file):
    with open(file,'rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


_REQUEST_DOMAIN = 'pawtalk-relay-host-observation-request-v1'
_RESPONSE_DOMAIN = 'pawtalk-relay-host-observation-response-v1'
_TRANSITION_REQUEST_DOMAIN = 'pawtalk-relay-host-transition-request-v1'
_TRANSITION_RESPONSE_DOMAIN = 'pawtalk-relay-host-transition-response-v1'
_GENESIS_REQUEST_DOMAIN = 'pawtalk-relay-host-genesis-request-v1'
_GENESIS_RESPONSE_DOMAIN = 'pawtalk-relay-host-genesis-response-v1'
_RESET_REQUEST_DOMAIN = 'pawtalk-relay-host-reset-request-v1'
_RESET_RESPONSE_DOMAIN = 'pawtalk-relay-host-reset-response-v1'
_RESET_WORKER_ISOLATED_DOMAIN = 'pawtalk-relay-reset-isolated-v1'
_RESET_WORKER_COMPLETE_DOMAIN = 'pawtalk-relay-reset-complete-v1'
_RESET_WORKER_MAX_EXCHANGES = 4
_BINDING_FIELDS = ('project', 'relayId', 'generation', 'runtimeId')
_HOST_REQUEST_FIELDS = {*_BINDING_FIELDS, 'nonce', 'issuedAtMs', 'expiresAtMs', 'mac'}
_OBSERVATION_REQUEST_FIELDS = _HOST_REQUEST_FIELDS | {'head'}
_TRANSITION_REQUEST_FIELDS = _HOST_REQUEST_FIELDS | {'action', 'predecessor', 'successor'}
_RESET_REQUEST_FIELDS = _HOST_REQUEST_FIELDS | {'action', 'previousRelayId', 'previousGeneration', 'head'}
_DENY_POLICY_VERSION = 1
_DENY_POLICY_FIELDS = _HOST_REQUEST_FIELDS | {'version'}
_DENY_POLICY_REQUEST_FIELDS = {
    'deny-policy-capabilities': _DENY_POLICY_FIELDS | {'head'},
    'deny-policy-transition': _DENY_POLICY_FIELDS | {'action', 'predecessor', 'successor', 'policyDigest', 'change'},
    'deny-policy-reset-page': _DENY_POLICY_FIELDS | {
        'previousGeneration', 'previousHead', 'head', 'workerNonce', 'policyDigest', 'afterProfileId'},
}
_MAX_SAFE_INTEGER = 2**53 - 1
_RELAY_HOST_SOCKET_LIMIT = 4096
_F8_BATCH_REQUEST_LIMIT = 8192
_RELAY_HOST_PEER = struct.Struct('iII')


def _relay_observation_matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _relay_observation_integer(value):
    return type(value) is int and 1 <= value <= _MAX_SAFE_INTEGER


def _relay_authority_head(value):
    if (not isinstance(value, dict) or value.keys() != {'revision', 'operation', 'digest'}
            or not _relay_observation_integer(value['revision'])
            or any(not _relay_observation_matches(value[key], r'[a-f0-9]{64}') for key in ('operation', 'digest'))):
        raise ValueError('Invalid Relay authority checkpoint')
    return dict(value)


def _relay_authority_quarantined(authority):
    if 'quarantined' not in authority:
        return False
    if authority['quarantined'] is not True:
        raise ValueError('Invalid Relay recovery quarantine')
    return True


def _relay_reset_head(value):
    head = _relay_authority_head(value)
    if head['revision'] != 1:
        raise ValueError('Relay reset requires an exact initial checkpoint')
    return head


def _relay_reset_intent(authority):
    intent = authority.get('reset')
    if (not isinstance(intent, dict) or intent.keys() != {'relayId', 'generation', 'head', 'phase'}
            or not _relay_observation_matches(intent['relayId'], r'[a-f0-9]{64}')
            or not _relay_observation_matches(intent['generation'], r'[a-f0-9]{64}')
            or intent['generation'] == authority['generation'] or intent['phase'] not in ('ready', 'issued')):
        raise ValueError('Invalid Relay reset intent')
    return dict(intent, head=_relay_reset_head(intent['head']))


def _relay_host_mac(secret, domain, fields):
    frame = bytearray()
    for field in (domain, *fields):
        value = field.encode('utf-8')
        frame.extend(len(value).to_bytes(4, 'big'))
        frame.extend(value)
    return hmac.digest(secret, frame, 'sha256').hex()


def _relay_host_binding_scope(binding, kind):
    if (type(binding) is not dict or binding.keys() != set(_BINDING_FIELDS)
            or not _relay_observation_matches(binding['project'], r'pawtalk-[a-f0-9]{12}')
            or not _relay_observation_matches(binding['relayId'], r'[a-f0-9]{64}')
            or not _relay_observation_matches(binding['generation'], r'[a-f0-9]{64}')
            or not _relay_observation_matches(binding['runtimeId'], r'[a-f0-9]{32}')):
        raise ValueError(f'Invalid Relay {kind} host binding')
    return tuple(binding[key] for key in _BINDING_FIELDS)


def _require_relay_host_secret(secret, kind):
    if type(secret) is not bytes or len(secret) != 32 or secret == bytes(32):
        raise ValueError(f'Invalid Relay {kind} credential')


def _relay_host_request_context(binding, request, secret, now_ms, request_fields, kind):
    scope = _relay_host_binding_scope(binding, kind)
    if (type(request) is not dict or request.keys() != request_fields
            or tuple(request[key] for key in _BINDING_FIELDS) != scope
            or not _relay_observation_matches(request['nonce'], r'[a-f0-9]{64}')
            or not _relay_observation_matches(request['mac'], r'[a-f0-9]{64}')):
        raise ValueError(f'Invalid Relay {kind} request')
    _require_relay_host_secret(secret, kind)
    issued, expires = request['issuedAtMs'], request['expiresAtMs']
    if (not all(_relay_observation_integer(value) for value in (now_ms, issued, expires))
            or not issued <= now_ms < expires or not 1 <= expires - issued <= 5000):
        raise ValueError(f'Invalid Relay {kind} time window')
    return scope, issued, expires


def _require_relay_host_mac(secret, domain, fields, mac, kind):
    if not hmac.compare_digest(mac, _relay_host_mac(secret, domain, fields)):
        raise ValueError(f'Invalid Relay {kind} request authentication')


def _verify_relay_observation_request(binding, request, secret, now_ms, *, kind='observation', domain=_REQUEST_DOMAIN):
    scope, issued, expires = _relay_host_request_context(
        binding, request, secret, now_ms, _OBSERVATION_REQUEST_FIELDS, kind)
    head = _relay_authority_head(request['head'])
    fields = (*scope, request['nonce'], str(head['revision']), head['operation'], head['digest'],
              str(issued), str(expires))
    _require_relay_host_mac(secret, domain, fields, request['mac'], kind)
    return scope, head, fields, expires - now_ms


def _require_relay_successor(committed, candidate):
    if candidate['revision'] != committed['revision'] + 1 or candidate['operation'] == committed['operation']:
        raise ValueError('Invalid successor for Relay authority')


def _verify_relay_transition_request(binding, request, secret, now_ms):
    scope, issued, expires = _relay_host_request_context(
        binding, request, secret, now_ms, _TRANSITION_REQUEST_FIELDS, 'transition')
    action = request['action']
    if type(action) is not str or action not in ('prepare', 'finalize'):
        raise ValueError('Invalid Relay transition action')
    predecessor = _relay_authority_head(request['predecessor'])
    successor = _relay_authority_head(request['successor'])
    _require_relay_successor(predecessor, successor)
    fields = (*scope, request['nonce'], action, str(predecessor['revision']), predecessor['operation'], predecessor['digest'],
              str(successor['revision']), successor['operation'], successor['digest'], str(issued), str(expires))
    _require_relay_host_mac(secret, _TRANSITION_REQUEST_DOMAIN, fields, request['mac'], 'transition')
    return scope, action, predecessor, successor, fields, expires - now_ms


def _verify_relay_reset_request(binding, request, secret, now_ms):
    scope, issued, expires = _relay_host_request_context(
        binding, request, secret, now_ms, _RESET_REQUEST_FIELDS, 'reset')
    action, previous_relay_id, previous_generation = request['action'], request['previousRelayId'], request['previousGeneration']
    if (type(action) is not str or action not in ('authorize', 'finalize')
            or not _relay_observation_matches(previous_relay_id, r'[a-f0-9]{64}')
            or not _relay_observation_matches(previous_generation, r'[a-f0-9]{64}')
            or previous_generation == scope[2]):
        raise ValueError('Invalid Relay reset action or previous scope')
    head = _relay_reset_head(request['head'])
    fields = (*scope, request['nonce'], action, previous_relay_id, previous_generation, str(head['revision']),
              head['operation'], head['digest'], str(issued), str(expires))
    _require_relay_host_mac(secret, _RESET_REQUEST_DOMAIN, fields, request['mac'], 'reset')
    return scope, action, previous_relay_id, previous_generation, head, fields, expires - now_ms


def _relay_deny_head_fields(head):
    head = _relay_authority_head(head)
    return str(head['revision']), head['operation'], head['digest']


def _relay_deny_change_fields(change):
    if change is None:
        return ('unchanged',)
    if (type(change) is not dict or change.keys() != {'profileId', 'expectedRevision', 'banned', 'changedAtMs'}
            or not _relay_observation_matches(change['profileId'], r'[a-f0-9]{64}')
            or type(change['expectedRevision']) is not int or not 0 <= change['expectedRevision'] < _MAX_SAFE_INTEGER
            or type(change['banned']) is not bool or not _relay_observation_integer(change['changedAtMs'])):
        raise ValueError('Invalid Relay deny policy change')
    return ('moderate', change['profileId'], str(change['expectedRevision']),
            'ban' if change['banned'] else 'lift', str(change['changedAtMs']))


def _verify_relay_deny_policy_request(operation, binding, request, secret, now_ms):
    scope, issued, expires = _relay_host_request_context(
        binding, request, secret, now_ms, _DENY_POLICY_REQUEST_FIELDS[operation], 'deny policy')
    if type(request['version']) is not int or request['version'] != _DENY_POLICY_VERSION:
        raise ValueError('Unsupported Relay deny policy bridge version')
    fields = (*scope, request['nonce'], str(request['version']), str(issued), str(expires))
    if operation == 'deny-policy-capabilities':
        fields += _relay_deny_head_fields(request['head'])
    else:
        policy_digest = request['policyDigest']
        if not _relay_observation_matches(policy_digest, r'[a-f0-9]{64}'):
            raise ValueError('Invalid Relay deny policy digest')
        fields += (policy_digest,)
        if operation == 'deny-policy-transition':
            action = request['action']
            if type(action) is not str or action not in ('prepare', 'finalize'):
                raise ValueError('Invalid Relay deny policy transition action')
            predecessor = _relay_authority_head(request['predecessor'])
            successor = _relay_authority_head(request['successor'])
            _require_relay_successor(predecessor, successor)
            fields += (action, *_relay_deny_head_fields(predecessor), *_relay_deny_head_fields(successor),
                       *_relay_deny_change_fields(request['change']))
        else:
            previous, nonce, after = request['previousGeneration'], request['workerNonce'], request['afterProfileId']
            if (not _relay_observation_matches(previous, r'[a-f0-9]{64}') or previous == scope[2]
                    or not _relay_observation_matches(nonce, r'[a-f0-9]{64}')
                    or not (after is None or _relay_observation_matches(after, r'[a-f0-9]{64}'))):
                raise ValueError('Invalid Relay deny policy reset page scope')
            fields += (previous, *_relay_deny_head_fields(request['previousHead']),
                       *_relay_deny_head_fields(_relay_reset_head(request['head'])), nonce, after or '')
    _require_relay_host_mac(secret, f'pawtalk-relay-host-{operation}-request-v1', fields, request['mac'], 'deny policy')
    return scope, fields, expires - now_ms


def _require_reset_worker_receipt(frame, operation, secret, domain, fields):
    if (type(frame) is not dict or frame.keys() != {'operation', 'mac'} or frame['operation'] != operation
            or not _relay_observation_matches(frame['mac'], r'[a-f0-9]{64}')
            or not hmac.compare_digest(frame['mac'], _relay_host_mac(secret, domain, fields))):
        raise ValueError(f'Invalid Relay reset worker {operation} receipt')


def _remaining_relay_host_window(deadline, kind):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise ValueError(f'Relay {kind} expired')
    return remaining


def _require_relay_socket_peer(connection, expected_peer):
    if (sys.platform != 'linux' or not hasattr(socket, 'SO_PEERCRED')
            or connection.family != socket.AF_UNIX
            or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM):
        raise ValueError('Invalid Relay host socket')
    if (type(expected_peer) is not tuple or len(expected_peer) != 3
            or any(type(value) is not int for value in expected_peer)
            or not 1 <= expected_peer[0] < 2**31
            or any(not 0 <= value < 2**32 for value in expected_peer[1:])):
        raise ValueError('Invalid Relay host socket peer')
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _RELAY_HOST_PEER.size)
    if len(credentials) != _RELAY_HOST_PEER.size or _RELAY_HOST_PEER.unpack(credentials) != expected_peer:
        raise ValueError('Invalid Relay host socket peer')


def _recv_relay_socket_frame_bytes(connection, length, deadline):
    data = bytearray()
    while len(data) < length:
        connection.settimeout(_remaining_relay_host_window(deadline, 'host exchange'))
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise ValueError('Incomplete Relay host socket frame')
        data.extend(chunk)
    return bytes(data)


def _unique_relay_socket_json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate Relay host socket JSON key')
    return result


def _reject_relay_socket_json_constant(_value):
    raise ValueError('Invalid Relay host socket JSON constant')


def _read_relay_socket_request(connection, deadline, *, batch=False):
    length = int.from_bytes(_recv_relay_socket_frame_bytes(connection, 4, deadline), 'big')
    if not 1 <= length <= (_F8_BATCH_REQUEST_LIMIT if batch else _RELAY_HOST_SOCKET_LIMIT):
        raise ValueError('Invalid Relay host socket frame length')
    data = _recv_relay_socket_frame_bytes(connection, length, deadline)
    connection.settimeout(_remaining_relay_host_window(deadline, 'host exchange'))
    if connection.recv(1):
        raise ValueError('Trailing Relay host socket bytes')
    return data


def _decode_relay_host_request(data):
    if not isinstance(data, bytes) or not 1 <= len(data) <= _F8_BATCH_REQUEST_LIMIT:
        raise ValueError('Invalid Relay host frame length')
    envelope = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                          parse_constant=_reject_relay_socket_json_constant)
    if (type(envelope) is not dict or envelope.keys() != {'operation', 'request'}
            or type(envelope['operation']) is not str
            or (envelope['operation'] not in ('observe', 'transition', 'genesis', 'reset',
                                              'community-disclosure', 'friend-decision-observe',
                                              'friend-decision-observe-v6', 'friend-decision-observe-v7',
                                              'friend-decision-observe-v8',
                                              'relay-v2-broker-status-begin-v1',
                                              'relay-v2-broker-status-finish-v1',
                                              'friend-decision-holder-lease-v7',
                                              'friend-decision-holder-batch-v8',
                                              'relay-v2-budget-live-read-v8')
                and envelope['operation'] not in _DENY_POLICY_REQUEST_FIELDS)
            or type(envelope['request']) is not dict):
        raise ValueError('Invalid Relay host socket envelope')
    if len(data) > _RELAY_HOST_SOCKET_LIMIT and envelope['operation'] != 'friend-decision-holder-batch-v8':
        raise ValueError('Invalid Relay host frame length')
    return envelope['operation'], envelope['request']


def _unlink_relay_runtime_entry(directory_fd, name):
    try:
        os.unlink(name, dir_fd=directory_fd)
    except FileNotFoundError:
        pass


_RELAY_RESET_RESULT_FILE = 'relay-reset-result.json'
_RELAY_RESET_RESULT_FIELDS = {'schema', 'project', 'relayId', 'generation', 'operationId', 'recordedAtMs'}
_RELAY_RESULT_PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}')
_RELAY_RESULT_IDENTIFIER = re.compile(r'[a-f0-9]{64}')


def _validate_result(result):
    if (result.keys() != _RELAY_RESET_RESULT_FIELDS
            or type(result['schema']) is not int or result['schema'] != 1
            or not isinstance(result['project'], str) or not _RELAY_RESULT_PROJECT.fullmatch(result['project'])
            or any(not isinstance(result[name], str) or not _RELAY_RESULT_IDENTIFIER.fullmatch(result[name])
                   for name in ('relayId', 'generation', 'operationId'))
            or type(result['recordedAtMs']) is not int or not 1 <= result['recordedAtMs'] <= 2**53 - 1):
        raise ValueError('Invalid confirmed Relay reset result')


def read_relay_reset_result(directory):
    record = _read_relay_record(Path(directory) / _RELAY_RESET_RESULT_FILE, 1024, 'confirmed Relay reset result')
    if record is not None:
        _validate_result(record)
    return record


def read_relay_reset_result_by_id(directory, operation_id):
    """Return only a locally retained, validated outcome for the exact ID."""
    if not isinstance(operation_id, str) or not _RELAY_RESULT_IDENTIFIER.fullmatch(operation_id):
        raise ValueError('Invalid Relay reset operation ID')
    record = _read_relay_record(Path(directory) / ('relay-reset-result-' + operation_id + '.json'),
                                1024, 'historical Relay reset result')
    if record is None:
        record = read_relay_reset_result(directory)
    if record is not None:
        _validate_result(record)
        if record['operationId'] == operation_id:
            installed = read_relay_installation(directory)
            if installed is not None and installed.get('project') != record['project']:
                raise ValueError('Historical Relay reset result belongs to another installation')
            return record
        if (Path(directory) / ('relay-reset-result-' + operation_id + '.json')).exists():
            raise ValueError('Historical Relay reset result has a conflicting ID')
    return None


def record_relay_reset_result(directory, project, relay_id, generation, operation_id):
    """Record a verified worker result while the caller holds operation.lock."""
    outcome = {'schema': 1, 'project': project, 'relayId': relay_id,
               'generation': generation, 'operationId': operation_id}
    previous = read_relay_reset_result(directory)
    archived = Path(directory) / ('relay-reset-result-' + operation_id + '.json')
    existing_exact = _read_relay_record(archived, 1024, 'historical Relay reset result')
    if existing_exact is not None:
        _validate_result(existing_exact)
        if any(existing_exact[key] != value for key, value in outcome.items()):
            raise ValueError('Conflicting historical Relay reset result')
    if previous is not None and previous['operationId'] == operation_id:
        if any(previous[key] != value for key, value in outcome.items()):
            raise ValueError('Conflicting confirmed Relay reset result')
        if existing_exact is not None and previous != existing_exact:
            raise ValueError('Conflicting historical Relay reset result')
        result = previous
    elif existing_exact is not None:
        result = existing_exact
    else:
        result = {**outcome, 'recordedAtMs': time.time_ns() // 1_000_000}
    _validate_result(result)
    for retained in (previous, result):
        if retained is None:
            continue
        archived = Path(directory) / ('relay-reset-result-' + retained['operationId'] + '.json')
        existing = _read_relay_record(archived, 1024, 'historical Relay reset result')
        if existing is not None:
            _validate_result(existing)
            if existing != retained:
                raise ValueError('Conflicting historical Relay reset result')
        else:
            save(archived, retained)
    if previous is not None and previous['operationId'] == operation_id:
        return
    save(Path(directory) / _RELAY_RESET_RESULT_FILE, result)


def _read_relay_overview_locked(directory, *, windows=False, native_control=False):
    installed = read_relay_installation(directory)
    floor = read_relay_recovery_floor(directory)
    if floor is None:
        marker = read_relay_provisioning_marker(directory)
        if marker is not None or (installed or {}).get('relayRecoveryActivated', False) is not False:
            return 'unavailable', None
        if installed is None:
            return 'not-installed', None
    if installed is None:
        return 'unavailable', None

    project, volume, image = (installed.get(key) for key in ('project', 'volume', 'image'))
    image_prefix = IMAGE + '@'
    if (not _relay_observation_matches(project, r'pawtalk-[a-f0-9]{12}')
            or not _relay_observation_matches(volume, re.escape(project) + r'(?:-restore-[a-f0-9]{12})?')
            or not isinstance(image, str) or not image.startswith(image_prefix)
            or not DIGEST.fullmatch(image[len(image_prefix):])
            or type(installed.get('relayRecoveryActivated', False)) is not bool):
        return 'unavailable', None
    if floor is None:
        return 'not-configured', None
    if floor['schema'] != 2:
        return 'unavailable', None
    if native_control:
        # A native F installation is qualified by the live SYSTEM Host and
        # its authenticated worker exchange. The legacy release allowlist is
        # intentionally empty for unreleased builds; it cannot authorize this
        # control path or substitute for the native Host checks.
        if not windows or not has_relay_native_host_evidence(directory):
            return 'unavailable', None
    else:
        require_relay_recovery_artifact(floor, installed, windows=windows)

    authority = floor['authority']
    if not windows and sys.platform == 'linux' and 'wipe' in authority:
        from .relay_checkpoint_storage import read_wipe
        return ('wiping' if read_wipe(authority)['phase'] == 'cleaning' else 'disabled'), None
    required = {'relayId', 'generation', 'committed', 'pending'}
    if (not required <= authority.keys() <= required | {'genesisAvailable', 'quarantined', 'reset'}
            or any(not _relay_observation_matches(authority[key], r'[a-f0-9]{64}')
                   for key in ('relayId', 'generation'))):
        return 'unavailable', None
    committed = _relay_authority_head(authority['committed'])
    pending = authority['pending']
    if pending is not None:
        _require_relay_successor(committed, _relay_authority_head(pending))
    genesis = 'genesisAvailable' in authority
    if genesis and (authority['genesisAvailable'] is not True or committed['revision'] != 1 or pending is not None):
        return 'unavailable', None
    quarantined = _relay_authority_quarantined(authority)
    if 'reset' in authority:
        if not quarantined:
            return 'unavailable', None
        _relay_reset_intent(authority)
    if quarantined:
        return 'quarantined', authority
    return ('transition' if genesis or pending is not None else 'checkpoint'), authority


def _relay_progress(available, current=None, last_confirmed=None):
    return {'available': available, 'current': current, 'lastConfirmed': last_confirmed}


def _relay_reset_matches_authority(operation, head, authority):
    observed = authority['relayId'], authority['generation']
    if _relay_authority_quarantined(authority):
        if observed != (operation['previousRelayId'], operation['previousGeneration']):
            return False
        if 'reset' not in authority:
            return True
        intent = _relay_reset_intent(authority)
        return (intent['relayId'], intent['generation'], intent['head']) == (operation['relayId'], operation['generation'], head)
    return (observed == (operation['relayId'], operation['generation']) and authority['committed'] == head
            and authority['pending'] is None and 'genesisAvailable' not in authority)


def _read_relay_reset_progress_locked(directory, *, authority=None):
    operation = _read_relay_record(directory / 'relay-reset-operation.json', _RELAY_HOST_SOCKET_LIMIT,
                                   'Relay reset operation')
    result = read_relay_reset_result(directory)
    installed = read_relay_installation(directory)
    if installed is None:
        return _relay_progress(operation is None and result is None)
    project = installed.get('project')
    if not _relay_observation_matches(project, r'pawtalk-[a-f0-9]{12}'):
        return _relay_progress(False)

    current = None
    if operation is not None:
        ids = {'previousRelayId', 'previousGeneration', 'relayId', 'generation'}
        required = ids | {'schema', 'project', 'image', 'volume', 'head', 'resume'}
        if not required <= operation.keys() <= required | {'restoreOperation'}:
            return _relay_progress(False)
        if 'restoreOperation' in operation:
            ids.add('restoreOperation')
        image = installed.get('image')
        image_prefix = IMAGE + '@'
        if (type(operation['schema']) is not int or operation['schema'] != 1 or type(operation['resume']) is not bool
                or any(operation[key] != installed.get(key) for key in ('project', 'image', 'volume'))
                or not isinstance(image, str) or not image.startswith(image_prefix)
                or not DIGEST.fullmatch(image[len(image_prefix):])
                or not _relay_observation_matches(operation['volume'], re.escape(project) + r'(?:-restore-[a-f0-9]{12})?')
                or any(not _relay_observation_matches(operation[key], r'[a-f0-9]{64}') for key in ids)
                or operation['generation'] == operation['previousGeneration']):
            return _relay_progress(False)
        head = _relay_reset_head(operation['head'])
        restore_operation = operation.get('restoreOperation')
        if authority is None or (installed.get('relayRoomRestoreOperation', restore_operation) == restore_operation
                                 and _relay_reset_matches_authority(operation, head, authority)):
            current = {'id': head['operation'], 'generation': operation['generation']}

    last_confirmed = None
    if result is not None:
        same_operation = current is not None and result['operationId'] == current['id']
        if (result['project'] != project
                or same_operation and (result['generation'] != current['generation']
                                       or result['relayId'] != operation['relayId'])):
            return _relay_progress(False)
        last_confirmed = {'id': result['operationId'], 'generation': result['generation'],
                          'recordedAtMs': result['recordedAtMs']}
    return _relay_progress(True, current, last_confirmed)


def _read_relay_view(directory, reader, missing, unavailable, *, timeout=0):
    directory = Path(directory)
    try:
        try:
            status = directory.lstat()
        except FileNotFoundError:
            return missing
        if not stat.S_ISDIR(status.st_mode) or getattr(status, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return unavailable
        lock_path = directory / 'operation.lock'
        try:
            status = lock_path.lstat()
        except FileNotFoundError:
            pass  # The shared helper can create the coordination file.
        else:
            if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1
                    or getattr(status, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return unavailable
        with lock(lock_path, timeout=timeout):
            return reader(directory)
    except (OSError, ValueError, RecursionError):
        return unavailable


def read_relay_overview(directory):
    """Read host evidence without inspecting the room volume or live Relay."""
    state, _ = _read_relay_view(directory, _read_relay_overview_locked, ('not-installed', None), ('unavailable', None))
    return {'hostState': state}


def _read_windows_relay_attestation_scope(directory, authority):
    try:
        if _read_relay_record(directory / 'transaction.json', 256 * 1024, 'Manager transaction') is not None:
            return None
        installed = _read_relay_file(directory / 'installed.json', 4 * 1024 * 1024, 'Windows installed Server state')
        parsed = loads(installed.decode('utf-8')) if installed is not None else None
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or not _relay_observation_matches(parsed.get('project'), r'pawtalk-[a-f0-9]{12}'):
        return None
    return {'project': parsed['project'], 'relayId': authority['relayId'], 'generation': authority['generation'],
            'head': _relay_authority_head(authority['committed']), 'stateBinding': hashlib.sha256(installed).hexdigest()}


def read_windows_relay_control_scope(directory, *, timeout=0):
    """Capture the exact durable scope while releasing operation.lock before IPC."""
    def read(directory):
        state, authority = _read_relay_overview_locked(directory, windows=True,
                                                       native_control=has_relay_native_host_evidence(directory))
        return _read_windows_relay_attestation_scope(directory, authority) if state == 'checkpoint' else None

    return _read_relay_view(directory, read, None, None, timeout=timeout)


def read_windows_relay_overview(directory, observe=None, *, operations=False, require_live=None, inventory_cursor=None,
                                include_intake=False):
    """Project the Windows host evidence and reset journal under the same lock."""
    def read(directory):
        state, authority = _read_relay_overview_locked(directory, windows=True,
                                                       native_control=has_relay_native_host_evidence(directory))
        recovery = _relay_progress(state in ('not-installed', 'not-configured'))
        if authority is not None:
            try:
                recovery = _read_relay_reset_progress_locked(directory, authority=authority)
            except (OSError, ValueError, RecursionError):
                pass  # An unreadable reset journal does not erase the host checkpoint.
        view = {'hostState': state, 'recovery': recovery}
        if observe is None or state != 'checkpoint':
            return view, None
        return view, _read_windows_relay_attestation_scope(directory, authority)

    not_installed = {'hostState': 'not-installed', 'recovery': _relay_progress(True)}, None
    unavailable = {'hostState': 'unavailable', 'recovery': _relay_progress(False)}, None
    view, before = _read_relay_view(directory, read, not_installed, unavailable)
    if before is None:
        return view
    reply = observe()

    def apply(directory):
        view, after = read(directory)
        if reply is None or before != after:
            return view
        fields = {'binding', 'stateBinding', 'head', 'sample'}
        try:
            if not isinstance(reply, dict) or set(reply) != fields:
                return view
            scope = _relay_host_binding_scope(reply['binding'], 'runtime status')
            project, relay_id, generation, runtime_id = scope
            if (project, relay_id, generation, _relay_authority_head(reply['head']), reply['stateBinding']) != (
                    after['project'], after['relayId'], after['generation'], after['head'], after['stateBinding']):
                return view
            raw = json.dumps(reply['sample'], separators=(',', ':')).encode()
            if inventory_cursor is not None:
                from .relay_operations import decode_relay_grant_inventory

                view['grantInventory'] = decode_relay_grant_inventory(
                    raw, now_ms=time.time_ns() // 1_000_000, continuation=bool(inventory_cursor))
                return view
            if operations:
                from .relay_operations import record_relay_operations
                record_relay_operations(directory, scope, raw, now_ms=time.time_ns() // 1_000_000,
                                        lock_timeout=0, require_live=require_live)
                return {**view, 'operationsCollected': True}
            from .relay_status import decode_verified_runtime_projection, relay_intake_head_token, validate_runtime_projection
            projection = decode_verified_runtime_projection(raw)
            view['runtimeObservation'] = validate_runtime_projection(projection, now_ms=time.time_ns() // 1_000_000)
            status = view['runtimeObservation'].get('state', {})
            mode = status.get('appliedMode')
            if (include_intake and mode in ('running', 'paused-ingress') and status['desiredMode'] == mode
                    and status['health'] != 'quarantined'):
                view['intakeControl'] = {'action': 'pause' if mode == 'running' else 'resume',
                                         'runtimeId': runtime_id, 'headToken': relay_intake_head_token(after['head'])}
        except (ImportError, OSError, ValueError, RecursionError):
            pass
        return view

    # Never wait for Server with operation.lock held. Keep the final scope
    # comparison and journal commit under the same lock.
    return _read_relay_view(directory, apply, not_installed[0], unavailable[0])


def read_relay_reset_progress(directory):
    """Project one coherent snapshot of the reset journal and last confirmed result."""
    return _read_relay_view(directory, _read_relay_reset_progress_locked, _relay_progress(True), _relay_progress(False))



class RelayRecoveryAuthority:
    """Host record for one managed installation, outside the Server volume.

    The caller proves live Server observations before passing them here. A
    checkpoint snapshot alone cannot authorize Relay traffic. Mutations acquire
    operation.lock themselves and never invoke or wait for Server while holding it.
    """

    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / FLOOR_FILE
        self.lock_file = self.directory / 'operation.lock'
        self.reset_lock_file = self.directory / 'relay-reset-runtime.lock'
        self.lineage = None
        if not WINDOWS:
            try:
                from .relay_authority_lineage import AuthorityLineage
            except ModuleNotFoundError as error:
                if error.name != f'{__package__}.relay_authority_lineage':
                    raise
                # The exact legacy Manager layout has no EAR-23 modules. It
                # may serve Community, but cannot interpret a retained witness.
                pass
            else:
                self.lineage = AuthorityLineage(self.directory)

    def _lineage_available(self):
        if WINDOWS:
            self._require_legacy_windows_floor_writer()
            return False
        if self.lineage is None:
            marker = self.directory / 'relay-authority-witness-required'
            witness = self.directory.parent / 'pawtalk-relay-authority-witness'
            if marker.exists() or marker.is_symlink() or witness.exists() or witness.is_symlink():
                raise ValueError('Relay authority witness requires the qualified Manager package')
            return False
        return self.lineage.required()

    def _require_legacy_windows_floor_writer(self):
        # A native floor witness is an irreversible writer boundary for this
        # installation. The Python writer cannot validate or advance it. This
        # guard protects the current Manager; the installed compatibility
        # fence must separately exclude older Manager binaries.
        if WINDOWS and has_relay_native_host_evidence(self.directory):
            raise ValueError('Windows Relay floor requires native Host authority')
        if WINDOWS and has_relay_capacity_evidence(self.directory):
            raise ValueError('Windows Relay floor requires qualified Host capacity authority')

    def _save_floor(self, record):
        self._require_legacy_windows_floor_writer()
        save(self.path, record)

    def _lineage_check(self, record, *, allow_edge_ahead=False):
        if self._lineage_available():
            return self.lineage.check_floor(record, allow_edge_ahead=allow_edge_ahead)
        return 'legacy-unqualified'

    def _lineage_commit(self, before, after, kind):
        if self._lineage_available():
            self.lineage.append_transition(before, after, kind)

    def initialize_lineage_existing(self, project, generation, verify_live_exact, *, capacity_witness_root):
        """Explicit legacy migration, with a preobserved nonblocking live-head predicate.

        This is not a capacity activation command. The caller must acquire its
        live Server observation before entering the Host operation lock.
        """
        self._require_admin()
        if WINDOWS:
            raise ValueError('Windows authority witness is not qualified')
        if self.lineage is None:
            raise ValueError('Qualified Linux authority witness module is required')
        if not callable(verify_live_exact):
            raise ValueError('Exact live Relay head verifier is required')
        witness_root = Path(capacity_witness_root)
        if (not witness_root.is_absolute() or witness_root.is_symlink()
                or witness_root == self.directory or self.directory in witness_root.parents):
            raise ValueError('Independent capacity witness root is required')
        with lock(self.lock_file, timeout=5):
            record = self._read(project, generation, require_artifact=True)
            authority = record['authority']
            if (authority['pending'] is not None or authority.get('genesisAvailable') is True
                    or _relay_authority_quarantined(authority) or 'reset' in authority):
                raise ValueError('Only a clean Relay authority can acquire a witness')
            capacity_files = ('relay-capacity.key', 'relay-capacity-policy.journal',
                              'relay-capacity-head.journal', 'relay-capacity-authority-anchor.journal')
            if any((self.directory / name).exists() or (self.directory / name).is_symlink()
                   for name in capacity_files):
                raise ValueError('Capacity evidence forbids legacy authority witness initialization')
            witness = witness_root / 'relay-capacity-witness.journal'
            if witness.exists() or witness.is_symlink():
                raise ValueError('Surviving capacity witness forbids legacy authority witness initialization')
            self.lineage.initialize_existing(record, verify_live_exact)
            return record['authority']['committed']

    @contextmanager
    def reset_runtime_lease(self):
        """Fence a trusted reset runtime against restore without holding operation.lock."""
        self._require_admin()
        with lock(self.reset_lock_file, timeout=0):
            yield

    def provision(self, generation, minimum_protocol, initial_head, *, relay_id=None):
        """Set up an unused installation with an independently verified head."""
        self._require_admin()
        if not isinstance(generation, str) or not re.fullmatch(r'[a-f0-9]{64}', generation):
            raise ValueError('Invalid Relay generation')
        if relay_id is not None and not _relay_observation_matches(relay_id, r'[a-f0-9]{64}'):
            raise ValueError('Invalid Relay identity')
        initial = _relay_authority_head(initial_head)
        with lock(self.lock_file, timeout=5):
            installed = self._unused_installation_locked()
            return self._provision_locked(installed, generation, minimum_protocol, initial, relay_id=relay_id)

    def _unused_installation_locked(self):
        if read_relay_recovery_floor(self.directory) is not None:
            raise ValueError('Relay recovery floor already exists')
        for name in ('transaction.json', 'relay-reset-operation.json', 'relay-restore-receipt.json',
                     'relay-final-checkpoint.sqlite'):
            try:
                (self.directory / name).lstat()
            except FileNotFoundError:
                continue
            raise ValueError('Recover the managed Host state before provisioning Relay')
        installed = read_relay_installation(self.directory)
        if installed is None or not isinstance(installed.get('project'), str):
            raise ValueError('No managed Server installation for Relay provisioning')
        if (read_relay_provisioning_marker(self.directory) is not None
                or installed.get('relayRecoveryActivated', False) is not False
                or 'relayRoomRestoreOperation' in installed):
            raise ValueError('Missing Relay recovery floor for an activated installation')
        require_legacy_relay_authority(self.directory, None)
        return installed

    def _provision_locked(self, installed, generation, minimum_protocol, initial, *, allow_genesis=False, relay_id=None):
        self._require_legacy_windows_floor_writer()
        record = {
            'schema': 2, 'project': installed['project'], 'minimumProtocol': minimum_protocol,
            'authority': {'generation': generation, 'committed': initial, 'pending': None},
        }
        if allow_genesis:
            record['authority']['genesisAvailable'] = True
        if relay_id is not None:
            record['authority']['relayId'] = relay_id
        require_legacy_relay_authority(self.directory, record)
        require_relay_recovery_artifact(record, installed, windows=WINDOWS)
        # Persist the negative launch fence before creating the authority.
        # An interrupted provision requires explicit recovery.
        save(self.directory / RELAY_PROVISIONED_FILE, {'schema': 1, 'project': record['project']})
        if self.lineage is not None:
            self.lineage.initialize_new(record)
        else:
            self._lineage_available()
        self._save_floor(record)
        return record['authority']

    def snapshot(self, project, generation):
        return self._read(project, generation)['authority']

    def _quarantine_restore_locked(self):
        """Fence the current Relay generation before a managed snapshot import."""
        record = read_relay_recovery_floor(self.directory)
        if record is None or record['schema'] != 2:
            return
        authority = record['authority']
        if _relay_authority_quarantined(authority) and 'reset' not in authority:
            return
        authority['quarantined'] = True
        # A new restore makes any earlier payload-isolation evidence stale.
        authority.pop('reset', None)
        self._save_floor(record)

    def stage_reset(self, project, previous_relay_id, previous_generation, relay_id, generation, head, require_isolation):
        """Stage a new scope if the trusted verifier returns None; any exception denies."""
        self._require_admin()
        values = (previous_relay_id, previous_generation, relay_id, generation)
        if (any(not _relay_observation_matches(value, r'[a-f0-9]{64}') for value in values)
                or generation == previous_generation or not callable(require_isolation)):
            raise ValueError('Invalid Relay reset scope or isolation verifier')
        intent = {'relayId': relay_id, 'generation': generation, 'head': _relay_reset_head(head), 'phase': 'ready'}
        with lock(self.lock_file, timeout=5):
            record = self._read_reset_locked(project, previous_relay_id, previous_generation)
            authority = record['authority']
            if 'reset' in authority:
                existing = _relay_reset_intent(authority)
                if dict(existing, phase='ready') != intent:
                    raise ValueError('A different Relay reset is already staged')
                return existing
            if require_isolation() is not None:
                raise ValueError('Relay reset isolation verifier did not explicitly succeed')
            authority['reset'] = intent
            self._save_floor(record)
            return intent

    def prepare(self, project, generation, current_head, proposed_head):
        self._require_admin()
        current = _relay_authority_head(current_head)
        proposed = _relay_authority_head(proposed_head)
        _require_relay_successor(current, proposed)
        with lock(self.lock_file, timeout=5):
            record = self._read(project, generation)
            return self._prepare_locked(record, current, proposed)

    def _prepare_locked(self, record, current, proposed, *, require_live=None):
        require_legacy_relay_authority(self.directory, record)
        authority = record['authority']
        if authority.get('genesisAvailable') is True:
            raise ValueError('Relay genesis has not been authorized')
        if authority['committed'] != current:
            raise ValueError('Relay authority checkpoint changed')
        if authority['pending'] is not None:
            if authority['pending'] != proposed:
                raise ValueError('Another Relay authority transition is pending')
            return authority
        authority['pending'] = proposed
        if require_live is not None:
            require_live()
        self._save_floor(record)
        return authority

    def finalize(self, project, generation, observed_head):
        """Commit only an exact pending successor observed on the live Server."""
        self._require_admin()
        observed = _relay_authority_head(observed_head)
        with lock(self.lock_file, timeout=5):
            record = self._read(project, generation, allow_edge_ahead=True)
            return self._finalize_locked(record, observed)

    def _finalize_locked(self, record, observed, *, predecessor=None, require_live=None):
        require_legacy_relay_authority(self.directory, record)
        authority = record['authority']
        # A clean record cannot attest to a particular predecessor. Runtime
        # recovery uses an observation of the committed successor instead.
        if predecessor is None and authority['pending'] is None and authority['committed'] == observed:
            return authority
        if (authority['pending'] != observed
                or (predecessor is not None and authority['committed'] != predecessor)):
            raise ValueError('Observed Server checkpoint does not match the pending transition')
        before = json.loads(json.dumps(record))
        authority.update(committed=observed, pending=None)
        if require_live is not None:
            require_live()
        self._lineage_commit(before, record, 'ADVANCE')
        self._save_floor(record)
        return authority

    def observe_runtime(self, binding, request, secret, now_ms, *, _connection_deadline=None, _require_live=None):
        """Authenticate one observation from the trusted local host transport."""
        started = monotonic()
        self._require_admin()
        scope, head, fields, remaining_ms = _verify_relay_observation_request(binding, request, secret, now_ms)
        project, relay_id, generation, _ = scope
        deadline = started + remaining_ms / 1000
        if _connection_deadline is not None:
            deadline = min(deadline, _connection_deadline)
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'observation')):
            _remaining_relay_host_window(deadline, 'observation')
            if _require_live is not None:
                _require_live()
            record = self._read(project, generation, require_artifact=True, relay_id=relay_id)
            require_legacy_relay_authority(self.directory, record)
            authority = record['authority']
            if authority['pending'] is not None or authority['committed'] != head or authority.get('genesisAvailable') is True:
                raise ValueError('Relay observation does not match the committed authority')
            mac = _relay_host_mac(secret, _RESPONSE_DOMAIN, fields)
            if _require_live is not None:
                _require_live()
            _remaining_relay_host_window(deadline, 'observation')
            return {'mac': mac}

    def observe_friend_decision_runtime(self, binding, request, secret, now_ms, *,
                                        _connection_deadline=None, _require_live=None):
        """Attest one pinned decision row under the matching clean Host floor."""
        from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
        from .relay_deny_policy_bootstrap import read_key
        from .relay_friend_decision_runtime import request_fields, response
        from .release import RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL

        started = monotonic()
        self._require_admin()
        if WINDOWS or not callable(_require_live):
            raise ValueError('Linux friend decision Host runtime unavailable')
        scope, head, fields = request_fields(binding, request, secret, now_ms)
        from .release import has_relay_f7_lease_marker_evidence
        if request['version'] < 4 and has_relay_f7_lease_marker_evidence(self.directory):
            raise ValueError('Friend decision Host is stopped for F8 transition')
        if request['version'] == 3 and not _F7_FRIEND_DECISION_HOST_QUALIFIED:
            raise ValueError('Friend decision F7 live Host issuer is not qualified')
        if request['version'] == 4 and not _F8_FRIEND_DECISION_HOST_QUALIFIED:
            raise ValueError('Friend decision F8 live Host issuer is not qualified')
        deadline = started + (request['expiresAtMs'] - now_ms) / 1000
        if _connection_deadline is not None:
            deadline = min(deadline, _connection_deadline)
        verifier = getattr(self, '_friend_decision_verifier', None)
        signer = getattr(self, '_friend_decision_signer', None)
        if not callable(verifier) or not callable(signer):
            raise ValueError('Friend decision Host verifier or issuer unavailable')
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'friend decision')):
            _require_live()
            _remaining_relay_host_window(deadline, 'friend decision')
            current = self._read(scope['project'], scope['generationId'], require_artifact=True,
                                 relay_id=scope['relayId'])
            authority = current['authority']
            expected_protocol = (RELAY_DECISION_PROTOCOL if request['version'] == 1 else
                                 RELAY_SUCCESSOR_PREKEY_PROTOCOL if request['version'] == 2 else
                                 RELAY_V2_BUDGET_PROTOCOL if request['version'] == 3 else
                                 RELAY_F7_LEASE_PROTOCOL)
            if (current['minimumProtocol'] != expected_protocol or
                    authority['committed'] != head or authority['pending'] is not None or
                    authority.get('genesisAvailable') is True or 'reset' in authority or
                    authority.get('quarantined') is True):
                raise ValueError('Friend decision Host floor is not clean')
            key = read_key(self.directory)
            if key is None:
                raise ValueError('Friend decision Host deny policy is unavailable')
            policy = RelayDenyPolicy(self.directory, scope['project'], scope['relayId'], key,
                                     max_rows=_MAX_ROWS)
            protected = policy._read()
            policy._require_confirmed_anchor(scope['generationId'], head)
            if (protected['generation'] != scope['generationId'] or
                    protected['head'] != head or protected['pending'] is not None):
                raise ValueError('Friend decision Host policy head diverged')
            lineage = None
            if request['version'] == 3:
                from .relay_friend_decision_runtime import lineage_fields
                from .relay_v2_budget_migration import qualified_host_checkpoint
                state = read_relay_installation(self.directory)
                if state is None or state['project'] != scope['project']:
                    raise ValueError('Friend decision F7 installation changed')
                marker, _, _, _, checkpoint = qualified_host_checkpoint(self.directory, state, current)
                if checkpoint['successor'] != head:
                    raise ValueError('Friend decision F7 broker checkpoint changed')
                lineage = {'predecessorHead': marker['predecessor'],
                           'transitionHead': marker['successor'],
                           'approvalDigest': marker['approvalDigest']}
                lineage_fields(lineage, head)
                if 'lineage' in request and request['lineage'] != lineage:
                    raise ValueError('Friend decision F7 lineage changed')
            if request['version'] == 4:
                from .relay_f7_lease_marker_migration import qualified_host_marker
                from .relay_v2_budget_migration import _marker as v2_marker
                state = read_relay_installation(self.directory)
                if state is None or state['project'] != scope['project']:
                    raise ValueError('Friend decision F8 installation changed')
                marker, _, _, _, _ = qualified_host_marker(self.directory, state, current, live=True)
                original = v2_marker(self.directory, state, current)
                if original is None or original['successor'] != marker['predecessor']:
                    raise ValueError('Friend decision F8 source lineage changed')
                lineage = {'predecessorHead': original['predecessor'],
                           'transitionHead': original['successor'],
                           'approvalDigest': original['approvalDigest']}
                # The live Server may omit the hint. Only the authenticated
                # Host migration records supply the signed response lineage.
                if 'lineage' in request and request['lineage'] != lineage:
                    raise ValueError('Friend decision F8 lineage changed')
            arguments = (scope, head, request['requesterId'], request['requestId'],
                         request['friendRequestDigest'], request['clientNonce'])
            decision = verifier(*arguments) if request['version'] == 1 else verifier(*arguments, request['version'])
            _require_live()
            _remaining_relay_host_window(deadline, 'friend decision')
            arguments = (scope, head, decision, request['clientNonce'], request['expiresAtMs'])
            artifact = (signer(*arguments) if request['version'] == 1 else
                        signer(*arguments, 2) if request['version'] == 2 else
                        signer(*arguments, 3, lineage) if request['version'] == 3 else
                        signer(*arguments, 4, lineage))
            if self._read(scope['project'], scope['generationId'], require_artifact=True,
                          relay_id=scope['relayId']) != current:
                raise ValueError('Friend decision Host floor changed while signing')
            policy._require_confirmed_anchor(scope['generationId'], head)
            if policy._read() != protected:
                raise ValueError('Friend decision Host deny policy changed while signing')
            _require_live()
            _remaining_relay_host_window(deadline, 'friend decision')
            return response(request, fields, secret, artifact)

    def authorize_genesis_runtime(self, binding, request, secret, now_ms, *, _connection_deadline=None, _require_live=None):
        """Durably spend the one-time authorization for installing the exact initial head."""
        started = monotonic()
        self._require_admin()
        scope, head, fields, remaining_ms = _verify_relay_observation_request(
            binding, request, secret, now_ms, kind='genesis', domain=_GENESIS_REQUEST_DOMAIN)
        project, relay_id, generation, _ = scope
        deadline = started + remaining_ms / 1000
        if _connection_deadline is not None:
            deadline = min(deadline, _connection_deadline)
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'genesis')):
            _remaining_relay_host_window(deadline, 'genesis')
            if _require_live is not None:
                _require_live()
            record = self._read(project, generation, require_artifact=True, relay_id=relay_id)
            require_legacy_relay_authority(self.directory, record)
            authority = record['authority']
            if authority.get('genesisAvailable') is not True or authority['committed'] != head:
                raise ValueError('Relay genesis authorization is unavailable for this head')
            _remaining_relay_host_window(deadline, 'genesis')
            if _require_live is not None:
                _require_live()
            del authority['genesisAvailable']
            self._save_floor(record)
            mac = _relay_host_mac(secret, _GENESIS_RESPONSE_DOMAIN, fields)
            if _require_live is not None:
                _require_live()
            _remaining_relay_host_window(deadline, 'genesis')
            return {'mac': mac}

    def transition_runtime(self, binding, request, secret, now_ms, *, _connection_deadline=None, _require_live=None):
        """Apply an authenticated checkpoint transition from the trusted host transport."""
        started = monotonic()
        self._require_admin()
        scope, action, predecessor, successor, fields, remaining_ms = _verify_relay_transition_request(
            binding, request, secret, now_ms)
        project, relay_id, generation, _ = scope
        deadline = started + remaining_ms / 1000
        if _connection_deadline is not None:
            deadline = min(deadline, _connection_deadline)
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'transition')):
            _remaining_relay_host_window(deadline, 'transition')
            if _require_live is not None:
                _require_live()
            record = self._read(project, generation, require_artifact=True, relay_id=relay_id,
                                allow_edge_ahead=action == 'finalize')
            _remaining_relay_host_window(deadline, 'transition')
            if action == 'prepare':
                self._prepare_locked(record, predecessor, successor, require_live=_require_live)
            else:
                self._finalize_locked(record, successor, predecessor=predecessor, require_live=_require_live)
            mac = _relay_host_mac(secret, _TRANSITION_RESPONSE_DOMAIN, fields)
            if _require_live is not None:
                _require_live()
            _remaining_relay_host_window(deadline, 'transition')
            return {'mac': mac}

    def reset_runtime(self, binding, request, secret, now_ms, *, _connection_deadline=None, _require_live=None):
        """Authorize once, then commit the exact isolated initial head of the new generation."""
        started = monotonic()
        self._require_admin()
        scope, action, previous_relay_id, previous_generation, head, fields, remaining_ms = _verify_relay_reset_request(
            binding, request, secret, now_ms)
        project, relay_id, generation, _ = scope
        deadline = started + remaining_ms / 1000
        if _connection_deadline is not None:
            deadline = min(deadline, _connection_deadline)
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'reset')):
            _remaining_relay_host_window(deadline, 'reset')
            if _require_live is not None:
                _require_live()
            record = self._read_reset_locked(project, previous_relay_id, previous_generation)
            authority = record['authority']
            phase = 'ready' if action == 'authorize' else 'issued'
            if _relay_reset_intent(authority) != {'relayId': relay_id, 'generation': generation, 'head': head, 'phase': phase}:
                raise ValueError('Relay reset does not match the staged head or phase')
            _remaining_relay_host_window(deadline, 'reset')
            if _require_live is not None:
                _require_live()
            if action == 'authorize':
                authority['reset']['phase'] = 'issued'
            else:
                before = json.loads(json.dumps(record))
                record['authority'] = {'relayId': relay_id, 'generation': generation, 'committed': head, 'pending': None}
                self._lineage_commit(before, record, 'RESET')
            self._save_floor(record)
            mac = _relay_host_mac(secret, _RESET_RESPONSE_DOMAIN, fields)
            if _require_live is not None:
                _require_live()
            _remaining_relay_host_window(deadline, 'reset')
            return {'mac': mac}

    def drive_reset_worker(self, binding, previous_relay_id, previous_generation, head, secret, nonce, read_frame, write_frame,
                           *, restore_operation=None, retirement_digest=None, verify_retirement=None):
        """Drive a bounded private pipe; caller holds reset lease and has stopped the old runtime.

        The callbacks decode/encode a single bounded frame, with None for clean
        EOF. The caller must also check the worker's exit status.
        """
        self._require_admin()
        scope = _relay_host_binding_scope(binding, 'reset worker')
        binding = dict(zip(_BINDING_FIELDS, scope))
        project, relay_id, generation, _ = scope
        _require_relay_host_secret(secret, 'reset worker')
        if (any(not _relay_observation_matches(value, r'[a-f0-9]{64}')
                for value in (previous_relay_id, previous_generation, nonce)) or previous_generation == generation):
            raise ValueError('Invalid Relay reset worker scope or nonce')
        head = _relay_reset_head(head)
        fields = (*scope, nonce, previous_relay_id, previous_generation, str(head['revision']), head['operation'], head['digest'])
        if restore_operation is not None:
            if not _relay_observation_matches(restore_operation, r'[a-f0-9]{64}'):
                raise ValueError('Invalid managed Relay restore operation')
            fields += (restore_operation,)
        if retirement_digest is not None or verify_retirement is not None:
            if not _relay_observation_matches(retirement_digest, r'[a-f0-9]{64}') or not callable(verify_retirement):
                raise ValueError('Invalid native Relay retirement verifier')
            fields += ('windows-ntfs-retirement', retirement_digest)
        _require_reset_worker_receipt(read_frame(), 'isolated', secret, _RESET_WORKER_ISOLATED_DOMAIN, fields)

        if verify_retirement is not None:
            verify_retirement()
        try:
            self._confirm_reset_worker_head(project, relay_id, generation, head)
        except ValueError:
            self.stage_reset(project, previous_relay_id, previous_generation, relay_id, generation, head,
                             verify_retirement if verify_retirement is not None else lambda: None)
        write_frame({'ready': True})

        for exchanges in range(_RESET_WORKER_MAX_EXCHANGES + 1):
            frame = read_frame()
            if type(frame) is dict and frame.get('operation') == 'complete':
                _require_reset_worker_receipt(frame, 'complete', secret, _RESET_WORKER_COMPLETE_DOMAIN, fields)
                if read_frame() is not None:
                    raise ValueError('Trailing Relay reset worker frame')
                if verify_retirement is not None:
                    verify_retirement()
                self._confirm_reset_worker_head(project, relay_id, generation, head)
                return
            if exchanges == _RESET_WORKER_MAX_EXCHANGES:
                raise ValueError('Relay reset worker exchange limit exceeded')
            if (type(frame) is not dict or frame.keys() != {'operation', 'request'}
                    or frame['operation'] not in ('reset', 'observe') or type(frame['request']) is not dict):
                raise ValueError('Invalid Relay reset worker exchange frame')
            operation, request = frame['operation'], frame['request']
            try:
                if request.get('head') != head or (operation == 'reset' and
                        (request.get('previousRelayId'), request.get('previousGeneration')) != (previous_relay_id, previous_generation)):
                    raise ValueError('Relay reset worker request does not match the staged reset')
                handler = self.reset_runtime if operation == 'reset' else self.observe_runtime
                guard = {} if verify_retirement is None else {'_require_live': verify_retirement}
                response = handler(binding, request, secret, time.time_ns() // 1_000_000, **guard)
            except (OSError, ValueError):
                response = {'denied': True}
            write_frame(response)

    def _confirm_reset_worker_head(self, project, relay_id, generation, head):
        with lock(self.lock_file, timeout=5):
            self._require_reset_worker_head_locked(project, relay_id, generation, head)

    def _require_reset_worker_head_locked(self, project, relay_id, generation, head):
        record = self._read(project, generation, require_artifact=True, relay_id=relay_id)
        authority = record['authority']
        if (authority.get('relayId') != relay_id or authority['committed'] != head
                or authority['pending'] is not None or authority.get('genesisAvailable') is True):
            raise ValueError('Relay reset worker head is not committed and clean')
        if record['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
            state = read_relay_installation(self.directory)
            if state is None:
                raise ValueError('Relay reset worker has no matching installed Server')
            self.require_deny_policy_startup(state, {'project': project, 'relayId': relay_id,
                                                      'generation': generation}, record)
        else:
            require_legacy_relay_authority(self.directory, record)

    def deny_policy_runtime(self, operation, binding, request, secret, deadline, require_live=None):
        """Serve the negotiated bridge only with exact protected policy evidence."""
        from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS, deny_policy_digest
        from .relay_deny_policy_bootstrap import read_key
        from .release import has_relay_deny_policy_evidence

        self._require_admin()
        started = monotonic()
        scope, fields, remaining_ms = _verify_relay_deny_policy_request(
            operation, binding, request, secret, time.time_ns() // 1_000_000)
        deadline = min(deadline, started + remaining_ms / 1000)
        project, relay_id, generation, _ = scope
        if not has_relay_deny_policy_evidence(self.directory):
            if operation != 'deny-policy-capabilities':
                raise ValueError('Relay deny policy bridge is unavailable')
            with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'deny policy discovery')):
                if require_live is not None:
                    require_live()
                record = self._read(project, generation, require_artifact=True, relay_id=relay_id)
                authority = record['authority']
                # The floor is advanced to v3 only after protected publication.
                # Missing evidence after that point is loss, never negotiation.
                if record['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
                    raise ValueError('Activated Relay deny policy evidence is missing')
                if (authority.get('relayId') != relay_id or authority['pending'] is not None
                        or authority['committed'] != request['head'] or authority.get('genesisAvailable') is True):
                    raise ValueError('Relay deny policy discovery does not match the current negotiated authority')
                mac = _relay_host_mac(secret, 'pawtalk-relay-host-deny-policy-capabilities-response-v1',
                                      (*fields, 'unavailable'))
                if require_live is not None:
                    require_live()
                _remaining_relay_host_window(deadline, 'deny policy discovery')
                return {'version': _DENY_POLICY_VERSION, 'status': 'unavailable', 'mac': mac}

        key = read_key(self.directory)
        if key is None:
            raise ValueError('Relay deny policy activation key is missing')
        policy = RelayDenyPolicy(self.directory, project, relay_id, key, max_rows=_MAX_ROWS)
        if operation == 'deny-policy-reset-page':
            raise ValueError('Relay deny policy reset page requires the isolated reset worker')
        if operation == 'deny-policy-transition':
            return self._deny_policy_transition_runtime(policy, request, secret, fields, project, relay_id,
                                                        generation, deadline, require_live)
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'deny policy discovery')):
            if require_live is not None:
                require_live()
            record = self._read(project, generation, require_artifact=True, relay_id=relay_id)
            authority = record['authority']
            if (record['minimumProtocol'] < RELAY_DENY_POLICY_PROTOCOL or authority.get('relayId') != relay_id
                    or authority['pending'] is not None or authority['committed'] != request['head']
                    or authority.get('genesisAvailable') is True):
                raise ValueError('Relay deny policy discovery does not match the current negotiated authority')
            state = policy._read()
            policy._require_confirmed_anchor(generation, request['head'])
            if (state['generation'] != generation or state['head'] != request['head'] or state['pending'] is not None):
                raise ValueError('Relay deny policy requires reconciliation')
            policy_digest = deny_policy_digest(state['rows'])
            mac = _relay_host_mac(secret, 'pawtalk-relay-host-deny-policy-capabilities-response-v1',
                                  (*fields, 'available', policy_digest))
            if require_live is not None:
                require_live()
            _remaining_relay_host_window(deadline, 'deny policy discovery')
            return {'version': _DENY_POLICY_VERSION, 'status': 'available', 'policyDigest': policy_digest, 'mac': mac}

    def _deny_policy_transition_runtime(self, policy, request, secret, fields, project, relay_id,
                                        generation, deadline, require_live):
        """Stage policy before Host PREPARE and reconcile only after exact Host FINALIZE."""
        predecessor, successor = request['predecessor'], request['successor']
        action = request['action']
        if require_live is not None:
            require_live()
        _remaining_relay_host_window(deadline, 'deny policy transition')
        if action == 'prepare':
            # A partial first publication has a marker but still retains the
            # v2 floor. Never stage policy before that promotion completes.
            with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'deny policy transition')):
                record = self._read(project, generation, require_artifact=True, relay_id=relay_id)
                if record['minimumProtocol'] < RELAY_DENY_POLICY_PROTOCOL:
                    raise ValueError('Relay deny policy transition is not activated')
            policy.prepare(generation, predecessor, successor, request['policyDigest'], change=request['change'])
        with lock(self.lock_file, timeout=_remaining_relay_host_window(deadline, 'deny policy transition')):
            if require_live is not None:
                require_live()
            record = self._read(project, generation, require_artifact=True, relay_id=relay_id,
                                allow_edge_ahead=action == 'finalize')
            authority = record['authority']
            state = policy._read()
            expected = {'generation': generation, 'head': successor,
                        'policyDigest': request['policyDigest'], 'change': request['change']}
            if (record['minimumProtocol'] < RELAY_DENY_POLICY_PROTOCOL or authority.get('relayId') != relay_id
                    or authority.get('genesisAvailable') is True or state['project'] != project
                    or state['relayId'] != relay_id):
                raise ValueError('Relay deny policy transition scope changed')
            if action == 'prepare':
                if (state['generation'] != generation or state['head'] != predecessor
                        or state['pending'] != expected or authority['committed'] != predecessor
                        or authority['pending'] not in (None, successor)):
                    raise ValueError('Relay deny policy PREPARE evidence changed')
                if authority['pending'] is None:
                    authority['pending'] = successor
                    if require_live is not None:
                        require_live()
                    self._save_floor(record)
                status = 'prepared'
            else:
                if (state['generation'] != generation or state['head'] != predecessor
                        or state['pending'] != expected):
                    # The clean projection no longer records the predecessor or
                    # change. Discovery at the successor is the retry receipt.
                    raise ValueError('Relay deny policy FINALIZE evidence changed')
                elif authority['committed'] == predecessor and authority['pending'] == successor:
                    before = json.loads(json.dumps(record))
                    authority.update(committed=successor, pending=None)
                    if require_live is not None:
                        require_live()
                    self._lineage_commit(before, record, 'ADVANCE')
                    self._save_floor(record)
                elif authority['committed'] != successor or authority['pending'] is not None:
                    raise ValueError('Relay deny policy Host successor is not committed')
                status = 'finalized'
            _remaining_relay_host_window(deadline, 'deny policy transition')
        if action == 'finalize':
            policy.reconcile_committed(generation, successor)
        if require_live is not None:
            require_live()
        _remaining_relay_host_window(deadline, 'deny policy transition')
        mac = _relay_host_mac(secret, 'pawtalk-relay-host-deny-policy-transition-response-v1', (*fields, status))
        return {'version': _DENY_POLICY_VERSION, 'status': status, 'mac': mac}

    def handle_runtime_request(self, data, binding, secret, deadline, require_live=None):
        """Dispatch one bounded request after the transport has checked its caller."""
        operation, request = _decode_relay_host_request(data)
        if require_live is not None:
            require_live()
        _remaining_relay_host_window(deadline, 'host exchange')
        if operation == 'community-disclosure':
            from .relay_community_disclosure_runtime import handle_disclosure_runtime
            verifier = getattr(self, '_community_disclosure_verifier', None)
            if verifier is not None:
                # The verifier independently reads the selected SQLite volume
                # through the exact pinned Server image and process epoch.
                per_request = getattr(verifier, 'for_request', None)
                if per_request is not None:
                    verifier = per_request()
                pinned_verifier = verifier
                verifier = lambda head, action: pinned_verifier(
                    request.get('scope') if type(request) is dict else None, head, action)
            response = handle_disclosure_runtime(self.directory, binding, request, secret,
                time.time_ns() // 1_000_000, verifier,
                require_live, getattr(self, '_community_disclosure_signer', None))
        elif operation in ('friend-decision-observe', 'friend-decision-observe-v6',
                           'friend-decision-observe-v7', 'friend-decision-observe-v8'):
            expected_version = {'friend-decision-observe': 1,
                                'friend-decision-observe-v6': 2,
                                'friend-decision-observe-v7': 3,
                                'friend-decision-observe-v8': 4}[operation]
            if type(request) is not dict or request.get('version') != expected_version:
                raise ValueError('Friend decision Host operation version changed')
            response = self.observe_friend_decision_runtime(binding, request, secret,
                time.time_ns() // 1_000_000, _connection_deadline=deadline, _require_live=require_live)
        elif operation in ('relay-v2-broker-status-begin-v1',
                           'relay-v2-broker-status-finish-v1'):
            if not _F8_LIVE_BROKER_STATUS_QUALIFIED or require_live is None:
                raise ValueError('F8 live broker status is unavailable')
            status = getattr(self, '_broker_status_state', None)
            if status is None:
                raise ValueError('F8 live broker status is unavailable')
            now_ms = time.time_ns() // 1_000_000
            response = (status.begin(request, now_ms) if operation.endswith('begin-v1')
                        else status.finish(request, now_ms))
        elif operation == 'friend-decision-holder-lease-v7':
            if (not _F8_LIVE_BROKER_STATUS_QUALIFIED or
                    not _F8_HOLDER_LEASE_QUALIFIED or require_live is None):
                raise ValueError('F8 holder lease is unavailable')
            status = getattr(self, '_broker_status_state', None)
            verifier = getattr(self, '_holder_lease_verifier', None)
            if status is None or not callable(verifier):
                raise ValueError('F8 holder lease is unavailable')
            from .relay_friend_decision_holder_lease_issue import issue_holder_lease
            response = issue_holder_lease(self, binding, request, secret,
                time.time_ns() // 1_000_000, deadline, require_live,
                status.consume_head, verifier)
        elif operation == 'friend-decision-holder-batch-v8':
            verifier = getattr(self, '_holder_batch_verifier', None)
            if not _F8_HOLDER_LEASE_QUALIFIED or require_live is None or not callable(verifier):
                raise ValueError('F8 holder batch is unavailable')
            from .relay_friend_decision_holder_lease_runtime import batch_response
            response = batch_response(self, binding, request, secret, time.time_ns() // 1_000_000,
                                      deadline, require_live, verifier)
        elif operation == 'relay-v2-budget-live-read-v8':
            if not _F8_LIVE_BUDGET_READ_QUALIFIED or require_live is None:
                raise ValueError('F8 live budget read is unavailable')
            from .relay_v2_budget_live_read import read_live_budget
            response = read_live_budget(self, binding, request, secret,
                time.time_ns() // 1_000_000, deadline, require_live)
        elif operation in _DENY_POLICY_REQUEST_FIELDS:
            response = self.deny_policy_runtime(operation, binding, request, secret, deadline, require_live)
        else:
            handler = {'observe': self.observe_runtime, 'transition': self.transition_runtime,
                       'genesis': self.authorize_genesis_runtime, 'reset': self.reset_runtime}[operation]
            options = {} if require_live is None else {'_require_live': require_live}
            response = handler(binding, request, secret, time.time_ns() // 1_000_000,
                               _connection_deadline=deadline, **options)
        data = json.dumps(response, separators=(',', ':')).encode('utf-8')
        if require_live is not None:
            require_live()
        return data

    def serve_runtime_connection(self, connection, binding, secret, expected_peer, *, _process=None):
        """Own and close one accepted Linux Unix stream; denial writes no frame."""
        deadline = monotonic() + 5
        with connection:
            try:
                _require_relay_socket_peer(connection, expected_peer)
                require_live = None
                if _process is not None:
                    if expected_peer != _process.peer:
                        raise ValueError('Relay host socket peer is not the tracked process')
                    _process.require_live()
                    require_live = _process.require_live
                request = _read_relay_socket_request(connection, deadline, batch=(
                    _F8_HOLDER_LEASE_QUALIFIED and callable(getattr(self, '_holder_batch_verifier', None))))
                data = self.handle_runtime_request(request, binding, secret, deadline, require_live)
                connection.settimeout(_remaining_relay_host_window(deadline, 'host exchange'))
                connection.sendall(len(data).to_bytes(4, 'big') + data)
                observer = getattr(self, '_live_f_observer', None)
                if observer is not None and _process is not None:
                    try:
                        observer.record_authenticated_exchange(request, data)
                    except (OSError, ValueError):
                        # The authority reply remains valid even when this
                        # optional, RAM-only identity witness is unavailable.
                        pass
            except (OSError, ValueError, RecursionError):
                return

    def serve_runtime_process(self, listener, binding, secret, process):
        """Serve the exact Linux pidfd lifetime; the outer scope owns cleanup."""
        if sys.platform != 'linux':
            raise PermissionError('Relay runtime process service requires Linux')
        try:
            process.require_live()
            process_fd = process.fileno()
            listener_fd = listener.fileno()
            if process_fd < 0 or listener_fd < 0 or process_fd == listener_fd:
                raise ValueError('Invalid Relay runtime process descriptors')
            listener.setblocking(False)
            watcher = select.poll()
            watcher.register(process_fd, select.POLLIN)
            watcher.register(listener_fd, select.POLLIN)
            while True:
                events = dict(watcher.poll())
                if process_fd in events or events.get(listener_fd, 0) & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
                    return
                if not events.get(listener_fd, 0) & select.POLLIN:
                    continue
                process.require_live()
                expected_peer = process.peer
                try:
                    connection, _ = listener.accept()
                except BlockingIOError:
                    continue
                self.serve_runtime_connection(connection, binding, secret, expected_peer, _process=process)
                process.require_live()
        except (OSError, ValueError):
            return

    @contextmanager
    def runtime_socket(self, runtime_root, server_gid, *, preserve_mount=False):
        """Create one ephemeral Linux authority socket for the trusted launcher.

        The launcher mounts this run directory read-only for Server. The
        runtime root stays private to the host; this helper starts no process
        and creates no session or backup. A retained mount is empty so Docker
        can restart the existing Community container without Relay credentials.
        """
        if sys.platform != 'linux':
            raise PermissionError('Relay runtime socket requires Linux')
        self._require_admin()
        if os.geteuid() != 0:
            raise PermissionError('Relay runtime socket requires root')
        if type(server_gid) is not int or not 0 <= server_gid < 2**32 - 1:
            raise ValueError('Invalid Relay runtime group')

        root = Path(runtime_root).absolute()
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        with ExitStack() as cleanup:
            root_fd = os.open(root, directory_flags)
            cleanup.callback(os.close, root_fd)
            root_status = os.fstat(root_fd)
            if root_status.st_uid != 0 or stat.S_IMODE(root_status.st_mode) != 0o700:
                raise PermissionError('Relay runtime root must be private to root')

            run_name = 'authority-' + secrets.token_hex(16)
            os.mkdir(run_name, 0o700, dir_fd=root_fd)
            keep_directory = False

            def remove_directory():
                if not keep_directory:
                    os.rmdir(run_name, dir_fd=root_fd)

            cleanup.callback(remove_directory)
            run_fd = os.open(run_name, directory_flags, dir_fd=root_fd)
            cleanup.callback(os.close, run_fd)

            secret = secrets.token_bytes(32)
            if secret == bytes(32):
                raise RuntimeError('Unable to create Relay runtime credential')
            key_fd = os.open('runtime.key', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=run_fd)
            cleanup.callback(_unlink_relay_runtime_entry, run_fd, 'runtime.key')
            try:
                if os.write(key_fd, secret) != len(secret):
                    raise OSError('Unable to write Relay runtime credential')
                os.fchown(key_fd, 0, server_gid)
                os.fchmod(key_fd, 0o640)
            finally:
                os.close(key_fd)

            cleanup.callback(_unlink_relay_runtime_entry, run_fd, 'authority.sock')
            listener = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            listener.bind(f'/proc/self/fd/{run_fd}/authority.sock')
            socket_fd = os.open('authority.sock', os.O_PATH | os.O_NOFOLLOW, dir_fd=run_fd)
            try:
                if not stat.S_ISSOCK(os.fstat(socket_fd).st_mode):
                    raise ValueError('Invalid Relay runtime socket entry')
                socket_path = f'/proc/self/fd/{socket_fd}'
                os.chown(socket_path, 0, server_gid)
                os.chmod(socket_path, 0o660)
            finally:
                os.close(socket_fd)
            listener.listen()

            os.fchown(run_fd, 0, server_gid)
            os.fchmod(run_fd, 0o750)
            keep_directory = preserve_mount
            yield root / run_name, listener, secret

    def _read_scoped(self, project, generation, *, require_artifact=False, relay_id=None):
        record = read_relay_recovery_floor(self.directory)
        if record is None or record['schema'] != 2:
            raise ValueError('Relay recovery authority is unavailable')
        installed = read_relay_installation(self.directory)
        if installed is None or installed.get('project') != project:
            raise ValueError('Relay recovery authority does not match the installed project')
        authority = record['authority']
        fields = {'generation', 'committed', 'pending'}
        if (not fields <= authority.keys() <= fields | {'genesisAvailable', 'relayId', 'quarantined', 'reset'}
                or not isinstance(authority['generation'], str)
                or not re.fullmatch(r'[a-f0-9]{64}', authority['generation'])):
            raise ValueError('Invalid Relay recovery authority')
        if record['project'] != project or authority['generation'] != generation:
            raise ValueError('Relay recovery authority belongs to a different installation or generation')
        if 'relayId' in authority:
            if not _relay_observation_matches(authority['relayId'], r'[a-f0-9]{64}'):
                raise ValueError('Invalid registered Relay identity')
            if relay_id is not None and relay_id != authority['relayId']:
                raise ValueError('Relay recovery authority belongs to a different Relay identity')
        if require_artifact:
            require_relay_recovery_artifact(record, installed, windows=WINDOWS)
        return record

    def _read_reset_locked(self, project, previous_relay_id, previous_generation):
        record = self._read_scoped(project, previous_generation, require_artifact=True, relay_id=previous_relay_id)
        self._lineage_check(record, allow_edge_ahead=True)
        require_legacy_relay_authority(self.directory, record)
        authority = record['authority']
        if not _relay_authority_quarantined(authority) or 'relayId' not in authority:
            raise ValueError('Relay reset requires a quarantined registered authority')
        return record

    def _read(self, project, generation, *, require_artifact=False, relay_id=None, allow_edge_ahead=False):
        record = self._read_scoped(project, generation, require_artifact=require_artifact, relay_id=relay_id)
        authority = record['authority']
        if _relay_authority_quarantined(authority):
            raise ValueError('Relay recovery authority is quarantined')
        if 'reset' in authority:
            raise ValueError('Invalid Relay reset intent without quarantine')
        committed = _relay_authority_head(authority['committed'])
        if ('genesisAvailable' in authority and (authority['genesisAvailable'] is not True
                or committed['revision'] != 1 or authority['pending'] is not None)):
            raise ValueError('Invalid Relay genesis authorization state')
        if authority['pending'] is not None:
            _require_relay_successor(committed, _relay_authority_head(authority['pending']))
        self._lineage_check(record, allow_edge_ahead=allow_edge_ahead)
        return record

    def require_deny_policy_startup(self, state, binding, floor, *, live=False):
        """Verify activated policy against the current Host head before launch.

        The supervisor holds lock_file across this check and the Compose launch.
        This method deliberately does not acquire that lock a second time.
        """
        from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
        from .relay_deny_policy_bootstrap import read_key
        from .release import (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                              has_relay_preaccept_evidence, has_relay_decision_evidence,
                              has_relay_successor_prekey_evidence, has_relay_v2_budget_evidence,
                              has_relay_f7_lease_marker_evidence)

        self._require_admin()
        protocol = floor['minimumProtocol']
        if protocol < RELAY_F7_LEASE_PROTOCOL and has_relay_f7_lease_marker_evidence(self.directory):
            raise ValueError('F8 stopped migration intent closes Relay startup')
        if (floor['minimumProtocol'] not in
                (RELAY_DENY_POLICY_PROTOCOL, RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                 RELAY_SUCCESSOR_PREKEY_PROTOCOL, RELAY_V2_BUDGET_PROTOCOL,
                 RELAY_F7_LEASE_PROTOCOL)
                or floor['minimumProtocol'] >= RELAY_PREACCEPT_PROTOCOL
                and not has_relay_preaccept_evidence(self.directory)
                or floor['minimumProtocol'] >= RELAY_DECISION_PROTOCOL
                and not has_relay_decision_evidence(self.directory)
                or protocol >= RELAY_SUCCESSOR_PREKEY_PROTOCOL
                and not has_relay_successor_prekey_evidence(self.directory)
                or protocol >= RELAY_V2_BUDGET_PROTOCOL
                and not has_relay_v2_budget_evidence(self.directory)):
            raise ValueError('Unsupported Relay deny policy startup protocol')
        if protocol == RELAY_F7_LEASE_PROTOCOL and not has_relay_f7_lease_marker_evidence(self.directory):
            raise ValueError('F8 Host marker is missing')
        project, relay_id, generation = (binding[field] for field in ('project', 'relayId', 'generation'))
        if state.get('project') != project:
            raise ValueError('Relay deny policy startup project changed')
        current = self._read(project, generation, require_artifact=True, relay_id=relay_id)
        if current != floor:
            raise ValueError('Relay deny policy startup Host floor changed')
        authority = current['authority']
        if (authority.get('relayId') != relay_id or authority['pending'] is not None
                or authority.get('genesisAvailable') is True):
            raise ValueError('Relay deny policy startup requires a clean registered Host Anchor')
        key = read_key(self.directory)
        if key is None:
            raise ValueError('Relay deny policy startup key is missing')
        policy = RelayDenyPolicy(self.directory, project, relay_id, key, max_rows=_MAX_ROWS)
        protected = policy._read()
        head = authority['committed']
        policy._require_confirmed_anchor(generation, head)
        if (protected['generation'] != generation or protected['head'] != head
                or protected['pending'] is not None):
            raise ValueError('Relay deny policy startup requires exact reconciled evidence')
        if protocol >= RELAY_SUCCESSOR_PREKEY_PROTOCOL:
            from .relay_successor_prekey_migration import _intent as successor_intent
            previous = successor_intent(self.directory, state, current)
            if previous is None or previous['policyDigest'] != protected['policyDigest']:
                raise ValueError('Relay successor-prekey startup lineage changed')
            if protocol == RELAY_SUCCESSOR_PREKEY_PROTOCOL:
                if previous['successor'] != head:
                    raise ValueError('Relay successor-prekey startup head changed')
            elif protocol == RELAY_V2_BUDGET_PROTOCOL:
                from .relay_v2_budget_migration import qualified_host_checkpoint
                marker, _, _, _, _ = qualified_host_checkpoint(self.directory, state, current)
                if (previous['successor'] != marker['predecessor'] or
                        marker['denyPolicyDigest'] != protected['policyDigest']):
                    raise ValueError('Relay v2 broker startup lineage changed')
            else:
                from .relay_f7_lease_marker_migration import qualified_host_marker
                from .relay_v2_budget_migration import _marker as v2_marker
                marker, _, _, _, _ = qualified_host_marker(self.directory, state, current, live=live)
                original = v2_marker(self.directory, state, current)
                if (original is None or previous['successor'] != original['predecessor'] or
                        original['successor'] != marker['predecessor'] or
                        marker['denyPolicyDigest'] != protected['policyDigest']):
                    raise ValueError('F8 Host startup lineage changed')
        return head

    @staticmethod
    def _require_admin():
        if not admin():
            raise PermissionError('Relay recovery authority requires a Manager administrator')


class RelayResetProposalChanged(ValueError):
    pass


class Controller:
    def __init__(self, root='/', runtime=None):
        self.root = Path(root).resolve()
        self.etc = self.root/'etc/pawtalk'
        self.directory = self.root/'var/lib/pawtalk-manager'
        self.backups = self.root/'var/backups/pawtalk'
        self.template = self.root/'opt/pawtalk/compose.server.yaml'
        self.state_file = self.directory/'installed.json'
        self.journal = self.directory/'transaction.json'
        self.relay_reset_journal = self.directory/'relay-reset-operation.json'
        self.relay_restore_receipt = self.directory/'relay-restore-receipt.json'
        self.relay_recovery = RelayRecoveryAuthority(self.directory)
        self._capacity_live_f_observation = None
        self._qa_f8_image = None
        if runtime is None and WINDOWS:
            from .native import NativeRuntime
            runtime = NativeRuntime(self.root)
        self.runtime = runtime or Runtime(self.template, self.directory)

    def state(self):
        return json.loads(self.state_file.read_text())

    def initialize_installed_capacity_identity_from_live_f(self):
        """Explicit in-process Host operation; supervisor never invokes it automatically."""
        self.relay_recovery._require_admin()
        observer = self._capacity_live_f_observation
        if observer is None:
            from .relay_capacity_store import CapacityUnavailable
            raise CapacityUnavailable('No current exact-process Relay F witness')
        return observer.initialize_fresh(self.directory)

    def require_compatible_server(self, state):
        require_compatible_relay_server(self.directory, state, windows=WINDOWS,
                                        qa_f8_image=self._qa_f8_image)

    def config(self):
        return read_config(self.etc/'config.env')

    def establish_relay_deny_policy(self):
        """Promote a stopped, clean v2 Relay using its verified ban projection.

        This must run while the exact installed Server is stopped. The normal
        runtime remains closed until it proves the resulting protocol-3 policy.
        """
        from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
        from .relay_deny_policy_bootstrap import establish_verified, make_request, read_key, verify_response
        from .release import has_relay_deny_policy_evidence

        self.relay_recovery._require_admin()
        if sys.platform not in ('linux', 'win32') or not admin():
            raise PermissionError('Relay deny policy bootstrap requires the local Manager administrator')
        recovery = self.relay_recovery
        with (recovery.reset_runtime_lease(), lock(self.directory / 'relay-supervisor.lock', timeout=0),
              self.runtime.relay_reset_daemon()):
            with lock(recovery.lock_file, timeout=5):
                state = read_relay_installation(self.directory)
                retained = read_relay_recovery_floor(self.directory)
                if state is None or retained is None or retained['schema'] != 2:
                    raise ValueError('Missing installed Relay for deny policy bootstrap')
                registered = retained['authority']
                floor = recovery._read(state['project'], registered['generation'], require_artifact=True,
                                       relay_id=registered['relayId'])
                authority = floor['authority']
                activated = has_relay_deny_policy_evidence(self.directory)
                if (floor['minimumProtocol'] != 2 or authority['pending'] is not None
                        or authority.get('genesisAvailable') is True
                        or self.journal.exists() or self.relay_reset_journal.exists()):
                    raise ValueError('Relay deny policy bootstrap requires a clean v2 Host authority')
                if not activated:
                    require_legacy_relay_authority(self.directory, floor)
                head = dict(authority['committed'])
                config = self.config()
            if activated:
                key = read_key(self.directory)
                if key is None:
                    raise ValueError('Relay deny policy activation key is missing')
                policy = RelayDenyPolicy(self.directory, state['project'], registered['relayId'], key,
                                         max_rows=_MAX_ROWS)
                projection = policy.current(registered['generation'], head)
                with lock(recovery.lock_file, timeout=5):
                    current = recovery._read(state['project'], registered['generation'], require_artifact=True,
                                             relay_id=registered['relayId'])
                    if (read_relay_installation(self.directory) != state or current != floor or self.config() != config):
                        raise ValueError('Relay Host evidence changed before deny policy reconciliation')
                    current['minimumProtocol'] = RELAY_DENY_POLICY_PROTOCOL
                    recovery._save_floor(current)
                return {'status': 'resumed', 'generation': registered['generation'], 'head': head,
                        'policyDigest': projection['policyDigest']}
            binding = {'project': state['project'], 'relayId': registered['relayId'], 'generation': registered['generation'],
                       'runtimeId': secrets.token_hex(16)}
            secret = secrets.token_bytes(32)
            request = make_request(binding, head, secret)
            proof = self.runtime.run_relay_deny_bootstrap_worker(state, request)
            projection = verify_response(request, proof, secret)
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], registered['generation'], require_artifact=True,
                                         relay_id=registered['relayId'])
                require_legacy_relay_authority(self.directory, current)
                if (read_relay_installation(self.directory) != state or current != floor or self.config() != config
                        or current['authority']['pending'] is not None or self.journal.exists()
                        or self.relay_reset_journal.exists()):
                    raise ValueError('Relay Host evidence changed during deny policy bootstrap')
            policy = establish_verified(self.directory, state['project'], registered['relayId'], registered['generation'], head,
                                        projection)
            policy.current(registered['generation'], head)
            with lock(recovery.lock_file, timeout=5):
                current = recovery._read(state['project'], registered['generation'], require_artifact=True,
                                         relay_id=registered['relayId'])
                if (read_relay_installation(self.directory) != state or current != floor
                        or current['authority']['pending'] is not None):
                    raise ValueError('Relay Host evidence changed before deny policy activation')
                current['minimumProtocol'] = RELAY_DENY_POLICY_PROTOCOL
                recovery._save_floor(current)
            return {'status': 'activated', 'generation': registered['generation'], 'head': head,
                    'policyDigest': projection['policyDigest']}

    def plan_relay_preaccept_migration(self, operation=None):
        """Read an authenticated v4 successor from a stopped, exact Server.

        Planning writes neither Host floor nor Server database. The result
        cannot authorize pre-accept traffic or a schema transition by itself.
        """
        from .relay_preaccept_plan import make_request, verify_response
        from .release import RELAY_PREACCEPT_PROTOCOL, has_relay_preaccept_evidence

        self.relay_recovery._require_admin()
        if sys.platform != 'linux' or not admin():
            raise PermissionError('Relay pre-accept plan requires the Linux Manager administrator')
        operation = operation or secrets.token_hex(32)
        recovery = self.relay_recovery
        with (recovery.reset_runtime_lease(), lock(self.directory / 'relay-supervisor.lock', timeout=0),
              self.runtime.relay_reset_daemon()):
            with lock(recovery.lock_file, timeout=5):
                state = read_relay_installation(self.directory)
                floor = read_relay_recovery_floor(self.directory)
                if state is None or floor is None or floor['schema'] != 2 or floor['minimumProtocol'] != 3:
                    raise ValueError('Relay pre-accept plan requires a registered v3 installation')
                authority = floor['authority']
                if (authority['pending'] is not None or authority.get('quarantined') is True
                        or authority.get('genesisAvailable') is True or 'reset' in authority
                        or has_relay_preaccept_evidence(self.directory) or self.journal.exists()
                        or self.relay_reset_journal.exists()):
                    raise ValueError('Relay pre-accept plan requires clean Host authority')
                current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                         relay_id=authority['relayId'])
                if current != floor:
                    raise ValueError('Relay pre-accept Host floor changed')
                require_relay_recovery_artifact({'schema': 1, 'project': state['project'],
                                                 'minimumProtocol': RELAY_PREACCEPT_PROTOCOL},
                                                state, windows=False)
                config = self.config()
                head = dict(authority['committed'])
            binding = {'project': state['project'], 'relayId': authority['relayId'],
                       'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
            secret = secrets.token_bytes(32)
            request = make_request(binding, head, operation, secret)
            response = self.runtime.run_relay_preaccept_plan_worker(state, request)
            successor = verify_response(request, response, secret)
            with lock(recovery.lock_file, timeout=5):
                latest = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                        relay_id=authority['relayId'])
                if (latest != floor or read_relay_installation(self.directory) != state or
                        self.config() != config or has_relay_preaccept_evidence(self.directory)):
                    raise ValueError('Relay pre-accept stopped plan became stale')
            return {'status': 'planned', 'generation': authority['generation'],
                    'predecessor': head, 'successor': successor}

    def establish_relay_preaccept_migration(self, operation=None):
        from .relay_preaccept_migration import establish
        return establish(self, operation)

    def plan_relay_decision_migration(self, operation=None):
        """Prove a v5 successor from one stopped v4 Server without writing F or SQLite."""
        from .relay_decision_plan import make_request, verify_response
        from .release import (RELAY_DECISION_PROTOCOL, has_relay_decision_evidence,
                              has_relay_preaccept_evidence)

        self.relay_recovery._require_admin()
        if sys.platform != 'linux' or not admin():
            raise PermissionError('Relay decision-head plan requires the Linux Manager administrator')
        operation = operation or secrets.token_hex(32)
        recovery = self.relay_recovery
        with (recovery.reset_runtime_lease(), lock(self.directory / 'relay-supervisor.lock', timeout=0),
              self.runtime.relay_reset_daemon()):
            with lock(recovery.lock_file, timeout=5):
                state = read_relay_installation(self.directory)
                floor = read_relay_recovery_floor(self.directory)
                if state is None or floor is None or floor['schema'] != 2 or floor['minimumProtocol'] != 4:
                    raise ValueError('Relay decision-head plan requires a registered v4 installation')
                authority = floor['authority']
                if (authority['pending'] is not None or authority.get('quarantined') is True
                        or authority.get('genesisAvailable') is True or 'reset' in authority
                        or not has_relay_preaccept_evidence(self.directory)
                        or has_relay_decision_evidence(self.directory) or self.journal.exists()
                        or self.relay_reset_journal.exists()):
                    raise ValueError('Relay decision-head plan requires clean Host authority')
                current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                         relay_id=authority['relayId'])
                if current != floor:
                    raise ValueError('Relay decision-head Host floor changed')
                require_relay_recovery_artifact({'schema': 1, 'project': state['project'],
                                                 'minimumProtocol': RELAY_DECISION_PROTOCOL},
                                                state, windows=False)
                config = self.config()
                head = dict(authority['committed'])
            binding = {'project': state['project'], 'relayId': authority['relayId'],
                       'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
            secret = secrets.token_bytes(32)
            request = make_request(binding, head, operation, secret)
            response = self.runtime.run_relay_decision_plan_worker(state, request)
            successor = verify_response(request, response, secret)
            with lock(recovery.lock_file, timeout=5):
                latest = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                        relay_id=authority['relayId'])
                if (latest != floor or read_relay_installation(self.directory) != state or
                        self.config() != config or has_relay_decision_evidence(self.directory)):
                    raise ValueError('Relay decision-head stopped plan became stale')
            return {'status': 'planned', 'generation': authority['generation'],
                    'predecessor': head, 'successor': successor}

    def establish_relay_decision_migration(self, operation=None):
        from .relay_decision_migration import establish
        return establish(self, operation)

    def plan_relay_successor_prekey_migration(self, operation=None):
        """Prove an F6 successor from a stopped F5 Server without changing Host or SQLite."""
        from .relay_successor_prekey_plan import make_request, verify_response
        from .release import (RELAY_DECISION_PROTOCOL, RELAY_SUCCESSOR_PREKEY_PROTOCOL,
                              has_relay_decision_evidence, has_relay_successor_prekey_evidence)

        self.relay_recovery._require_admin()
        if sys.platform != 'linux' or not admin():
            raise PermissionError('Relay successor-prekey plan requires the Linux Manager administrator')
        operation = operation or secrets.token_hex(32)
        recovery = self.relay_recovery
        with (recovery.reset_runtime_lease(), lock(self.directory / 'relay-supervisor.lock', timeout=0),
              self.runtime.relay_reset_daemon()):
            with lock(recovery.lock_file, timeout=5):
                state = read_relay_installation(self.directory)
                floor = read_relay_recovery_floor(self.directory)
                if (state is None or floor is None or floor['schema'] != 2 or
                        floor['minimumProtocol'] != RELAY_DECISION_PROTOCOL):
                    raise ValueError('Relay successor-prekey plan requires a registered F5 installation')
                authority = floor['authority']
                if (authority['pending'] is not None or authority.get('quarantined') is True
                        or authority.get('genesisAvailable') is True or 'reset' in authority
                        or not has_relay_decision_evidence(self.directory)
                        or has_relay_successor_prekey_evidence(self.directory) or self.journal.exists()
                        or self.relay_reset_journal.exists()):
                    raise ValueError('Relay successor-prekey plan requires clean Host authority')
                current = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                         relay_id=authority['relayId'])
                if current != floor:
                    raise ValueError('Relay successor-prekey Host floor changed')
                require_relay_recovery_artifact({'schema': 1, 'project': state['project'],
                                                 'minimumProtocol': RELAY_SUCCESSOR_PREKEY_PROTOCOL},
                                                state, windows=False)
                config = self.config()
                head = dict(authority['committed'])
            binding = {'project': state['project'], 'relayId': authority['relayId'],
                       'generation': authority['generation'], 'runtimeId': secrets.token_hex(16)}
            secret = secrets.token_bytes(32)
            request = make_request(binding, head, operation, secret)
            successor = verify_response(request, self.runtime.run_relay_successor_prekey_plan_worker(state, request), secret)
            with lock(recovery.lock_file, timeout=5):
                latest = recovery._read(state['project'], authority['generation'], require_artifact=True,
                                        relay_id=authority['relayId'])
                if (latest != floor or read_relay_installation(self.directory) != state or
                        self.config() != config or has_relay_successor_prekey_evidence(self.directory)):
                    raise ValueError('Relay successor-prekey stopped plan became stale')
            return {'status': 'planned', 'generation': authority['generation'],
                    'predecessor': head, 'successor': successor}

    def establish_relay_successor_prekey_migration(self, operation=None):
        from .relay_successor_prekey_migration import establish
        return establish(self, operation)

    def establish_relay_v2_budget_migration(self, policy=None, operation=None):
        # No CLI or production activation calls this candidate. A stopped
        # physical broker checkpoint is mandatory before Host FINALIZE.
        from .relay_v2_budget_migration import establish
        return establish(self, policy, operation)

    def establish_relay_f7_lease_marker_migration(self, operation=None):
        # Candidate only: no CLI invokes it before exact installed qualification.
        from .relay_f7_lease_marker_migration import establish
        return establish(self, operation)

    def stage_relay_preaccept_reset(self):
        from .relay_preaccept_reset import stage
        return stage(self)

    def complete_relay_preaccept_reset(self):
        from .relay_preaccept_reset import complete
        return complete(self)

    def provision_relay_authority(self, relay_id, generation):
        """Record the initial head derived by the current verified Server, without activating it."""
        self.relay_recovery._require_admin()
        if (sys.platform not in ('linux', 'win32') or not _relay_observation_matches(relay_id, r'[a-f0-9]{64}')
                or not _relay_observation_matches(generation, r'[a-f0-9]{64}')):
            raise ValueError('Invalid managed Relay identity or generation')
        with lock(self.relay_recovery.lock_file, timeout=5):
            installed = self.relay_recovery._unused_installation_locked()
            qualification = {'schema': 1, 'project': installed['project'], 'minimumProtocol': 2}
            require_relay_recovery_artifact(qualification, installed, windows=WINDOWS)
            config = self.config()
            operation = secrets.token_hex(32)
            # This read-only exec only derives the Server head and never calls the host authority.
            wire = self.runtime.relay_genesis_plan(installed, config, relay_id, generation, operation)
            if not isinstance(wire, bytes) or not 1 <= len(wire) <= _RELAY_HOST_SOCKET_LIMIT:
                raise ValueError('Invalid Relay genesis plan')
            try:
                decoded = json.loads(wire.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                                     parse_constant=_reject_relay_socket_json_constant)
                initial = _relay_authority_head(decoded)
            except (ValueError, RecursionError):
                raise ValueError('Invalid Relay genesis plan') from None
            if initial['revision'] != 1 or initial['operation'] != operation:
                raise ValueError('Relay genesis plan does not match the requested operation')
            if self.relay_recovery._unused_installation_locked() != installed or self.config() != config:
                raise ValueError('Managed Host state changed during Relay provisioning')
            return self.relay_recovery._provision_locked(installed, generation, 2, initial,
                                                        allow_genesis=True, relay_id=relay_id)

    def reset_relay_authority(self, previous_relay_id, previous_generation, relay_id, generation=None):
        """Run an operator-confirmed reset against the exact managed Linux room."""
        if (sys.platform != 'linux' or previous_generation == generation
                or any(not _relay_observation_matches(value, r'[a-f0-9]{64}')
                       for value in (previous_relay_id, previous_generation, relay_id))
                or generation is not None and not _relay_observation_matches(generation, r'[a-f0-9]{64}')):
            raise ValueError('Invalid managed Linux Relay reset scope')
        self._run_relay_reset(lambda: (previous_relay_id, previous_generation, relay_id, generation))

    def propose_relay_reset(self, stopped_supervisor):
        """Read the eligible reset scope without preparing a generation or touching the room."""
        with (self.relay_recovery.reset_runtime_lease(), lock(self.directory / 'relay-supervisor.lock', timeout=0),
              lock(self.relay_recovery.lock_file, timeout=0)):
            proposal, _ = self._relay_reset_proposal_locked(stopped_supervisor)
            return proposal

    def confirm_relay_reset(self, expected, stopped_supervisor):
        if not _relay_observation_matches(expected, r'[a-f0-9]{64}'):
            raise ValueError('Invalid Relay reset proposal')

        def exact_scope():
            try:
                proposal, scope = self._relay_reset_proposal_locked(stopped_supervisor)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, RecursionError):
                raise RelayResetProposalChanged('Relay reset proposal is no longer available') from None
            if proposal['proposal'] != expected:
                raise RelayResetProposalChanged('Relay reset proposal changed. Review the current recovery state before confirming.')
            return scope

        self._run_relay_reset(exact_scope)

    def _relay_reset_proposal_locked(self, stopped_supervisor, *, windows=False):
        if sys.platform != ('win32' if windows else 'linux'):
            raise ValueError('Relay generation reset proposal requires the local host Manager')
        host_state, authority = _read_relay_overview_locked(self.directory, windows=windows)
        operation = self._read_relay_reset_operation()
        if host_state not in ('quarantined', 'checkpoint') or (host_state == 'checkpoint' and operation is None):
            raise ValueError('No eligible Relay generation reset')
        if operation is None:
            previous = authority['relayId']
            scope = (previous, authority['generation'], previous, None)
        else:
            scope = tuple(operation.get(key) for key in ('previousRelayId', 'previousGeneration', 'relayId', 'generation'))
        state, _, receipt = self._validate_relay_reset_locked(*scope, operation, windows=windows)
        supervisor = stopped_supervisor()
        if windows and operation is not None and operation['windowsConsent']['witness'] != supervisor:
            raise ValueError('Windows Relay reset consent belongs to a different stopped installation')
        evidence = {
            'installed': state, 'floor': read_relay_recovery_floor(self.directory), 'receipt': receipt,
            'operation': operation, 'supervisor': supervisor,
        }
        fingerprint = hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return {'proposal': fingerprint, 'mode': 'resume' if operation is not None else 'new', 'previousGeneration': scope[1]}, scope

    def _run_relay_reset(self, resolve_scope):
        recovery = self.relay_recovery
        with (recovery.reset_runtime_lease(), lock(self.directory / 'relay-supervisor.lock', timeout=0),
              self.runtime.relay_reset_daemon()):
            with lock(recovery.lock_file, timeout=5):
                previous_relay_id, previous_generation, relay_id, generation = resolve_scope()
                state, config, operation, running = self._prepare_relay_reset_locked(
                    previous_relay_id, previous_generation, relay_id, generation)
            generation = operation['generation']
            binding = {'project': state['project'], 'relayId': relay_id, 'generation': generation,
                       'runtimeId': secrets.token_hex(16)}
            secret, nonce = secrets.token_bytes(32), secrets.token_hex(32)
            head = operation['head']
            bootstrap = {'binding': binding, 'previousRelayId': previous_relay_id,
                         'previousGeneration': previous_generation, 'head': head, 'nonce': nonce, 'key': secret.hex()}
            restore_operation = operation.get('restoreOperation')
            if restore_operation is not None:
                bootstrap['restoreOperation'] = restore_operation

            def drive(read_frame, write_frame):
                recovery.drive_reset_worker(binding, previous_relay_id, previous_generation, head,
                                            secret, nonce, read_frame, write_frame, restore_operation=restore_operation)

            worker_finished = False
            try:
                if running:
                    with lock(recovery.lock_file, timeout=5):
                        self.runtime.stop(state, config)
                self.runtime.run_relay_reset_worker(state, bootstrap, drive)
                worker_finished = True
            finally:
                with lock(recovery.lock_file, timeout=5):
                    self.runtime.assert_no_reset_worker(state)
                    recorded = False
                    try:
                        if worker_finished:
                            recovery._require_reset_worker_head_locked(state['project'], relay_id, generation, head)
                            record_relay_reset_result(self.directory, state['project'], relay_id, generation, head['operation'])
                            recorded = True
                    finally:
                        if operation['resume']:
                            self._resume_reset_community(state, config)
                            if not recorded:
                                save(self.relay_reset_journal, {**operation, 'resume': False})
                    if recorded:
                        if restore_operation is not None:
                            receipt = self._relay_restore_for_reset(state, previous_relay_id, previous_generation, operation)
                            if receipt is None or receipt['restoreOperation'] != restore_operation:
                                raise ValueError('Managed Relay restore receipt changed during reset')
                            save(self.relay_restore_receipt, {**receipt, 'phase': 'consumed'})
                        remove(self.relay_reset_journal)

    def _relay_restore_for_reset(self, state, previous_relay_id, previous_generation, operation):
        receipt = _read_relay_record(self.relay_restore_receipt, _RELAY_HOST_SOCKET_LIMIT, 'managed Relay restore receipt')
        if receipt is None:
            if 'relayRoomRestoreOperation' in state:
                raise ValueError('Missing managed Relay restore receipt for the selected volume')
            return None
        identifiers = ('archiveSha256', 'previousRelayId', 'previousGeneration', 'restoreOperation')
        if (receipt.keys() != {*identifiers, 'schema', 'phase', 'project', 'image', 'volume'}
                or type(receipt['schema']) is not int or receipt['schema'] != 1
                or receipt['phase'] not in ('prepared', 'complete', 'consumed')
                or receipt['project'] != state['project']
                or not isinstance(receipt['image'], str)
                or not receipt['image'].startswith(IMAGE+'@') or not DIGEST.fullmatch(receipt['image'][len(IMAGE)+1:])
                or not _relay_observation_matches(receipt['volume'], re.escape(state['project']) + r'-restore-[a-f0-9]{12}')
                or any(not _relay_observation_matches(receipt[key], r'[a-f0-9]{64}') for key in identifiers)):
            raise ValueError('Invalid managed Relay restore receipt')
        # A qualified Server update keeps the same selected volume and its
        # creation binding. A volume change always requires its own receipt.
        binding_matches = (state['relayRoomRestoreOperation'] == receipt['restoreOperation']
                           if 'relayRoomRestoreOperation' in state else receipt['image'] == state['image'])
        exact = binding_matches and ((receipt['volume'], receipt['previousRelayId'], receipt['previousGeneration'])
                                     == (state['volume'], previous_relay_id, previous_generation))
        if receipt['phase'] == 'consumed':
            # A crash can retain the exact journal after marking its receipt consumed.
            if operation is None or 'restoreOperation' not in operation:
                return None
        if receipt['phase'] == 'prepared' or not exact:
            raise ValueError('Managed Relay restore receipt does not match a completed import')
        return receipt

    def _validate_relay_reset_locked(self, previous_relay_id, previous_generation, relay_id, generation, operation, *, windows=False):
        if (previous_generation == generation
                or any(not _relay_observation_matches(value, r'[a-f0-9]{64}')
                       for value in (previous_relay_id, previous_generation, relay_id))
                or (generation is not None or operation is not None) and not _relay_observation_matches(generation, r'[a-f0-9]{64}')):
            raise ValueError('Invalid managed Linux Relay reset scope')
        if self.journal.exists():
            raise ValueError('Resolve the pending Manager transaction before resetting Relay')
        state = read_relay_installation(self.directory)
        floor = read_relay_recovery_floor(self.directory)
        if state is None or floor is None or floor['schema'] != 2:
            raise ValueError('Relay reset requires an installed room and a registered recovery floor')
        protected_windows = windows and floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL
        if protected_windows:
            if not has_relay_native_host_evidence(self.directory):
                raise ValueError('Protected Windows Relay reset requires native Host authority')
        else:
            require_legacy_relay_authority(self.directory, floor)
        require_relay_recovery_artifact(floor, state, windows=windows)
        schema = 2 if protected_windows and floor['minimumProtocol'] > RELAY_DENY_POLICY_PROTOCOL else 1
        scope = {'schema': schema,
                 'project': state['project'], 'image': state['image'], 'volume': state['volume'],
                 'previousRelayId': previous_relay_id, 'previousGeneration': previous_generation,
                 'relayId': relay_id, 'generation': generation}
        if schema == 2:
            committed = _relay_authority_head(floor['authority']['committed'])
            # The journal retains the old checkpoint after Host has committed
            # the new generation; compare against that retained scope only
            # when the exact terminal generation and head are already present.
            completed = (operation is not None and floor['authority'].get('generation') == generation
                         and floor['authority'].get('pending') is None
                         and committed == operation.get('head'))
            previous_head = _relay_authority_head(operation.get('previousHead')) if completed else committed
            scope.update(resetProtocol=floor['minimumProtocol'], previousHead=previous_head)
        receipt = self._relay_restore_for_reset(state, previous_relay_id, previous_generation, operation)
        if receipt is not None:
            scope['restoreOperation'] = receipt['restoreOperation']
        if operation is not None:
            fields = {'head', 'resume', 'windowsConsent'} if windows else {'head', 'resume'}
            if (operation.keys() != scope.keys() | fields
                    or type(operation['schema']) is not int or type(operation['resume']) is not bool
                    or any(operation[key] != value for key, value in scope.items())):
                raise ValueError('Relay reset operation belongs to a different managed room or scope')
            if windows:
                consent = operation['windowsConsent']
                if (operation['resume'] is not False or type(consent) is not dict or consent.keys() != {'proposal', 'witness'}
                        or not _relay_observation_matches(consent['proposal'], r'[a-f0-9]{64}')):
                    raise ValueError('Invalid original Windows Relay reset consent')
            head = _relay_reset_head(operation['head'])

        recovery = self.relay_recovery
        if _relay_authority_quarantined(floor['authority']):
            authority = recovery._read_reset_locked(scope['project'], previous_relay_id, previous_generation)['authority']
            if 'reset' in authority:
                intent = _relay_reset_intent(authority)
                if operation is None or (intent['relayId'], intent['generation'], intent['head']) != (relay_id, generation, head):
                    raise ValueError('Relay reset intent does not match the durable operation')
        else:
            authority = recovery._read(scope['project'], generation, require_artifact=True, relay_id=relay_id)['authority']
            if (operation is None or authority.get('relayId') != relay_id or authority['committed'] != head
                    or authority['pending'] is not None or 'genesisAvailable' in authority):
                raise ValueError('Relay reset requires quarantine or the exact completed reset operation')

        return state, scope, receipt

    def _read_relay_reset_operation(self):
        return _read_relay_record(self.relay_reset_journal, _RELAY_HOST_SOCKET_LIMIT, 'Relay reset operation')

    def _confirm_windows_relay_reset_locked(self, offer, witness, decision):
        """Persist the exact checked stopped operation before any payload mutation."""
        self.relay_recovery._require_admin()
        if type(decision) is not dict or decision.get('proposal') != offer['proposal']:
            raise RelayResetProposalChanged('Windows Relay reset approval no longer matches the stopped room')
        operation = self._read_relay_reset_operation()
        if operation is not None:
            if decision.keys() != {'proposal'} or offer['mode'] != 'resume' or operation['windowsConsent']['witness'] != witness:
                raise RelayResetProposalChanged('Windows Relay reset retry differs from the durable operation')
            return operation
        if (decision.keys() != {'proposal', 'generation', 'head'} or offer['mode'] != 'new'
                or not _relay_observation_matches(decision['generation'], r'[a-f0-9]{64}')):
            raise RelayResetProposalChanged('New Windows Relay reset needs an exact stopped approval and plan')
        relay_id = offer['plan']['relayId']
        head = _relay_reset_head(decision['head'])
        _, scope, _ = self._validate_relay_reset_locked(relay_id, offer['previousGeneration'], relay_id,
                                                       decision['generation'], None, windows=True)
        if scope['schema'] == 2 and (offer.get('resetProtocol') != scope['resetProtocol']
                                      or offer.get('previousHead') != scope['previousHead']):
            raise RelayResetProposalChanged('Windows Relay reset authority changed before approval')
        operation = {**scope, 'head': head, 'resume': False,
                     'windowsConsent': {'proposal': offer['proposal'], 'witness': witness}}
        save(self.relay_reset_journal, operation)
        return operation

    @staticmethod
    def _new_relay_generation():
        return secrets.token_hex(32)

    def _prepare_relay_reset_locked(self, previous_relay_id, previous_generation, relay_id, generation=None):
        operation = self._read_relay_reset_operation()
        if operation is None:
            if generation is not None:
                raise ValueError('The Manager selects the generation for a new Relay reset')
            generation = self._new_relay_generation()
        elif generation is None:
            generation = operation.get('generation')
        state, scope, receipt = self._validate_relay_reset_locked(
            previous_relay_id, previous_generation, relay_id, generation, operation)
        if receipt is not None:
            self.runtime.verify_restored_volume(state, receipt['restoreOperation'])
        if operation is not None:
            head = operation['head']
            self.runtime.recover_relay_reset_worker(state, head)
        self.runtime.assert_no_reset_worker(state)
        config = self.config()
        running = self.runtime.relay_reset_room(state, config)
        if operation is None:
            operation_id = secrets.token_hex(32)
            wire = self.runtime.relay_reset_plan(state, relay_id, generation, operation_id)
            if not isinstance(wire, bytes) or not 1 <= len(wire) <= _RELAY_HOST_SOCKET_LIMIT:
                raise ValueError('Invalid Relay reset plan')
            try:
                decoded = json.loads(wire.decode('utf-8'), object_pairs_hook=_unique_relay_socket_json_object,
                                     parse_constant=_reject_relay_socket_json_constant)
                head = _relay_reset_head(decoded)
            except (ValueError, RecursionError):
                raise ValueError('Invalid Relay reset plan') from None
            if head['operation'] != operation_id:
                raise ValueError('Relay reset plan does not match the requested operation')
            operation = {**scope, 'head': head, 'resume': running}
            save(self.relay_reset_journal, operation)
        elif running and not operation['resume']:
            operation = {**operation, 'resume': True}
            save(self.relay_reset_journal, operation)
        return state, config, operation, running

    def _resume_reset_community(self, state, config):
        identity = state.get('identity')
        if not isinstance(identity, str) or not identity:
            raise ValueError('Cannot verify the Community room identity after Relay reset')
        if not self.runtime.relay_reset_room(state, config):
            self.runtime.start(state, config)
        self.runtime.healthy(state, config, identity)

    @staticmethod
    def _community_resume_owed(state, operation):
        return (operation is not None and operation.get('resume') is True
                and all(operation.get(key) == state.get(key) for key in ('project', 'image', 'volume')))

    def cancel_relay_reset_community_resume(self, state=None):
        """Honor a confirmed ordinary stop under the Manager operation lock."""
        if sys.platform != 'linux' or not self.relay_reset_journal.exists():
            return
        with self.relay_recovery.reset_runtime_lease():
            operation = self._read_relay_reset_operation()
            if self._community_resume_owed(self.state() if state is None else state, operation):
                save(self.relay_reset_journal, {**operation, 'resume': False})

    def resume_interrupted_relay_community(self, now=None, *, explicit=False):
        if sys.platform != 'linux':
            return None
        operation = self._read_relay_reset_operation()
        if operation is None:
            return None
        now = time.time() if now is None else now
        recovery = self.relay_recovery
        # The caller already holds operation.lock. Never wait on a reset or a
        # supervisor which could itself need that lock.
        with recovery.reset_runtime_lease():
            if self.journal.exists() or operation.get('resume') is False:
                # Normal transaction recovery may need the reset lease to
                # import a snapshot. Release it before returning to recover().
                self.require_no_stranded_relay_reset()
                return None
            with lock(self.directory / 'relay-supervisor.lock', timeout=0), self.runtime.relay_reset_daemon():
                state, _, receipt = self._validate_relay_reset_locked(operation.get('previousRelayId'),
                    operation.get('previousGeneration'), operation.get('relayId'), operation.get('generation'), operation)
                head = operation['head']
                file = self.directory / 'health.json'
                if not explicit:
                    health = _read_relay_record(file, _RELAY_HOST_SOCKET_LIMIT, 'Community health state') or {}
                    attempts = 0
                    if health.get('relayResetResume') == head['operation']:
                        attempts, next_run = health.get('attempts'), health.get('next')
                        if (type(attempts) is not int or not 1 <= attempts <= 3
                                or type(next_run) not in (int, float) or not 0 <= next_run <= _MAX_SAFE_INTEGER):
                            raise ValueError('Invalid Community recovery backoff')
                        if attempts == 3 or now < next_run:
                            return 'backoff; run pawtalkctl doctor'
                    save(file, {'attempts': attempts + 1, 'next': now + 300 * 2**attempts,
                                'relayResetResume': head['operation']})
                if receipt is not None:
                    self.runtime.verify_restored_volume(state, receipt['restoreOperation'])
                self.runtime.recover_relay_reset_worker(state, head)
                self.runtime.assert_no_reset_worker(state)
                self._resume_reset_community(state, self.config())
                save(self.relay_reset_journal, {**operation, 'resume': False})
                save(file, {'attempts': 0, 'next': 0})
                return 'recovered Community after interrupted Relay reset'

    def require_no_stranded_relay_reset(self):
        if sys.platform != 'linux':
            return
        operation = self._read_relay_reset_operation()
        if operation is not None:
            state = read_relay_installation(self.directory)
            if state is None or state.get('project') != operation.get('project'):
                raise ValueError('Cannot verify a pending Relay generation reset')
            self.runtime.assert_no_reset_worker(state)

    def _qualified_relay_authority_locked(self, *, relay_id=None, legacy_launch=False, closed_launch=False):
        if legacy_launch and closed_launch:
            raise ValueError('Conflicting Relay launch qualification')
        if self._read_relay_reset_operation() is not None:
            raise ValueError('Complete the pending Relay generation reset before starting')
        state = read_relay_installation(self.directory)
        if state is not None:
            require_compatible_relay_server(self.directory, state, windows=WINDOWS,
                                            qa_f8_image=self._qa_f8_image)
        floor = read_relay_recovery_floor(self.directory)
        if state is None or floor is None or floor['schema'] != 2:
            raise ValueError('Relay recovery authority is not provisioned')
        generation = floor['authority'].get('generation')
        record = self.relay_recovery._read(state.get('project'), generation, require_artifact=True, relay_id=relay_id)
        if legacy_launch:
            require_legacy_relay_authority(self.directory, record)
        if closed_launch:
            if record['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
                self.relay_recovery.require_deny_policy_startup(state, {
                    'project': state['project'], 'relayId': record['authority']['relayId'],
                    'generation': generation}, record)
            else:
                require_legacy_relay_authority(self.directory, record)
        authority = record['authority']
        if authority['pending'] is not None:
            raise ValueError('Resolve the pending Relay checkpoint before starting')
        return state, authority

    def registered_relay_id(self, *, legacy_launch=False, closed_launch=False):
        """Return the durable Relay identity of this qualified Linux installation."""
        with self.qualified_relay_service(legacy_launch=legacy_launch, closed_launch=closed_launch) as relay_id:
            return relay_id

    def start_f7_community_only(self):
        """Keep Community available after an F7 Relay fault on an exact bridge image.

        The ordinary Community-only launch records a durable Relay-closing
        barrier and replaces any prior container without Relay mounts. An
        unqualified image cannot use this fallback.
        """
        from .release import (community_start_mode, has_relay_v2_budget_evidence,
                              has_relay_f7_lease_marker_evidence)
        self.relay_recovery._require_admin()
        if sys.platform != 'linux':
            return False
        with lock(self.directory / 'relay-supervisor.lock', timeout=0), \
                lock(self.relay_recovery.lock_file, timeout=5):
            retained_f7 = (has_relay_v2_budget_evidence(self.directory) or
                           has_relay_f7_lease_marker_evidence(self.directory))
            if not retained_f7:
                try:
                    raw_floor = _read_relay_record(self.directory / FLOOR_FILE, 4096,
                                                   'Relay recovery floor')
                except ValueError:
                    raw_floor = None
                retained_f7 = (type(raw_floor) is dict and
                               type(raw_floor.get('minimumProtocol')) is int and
                               raw_floor['minimumProtocol'] >= RELAY_V2_BUDGET_PROTOCOL)
            if not retained_f7:
                return False
            stop_intent = self.directory / 'community-stop-intent.json'
            if stop_intent.exists() or stop_intent.is_symlink():
                # An explicit Community stop wins over Relay recovery.
                return False
            state = self.state()
            installed = read_relay_installation(self.directory)
            if installed != state:
                raise ValueError('Community-only fallback installed Server state changed')
            try:
                mode = community_start_mode(self.directory, state, windows=False)
            except ValueError:
                return False
            if mode != 'community-only':
                return False
            self.runtime.start(state, self.config())
            return True

    def qualified_relay_scope(self):
        """Return only the current installed Relay scope after Host preflight."""
        self.relay_recovery._require_admin()
        if sys.platform != 'linux':
            raise ValueError('Registered Relay scope requires Linux')
        with lock(self.relay_recovery.lock_file, timeout=5):
            _, authority = self._qualified_relay_authority_locked(closed_launch=True)
            return {'relayId': authority['relayId'], 'generation': authority['generation']}

    @contextmanager
    def qualified_relay_service(self, *, legacy_launch=False, closed_launch=False):
        """Keep authorization current through local unit publication.

        The closed-launch preflight never opens a mailbox. The supervisor
        repeats the policy check under its launch lock before Compose.
        """
        self.relay_recovery._require_admin()
        if sys.platform != 'linux':
            raise ValueError('Registered Relay service requires Linux')
        with lock(self.relay_recovery.lock_file, timeout=5):
            _, authority = self._qualified_relay_authority_locked(legacy_launch=legacy_launch, closed_launch=closed_launch)
            if 'relayId' not in authority:
                raise ValueError('No registered Relay identity')
            yield authority['relayId']

    def serve_relay_authority(self, runtime_root, relay_id, *, preserve_mount=False, on_ready=None,
                              checkpoint_stage=None, checkpoint_job=None, terminal_checkpoint=False,
                              operator_checkpoint=False, launch_guard=None, capacity_wire_factory=None,
                              capacity_observation_only=False):
        """Run one supervised Relay launch and an optional trusted checkpoint job.

        The paired stage factory receives the fresh runtime binding and owns
        the directory lifetime. The private job receives its checkpoint socket,
        pinned Server, binding, secret, installed-state digest and cancellation
        Event. It must bound its I/O and cooperate with cancellation before the
        runtime is released.
        """
        self.relay_recovery._require_admin()
        if sys.platform != 'linux' or not _relay_observation_matches(relay_id, r'[a-f0-9]{64}'):
            raise ValueError('Invalid managed Linux Relay identity')
        if ((checkpoint_stage is not None or checkpoint_job is not None)
                and not (callable(checkpoint_stage) and callable(checkpoint_job))):
            raise ValueError('Relay checkpoint staging and job must be enabled together')
        if (terminal_checkpoint or operator_checkpoint) and checkpoint_job is None:
            raise ValueError('Terminal Relay checkpoint requires a checkpoint job')
        if terminal_checkpoint and operator_checkpoint:
            raise ValueError('Relay checkpoint retirement modes conflict')
        if capacity_wire_factory is not None and not callable(capacity_wire_factory):
            raise ValueError('Relay capacity owner must be a trusted callable')
        if type(capacity_observation_only) is not bool or capacity_observation_only and capacity_wire_factory is None:
            raise ValueError('Invalid neutral capacity fallback mode')
        from .relay_final_checkpoint import _LOCK_FILE, _invalidate_checkpoint_for_writer_launch_locked

        with lock(self.directory / 'relay-supervisor.lock', timeout=0), ExitStack() as resources:
            # Opening the journal takes operation.lock internally. Obtain the
            # handle before the launch transaction, then re-read its tail
            # under that transaction's lock before any Docker mutation.
            retirement_journal = None
            from .relay_capacity_command_journal import CapacityCommandJournal, canonical_command_root
            command_root = canonical_command_root(self.directory)
            if command_root.exists() or command_root.is_symlink():
                try:
                    from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
                    identity = InstalledCapacityHostIdentity(self.directory)
                    retirement_journal = CapacityCommandJournal(
                        self.directory, identity.record['project'], identity)
                except (OSError, ValueError):
                    # Corrupt capacity state cannot become a Relay launch
                    # authority; the existing Community startup remains usable.
                    capacity_wire_factory = None
                    capacity_observation_only = False
            with lock(self.directory / _LOCK_FILE, timeout=5), lock(self.relay_recovery.lock_file, timeout=5):
                state, authority = self._qualified_relay_authority_locked(relay_id=relay_id)
                floor = read_relay_recovery_floor(self.directory)
                if floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
                    self.relay_recovery.require_deny_policy_startup(state, {
                        'project': state['project'], 'relayId': relay_id,
                        'generation': authority['generation']}, floor, live=True)
                else:
                    require_legacy_relay_authority(self.directory, floor)
                binding = {'project': state['project'], 'relayId': relay_id, 'generation': authority['generation'],
                           'runtimeId': secrets.token_hex(16)}
                config = self.config()
                committed = authority['committed']
                bootstrap = {'genesis_operation': committed['operation']} if authority.get('genesisAvailable') is True else {}
                stage_options = {}
                if checkpoint_stage is not None:
                    directory = checkpoint_stage(dict(binding))
                    if directory is None:
                        raise ValueError('Relay checkpoint stage factory did not supply a directory')
                    installed = _read_relay_file(self.state_file, 4 * 1024 * 1024, 'installed Server state')
                    if installed is None or loads(installed.decode('utf-8')) != state:
                        raise ValueError('Relay checkpoint installed Server state changed')
                    state_binding = hashlib.sha256(installed).hexdigest()
                    stage_options.update(checkpoint_directory=directory, checkpoint_state_binding=state_binding)
                    if terminal_checkpoint:
                        stage_options['terminal_checkpoint'] = True
                run_directory, listener, secret = resources.enter_context(
                    self.relay_recovery.runtime_socket(runtime_root, 65532, preserve_mount=preserve_mount))
                capacity_options = {}
                capacity_wire = None
                if capacity_wire_factory is not None:
                    from .relay_capacity_wire import neutral_capacity_listener
                    try:
                        capacity_directory, capacity_listener, capacity_key = resources.enter_context(
                            neutral_capacity_listener(runtime_root))
                    except (OSError, ValueError):
                        # The neutral lane is optional until a qualified Host
                        # capacity policy exists. A damaged endpoint must not
                        # prevent the ordinary Community launch.
                        capacity_wire_factory = None
                    else:
                        capacity_options['capacity_directory'] = capacity_directory
                        from .relay_operator_launch_plan import (clear_launch_plan,
                            launch_plan_file, read_staged_plan)
                        try:
                            clear_launch_plan(capacity_directory)
                            selected = read_staged_plan(self.directory, relay_id, binding['generation'])
                            if selected is not None:
                                capacity_options['capacity_plan_bytes'] = resources.enter_context(
                                    launch_plan_file(capacity_directory, selected, binding, capacity_key))
                        except (OSError, ValueError):
                            # A damaged local plan or mount disables only this
                            # optional Relay lane; Community still launches.
                            capacity_options = {}
                            capacity_wire_factory = None
                if launch_guard is not None:
                    launch_guard()
                if retirement_journal is not None:
                    tail = retirement_journal._records_locked()
                    if tail and tail[-1]['phase'] in ('OPEN_CONFIRMED', 'RETIRE_INTENT'):
                        if tail[-1]['phase'] == 'OPEN_CONFIRMED' and tail[-1]['schemaVersion'] != '2':
                            # The legacy receipt has no pinned process epoch;
                            # replacement may serve Community but cannot
                            # qualify an automatic Relay restart.
                            capacity_wire_factory = None
                            capacity_options = {}
                        else:
                            intent = retirement_journal.append_retire_intent_locked()
                            epoch = (intent['containerID'], int(intent['containerPID']),
                                     intent['containerStartedAt'])
                            stopped = self.runtime.retire_relay_open_epoch(state, config, epoch)
                            retirement_journal.append_retired_locked(lambda candidate: candidate == stopped)
                    elif tail and tail[-1]['phase'] in ('RESTART_F_INTENT', 'RESTART_CLOSED'):
                        # The Host may have died after granting F to this exact
                        # successor. Stop and witness its container before the
                        # next Compose launch can replace it. A legacy intent
                        # without an epoch cannot be superseded automatically.
                        intent = tail[-2] if tail[-1]['phase'] == 'RESTART_CLOSED' else tail[-1]
                        if intent['schemaVersion'] == '3':
                            epoch = (intent['restartContainerID'],
                                     int(intent['restartContainerPID']),
                                     intent['restartContainerStartedAt'])
                            stopped = self.runtime.retire_relay_open_epoch(state, config, epoch)
                            retirement_journal.append_restart_f_retired_locked(
                                lambda candidate: candidate == stopped)
                if floor['minimumProtocol'] == RELAY_V2_BUDGET_PROTOCOL:
                    from .relay_v2_budget_migration import (qualified_host_checkpoint,
                        verify_stopped_broker_checkpoint)
                    marker, approved, key, max_envelope, _ = qualified_host_checkpoint(
                        self.directory, state, floor)
                    verify_stopped_broker_checkpoint(self, state, marker, approved, key, max_envelope)
                if floor['minimumProtocol'] == RELAY_F7_LEASE_PROTOCOL:
                    from .relay_f7_lease_marker_migration import (qualified_host_marker,
                        verify_stopped_f8_broker)
                    marker, approved, _, max_envelope, checkpoint = qualified_host_marker(
                        self.directory, state, floor, live=True)
                    verify_stopped_f8_broker(self, state, floor, marker, approved,
                                             max_envelope, checkpoint)
                _invalidate_checkpoint_for_writer_launch_locked(self, monotonic() + 5)
                launch_options = dict(capacity_options)
                from .relay_community_disclosure_authority import read_community_disclosure_launch_plan
                try:
                    disclosure_plan = read_community_disclosure_launch_plan(self.directory, binding)
                except (OSError, ValueError):
                    # A damaged or unclosed V38 Host anchor disables only
                    # common-Community disclosure, not ordinary Community.
                    disclosure_plan = None
                if disclosure_plan is not None:
                    launch_options['community_disclosure_plan'] = disclosure_plan
                issuer = _selected_friend_decision_issuer(
                    self.directory, floor, authority, disclosure_plan)
                if issuer is not None:
                    launch_options['friend_decision_issuer_public'] = issuer
                if launch_options:
                    launch_options['capacity_observation_only'] = capacity_observation_only
                launched_disclosure_plan = disclosure_plan
                try:
                    launched = self.runtime.start_relay(state, config, run_directory, binding,
                                                        **bootstrap, **stage_options, **launch_options)
                except RelayCapacityPrelaunchUnavailable:
                    if not capacity_observation_only or not capacity_options:
                        raise
                    # The typed exception certifies no Compose mutation.
                    # Retry once with the same Host authority and no neutral
                    # channel; unrelated launch failures are never retried.
                    capacity_options = {}
                    capacity_wire_factory = None
                    launched_disclosure_plan = None
                    launched = self.runtime.start_relay(state, config, run_directory, binding,
                                                        **bootstrap, **stage_options,
                                                        **{key: launch_options[key] for key in ('friend_decision_issuer_public',)
                                                           if key in launch_options and
                                                           floor['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL})
                if type(launched) is dict and launched.get(RELAY_CAPACITY_FALLBACK_MARKER) is True:
                    capacity_options = {}
                    capacity_wire_factory = None
                    launched_disclosure_plan = None
            attachment_options = dict(stage_options, checkpoint_binding=dict(binding)) if stage_options else {}
            attachment_options['runtime_binding'] = dict(binding)
            if launched_disclosure_plan is not None:
                attachment_options['community_disclosure_plan'] = launched_disclosure_plan
            attachment_options.update({name: value for name, value in capacity_options.items()
                                       if name != 'capacity_plan_bytes'})
            if operator_checkpoint:
                attachment_options['terminal_checkpoint_on_request'] = True
            with (self.runtime.relay_process(state, config, run_directory, **attachment_options) as process,
                  ExitStack() as capacity_resources):
                if callable(getattr(process, 'require_live', None)):
                    from .relay_capacity_live_f import LiveRelayFObservation
                    live_f = LiveRelayFObservation(binding, secret, process)
                    if self._capacity_live_f_observation is not None:
                        raise ValueError('Another live Relay F observer is active')
                    self._capacity_live_f_observation = live_f
                    self.relay_recovery._live_f_observer = live_f

                    def clear_live_f():
                        if self._capacity_live_f_observation is live_f:
                            self._capacity_live_f_observation = None
                        if getattr(self.relay_recovery, '_live_f_observer', None) is live_f:
                            self.relay_recovery._live_f_observer = None

                    capacity_resources.callback(clear_live_f)
                if capacity_wire_factory is not None:
                    from .relay_capacity_wire import (NeutralCapacityWire, neutral_runtime_ids,
                                                      serve_neutral_capacity_process)
                    try:
                        capacity_runtime, capacity_session = neutral_runtime_ids(binding, capacity_key)
                        capacity_wire = capacity_wire_factory(process, dict(binding), capacity_key,
                                                              capacity_runtime, capacity_session)
                        if not isinstance(capacity_wire, NeutralCapacityWire) or capacity_wire.key != capacity_key:
                            raise ValueError('Relay capacity owner did not bind the neutral transport key')
                    except (OSError, ValueError):
                        # The exact process still serves Community; no
                        # capacity commands can be authenticated or answered.
                        capacity_wire = None
                    if capacity_wire is not None:
                        restart_driver = getattr(capacity_wire, 'restart_driver', None)
                        live_refresh_driver = getattr(capacity_wire, 'live_refresh_driver', None)
                        capacity_worker = capacity_resources.enter_context(
                            ThreadPoolExecutor(max_workers=1 + int(restart_driver is not None) +
                                               int(live_refresh_driver is not None),
                                               thread_name_prefix='pawtalk-relay-capacity'))
                        capacity_cancel = Event()
                        capacity_job = capacity_worker.submit(serve_neutral_capacity_process,
                            capacity_listener, capacity_wire, process, capacity_cancel)
                        capacity_resources.callback(capacity_job.result)
                        if restart_driver is not None:
                            restart_job = capacity_worker.submit(restart_driver, capacity_cancel)
                            capacity_resources.callback(restart_job.result)
                        if live_refresh_driver is not None:
                            refresh_job = capacity_worker.submit(live_refresh_driver, capacity_cancel)
                            capacity_resources.callback(refresh_job.result)
                        capacity_resources.callback(capacity_cancel.set)
                from .relay_community_disclosure_verify import verify_live_projection
                from .relay_community_disclosure_attestation import sign_attestation
                from .relay_community_disclosure_guard_live import LiveCommunityDisclosureVerifier
                from .relay_checkpoint_wire import relay_compose_runtime_status_listener
                if (getattr(self.relay_recovery, '_community_disclosure_verifier', None) is not None
                        or getattr(self.relay_recovery, '_community_disclosure_signer', None) is not None):
                    raise ValueError('Another Community disclosure Host verifier is active')
                disclosure_state = _read_relay_file(self.state_file, 4 * 1024 * 1024,
                                                    'installed Server state')
                if disclosure_state is None or loads(disclosure_state.decode('utf-8')) != state:
                    raise ValueError('Community disclosure installed Server state changed')
                disclosure_state_binding = hashlib.sha256(disclosure_state).hexdigest()

                def exact_disclosure_head(deadline):
                    with lock(self.relay_recovery.lock_file,
                              timeout=_remaining_relay_host_window(deadline, 'Community disclosure guard')):
                        process.require_live()
                        current_state, authority = self._qualified_relay_authority_locked(
                            relay_id=binding['relayId'])
                        installed = _read_relay_file(self.state_file, 4 * 1024 * 1024,
                                                     'installed Server state')
                        if (current_state != state or authority.get('relayId') != binding['relayId'] or
                                authority.get('generation') != binding['generation'] or
                                authority.get('pending') is not None or authority.get('genesisAvailable') is True or
                                authority.get('quarantined') is True or authority.get('reset') is not None or
                                authority.get('wipe') is not None or installed is None or
                                hashlib.sha256(installed).hexdigest() != disclosure_state_binding):
                            raise ValueError('Community disclosure Host runtime changed')
                        process.require_live()
                        return _relay_authority_head(authority['committed'])

                self.relay_recovery._community_disclosure_verifier = LiveCommunityDisclosureVerifier(
                    lambda: relay_compose_runtime_status_listener(run_directory), process, dict(binding),
                    secret, exact_disclosure_head,
                    lambda scope, head, action: verify_live_projection(
                        self.runtime, state, config, process, binding, scope, head, action))
                self.relay_recovery._community_disclosure_signer = lambda scope, head, digest, nonce, expires: sign_attestation(
                    self.directory, scope, head, digest, nonce, expires)
                def clear_disclosure():
                    self.relay_recovery._community_disclosure_verifier = None
                    self.relay_recovery._community_disclosure_signer = None
                capacity_resources.callback(clear_disclosure)
                from .relay_friend_decision_verify import verify_live_friend_decision
                from .relay_friend_decision_attestation import sign_attestation as sign_friend_decision
                if (getattr(self.relay_recovery, '_friend_decision_verifier', None) is not None or
                        getattr(self.relay_recovery, '_friend_decision_signer', None) is not None):
                    raise ValueError('Another friend decision Host verifier is active')
                self.relay_recovery._friend_decision_verifier = lambda scope, head, requester, request_id, digest, nonce, version=1: verify_live_friend_decision(
                    self.runtime, state, config, process, binding, scope, head, requester, request_id, digest, nonce, version=version)
                self.relay_recovery._friend_decision_signer = lambda scope, head, decision, nonce, expires, version=1, lineage=None: sign_friend_decision(
                    self.directory, scope, head, decision, nonce, expires, schema=version, lineage=lineage)
                def clear_friend_decision():
                    self.relay_recovery._friend_decision_verifier = None
                    self.relay_recovery._friend_decision_signer = None
                capacity_resources.callback(clear_friend_decision)
                if _F8_LIVE_BROKER_STATUS_QUALIFIED:
                    from .relay_v2_broker_status_runtime import LiveBrokerStatus
                    from .relay_f7_lease_marker_migration import qualified_host_marker
                    if getattr(self.relay_recovery, '_broker_status_state', None) is not None:
                        raise ValueError('Another live broker Host challenge is active')

                    def exact_live_broker(head):
                        with lock(self.relay_recovery.lock_file, timeout=5):
                            process.require_live()
                            current_state, authority = self._qualified_relay_authority_locked(
                                relay_id=binding['relayId'])
                            current_floor = read_relay_recovery_floor(self.directory)
                            installed = _read_relay_file(self.state_file, 4 * 1024 * 1024,
                                                         'installed Server state')
                            if (current_state != state or current_floor is None or
                                    current_floor['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL or
                                    authority.get('generation') != binding['generation'] or
                                    authority.get('quarantined') is True or
                                    authority.get('reset') is not None or
                                    authority.get('wipe') is not None or installed is None or
                                    hashlib.sha256(installed).hexdigest() != disclosure_state_binding or
                                    _relay_authority_head(authority['committed']) != head):
                                raise ValueError('F8 live broker Host authority changed')
                            self.relay_recovery.require_deny_policy_startup(
                                current_state, binding, current_floor, live=True)
                            marker, _, _, _, checkpoint = qualified_host_marker(
                                self.directory, current_state, current_floor, live=True)
                            if marker['brokerPhysicalDigest'] != checkpoint['physicalDigest']:
                                raise ValueError('F8 live broker Host physical digest changed')
                            process.require_live()
                            return marker['brokerPhysicalDigest']

                    broker_status = LiveBrokerStatus(binding, secret, exact_live_broker)
                    self.relay_recovery._broker_status_state = broker_status

                    def clear_broker_status():
                        broker_status.close()
                        if getattr(self.relay_recovery, '_broker_status_state', None) is broker_status:
                            self.relay_recovery._broker_status_state = None

                    capacity_resources.callback(clear_broker_status)
                if _F8_HOLDER_LEASE_QUALIFIED:
                    if (not _F8_LIVE_BROKER_STATUS_QUALIFIED or
                            getattr(self.relay_recovery, '_holder_lease_verifier', None) is not None or
                            getattr(self.relay_recovery, '_holder_batch_verifier', None) is not None):
                        raise ValueError('F8 holder lease Host verifier is unavailable')
                    from .relay_friend_decision_holder_lease_verify import (
                        verify_live_friend_decision_batch, verify_live_friend_decision_holder)
                    self.relay_recovery._holder_batch_verifier = lambda *args: verify_live_friend_decision_batch(
                        self.runtime, state, config, process, binding, *args)
                    self.relay_recovery._holder_lease_verifier = lambda scope, head, requester, request_id, digest, genesis, holder, nonce, now: verify_live_friend_decision_holder(
                        self.runtime, state, config, process, binding, scope, head,
                        requester, request_id, digest, genesis, holder, nonce, now)

                    def clear_holder_lease():
                        self.relay_recovery._holder_batch_verifier = None
                        self.relay_recovery._holder_lease_verifier = None

                    capacity_resources.callback(clear_holder_lease)
                def serve_authority():
                    if on_ready is not None:
                        process.require_live()
                        on_ready()
                    self.relay_recovery.serve_runtime_process(listener, binding, secret, process)

                if checkpoint_job is None:
                    serve_authority()
                    return

                # Compose initially qualifies authority.sock and runtime.key
                # only. Publish this endpoint once the exact process is pinned.
                from .relay_checkpoint_wire import relay_compose_checkpoint_listener, relay_compose_runtime_status_listener

                with ThreadPoolExecutor(max_workers=1, thread_name_prefix='pawtalk-relay-checkpoint') as worker:
                    cancellation = Event()
                    listener_ready = Event()

                    def run_checkpoint():
                        try:
                            process.require_live()
                            if cancellation.is_set():
                                return
                            if operator_checkpoint:
                                listener_ready.set()
                                capacity_argument = ({'capacity_wire': capacity_wire,
                                    'capacity_coordinator': getattr(capacity_wire, 'installed_coordinator', None)}
                                    if capacity_wire is not None else {})
                                checkpoint_job(lambda: relay_compose_checkpoint_listener(run_directory),
                                               process, dict(binding), secret, state_binding, cancellation,
                                               status_listener=lambda: relay_compose_runtime_status_listener(run_directory),
                                               **capacity_argument)
                                return
                            with relay_compose_checkpoint_listener(run_directory) as checkpoint_listener:
                                listener_ready.set()
                                if not cancellation.is_set():
                                    checkpoint_job(checkpoint_listener, process, dict(binding), secret, state_binding, cancellation)
                        finally:
                            listener_ready.set()

                    job = worker.submit(run_checkpoint)
                    try:
                        listener_ready.wait()
                        serve_authority()
                    finally:
                        cancellation.set()
                    job.result()

    def transaction(self,state,config,kind,*,resume=None):
        if kind in ('backup', 'configure', 'protected-migration', 'restore', 'server-update'):
            self._require_backup_checkpoint()
        if sys.platform == 'linux' and kind != 'restore':
            pending_reset = self._read_relay_reset_operation()
            if pending_reset is not None and pending_reset.get('resume') is True:
                raise ValueError('Resume or stop Community before starting a new Manager transaction')
        entry = dict(previous=state,config=config,kind=kind,phase='prepared',backup=None,
                     template=base64.b64encode(self.template.read_bytes()).decode())
        if resume is not None:
            entry['resume'] = resume
        if kind == 'manager-update':
            agent = self.root/'opt/pawtalk-manager'
            entry['pointers'] = ({name:json.loads((agent/(name+'.json')).read_text()) for name in ['current','previous'] if (agent/(name+'.json')).exists()} if WINDOWS else
                                 {name:os.readlink(agent/name) for name in ['current','previous'] if (agent/name).is_symlink()})
            entry['trust'] = base64.b64encode((self.etc/'trust.json').read_bytes()).decode()
            units = self.root/'etc/systemd/system'
            entry['units'] = {p.name:base64.b64encode(p.read_bytes()).decode()
                              for p in units.glob('pawtalk-*') if p.name in _MANAGER_UNIT_NAMES}
            if self.root == Path('/') and Path('/run/systemd/system').is_dir():
                entry['timerStates'] = _manager_timer_snapshot()
        save(self.journal,entry)
        return entry

    def finish(self,outcome='success'):
        entry = json.loads(self.journal.read_text())
        state = self.state()
        save(self.directory/'last-operation.json',dict(kind=entry['kind'],outcome=outcome,serverVersion=state['version'],managerVersion=state['managerVersion'],finishedAt=int(time.time())))
        entry['phase'] = 'committed'
        save(self.journal,entry)
        remove(self.journal)

    def prune(self):
        if not self.state_file.exists():
            return
        state = self.state()
        project = state['project']
        pinned = json.loads(self.journal.read_text()).get('backup') if self.journal.exists() else None
        protected_backup = state.get('protectedRuntime',{}).get('backup')
        candidates = []
        for p in self.backups.glob('backup-*'):
            if p.is_symlink() or p.resolve().parent != self.backups.resolve() or not re.fullmatch(r'backup-[a-f0-9]{12}',p.name):
                continue
            try:
                meta = json.loads((p/'metadata.json').read_text())
                if meta.get('schema') == 1 and meta['state']['project'] == project:
                    candidates.append((meta['createdAt'],p.name,p))
            except (OSError,ValueError,KeyError):
                continue
        for _,_,p in sorted(candidates,reverse=True)[int(self.config()['PAWTALK_BACKUP_KEEP']):]:
            if p.name not in (pinned,protected_backup):
                shutil.rmtree(p)

    def _require_backup_checkpoint(self):
        check = getattr(self.runtime, 'require_backup_checkpoint', None)
        if check is not None:
            check()

    def backup(self,entry,resume=True):
        self._require_backup_checkpoint()
        state,config = entry['previous'],entry['config']
        if resume:
            self.require_compatible_server(state)
        # Ensure failed copies, full disks and interrupted backups cannot claim success.
        self.backups.mkdir(parents=True,exist_ok=True,mode=0o700)
        # Reserve space for both the stopped backup and a fresh restore volume.
        required = max(512*1024*1024,self.runtime.data_size(state)*24//10+16*1024*1024)
        if shutil.disk_usage(self.backups).free < required:
            raise ValueError('Insufficient space for a consistent room backup')
        name = 'backup-'+uuid.uuid4().hex[:12]
        temporary = self.backups/('.'+name)
        temporary.mkdir(mode=0o700)
        stopped = False
        try:
            secure(temporary)
            self.runtime.stop(state,config)
            stopped = True
            archive = temporary/'data.tar'
            self.runtime.export(state,archive)
            os.chmod(archive,0o600)
            archived_state = dict(state)
            relay_scope = None
            if (sys.platform == 'linux' and not WINDOWS and
                    (has_relay_recovery_evidence(self.directory) or
                     state.get('relayRecoveryActivated', False) is not False or
                     'relayRoomRestoreOperation' in state)):
                # This archive is useful for Community recovery, but cannot
                # establish current Relay authority on this or another host.
                archived_state['relayRecoveryActivated'] = True
                relay_scope = 'community-only'
            metadata = dict(schema=1,createdAt=int(time.time()),state=archived_state,config=config,
                            sha256=checksum(archive),template=entry['template'])
            if relay_scope is not None:
                metadata['relayArchiveScope'] = relay_scope
            manager = self.root/'opt/pawtalk-manager/versions'/state['managerVersion']
            if (manager/'verified-bundle.tar.gz').is_file():
                shutil.copyfile(manager/'verified-bundle.tar.gz',temporary/'manager.tar.gz')
                shutil.copyfile(manager/'manager-manifest.json',temporary/'manager-manifest.json')
                metadata['managerSha256'] = checksum(temporary/'manager.tar.gz')
            save(temporary/'metadata.json',metadata)
            secure(temporary)
            self._require_backup_checkpoint()
            os.rename(temporary,self.backups/name)
            sync_directory(self.backups)
            entry.update(backup=name,phase='backed-up')
            save(self.journal,entry)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
            if resume and stopped:
                self._require_backup_checkpoint()
                self.runtime.start(state,config)
                self.runtime.healthy(state,config,state.get('identity'))
        return name

    def snapshot(self,name):
        if not re.fullmatch(r'backup-[a-f0-9]{12}',name):
            raise ValueError('Invalid backup name')
        directory = self.backups/name
        if directory.is_symlink() or directory.resolve().parent != self.backups.resolve():
            raise ValueError('Unsafe backup directory')
        secure(directory)
        meta = json.loads((directory/'metadata.json').read_text())
        archive = directory/'data.tar'
        if meta.get('schema') != 1 or archive.is_symlink() or checksum(archive) != meta['sha256']:
            raise ValueError('Backup integrity check failed')
        if ('relayArchiveScope' in meta and
                (meta['relayArchiveScope'] != 'community-only' or
                 meta['state'].get('relayRecoveryActivated') is not True)):
            raise ValueError('Invalid Community-only Relay backup scope')
        if 'managerSha256' in meta and checksum(directory/'manager.tar.gz') != meta['managerSha256']:
            raise ValueError('Backup Manager bundle integrity check failed')
        validate(meta['config'])
        # Validate every member before extraction (including symlinks and hardlinks).
        with tarfile.open(archive) as contents:
            names = set()
            for member in contents:
                path = Path(member.name)
                if path.is_absolute() or '..' in path.parts or not (member.isfile() or member.isdir()):
                    raise ValueError('Unsafe backup archive member')
                if member.name in names:
                    raise ValueError('Duplicate backup member')
                names.add(member.name)
            if not any(n.lstrip('./') == 'state.json' for n in names):
                raise ValueError('Backup has no room identity')
            if meta['state'].get('dataSchema') != 2 or not any(n.lstrip('./') == 'membership-v2.sqlite' for n in names):
                raise ValueError('Backup does not contain API 2 membership data; legacy migration is unsupported')
        return meta,archive

    def restore_data(self,name,resume=True):
        return self._restore_snapshot(*self.snapshot(name), resume=resume)

    def select_relay_recovery_community(self, operation, **options):
        from .relay_room_selection import select_relay_recovery_community
        return select_relay_recovery_community(self, operation, **options)

    def _restore_snapshot(self,meta,archive,*,resume):
        previous = meta['state']
        if ('relayArchiveScope' in meta and
                (meta['relayArchiveScope'] != 'community-only' or
                 previous.get('relayRecoveryActivated') is not True)):
            raise ValueError('Invalid Community-only Relay backup scope')
        self.require_compatible_server(previous)
        floor = read_relay_recovery_floor(self.directory)
        if floor is not None and floor['schema'] == 2:
            # The caller holds operation.lock. Never wait for a reset runtime
            # that may itself need operation.lock for authenticated IPC.
            with self.relay_recovery.reset_runtime_lease():
                self.require_no_stranded_relay_reset()
                if sys.platform == 'linux' and not WINDOWS and 'wipe' in floor['authority']:
                    from .relay_checkpoint_storage import read_wipe
                    if read_wipe(floor['authority'])['phase'] != 'disabled':
                        raise ValueError('Complete the confirmed Relay wipe before restoring Community')
                    # The prior disabled scope and its evidence stay on the
                    # host. Import Community without issuing Relay authority.
                    return self._import_snapshot(meta, archive, resume=resume)
                from .release import RELAY_SUCCESSOR_PREKEY_PROTOCOL
                if (sys.platform == 'linux' and not WINDOWS and floor['minimumProtocol'] in
                        (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                         RELAY_SUCCESSOR_PREKEY_PROTOCOL)):
                    from .relay_preaccept_reset import require_restore_ready
                    require_restore_ready(self, previous, floor)
                self.relay_recovery._quarantine_restore_locked()
                authority = floor['authority']
                if sys.platform == 'linux' and not WINDOWS and 'relayId' in authority:
                    previous_relay_id, previous_generation = authority['relayId'], authority['generation']
                    if floor['minimumProtocol'] in (RELAY_PREACCEPT_PROTOCOL, RELAY_DECISION_PROTOCOL,
                                                     RELAY_SUCCESSOR_PREKEY_PROTOCOL):
                        current = self.relay_recovery._read_scoped(previous['project'], previous_generation,
                                                                   require_artifact=True, relay_id=previous_relay_id)
                        self.relay_recovery._lineage_check(current)
                        if not _relay_authority_quarantined(current['authority']):
                            raise ValueError('Managed Relay v4 restore did not enter quarantine')
                    else:
                        self.relay_recovery._read_reset_locked(previous['project'], previous_relay_id,
                                                               previous_generation)
                    with archive.open('rb') as source, self.runtime.relay_reset_daemon():
                        archive_digest = hashlib.file_digest(source, 'sha256').hexdigest()
                        if archive_digest != meta.get('sha256'):
                            raise ValueError('Backup integrity check failed before Relay restore')
                        source.seek(0)
                        volume = previous['project']+'-restore-'+uuid.uuid4().hex[:12]
                        receipt = {'schema': 1, 'phase': 'prepared', 'project': previous['project'], 'image': previous['image'],
                                   'volume': volume, 'archiveSha256': archive_digest, 'previousRelayId': previous_relay_id,
                                   'previousGeneration': previous_generation, 'restoreOperation': secrets.token_hex(32)}
                        save(self.relay_restore_receipt, receipt)
                        if self.relay_reset_journal.exists():
                            remove(self.relay_reset_journal)
                        restored = self._import_snapshot(meta, source, resume=resume, volume=volume,
                                                         restore_operation=receipt['restoreOperation'])
                        installed = read_relay_installation(self.directory)
                        if installed is None or any(installed.get(key) != receipt[key] for key in ('project', 'image', 'volume')):
                            raise ValueError('Selected Server state does not match managed Relay restore')
                        self.runtime.verify_restored_volume(installed, receipt['restoreOperation'])
                        save(self.relay_restore_receipt, {**receipt, 'phase': 'complete'})
                    return restored
                # The recovery barrier invalidates both the old permit and the
                # host-side launcher intent before a different volume is selected.
                if self.relay_reset_journal.exists():
                    remove(self.relay_reset_journal)
                return self._import_snapshot(meta, archive, resume=resume)
        return self._import_snapshot(meta, archive, resume=resume)

    def _import_snapshot(self,meta,archive,*,resume,volume=None,restore_operation=None):
        previous = meta['state']
        if volume is None:
            volume = previous['project']+'-restore-'+uuid.uuid4().hex[:12]
        restored = {**previous,'volume':volume}
        restored.pop('relayRoomRestoreOperation', None)
        if restore_operation is not None:
            restored['relayRoomRestoreOperation'] = restore_operation
        if self.state_file.exists() and self.state().get('relayRecoveryActivated', False) is not False:
            restored['relayRecoveryActivated'] = True
        if restore_operation is None:
            self.runtime.import_backup(restored, archive)
        else:
            self.runtime.import_backup(restored, archive, restore_operation=restore_operation)
        atomic(self.template,base64.b64decode(meta['template'],validate=True))
        write_config(self.etc/'config.env',meta['config'])
        if resume:
            self.runtime.start(restored,meta['config'])
            self.runtime.healthy(restored,meta['config'],previous.get('identity'))
        elif hasattr(self.runtime,'prepare'):
            self.runtime.prepare(restored,meta['config'])
        save(self.state_file,restored)
        return restored

    def recover(self):
        if not self.journal.exists():
            return False
        entry = json.loads(self.journal.read_text())
        if entry.get('kind') == 'relay-room-selection':
            from .relay_room_selection import recover_relay_room_selection
            recover_relay_room_selection(self)
            return True
        if entry.get('kind') == 'windows-relay-room-selection':
            raise RuntimeError('Resume Windows Relay room selection through the stopped-service recovery owner')
        if entry['phase'] == 'migration-prepared':
            raise RuntimeError('Protected migration is prepared. Use pawtalkctl migration status, activate or rollback')
        if entry['phase'] == 'migration-activating':
            raise RuntimeError('Protected migration activation is in progress. Resume with pawtalkctl migration activate')
        if entry['phase'] == 'committed':
            remove(self.journal)
            return True
        if entry['kind'] == 'manager-update' and 'timerStates' in entry:
            if self.root != Path('/') or not Path('/run/systemd/system').is_dir():
                raise RuntimeError('Manager timer recovery requires the original systemd host')
            _quiesce_manager_timers(entry['timerStates'])
        if entry['kind'] == 'backup':
            self._require_backup_checkpoint()
        state,config = entry['previous'],entry['config']
        if entry['phase'] == 'applying' and entry.get('backup'):
            restored, archive = self.snapshot(entry['backup'])
            self.require_compatible_server(restored['state'])
            # A new image may have changed SQLite. Always restore the data/image pair.
            try:
                self.runtime.stop(state,config)
            except (RuntimeError,ValueError):
                pass
            self._restore_snapshot(restored,archive,resume=entry.get('resume',True))
        else:
            self.require_compatible_server(state)
            atomic(self.template,base64.b64decode(entry['template'],validate=True))
            write_config(self.etc/'config.env',config)
            if entry.get('resume',True):
                self.runtime.start(state,config)
                self.runtime.healthy(state,config,state.get('identity'))
            elif hasattr(self.runtime,'prepare'):
                self.runtime.prepare(state,config)
            save(self.state_file,state)
        if entry['kind'] == 'manager-update':
            pointers = entry.get('pointers')
            if pointers is not None and (type(pointers) is not dict or any(name not in ('current', 'previous') for name in pointers)):
                raise ValueError('Invalid saved Manager pointers')
            for name in ('previous', 'current') if pointers is not None else ():
                pointer = self.root/'opt/pawtalk-manager'/(name+'.json' if WINDOWS else name)
                if name not in pointers:
                    remove(pointer)
                    continue
                target = pointers[name]
                if WINDOWS:
                    from .release import semver
                    semver(target['version'])
                    save(pointer,target)
                    continue
                if not re.fullmatch(r'versions/[0-9A-Za-z.-]+',target):
                    raise ValueError('Unsafe recovery pointer')
                temporary = pointer.with_name('.recovery-'+name)
                temporary.unlink(missing_ok=True)
                temporary.symlink_to(target)
                os.replace(temporary,pointer)
            atomic(self.etc/'trust.json',base64.b64decode(entry['trust'],validate=True))
            if 'units' in entry:
                units = entry['units']
                if type(units) is not dict or any(name not in _MANAGER_UNIT_NAMES for name in units):
                    raise ValueError('Invalid saved Manager units')
                for name in sorted(_MANAGER_UNIT_NAMES):
                    path = self.root/'etc/systemd/system'/name
                    if name in units:
                        atomic(path,base64.b64decode(units[name],validate=True),0o644)
                    elif not WINDOWS and path.parent.is_dir():
                        remove(path)
            if self.root == Path('/') and Path('/run/systemd/system').is_dir():
                run(['systemctl','daemon-reload'])
                if 'timerStates' in entry:
                    _restore_manager_timers(entry['timerStates'])
        # A killed exporter cannot finalize its temporary snapshot. The shared
        # operation lock excludes active backups; remove only our exact private names.
        for partial in self.backups.glob('.backup-*'):
            if re.fullmatch(r'\.backup-[a-f0-9]{12}',partial.name) and not partial.is_symlink() and partial.resolve().parent == self.backups.resolve():
                shutil.rmtree(partial)
        self.finish('recovered')
        return True

    def migration_status(self):
        if self.journal.exists():
            entry = json.loads(self.journal.read_text())
            if entry['kind'] == 'protected-migration' and entry['phase'] != 'committed':
                result = dict(phase=entry['phase'],backup=entry['backup'],checkpoint=entry.get('checkpoint'))
                if entry.get('cutoverDigest'):
                    result['cutoverDigest'] = entry['cutoverDigest']
                return result
        if self.state_file.exists():
            protected = self.state().get('protectedRuntime')
            if protected:
                return dict(phase='migration-active',backup=protected['backup'],activation=protected)
        return dict(phase='inactive')

    def migration_backup(self,entry):
        meta,archive = self.snapshot(entry['backup'])
        if meta['state'] != entry['previous']:
            raise ValueError('Migration backup does not describe the installed source')
        return meta['sha256'],archive

    def prepare_migration_source(self,entry,server_id,archive_sha256,archive):
        state,config = entry['previous'],entry['config']
        with archive.open('rb') as stream:
            raw = self.runtime.migration_command(state,config,'migration-prepare',archive_sha256,archive=stream)
        report = json.loads(raw)
        if (not isinstance(report,dict) or report.get('maintenance') is not True or report.get('dataSchema') != 3
                or report.get('serverId') != server_id or report.get('backupArchiveSha256') != archive_sha256
                or not re.fullmatch(r'[a-f0-9]{64}',str(report.get('backupSha256','')))
                or not re.fullmatch(r'[a-f0-9]{64}',str(report.get('ownerProfileId','')))):
            raise ValueError('Server did not confirm the expected migration checkpoint')
        return report

    def ensure_migration_server(self,entry,checkpoint,timeout=90):
        state,config = entry['previous'],entry['config']
        if not self.runtime.container(state,config)['State'].get('Running'):
            self.runtime.start(state,config)
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            try:
                self.runtime.command(state,config,'migration-healthcheck',checkpoint['backupArchiveSha256'])
                return
            except (RuntimeError,subprocess.TimeoutExpired):
                time.sleep(1)
        raise RuntimeError('Server did not become ready for the expected migration checkpoint')

    def prepare_protected_migration(self):
        if self.migration_status()['phase'] == 'migration-prepared':
            entry = json.loads(self.journal.read_text())
            self.require_compatible_server(entry['previous'])
            self.runtime.verify_image(entry['previous'])
            checkpoint = entry['checkpoint']
            archive_sha256,archive = self.migration_backup(entry)
            if archive_sha256 != checkpoint['backupArchiveSha256']:
                raise ValueError('Migration backup differs from the confirmed checkpoint')
            if self.prepare_migration_source(entry,checkpoint['serverId'],archive_sha256,archive) != checkpoint:
                raise ValueError('Server migration checkpoint changed')
            self.ensure_migration_server(entry,checkpoint)
            return self.migration_status()
        self.recover()
        state,config = self.state(),self.config()
        self.require_compatible_server(state)
        self.runtime.verify_image(state)
        report = json.loads(self.runtime.migration_command(state,config,'migration-check'))
        if (not isinstance(report,dict) or report.get('dataSchema') != 2 or report.get('maintenance')
                or not re.fullmatch(r'[a-f0-9]{32}',str(report.get('serverId','')))):
            raise ValueError('Server did not report an API 2 migration source')
        if report.get('ownerBlocker'):
            raise ValueError('Migration owner selection blocked: '+str(report['ownerBlocker']))
        was_running = bool(self.runtime.container(state,config)['State'].get('Running'))
        entry = self.transaction(state,config,'protected-migration',resume=was_running)
        try:
            self.backup(entry,resume=False)
            archive_sha256,archive = self.migration_backup(entry)
            entry['phase'] = 'applying'
            save(self.journal,entry)
            checkpoint = self.prepare_migration_source(entry,report['serverId'],archive_sha256,archive)
            self.ensure_migration_server(entry,checkpoint)
            entry.update(phase='migration-prepared',checkpoint=checkpoint)
            save(self.journal,entry)
        except Exception:
            self.recover()
            raise
        return self.migration_status()

    def rollback_protected_migration(self):
        phase = self.migration_status()['phase']
        if phase in ('inactive','committed','migration-active'):
            raise ValueError('No pending protected migration')
        if phase == 'migration-prepared':
            entry = json.loads(self.journal.read_text())
            archive_sha256,_ = self.migration_backup(entry)
            if archive_sha256 != entry['checkpoint']['backupArchiveSha256']:
                raise ValueError('Migration backup differs from the confirmed checkpoint')
            self.require_compatible_server(entry['previous'])
            entry['phase'] = 'applying'
            save(self.journal,entry)
        self.recover()

    def activate_protected_migration(self,approval=None):
        phase = self.migration_status()['phase']
        if phase == 'migration-active':
            self.recover()
            return self.migration_status()
        if phase not in ('migration-prepared','migration-activating'):
            raise ValueError('No prepared protected migration to activate')
        entry = json.loads(self.journal.read_text())
        source,config,checkpoint = entry['previous'],entry['config'],entry['checkpoint']
        archive_sha256,_ = self.migration_backup(entry)
        if archive_sha256 != checkpoint['backupArchiveSha256']:
            raise ValueError('Migration backup differs from the confirmed checkpoint')
        self.require_compatible_server(source)
        self.runtime.verify_image(source)
        current = self.state()
        if current != source and current != {**source,'protectedRuntime':entry.get('activation')}:
            raise ValueError('Installed state differs from the prepared migration')
        if phase == 'migration-prepared':
            if approval is not None:
                payload = approval.read(1025)
                if not payload or len(payload) > 1024:
                    raise ValueError('Invalid signed cutover approval size')
                with tempfile.TemporaryFile() as stream:
                    stream.write(payload)
                    stream.seek(0)
                    self.runtime.migration_command(source,config,'migration-approve-cutover',archive_sha256,archive=stream)
            review = json.loads(self.runtime.migration_command(source,config,'migration-verify',archive_sha256))
            recorded = review.get('cutoverApproval') if isinstance(review,dict) else None
            if (not isinstance(recorded,dict) or review.get('serverId') != checkpoint['serverId']
                    or review.get('archiveSha256') != archive_sha256 or recorded.get('cutoverDigest') != review.get('cutoverDigest')
                    or not re.fullmatch(r'[a-f0-9]{64}',str(recorded.get('cutoverDigest','')))
                    or not re.fullmatch(r'[a-f0-9]{64}',str(recorded.get('deviceId','')))):
                raise ValueError('Server has no verified owner approval for the expected cutover')
            entry.update(phase='migration-activating',cutoverDigest=recorded['cutoverDigest'],cutoverDeviceId=recorded['deviceId'])
            save(self.journal,entry)
        if not entry.get('activation'):
            self.runtime.stop(source,config)
            receipt = json.loads(self.runtime.migration_command(source,config,'migration-activate',archive_sha256))
            expected = dict(serverId=checkpoint['serverId'],archiveSha256=archive_sha256,
                            cutoverDigest=entry['cutoverDigest'],deviceId=entry['cutoverDeviceId'])
            if not isinstance(receipt,dict) or any(receipt.get(key) != value for key,value in expected.items()):
                raise ValueError('Server did not confirm the expected protected activation')
            entry['activation'] = {**expected,'dataSchema':4,'apiProtocol':3,'backup':entry['backup']}
            save(self.journal,entry)
        target = {**source,'protectedRuntime':entry['activation']}
        if not self.runtime.container(source,config)['State'].get('Running'):
            self.runtime.start(target,config)
        self.runtime.healthy(target,config,source.get('identity'))
        save(self.state_file,target)
        self.finish()
        return self.migration_status()

    def install(self,config,manifest,template,manager_version):
        config = validate(config)
        if self.state_file.exists():
            self.recover()
            state = self.state()
            self.require_compatible_server(state)
            if 'identity' not in state:
                self.runtime.create_volume(state)
            # Reinstall never resets data, identities, configuration or installed digest.
            if WINDOWS and os.environ.get('PAWTALK_INSTALL_KEEP_STOPPED') == '1':
                self.runtime.prepare(state,self.config())
            else:
                self.runtime.start(state,self.config())
                state['identity'] = self.runtime.healthy(state,self.config(),state.get('identity'))
            save(self.state_file,state)
            return False
        state = dict(project='pawtalk-'+uuid.uuid4().hex[:12],version=manifest['version'],
                     image=IMAGE+'@'+manifest['digest'],dataSchema=manifest['dataSchema'],managerVersion=manager_version,serverManifest=manifest['_signed'])
        if 'windows' in manifest:
            state['windows'] = manifest['windows']
        state['volume'] = state['project']
        self.require_compatible_server(state)
        self.runtime.pull(state)
        write_config(self.etc/'config.env',config)
        atomic(self.template,Path(template).read_bytes())
        # Record ownership before creating the volume/starting the first container.
        save(self.state_file,state)
        self.runtime.create_volume(state)
        self.runtime.start(state,config)
        state['identity'] = self.runtime.healthy(state,config)
        save(self.state_file,state)
        return True

    def create_backup(self):
        self._require_backup_checkpoint()
        self.recover()
        state,config = self.state(),self.config()
        was_running = bool(self.runtime.container(state,config)['State'].get('Running'))
        if was_running:
            self.require_compatible_server(state)
        entry = self.transaction(state,config,'backup',resume=was_running)
        save(self.journal,entry)
        try:
            name = self.backup(entry,resume=entry['resume'])
        except Exception:
            self.recover()
            raise
        self.finish()
        self.prune()
        return name

    def delete_backup(self,name):
        # Caller holds operation.lock. A rollback source must remain available.
        if not isinstance(name,str) or not re.fullmatch(r'backup-[a-f0-9]{12}',name):
            raise ValueError('Invalid backup name')
        directory=self.backups/name
        target=directory.resolve()
        def is_link(path):
            return path.is_symlink() or (WINDOWS and path.is_junction())
        if not self.backups.resolve().is_relative_to(self.root.resolve()) or is_link(directory) or target.parent!=self.backups.resolve() or not directory.is_dir():
            raise ValueError('Unsafe or missing backup directory')
        if self.journal.exists() and json.loads(self.journal.read_text()).get('backup')==name:
            raise ValueError('Backup is required for pending recovery')
        # Reject nested links before recursive removal; never traverse out of
        # this exact, resolved backup directory (including Windows junctions).
        for current,dirs,files in os.walk(directory,followlinks=False):
            for item in (Path(current)/entry for entry in dirs+files):
                if is_link(item) or not item.resolve().is_relative_to(target):
                    raise ValueError('Backup contains an unsafe link')
        shutil.rmtree(target)

    def update_server(self,manifest,local=False):
        if sys.platform == 'linux' and not WINDOWS:
            floor = read_relay_recovery_floor(self.directory)
            if floor is not None and floor['schema'] == 2 and 'wipe' in floor['authority']:
                from .relay_checkpoint_storage import require_no_pending_wipe
                require_no_pending_wipe(self.directory)
        self.recover()
        state,config = self.state(),self.config()
        if local and (not WINDOWS or manifest.get('_local') is not True): raise ValueError('Local packages require explicit Windows approval')
        replacing_local=local or bool(state.get('localPackage'))
        if not replacing_local and semver(manifest['version']) == semver(state['version']) and state['image'] != IMAGE+'@'+manifest['digest']:
            raise ValueError('Published Server version was replaced; refusing changed digest')
        if WINDOWS and not replacing_local and semver(manifest['version']) == semver(state['version']) and state.get('windows') != manifest.get('windows'):
            raise ValueError('Published Windows Server version was replaced')
        if not replacing_local and semver(manifest['version']) <= semver(state['version']):
            return False
        if manifest['dataSchema'] != state['dataSchema'] or manifest['apiProtocol'] != 2:
            raise ValueError('Unsupported server data/protocol transition')
        protected = state.get('protectedRuntime')
        if protected is not None:
            if (local or (protected.get('apiProtocol'),protected.get('dataSchema')) != (3,4)
                    or not supports_protected_server(manifest)):
                raise ValueError('Unsupported server data/protocol transition')
        was_running = bool(self.runtime.container(state,config)['State'].get('Running')) if WINDOWS or protected is not None else True
        if protected is not None and not was_running:
            raise ValueError('Start the protected room before installing a Server update')
        candidate = {**state,'version':manifest['version'],'image':IMAGE+'@'+manifest['digest'],'serverManifest':manifest['_signed']}
        candidate.pop('localPackage',None)
        if local: candidate['localPackage']=manifest['windows']['sha256']
        if 'windows' in manifest:
            candidate['windows'] = manifest['windows']
        elif WINDOWS:
            raise ValueError('Server release has no Windows artifact')
        self.require_compatible_server(candidate)
        if protected is None and not WINDOWS and candidate['image'] == state['image']:
            save(self.state_file,candidate)
            return False
        self.runtime.pull(candidate)
        # Validate old digest is still locally usable before stopping anything.
        self.runtime.verify_image(state)
        entry = self.transaction(state,config,'server-update')
        entry['resume'] = was_running
        save(self.journal,entry)
        try:
            self.backup(entry,resume=False)
            entry['phase'] = 'applying'
            save(self.journal,entry)
            if was_running:
                self.runtime.start(candidate,config)
                self.runtime.healthy(candidate,config,state['identity'])
            elif hasattr(self.runtime,'prepare'):
                self.runtime.prepare(candidate,config)
            save(self.state_file,candidate)
            self.finish()
            self.prune()
            return True
        except Exception:
            self.recover()
            raise RuntimeError('Server update failed; previous image/data restored and verified') from None

    def configure(self,changes):
        self.recover()
        state,old = self.state(),self.config()
        new = validate({**old,**changes})
        network_changed = any(new[key] != old[key] for key in ('PAWTALK_PUBLIC_IP','PAWTALK_PORT'))
        if network_changed and not hasattr(self.runtime,'reconfigure_network'):
            raise ValueError('Address/port changes are supported by the native Windows runtime only')
        runtime_keys = ['PAWTALK_PUBLIC_IP','PAWTALK_PORT','PAWTALK_CHAT_MAX_MB','PAWTALK_UPDATE_PROXY']
        if all(new[key] == old[key] for key in runtime_keys):
            write_config(self.etc/'config.env',new)
            return False
        self.require_compatible_server(state)
        was_running = bool(self.runtime.container(state,old)['State'].get('Running'))
        entry = self.transaction(state,old,'configure')
        entry['resume'] = was_running
        save(self.journal,entry)
        try:
            self.backup(entry,resume=False)
            entry['phase'] = 'applying'
            save(self.journal,entry)
            candidate = dict(state)
            if network_changed:
                candidate['identity'] = self.runtime.reconfigure_network(state,old,new)
            write_config(self.etc/'config.env',new)
            if was_running:
                self.runtime.start(candidate,new) # Always the installed digest, never a config pin.
                self.runtime.healthy(candidate,new,candidate['identity'])
            elif hasattr(self.runtime,'prepare'):
                self.runtime.prepare(candidate,new)
            save(self.state_file,candidate)
            self.finish()
            self.prune()
        except Exception:
            self.recover()
            raise
        return True

    def restore(self,name):
        meta,_ = self.snapshot(name) # Verify completely before interrupting a running room.
        self.require_compatible_server(meta['state'])
        if self.state_file.exists():
            installed = self.state()
            if installed.get('protectedRuntime') and not meta['state'].get('protectedRuntime'):
                raise ValueError('Cannot restore an API 2 backup over an active protected room')
            if meta['state']['project'] != installed['project'] and self.runtime.project_exists(meta['state'],meta['config']):
                raise ValueError('Refusing to restore over another existing Docker project')
        self.runtime.pull(meta['state'])
        self.recover()
        if self.state_file.exists():
            state, config = self.state(), self.config()
            installed_manager = state['managerVersion']
            running = bool(self.runtime.container(state, config)['State'].get('Running'))
            operation = self._read_relay_reset_operation() if sys.platform == 'linux' else None
            entry = self.transaction(state, config, 'restore', resume=running or self._community_resume_owed(state, operation))
            try:
                self.backup(entry,resume=False)
                entry['phase'] = 'applying'
                save(self.journal,entry)
                self.restore_data(name,resume=entry['resume'])
                save(self.state_file,{**self.state(),'managerVersion':installed_manager})
            except Exception:
                self.recover()
                raise
            self.finish()
        else:
            meta,_ = self.snapshot(name)
            if self.runtime.project_exists(meta['state'],meta['config']):
                raise ValueError('Refusing fresh restore over an existing Docker project')
            self.restore_data(name)

    def watchdog(self,now=None):
        now = time.time() if now is None else now
        recovered = self.resume_interrupted_relay_community(now)
        if recovered is not None:
            return recovered
        if self.recover():
            recovered = self.resume_interrupted_relay_community(now)
            if recovered is not None:
                return recovered
        state,config = self.state(),self.config()
        info = self.runtime.container(state,config)
        file = self.directory/'health.json'
        health = json.loads(file.read_text()) if file.exists() else dict(attempts=0,next=0)
        if info['State'].get('Health',{}).get('Status') == 'healthy':
            save(file,dict(attempts=0,next=0))
            return 'healthy'
        if not info['State'].get('Running'):
            return 'stopped; inspect Windows service recovery or start manually' if WINDOWS else 'stopped; inspect Docker restart policy or start manually'
        if info['State'].get('Health',{}).get('Status') != 'unhealthy':
            return 'starting'
        if health['attempts'] >= 3 or now < health['next']:
            return 'backoff; run pawtalkctl doctor'
        self.require_compatible_server(state)
        save(file,dict(attempts=health['attempts']+1,next=now+min(3600,300*2**health['attempts'])))
        self.runtime.compose(state,config,'restart','server')
        return 'restarted unhealthy room'
