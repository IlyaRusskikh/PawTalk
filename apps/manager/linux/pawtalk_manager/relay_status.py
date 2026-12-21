"""Decode a private v1 Relay host snapshot from an authenticated host adapter.

The host adapter verifies the transport and authority. The projection retains
only the authenticated status and counters needed by Manager views.
"""
import hashlib
import hmac
import secrets
import struct
import json
import re
import time
from dataclasses import dataclass
from enum import StrEnum

from .controller import _relay_authority_head, _relay_host_binding_scope, _relay_host_mac, read_windows_relay_control_scope
from .release import loads


_MAX_DOCUMENT_BYTES = 4096
_MAX_INTEGER = 2**53 - 1
_REQUIRED_FIELDS = frozenset({
    'version', 'serverId', 'observedAtMs', 'desiredMode', 'appliedMode',
    'health', 'pressure',
})
_OPTIONAL_FIELDS = frozenset({'reason', 'metrics', 'disk'})
_DISK_FIELDS = frozenset({'observedAtMs', 'expiresAtMs', 'freeBytes', 'minimum', 'recovery'})
_RUNTIME_STATE_FIELDS = frozenset({'desiredMode', 'appliedMode', 'health', 'pressure'})


class RelayStatusState(StrEnum):
    AVAILABLE = 'available'
    UNSUPPORTED = 'unsupported'
    UNAVAILABLE = 'unavailable'


class RelayMode(StrEnum):
    RUNNING = 'running'
    PAUSED_INGRESS = 'paused-ingress'
    STOPPED = 'stopped'
    DISABLED = 'disabled'


class RelayHealth(StrEnum):
    UNKNOWN = 'unknown'
    HEALTHY = 'healthy'
    DEGRADED = 'degraded'
    QUARANTINED = 'quarantined'


class RelayHealthReason(StrEnum):
    BROKER = 'broker'
    DISK_PRESSURE = 'disk-pressure'
    RECOVERING = 'recovering'
    STORAGE_INTEGRITY = 'storage-integrity'
    AUTH_FRESHNESS = 'auth-freshness'
    UNSUPPORTED_SCHEMA = 'unsupported-schema'


class RelayPressure(StrEnum):
    UNKNOWN = 'unknown'
    NORMAL = 'normal'
    CONSTRAINED = 'constrained'
    OVER_LIMIT = 'over-limit'


class RelayMetricName(StrEnum):
    PROFILES = 'profiles'
    EXTERNAL_PROFILES = 'externalProfiles'
    GRANT_RECORDS = 'grantRecords'
    CONNECTIONS = 'connections'
    QUEUE_BYTES = 'queueBytes'
    ATTACHMENT_BYTES = 'attachmentBytes'


@dataclass(frozen=True, slots=True)
class RelayMetric:
    name: RelayMetricName
    value: int
    limit: int | None


@dataclass(frozen=True, slots=True)
class RelaySnapshot:
    server_id: str
    observed_at_ms: int
    desired_mode: RelayMode
    applied_mode: RelayMode | None
    health: RelayHealth
    reason: RelayHealthReason | None
    pressure: RelayPressure
    metrics: tuple[RelayMetric, ...]
    disk: dict[str, int] | None = None


@dataclass(frozen=True, slots=True)
class RelayStatus:
    state: RelayStatusState
    snapshot: RelaySnapshot | None = None


_HEALTH_REASONS = {
    RelayHealth.UNKNOWN: frozenset({None}),
    RelayHealth.HEALTHY: frozenset({None}),
    RelayHealth.DEGRADED: frozenset({
        RelayHealthReason.BROKER, RelayHealthReason.DISK_PRESSURE, RelayHealthReason.RECOVERING,
    }),
    RelayHealth.QUARANTINED: frozenset({
        RelayHealthReason.STORAGE_INTEGRITY, RelayHealthReason.AUTH_FRESHNESS,
        RelayHealthReason.UNSUPPORTED_SCHEMA,
    }),
}


def _bounded_integer(value, *, minimum=0, maximum=_MAX_INTEGER):
    return type(value) is int and minimum <= value <= maximum


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate status field')
        result[key] = value
    return result


def _invalid_number(_literal):
    raise ValueError('Invalid JSON number')


def _decode_metrics(metrics):
    if not isinstance(metrics, dict):
        raise ValueError('Invalid relay metrics')
    result = []
    for key, metric in sorted(metrics.items()):
        name = RelayMetricName(key)
        if (not isinstance(metric, dict) or set(metric) not in ({'value'}, {'value', 'limit'})
                or not _bounded_integer(metric['value'])):
            raise ValueError('Invalid relay metric value')
        limit = metric.get('limit')
        if limit is not None and not _bounded_integer(limit):
            raise ValueError('Invalid relay metric limit')
        result.append(RelayMetric(name, metric['value'], limit))
    return tuple(result)


def _validate_disk(value, observed_at_ms):
    if (not isinstance(value, dict) or set(value) != _DISK_FIELDS
            or any(not _bounded_integer(value[field]) for field in _DISK_FIELDS)
            or not 0 < value['observedAtMs'] <= observed_at_ms
            or not 0 < value['expiresAtMs'] - value['observedAtMs'] <= 90_000
            or not 0 < value['minimum'] < value['recovery']):
        raise ValueError('Invalid Relay disk observation')
    return value


def _decode_runtime_state(value, metrics):
    desired_mode = RelayMode(value['desiredMode'])
    applied_mode = None if value['appliedMode'] is None else RelayMode(value['appliedMode'])
    health = RelayHealth(value['health'])
    reason = None if value.get('reason') is None else RelayHealthReason(value['reason'])
    if reason not in _HEALTH_REASONS[health]:
        raise ValueError('Health and reason disagree')
    if health == RelayHealth.QUARANTINED and applied_mode in (RelayMode.RUNNING, RelayMode.PAUSED_INGRESS):
        raise ValueError('An active relay mode cannot be applied during quarantine')
    pressure = RelayPressure(value['pressure'])
    above_limit = any(metric.limit is not None and metric.value > metric.limit for metric in metrics)
    if (pressure == RelayPressure.OVER_LIMIT) != above_limit:
        raise ValueError('Pressure and measured limits disagree')
    return desired_mode, applied_mode, health, reason, pressure


def _decode_snapshot(value, expected_server_id):
    if not _REQUIRED_FIELDS <= value.keys() <= _REQUIRED_FIELDS | _OPTIONAL_FIELDS:
        raise ValueError('Invalid relay status fields')
    server_id = value['serverId']
    observed_at_ms = value['observedAtMs']
    if (not isinstance(server_id, str) or not re.fullmatch(r'[a-f0-9]{32}', server_id)
            or (expected_server_id is not None and server_id != expected_server_id)
            or not _bounded_integer(observed_at_ms, minimum=1)):
        raise ValueError('Invalid relay observation')

    metrics = _decode_metrics(value.get('metrics', {}))
    by_name = {metric.name: metric for metric in metrics}
    profiles = by_name.get(RelayMetricName.PROFILES)
    external = by_name.get(RelayMetricName.EXTERNAL_PROFILES)
    if profiles is not None and external is not None:
        if external.value > profiles.value:
            raise ValueError('External profiles exceed the total profile count')
        if profiles.limit is not None and external.limit is not None and external.limit > profiles.limit:
            raise ValueError('External profile limit exceeds the total profile limit')
    desired_mode, applied_mode, health, reason, pressure = _decode_runtime_state(value, metrics)
    disk = _validate_disk(value['disk'], observed_at_ms) if 'disk' in value else None
    return RelaySnapshot(server_id, observed_at_ms, desired_mode, applied_mode, health, reason, pressure, metrics, disk)


def decode_relay_status(raw: bytes | None, *, expected_server_id: str) -> RelayStatus:
    """Return an unavailable result for invalid v1 bytes and mismatched identities.

    None indicates that the host adapter has no projection. An empty or
    corrupted response is distinct from an absent projection.
    """
    if not isinstance(expected_server_id, str):
        return RelayStatus(RelayStatusState.UNAVAILABLE)
    return _decode_status(raw, expected_server_id)


def _decode_status(raw, expected_server_id):
    if raw is None:
        return RelayStatus(RelayStatusState.UNSUPPORTED)
    if not isinstance(raw, bytes) or len(raw) > _MAX_DOCUMENT_BYTES:
        return RelayStatus(RelayStatusState.UNAVAILABLE)

    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_fields, parse_constant=_invalid_number)
        if not isinstance(value, dict) or not _bounded_integer(value.get('version'), minimum=1):
            return RelayStatus(RelayStatusState.UNAVAILABLE)
        if value['version'] != 1:
            return RelayStatus(RelayStatusState.UNSUPPORTED)
        return RelayStatus(RelayStatusState.AVAILABLE, _decode_snapshot(value, expected_server_id))
    except (ValueError, RecursionError):
        return RelayStatus(RelayStatusState.UNAVAILABLE)


def decode_verified_runtime_projection(raw):
    """Project status after the caller has bound the bytes to the exact runtime and authority."""
    status = _decode_status(raw, None)
    if status.state != RelayStatusState.AVAILABLE:
        raise ValueError('Verified Relay response did not contain runtime observations')
    snapshot = status.snapshot
    observation = {'observedAtMs': snapshot.observed_at_ms,
                   'metrics': {metric.name.value: {'value': metric.value, **({} if metric.limit is None else {'limit': metric.limit})}
                               for metric in snapshot.metrics},
                   'state': {'desiredMode': snapshot.desired_mode.value,
                             'appliedMode': snapshot.applied_mode.value if snapshot.applied_mode is not None else None,
                             'health': snapshot.health.value, 'pressure': snapshot.pressure.value}}
    if snapshot.reason is not None:
        observation['state']['reason'] = snapshot.reason.value
    if snapshot.disk is not None:
        observation['disk'] = snapshot.disk
    return observation


def validate_runtime_projection(value, *, now_ms):
    required = {'observedAtMs', 'metrics'}
    if (not isinstance(value, dict) or not required <= value.keys() <= required | {'disk', 'state'}
            or not _bounded_integer(value['observedAtMs'], minimum=1)
            or not 0 <= now_ms - value['observedAtMs'] < 5000):
        raise ValueError('Relay runtime observation is unavailable or stale')
    metrics = _decode_metrics(value['metrics'])
    if 'state' in value:
        state = value['state']
        if not isinstance(state, dict) or not _RUNTIME_STATE_FIELDS <= state.keys() <= _RUNTIME_STATE_FIELDS | {'reason'}:
            raise ValueError('Invalid verified Relay runtime state')
        _decode_runtime_state(state, metrics)
    elif not metrics:
        raise ValueError('Relay runtime observation is unavailable')
    if 'disk' in value and _validate_disk(value['disk'], value['observedAtMs'])['expiresAtMs'] <= now_ms:
        return {key: entry for key, entry in value.items() if key != 'disk'}
    return value


# The private intake frame has independent request and reply purposes.
INTAKE_WIRE_OFFER = b'\x05'
INTAKE_MODES = {'resume': 0, 'pause': 1, 'status': 2}
INTAKE_RESULT_MODES = {'resume': 'running', 'pause': 'paused-ingress'}


def valid_relay_intake_request(action, head_token):
    if action not in INTAKE_MODES:
        return False
    if head_token is None:
        return True
    return head_token == 'current' if action == 'status' else _nonzero_hex(head_token, 64)


def build_relay_intake_command(action, binding, head, secret):
    scope = _relay_host_binding_scope(binding, 'intake control')
    head = _relay_authority_head(head)
    operation = secrets.token_bytes(32)
    body = (INTAKE_WIRE_OFFER + secrets.token_bytes(32) + bytes([INTAKE_MODES[action]])
            + struct.pack('>Q', head['revision']) + bytes.fromhex(head['operation'] + head['digest']) + operation)
    mac = _relay_host_mac(secret, 'pawtalk-relay-intake-control-request-v1', (*scope, body.hex()))
    return body + bytes.fromhex(mac), operation.hex()


def decode_relay_intake_result(raw, action, operation, predecessor):
    result = loads(raw)
    if (not isinstance(result, dict) or set(result) != {'mode', 'operation', 'changed', 'revision', 'headOperation', 'digest'}
            or result['mode'] not in INTAKE_RESULT_MODES.values() or result['operation'] != operation
            or type(result['changed']) is not bool):
        raise ValueError('Invalid Relay intake reply')
    if result['mode'] != INTAKE_RESULT_MODES.get(action, result['mode']) or (action == 'status' and result['changed']):
        raise ValueError('Relay confirmed a different intake mode')
    head = _relay_authority_head(dict(revision=result['revision'], operation=result['headOperation'], digest=result['digest']))
    if result['changed']:
        if head['revision'] != predecessor['revision'] + 1 or head['operation'] != operation:
            raise ValueError('Relay intake did not confirm the exact transition')
    elif head != predecessor:
        raise ValueError('Relay intake status did not match the requested authority')
    return result, head


def authenticate_relay_intake_reply(frame, command, secret, binding, action, operation, predecessor):
    mac, raw = frame[:32], frame[32:]
    result, head = decode_relay_intake_result(raw, action, operation, predecessor)
    scope = _relay_host_binding_scope(binding, 'intake control')
    expected = _relay_host_mac(secret, 'pawtalk-relay-intake-control-reply-v1',
                               (*scope, str(head['revision']), head['operation'], head['digest'], command.hex(),
                                hashlib.sha256(raw).hexdigest()))
    if not hmac.compare_digest(mac.hex(), expected):
        raise ValueError('Relay intake reply did not authenticate the command')
    return result, head


def _require_windows_relay_control_envelope(raw, scope):
    reply = loads(raw)
    if not isinstance(reply, dict) or set(reply) != {'binding', 'stateBinding', 'head', 'sample'}:
        raise ValueError('Invalid local Relay Worker reply')
    project, relay_id, generation, runtime = _relay_host_binding_scope(reply['binding'], 'operator control')
    if (project, relay_id, generation, reply['stateBinding']) != tuple(
            scope[key] for key in ('project', 'relayId', 'generation', 'stateBinding')):
        raise ValueError('Relay no longer belongs to the selected installation')
    return reply, runtime


def relay_intake_head_token(head):
    canonical = json.dumps(_relay_authority_head(head), sort_keys=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(canonical).hexdigest()


def control_windows_relay_intake(controller, action, call, expected_runtime=None, expected_head_token=None):
    before = read_windows_relay_control_scope(controller.directory)
    if before is None:
        raise ValueError('The local Relay supervisor is unavailable')
    status, runtime = _require_windows_relay_control_envelope(call('relay-runtime-status'), before)
    if _relay_authority_head(status['head']) != before['head'] or (expected_runtime is not None and runtime != expected_runtime):
        raise ValueError('Relay intake requires a fresh authority observation')
    if expected_head_token is not None:
        view = validate_runtime_projection(decode_verified_runtime_projection(json.dumps(status['sample']).encode()),
                                           now_ms=time.time_ns() // 1_000_000)
        state = view.get('state', {})
        mode = state.get('appliedMode')
        expected_modes = {'pause': ('running',), 'resume': ('paused-ingress',), 'status': ('running', 'paused-ingress')}
        if (relay_intake_head_token(before['head']) != expected_head_token or mode not in expected_modes[action]
                or state.get('desiredMode') != mode or state.get('health') == 'quarantined'):
            raise ValueError('Relay intake requires a fresh authority observation')
    operation = secrets.token_hex(32)
    command = dict(action=action, runtimeId=runtime, operation=operation, head=before['head'])
    raw = json.dumps(command, sort_keys=True, separators=(',', ':')).encode('ascii')
    reply, current_runtime = _require_windows_relay_control_envelope(call('relay-intake-native', input=raw), before)
    result, successor = decode_relay_intake_result(json.dumps(reply['sample']).encode(), action, operation, before['head'])
    if (_relay_authority_head(reply['head']) != successor or current_runtime != runtime
            or read_windows_relay_control_scope(controller.directory) != (before | {'head': successor})):
        raise ValueError('Relay intake authority changed during the operation')
    return {'mode': result['mode'], 'changed': result['changed'], 'runtimeId': runtime}


RELAY_OPERATOR_SCOPES = ('relay.view', 'relay.users.view', 'relay.users.manage', 'relay.invites.manage',
                         'relay.policy.manage', 'relay.audit.view')
_OPERATOR_REQUEST_DOMAIN = 'pawtalk-relay-operator-assignment-request-v1'
_OPERATOR_REPLY_DOMAIN = 'pawtalk-relay-operator-assignment-reply-v1'


def _nonzero_hex(value, size):
    return (isinstance(value, str) and len(value) == size and bool(re.fullmatch(r'[a-f0-9]+', value))
            and value != '0' * size)


def require_relay_operator_intent(intent):
    if (not isinstance(intent, dict) or set(intent) != {'action', 'binding', 'deviceId', 'expectedRevision', 'operation', 'runtimeId', 'scopes'}
            or intent['action'] not in ('show', 'set', 'revoke') or not _nonzero_hex(intent['deviceId'], 64)
            or not _nonzero_hex(intent['operation'], 64) or not _nonzero_hex(intent['runtimeId'], 32)
            or not _bounded_integer(intent['expectedRevision']) or not _bounded_integer(intent['scopes'], maximum=63)):
        raise ValueError('Invalid Relay operator assignment command')
    if intent['action'] == 'show':
        if intent['binding'] != '' or intent['expectedRevision'] != 0 or intent['scopes'] != 0:
            raise ValueError('Reading a Relay operator cannot change the assignment')
    elif not _nonzero_hex(intent['binding'], 64) or ((intent['action'] == 'revoke') != (intent['scopes'] == 0)):
        raise ValueError('Relay operator changes require the exact binding and explicit scopes')
    return intent


def build_relay_operator_command(intent, binding, head, secret):
    require_relay_operator_intent(intent)
    scope = _relay_host_binding_scope(binding, 'operator assignment')
    head = _relay_authority_head(head)
    if scope[3] != intent['runtimeId'] or intent['operation'] == head['operation']:
        raise ValueError('Relay operator assignment belongs to a different authority')
    body = (b'\x06' + secrets.token_bytes(32) + bytes([intent['action'] != 'show', intent['scopes']])
            + struct.pack('>QQ', intent['expectedRevision'], head['revision'])
            + bytes.fromhex(head['operation'] + head['digest'] + intent['operation'] + intent['deviceId'] + (intent['binding'] or '0' * 64)))
    return body + bytes.fromhex(_relay_host_mac(secret, _OPERATOR_REQUEST_DOMAIN, (*scope, body.hex())))


def _decode_relay_operator_result(raw, intent, predecessor):
    result = loads(raw)
    if (not isinstance(result, dict) or set(result) != {'deviceId', 'binding', 'assignmentRevision', 'scopes', 'changed',
            'operation', 'revision', 'headOperation', 'digest'} or result['deviceId'] != intent['deviceId']
            or result['operation'] != intent['operation'] or not _nonzero_hex(result['binding'], 64)
            or not _bounded_integer(result['assignmentRevision']) or not _bounded_integer(result['scopes'], maximum=63)
            or type(result['changed']) is not bool):
        raise ValueError('Invalid Relay operator assignment reply')
    changed = result['changed']
    if intent['action'] == 'show':
        if changed:
            raise ValueError('Relay operator read unexpectedly changed the assignment')
    elif (result['binding'] != intent['binding'] or result['scopes'] != intent['scopes']
          or result['assignmentRevision'] != intent['expectedRevision'] + int(changed)):
        raise ValueError('Relay did not confirm the requested operator assignment')
    head = _relay_authority_head(dict(revision=result['revision'], operation=result['headOperation'], digest=result['digest']))
    if changed:
        if head['revision'] != predecessor['revision'] + 1 or head['operation'] != intent['operation']:
            raise ValueError('Relay did not confirm the exact operator transition')
    elif head != predecessor:
        raise ValueError('Relay operator status did not match the requested authority')
    return result, head


def authenticate_relay_operator_reply(frame, command, secret, binding, intent, predecessor):
    mac, raw = frame[:32], frame[32:]
    result, head = _decode_relay_operator_result(raw, intent, predecessor)
    scope = _relay_host_binding_scope(binding, 'operator assignment')
    expected = _relay_host_mac(secret, _OPERATOR_REPLY_DOMAIN, (*scope, str(head['revision']), head['operation'],
                              head['digest'], command.hex(), hashlib.sha256(raw).hexdigest()))
    if not hmac.compare_digest(mac.hex(), expected):
        raise ValueError('Relay operator reply did not authenticate the command')
    return result, head


def project_relay_operator_result(result, runtime_id):
    return {'deviceId': result['deviceId'], 'binding': result['binding'], 'assignmentRevision': result['assignmentRevision'],
            'scopes': [scope for i, scope in enumerate(RELAY_OPERATOR_SCOPES) if result['scopes'] & (1 << i)],
            'runtimeId': runtime_id, 'changed': result['changed']}


def control_windows_relay_operator(controller, intent, call):
    # A preceding durable operator transition can occupy the single native
    # status lane for up to eight seconds. Re-read the current Host scope on
    # each attempt; only the read-only request may be repeated.
    deadline = time.monotonic() + 12
    while True:
        remaining = deadline - time.monotonic()
        before = read_windows_relay_control_scope(controller.directory, timeout=max(0, min(0.25, remaining)))
        if before is not None:
            try:
                raw_status = call('relay-runtime-status')
            except (OSError, ValueError):
                raw_status = None
            if raw_status is not None:
                status, runtime = _require_windows_relay_control_envelope(raw_status, before)
                if _relay_authority_head(status['head']) == before['head']:
                    if intent['action'] == 'show' and intent['runtimeId'] is None:
                        intent = intent | {'runtimeId': runtime}
                    require_relay_operator_intent(intent)
                    if runtime != intent['runtimeId']:
                        raise ValueError('Relay operator assignment requires the exact current runtime')
                    command = json.dumps(intent | {'head': before['head']}, sort_keys=True, separators=(',', ':')).encode('ascii')
                    try:
                        raw_reply = call('relay-operator-native', input=command)
                    except (OSError, ValueError):
                        if intent['action'] != 'show':
                            raise
                    else:
                        reply, current_runtime = _require_windows_relay_control_envelope(raw_reply, before)
                        result, successor = _decode_relay_operator_result(json.dumps(reply['sample']).encode(), intent, before['head'])
                        break
        if time.monotonic() >= deadline:
            raise ValueError('The local Relay supervisor is unavailable')
        time.sleep(max(0, min(0.05, deadline - time.monotonic())))
    expected = before | {'head': successor}
    post_deadline = time.monotonic() + 3
    while True:
        current = read_windows_relay_control_scope(controller.directory,
                                                  timeout=max(0, min(0.25, post_deadline - time.monotonic())))
        if current is not None or time.monotonic() >= post_deadline:
            break
        time.sleep(max(0, min(0.05, post_deadline - time.monotonic())))
    if (_relay_authority_head(reply['head']) != successor or current_runtime != runtime
            or current != expected):
        raise ValueError('Relay operator authority changed during the operation')
    return project_relay_operator_result(result, runtime)
