"""Decode a private v1 Relay host snapshot from an authenticated host adapter.

The host adapter verifies the transport and authority. The projection retains
only the authenticated status and counters needed by Manager views.
"""
import json
import re
from dataclasses import dataclass
from enum import StrEnum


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


def _bounded_integer(value, *, minimum=0):
    return type(value) is int and minimum <= value <= _MAX_INTEGER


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
