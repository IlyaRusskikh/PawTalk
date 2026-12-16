"""Explicit, closed-only operator selection for an exact Linux Relay launch."""

import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path

from .config import atomic
from .relay_capacity_operator_plan import broker_budget_digest, validate_operator_plan
from .relay_capacity_records import canonical_bytes, hex_id, validate_limits
from .relay_capacity_wire import neutral_runtime_ids


STAGED_NAME = 'relay-operator-plan.json'
LAUNCH_NAME = 'plan.json'
MAX_BYTES = 4096


def _read_regular(path, *, uid=0, mode=0o600):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode:
            raise ValueError('Untrusted Relay operator plan file')
        raw = os.read(fd, MAX_BYTES + 1)
        if not raw or len(raw) > MAX_BYTES:
            raise ValueError('Relay operator plan exceeds limit')
        return raw
    finally:
        os.close(fd)


def _decode(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('Duplicate Relay operator plan field')
            value[key] = item
        return value
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    if canonical_bytes(value) != raw or type(value) is not dict or value.keys() != {'schemaVersion', 'relayID', 'relayGeneration', 'limits', 'operatorPlan', 'brokerBudgets'} or value['schemaVersion'] != '2':
        raise ValueError('Invalid Relay operator plan record')
    hex_id(value['relayID'])
    hex_id(value['relayGeneration'])
    validate_limits(value['limits'])
    validate_operator_plan(value['operatorPlan'], value['limits'])
    if broker_budget_digest(value['brokerBudgets']) != value['operatorPlan']['brokerBudgetDigest']:
        raise ValueError('Operator plan and physical broker budgets differ')
    first = value['brokerBudgets']['firstContact']
    friend = value['operatorPlan']['friendRequest']
    for plan_field, budget_field in (('maxEnvelopeBytes', 'maxEnvelopeBytes'),
                                     ('maxReservedBytes', 'maxReservedBytes'),
                                     ('maxReservations', 'maxReservations'),
                                     ('maxRetainedReservations', 'maxRetainedReservations'),
                                     ('resolutions', 'resolutions')):
        if friend[plan_field] != first[budget_field]:
            raise ValueError('First-contact broker budget differs from operator plan')
    # The Coordinator requires the logical queue bound to fit the exact
    # physical broker reservation. The Server also requires the reservation
    # to fit the checkpoint. Reject an impossible choice before staging it.
    device = value['brokerBudgets']['device']
    retained = max(int(first['maxReservations']), int(first['maxRetainedReservations']))
    records = retained * (2 if first['resolutions'] == '1' else 1)
    physical = (int(device['maxBytes']) + int(first['maxReservedBytes']) +
                int(first['maxReservations']) * int(device['payloadOverheadBytes']) +
                records * int(device['markerBytes']))
    if not (int(value['limits']['maxQueuedBytes']) <= physical <=
            int(value['operatorPlan']['checkpoint']['maxBrokerBytes'])):
        raise ValueError('Logical queue and physical broker capacity differ')
    return value


def stage_plan(control_root, raw):
    if os.geteuid() != 0 or len(raw) > MAX_BYTES:
        raise ValueError('Host operator and bounded plan required')
    plan = _decode(raw)
    atomic(Path(control_root) / STAGED_NAME, canonical_bytes(plan), 0o600)
    return plan


def read_staged_plan(control_root, relay_id, generation):
    path = Path(control_root) / STAGED_NAME
    if not path.exists():
        return None
    plan = _decode(_read_regular(path))
    if (plan['relayID'], plan['relayGeneration']) != (relay_id, generation):
        raise ValueError('Relay operator plan belongs to another generation')
    return plan


def require_first_policy_selection(control_root, request):
    """A first Host policy must use the exact selection staged for this Relay."""
    selected = read_staged_plan(control_root, request['relayId'], request['generation'])
    if (selected is None or request['schemaVersion'] != selected['schemaVersion'] or
            request['limits'] != selected['limits'] or
            request['operatorPlan'] != selected['operatorPlan']):
        raise ValueError('First capacity policy differs from staged operator selection')
    return selected


@contextmanager
def launch_plan_file(directory, plan, binding, key):
    """Expose exact launch bytes in the already read-only neutral Compose mount."""
    runtime, session = neutral_runtime_ids(binding, key)
    if plan['relayID'] != binding['relayId'] or plan['relayGeneration'] != binding['generation']:
        raise ValueError('Foreign Relay launch plan')
    value = {'schemaVersion': '2', 'binding': {'relayID': binding['relayId'],
        'relayGeneration': binding['generation'], 'runtimeInstanceID': runtime,
        'sessionNonce': session}, 'limits': plan['limits'], 'operatorPlan': plan['operatorPlan'],
        'brokerBudgets': plan['brokerBudgets']}
    raw = canonical_bytes(value)
    if len(raw) > MAX_BYTES:
        raise ValueError('Relay launch plan exceeds mount limit')
    path = Path(directory) / LAUNCH_NAME
    if path.exists() or path.is_symlink():
        _read_regular(path, mode=0o640)
        path.unlink()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchown(descriptor, 0, 65532)
        os.fchmod(descriptor, 0o640)
        if os.write(descriptor, raw) != len(raw):
            raise ValueError('Short Relay launch plan write')
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        yield raw
    finally:
        path.unlink(missing_ok=True)


def require_launch_plan(directory, expected):
    if _read_regular(Path(directory) / LAUNCH_NAME, mode=0o640) != expected:
        raise ValueError('Relay launch plan changed')


def clear_launch_plan(directory):
    path = Path(directory) / LAUNCH_NAME
    if path.exists() or path.is_symlink():
        _read_regular(path, mode=0o640)
        path.unlink()
