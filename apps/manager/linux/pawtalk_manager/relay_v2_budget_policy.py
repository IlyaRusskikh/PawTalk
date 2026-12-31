"""Exact F7 mailbox split approved by a retained Host operator plan."""

import hashlib
import re


_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_DECIMAL = re.compile(r'[1-9][0-9]*\Z')
_BUDGET_FIELDS = ('streamID', 'maxRecords', 'maxBytes', 'payloadOverheadBytes', 'markerBytes')
_POLICY_FIELDS = ('previousV1', 'nextV1', 'v2', 'mailboxBytes', 'queueMaxReservations',
                  'queueMaxRetainedReservations', 'queueMaxReservedBytes', 'firstContactBytes',
                  'totalStoreBytes', 'authorityEvidenceBytes')
_MAX = 2**63 - 1


def _number(value):
    if type(value) is not str or not _DECIMAL.fullmatch(value) or int(value) > _MAX:
        raise ValueError('Invalid F7 budget decimal')
    return int(value)


def _stream(scope, v2):
    domain = 'pawtalk-mailbox-v2-stream' if v2 else 'pawtalk-mailbox-stream'
    prefix = 'PAWTALK_MAILBOX_V2_' if v2 else 'PAWTALK_MAILBOX_'
    value = '\x00'.join((domain, scope['relayId'], scope['generation']))
    return prefix + hashlib.sha256(value.encode('utf-8')).hexdigest()


def _budget(value, stream):
    if type(value) is not dict or set(value) != set(_BUDGET_FIELDS) or value['streamID'] != stream:
        raise ValueError('Invalid F7 mailbox stream')
    numbers = [_number(value[field]) for field in _BUDGET_FIELDS[1:]]
    records, size, overhead, marker = numbers
    if overhead >= size or marker > size:
        raise ValueError('Invalid F7 mailbox charge')
    return [stream, *[str(number) for number in numbers]], records, size


def split_digest(scope, policy):
    """Match Server DeviceMailboxBudgetSplitDigest; never infer an operator choice."""
    if (type(scope) is not dict or set(scope) != {'relayId', 'generation'} or
            any(type(scope[key]) is not str or not _HEX64.fullmatch(scope[key]) for key in scope) or
            type(policy) is not dict or set(policy) != set(_POLICY_FIELDS)):
        raise ValueError('Invalid F7 split scope')
    v1 = _stream(scope, False)
    parts = ['pawtalk-relay-v2-budget-policy-v2', scope['relayId'], scope['generation']]
    prior, _, _ = _budget(policy['previousV1'], v1)
    next_v1, next_records, next_bytes = _budget(policy['nextV1'], v1)
    v2_fields, v2_records, v2_bytes = _budget(policy['v2'], _stream(scope, True))
    # The first F7 candidate keeps the existing physical v1 stream exact.
    # Shrinking it would require a separate stopped JetStream transition.
    if next_v1 != prior:
        raise ValueError('F7 cannot shrink the legacy physical stream')
    parts.extend(prior + next_v1 + v2_fields)
    totals = [_number(policy[field]) for field in _POLICY_FIELDS[3:-1]]
    evidence = policy['authorityEvidenceBytes']
    if (type(evidence) is not str or evidence != '0' and
            (not _DECIMAL.fullmatch(evidence) or int(evidence) > 2**53 - 1)):
        raise ValueError('Invalid F7 evidence budget decimal')
    mailbox_bytes, reservations, retained, reserved_bytes, first_bytes, total_bytes = totals
    if (next_bytes + v2_bytes != mailbox_bytes or mailbox_bytes + first_bytes != total_bytes or
            retained < reservations or retained < next_records + v2_records or
            reserved_bytes <= 0):
        raise ValueError('Invalid F7 aggregate budget')
    parts.extend(str(number) for number in totals)
    parts.append(evidence)
    return hashlib.sha256('\x00'.join(parts).encode('utf-8')).hexdigest()
