"""Immutable, Host-authenticated F7 operator choice; never a Server credential."""

import hmac

from .relay_capacity_records import (canonical_bytes, decode_canonical, decimal, digest,
                                     hex_id, key_bytes, mac)
from .relay_v2_budget_policy import split_digest


DOMAIN = 'pawtalk/relay-capacity/operator-plan/v5'
FIELDS = {'schemaVersion', 'relayID', 'relayGeneration', 'headRevision',
          'headOperation', 'headDigest', 'operationID', 'policy', 'splitDigest',
          'approvalDigest', 'approvalMAC'}


def make_approval(relay_id, generation, head, operation, policy, key):
    key_bytes(key)
    hex_id(relay_id)
    hex_id(generation)
    if type(head) is not dict or set(head) != {'revision', 'operation', 'digest'}:
        raise ValueError('Invalid F7 predecessor head')
    revision = head['revision']
    if type(revision) is not int or revision <= 0 or revision > 2**53-1:
        raise ValueError('Invalid F7 predecessor revision')
    hex_id(head['operation'])
    hex_id(head['digest'])
    hex_id(operation)
    if operation == head['operation']:
        raise ValueError('F7 operation must advance F6')
    record = {'schemaVersion': '5', 'relayID': relay_id, 'relayGeneration': generation,
              'headRevision': str(revision), 'headOperation': head['operation'],
              'headDigest': head['digest'], 'operationID': operation,
              'policy': policy, 'splitDigest': split_digest(
                  {'relayId': relay_id, 'generation': generation}, policy)}
    payload = canonical_bytes(record)
    record['approvalDigest'] = digest(DOMAIN, payload)
    record['approvalMAC'] = mac(key, DOMAIN, payload)
    return record


def verify_approval(raw, relay_id, generation, head, key):
    key_bytes(key)
    record = decode_canonical(raw)
    if (set(record) != FIELDS or record['schemaVersion'] != '5' or
            record['relayID'] != relay_id or record['relayGeneration'] != generation or
            decimal(record['headRevision'], positive=True) != head['revision'] or
            record['headOperation'] != head['operation'] or record['headDigest'] != head['digest'] or
            record['operationID'] == head['operation']):
        raise ValueError('F7 Host approval changed scope or predecessor')
    for name in ('relayID', 'relayGeneration', 'headOperation', 'headDigest',
                 'operationID', 'splitDigest', 'approvalDigest', 'approvalMAC'):
        hex_id(record[name])
    if record['splitDigest'] != split_digest({'relayId': relay_id, 'generation': generation}, record['policy']):
        raise ValueError('F7 Host approval changed split')
    payload = canonical_bytes({name: value for name, value in record.items()
                               if name not in ('approvalDigest', 'approvalMAC')})
    if (not hmac.compare_digest(record['approvalDigest'], digest(DOMAIN, payload)) or
            not hmac.compare_digest(record['approvalMAC'], mac(key, DOMAIN, payload))):
        raise ValueError('F7 Host approval authentication failed')
    return record
