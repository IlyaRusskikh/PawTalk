"""Isolated EAR-23 capacity record codec; it does not authorize Relay use.

All integers on this wire are canonical decimal strings. The five limit fields
are dimensions from EAR-20/В121, not qualified preset values or production
ceilings. No caller may infer omitted values from a preset.
"""

import hashlib
import hmac
import json
import re


MAX_INTEGER = 2**53 - 1
ZERO_DIGEST = '0' * 64
LIMIT_FIELDS = frozenset({'maxProfiles', 'maxConnections', 'maxAttachmentBytes',
                          'maxQueuedBytes', 'messageTTLMs'})
CONTEXT_FIELDS = frozenset({'hostAuthorityID', 'authorityEpoch', 'authorityAnchor',
                            'relayID', 'relayGeneration', 'minimumRelayCapacityProtocol'})
POLICY_FIELDS = frozenset({'schemaVersion', 'hostAuthorityID', 'authorityEpoch', 'authorityAnchor', 'relayID',
                           'relayGeneration', 'capacityRevision', 'previousHeadDigest',
                           'operationID', 'minimumRelayCapacityProtocol', 'limits',
                           'policyDigest', 'policyMAC'})
POLICY_FIELDS_V2 = POLICY_FIELDS | {'operatorPlan', 'operatorPlanDigest'}
HEAD_FIELDS = frozenset({'schemaVersion', 'hostAuthorityID', 'authorityEpoch', 'authorityAnchor',
                         'relayID', 'relayGeneration', 'capacityRevision', 'policyDigest',
                         'previousHeadDigest', 'operationID', 'minimumRelayCapacityProtocol',
                         'headMAC'})
WITNESS_FIELDS = frozenset({'schemaVersion', 'hostAuthorityID', 'authorityEpoch', 'relayID',
                            'relayGeneration', 'highestCapacityRevision', 'policyDigest',
                            'capacityHeadDigest', 'previousWitnessDigest', 'operationID',
                            'minimumRelayCapacityProtocol', 'witnessMAC'})
DOMAINS = {
    'policy': 'pawtalk/relay-capacity/policy/v1',
    'head': 'pawtalk/relay-capacity/head/v1',
    'witness': 'pawtalk/relay-capacity/witness/v1',
}
_HEX = re.compile(r'[a-f0-9]{64}\Z')
_DECIMAL = re.compile(r'(?:0|[1-9][0-9]*)\Z')


class CapacityRecordError(ValueError):
    """A capacity record is malformed, unauthenticated, or incompatible."""


def _require(condition, message):
    if not condition:
        raise CapacityRecordError(message)


def decimal(value, *, positive=False):
    _require(type(value) is str and _DECIMAL.fullmatch(value) is not None,
             'Invalid capacity decimal string')
    number = int(value)
    _require(number <= MAX_INTEGER and (not positive or number > 0),
             'Capacity integer is outside its supported range')
    return number


def hex_id(value, *, allow_zero=False):
    _require(type(value) is str and _HEX.fullmatch(value) is not None and
             (allow_zero or value != ZERO_DIGEST), 'Invalid capacity identifier or digest')
    return value


def key_bytes(key):
    _require(type(key) is bytes and len(key) == 32 and key != bytes(32),
             'Invalid Host capacity MAC key')
    return key


def _object_pairs(pairs):
    result = {}
    for name, value in pairs:
        _require(name not in result, 'Duplicate capacity record field')
        result[name] = value
    return result


def canonical_bytes(value):
    _require(type(value) is dict, 'Invalid capacity record object')
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                      allow_nan=False).encode('utf-8')


def decode_canonical(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= 8192, 'Invalid capacity record length')
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_object_pairs,
                           parse_constant=lambda _: _require(False, 'Invalid capacity JSON constant'))
    except (UnicodeError, json.JSONDecodeError, TypeError) as error:
        raise CapacityRecordError('Invalid capacity record JSON') from error
    def strings_only(node):
        return (type(node) is str or type(node) is dict and
                all(type(name) is str and strings_only(child) for name, child in node.items()))

    _require(type(value) is dict and strings_only(value) and canonical_bytes(value) == raw,
             'Noncanonical capacity record JSON')
    return value


def framed(domain, payload):
    domain = domain.encode('ascii')
    _require(type(payload) is bytes and len(payload) <= 8192,
             'Invalid capacity authentication payload')
    return len(domain).to_bytes(4, 'big') + domain + len(payload).to_bytes(4, 'big') + payload


def digest(domain, payload):
    return hashlib.sha256(framed(domain, payload)).hexdigest()


def mac(key, domain, payload):
    return hmac.digest(key_bytes(key), framed(domain, payload), 'sha256').hex()


def validate_context(context):
    _require(type(context) is dict and context.keys() == CONTEXT_FIELDS,
             'Incomplete Host capacity context')
    for name in CONTEXT_FIELDS - {'minimumRelayCapacityProtocol'}:
        hex_id(context[name])
    decimal(context['minimumRelayCapacityProtocol'], positive=True)
    return dict(context)


def validate_limits(limits):
    _require(type(limits) is dict and limits.keys() == LIMIT_FIELDS,
             'Incomplete or unknown Relay capacity limit')
    for value in limits.values():
        decimal(value, positive=True)
    return dict(limits)


def _payload(record, *excluded):
    return canonical_bytes({name: value for name, value in record.items() if name not in excluded})


def _domain(kind, version):
    if version == '1':
        return DOMAINS[kind]
    if version == '2':
        return f'pawtalk/relay-capacity/{kind}/v2'
    raise CapacityRecordError('Unsupported capacity record schema')


def make_policy(context, limits, revision, previous_head, operation_id, key, *, operator_plan=None):
    context = validate_context(context)
    limits = validate_limits(limits)
    decimal(revision, positive=True)
    hex_id(previous_head, allow_zero=True)
    hex_id(operation_id)
    version = '2' if operator_plan is not None else '1'
    _require(context['minimumRelayCapacityProtocol'] == version,
             'Capacity policy protocol and schema differ')
    record = {'schemaVersion': version, 'hostAuthorityID': context['hostAuthorityID'],
              'authorityAnchor': context['authorityAnchor'],
              'authorityEpoch': context['authorityEpoch'], 'relayID': context['relayID'],
              'relayGeneration': context['relayGeneration'], 'capacityRevision': revision,
              'previousHeadDigest': previous_head, 'operationID': operation_id,
              'minimumRelayCapacityProtocol': context['minimumRelayCapacityProtocol'],
              'limits': limits}
    if operator_plan is not None:
        from .relay_capacity_operator_plan import operator_plan_digest
        record['operatorPlan'] = operator_plan
        record['operatorPlanDigest'] = operator_plan_digest(operator_plan, limits)
    payload = canonical_bytes(record)
    record['policyDigest'] = digest(_domain('policy', version), payload)
    record['policyMAC'] = mac(key, _domain('policy', version), payload)
    return record


def verify_policy(record, key):
    _require(type(record) is dict and record.get('schemaVersion') in ('1', '2') and
             record.keys() == (POLICY_FIELDS_V2 if record['schemaVersion'] == '2' else POLICY_FIELDS),
             'Invalid capacity policy fields')
    version = record['schemaVersion']
    for name in ('hostAuthorityID', 'authorityEpoch', 'authorityAnchor', 'relayID', 'relayGeneration', 'operationID'):
        hex_id(record[name])
    hex_id(record['previousHeadDigest'], allow_zero=True)
    for name in ('capacityRevision', 'minimumRelayCapacityProtocol'):
        decimal(record[name], positive=True)
    validate_limits(record['limits'])
    _require(record['minimumRelayCapacityProtocol'] == version,
             'Capacity policy protocol and schema differ')
    if version == '2':
        from .relay_capacity_operator_plan import operator_plan_digest
        _require(hmac.compare_digest(hex_id(record['operatorPlanDigest']),
                    operator_plan_digest(record['operatorPlan'], record['limits'])),
                 'Operator plan digest changed')
    payload = _payload(record, 'policyDigest', 'policyMAC')
    _require(hmac.compare_digest(hex_id(record['policyDigest']), digest(_domain('policy', version), payload)) and
             hmac.compare_digest(hex_id(record['policyMAC']), mac(key, _domain('policy', version), payload)),
             'Capacity policy authentication failed')
    return record


def make_head(context, policy, key):
    context = validate_context(context)
    verify_policy(policy, key)
    _require(all(policy[name] == context[name] for name in
                 ('hostAuthorityID', 'authorityEpoch', 'authorityAnchor', 'relayID', 'relayGeneration',
                  'minimumRelayCapacityProtocol')), 'Policy belongs to another Host context')
    record = {name: policy[name] for name in POLICY_FIELDS - {'limits', 'policyMAC'}}
    record.pop('schemaVersion', None)
    record['schemaVersion'] = policy['schemaVersion']
    return {**record, 'headMAC': mac(key, _domain('head', record['schemaVersion']), canonical_bytes(record))}


def head_digest(head):
    _require(type(head) is dict and head.keys() == HEAD_FIELDS,
             'Invalid capacity head fields')
    return digest(_domain('head', head['schemaVersion']), _payload(head, 'headMAC'))


def verify_head(head, policy, key):
    verify_policy(policy, key)
    _require(type(head) is dict and head.keys() == HEAD_FIELDS and head['schemaVersion'] == policy['schemaVersion'],
             'Invalid capacity head fields')
    for name in ('hostAuthorityID', 'authorityEpoch', 'authorityAnchor', 'relayID',
                 'relayGeneration', 'operationID', 'policyDigest'):
        hex_id(head[name])
    hex_id(head['previousHeadDigest'], allow_zero=True)
    for name in ('capacityRevision', 'minimumRelayCapacityProtocol'):
        decimal(head[name], positive=True)
    _require(all(head[name] == policy[name] for name in POLICY_FIELDS - {'limits', 'policyMAC'}),
             'Capacity head differs from its policy')
    _require(hmac.compare_digest(hex_id(head['headMAC']), mac(key, _domain('head', head['schemaVersion']),
                            _payload(head, 'headMAC'))), 'Capacity head authentication failed')
    return head


def make_witness(policy, head, previous_witness, key):
    verify_head(head, policy, key)
    hex_id(previous_witness, allow_zero=True)
    record = {name: policy[name] for name in ('schemaVersion', 'hostAuthorityID', 'authorityEpoch',
              'relayID', 'relayGeneration', 'policyDigest', 'operationID',
              'minimumRelayCapacityProtocol')}
    record.update(highestCapacityRevision=policy['capacityRevision'],
                  capacityHeadDigest=head_digest(head), previousWitnessDigest=previous_witness)
    return {**record, 'witnessMAC': mac(key, _domain('witness', record['schemaVersion']), canonical_bytes(record))}


def witness_digest(witness):
    _require(type(witness) is dict and witness.keys() == WITNESS_FIELDS,
             'Invalid capacity witness fields')
    return digest(_domain('witness', witness['schemaVersion']), _payload(witness, 'witnessMAC'))


def verify_witness(witness, policy, head, key):
    verify_head(head, policy, key)
    _require(type(witness) is dict and witness.keys() == WITNESS_FIELDS and witness['schemaVersion'] == policy['schemaVersion'],
             'Invalid capacity witness fields')
    for name in ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                 'policyDigest', 'capacityHeadDigest', 'operationID'):
        hex_id(witness[name])
    hex_id(witness['previousWitnessDigest'], allow_zero=True)
    for name in ('highestCapacityRevision', 'minimumRelayCapacityProtocol'):
        decimal(witness[name], positive=True)
    _require(witness['capacityHeadDigest'] == head_digest(head) and
             witness['highestCapacityRevision'] == policy['capacityRevision'] and
             all(witness[name] == policy[name] for name in
                 ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                  'policyDigest', 'operationID', 'minimumRelayCapacityProtocol')),
             'Capacity witness differs from its policy or head')
    _require(hmac.compare_digest(hex_id(witness['witnessMAC']), mac(key, _domain('witness', witness['schemaVersion']),
                            _payload(witness, 'witnessMAC'))), 'Capacity witness authentication failed')
    return witness
