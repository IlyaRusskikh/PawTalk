"""Independent, authenticated intent for the stopped F7→F8 Host transition."""

import hmac
import json
import re

from .controller import _relay_authority_head, _relay_host_mac, _require_relay_successor
from .relay_capacity_records import canonical_bytes
from .release import RELAY_F7_LEASE_MARKER, _read_relay_file


_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_DOMAIN = 'pawtalk/linux/relay-f7-lease-marker/v1'
_LIMIT = 4096
_BUDGET_FIELDS = ('maxAudienceCount', 'maxEventsPerCapability', 'maxEnvelopeBytes',
                  'maxCapabilityLifetimeMs')


def migration_budget():
    # A per-audience lease may narrow these limits, never widen them.
    return dict(maxAudienceCount=17, maxEventsPerCapability=16,
                maxEnvelopeBytes=8192, maxCapabilityLifetimeMs=900000)


def validate_budget(value):
    if type(value) is not dict or set(value) != set(_BUDGET_FIELDS) or any(
            type(value[name]) is not int for name in _BUDGET_FIELDS):
        raise ValueError('Invalid F7 Host lease budget')
    audience = value['maxAudienceCount']
    events = value['maxEventsPerCapability']
    envelope = value['maxEnvelopeBytes']
    lifetime = value['maxCapabilityLifetimeMs']
    if (not 1 <= audience <= 17 or not 16 <= events <= 64 or
            not 3072 <= envelope <= 65536 or not 1 <= lifetime <= 900000 or
            (3 + 2 * audience) * events * envelope > 1 << 30):
        raise ValueError('Invalid F7 Host lease budget')
    return value


def _validate(value):
    fields = {'schema', 'kind', 'project', 'relayId', 'generation', 'image',
              'predecessor', 'successor', 'denyPolicyDigest', 'f7Budget',
              'brokerPhysicalDigest', 'brokerManifestDigest'}
    if (type(value) is not dict or set(value) != fields or
            type(value['schema']) is not int or value['schema'] != 1 or
            value['kind'] != 'f7-lease-marker' or
            type(value['project']) is not str or
            re.fullmatch(r'pawtalk-[a-f0-9]{12}', value['project']) is None or
            any(type(value[name]) is not str or _HEX64.fullmatch(value[name]) is None
                for name in ('relayId', 'generation', 'denyPolicyDigest',
                             'brokerPhysicalDigest', 'brokerManifestDigest')) or
            type(value['image']) is not str or len(value['image']) > 256):
        raise ValueError('Invalid F7 Host migration intent')
    prior = _relay_authority_head(value['predecessor'])
    successor = _relay_authority_head(value['successor'])
    _require_relay_successor(prior, successor)
    validate_budget(value['f7Budget'])
    return value


def _fields(value):
    budget = value['f7Budget']
    prior, successor = value['predecessor'], value['successor']
    return ('1', value['kind'], value['project'], value['relayId'], value['generation'],
            value['image'], str(prior['revision']), prior['operation'], prior['digest'],
            str(successor['revision']), successor['operation'], successor['digest'],
            value['denyPolicyDigest'], value['brokerPhysicalDigest'],
            value['brokerManifestDigest'], *(str(budget[name]) for name in _BUDGET_FIELDS))


def make_marker(state, authority, predecessor, successor, deny_digest,
                broker_physical_digest, broker_manifest_digest, key):
    if type(key) is not bytes or len(key) != 32 or key == bytes(32):
        raise ValueError('Missing F7 Host migration key')
    value = {'schema': 1, 'kind': 'f7-lease-marker', 'project': state['project'],
             'relayId': authority['relayId'], 'generation': authority['generation'],
             'image': state['image'], 'predecessor': predecessor, 'successor': successor,
             'denyPolicyDigest': deny_digest, 'f7Budget': migration_budget(),
             'brokerPhysicalDigest': broker_physical_digest,
             'brokerManifestDigest': broker_manifest_digest}
    _validate(value)
    return {**value, 'mac': _relay_host_mac(key, _DOMAIN, _fields(value))}


def read_marker(directory, state, floor, key):
    raw = _read_relay_file(directory / RELAY_F7_LEASE_MARKER, _LIMIT, 'F7 Host migration intent')
    if raw is None:
        return None
    if type(key) is not bytes or len(key) != 32 or key == bytes(32):
        raise ValueError('Missing F7 Host migration key')
    try:
        def exact_pairs(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise ValueError('Duplicate F7 Host migration field')
                result[name] = value
            return result
        record = json.loads(raw.decode('utf-8'), object_pairs_hook=exact_pairs)
        if (type(record) is not dict or set(record) !=
                {'schema', 'kind', 'project', 'relayId', 'generation', 'image',
                 'predecessor', 'successor', 'denyPolicyDigest', 'f7Budget',
                 'brokerPhysicalDigest', 'brokerManifestDigest', 'mac'} or
                type(record['mac']) is not str or _HEX64.fullmatch(record['mac']) is None or
                canonical_bytes(record) != raw):
            raise ValueError('Invalid F7 Host migration intent')
        value = {name: record[name] for name in record if name != 'mac'}
        _validate(value)
        if (value['project'] != state['project'] or value['image'] != state['image'] or
                value['relayId'] != floor['authority']['relayId'] or
                value['generation'] != floor['authority']['generation'] or
                not hmac.compare_digest(record['mac'], _relay_host_mac(key, _DOMAIN, _fields(value)))):
            raise ValueError('F7 Host migration intent changed')
        return record
    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError) as error:
        raise ValueError('Invalid F7 Host migration intent') from error
