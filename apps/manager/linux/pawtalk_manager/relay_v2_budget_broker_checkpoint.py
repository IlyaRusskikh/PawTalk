"""Independent Host evidence for the stopped F6→F7 physical broker transition."""

import hashlib
import hmac
import re

from .config import atomic
from .controller import _relay_authority_head, _require_relay_successor
from .relay_capacity_records import canonical_bytes, mac
from .release import _read_relay_file, loads


FILE = 'relay-v2-broker-checkpoint-v1.json'
_LIMIT = 4096
_HEX = re.compile(r'[a-f0-9]{64}\Z')
_FIELDS = {'schema', 'project', 'relayId', 'generation', 'imageSha256', 'predecessor',
           'successor', 'splitDigest', 'approvalDigest', 'maxEnvelopeBytes',
           'physicalDigest', 'receiptSha256', 'mac'}
_DOMAIN = 'pawtalk/linux/relay-v2-broker-checkpoint/v1'


def physical_digest(split_digest, max_envelope):
    if (type(split_digest) is not str or not _HEX.fullmatch(split_digest) or
            type(max_envelope) is not str or not re.fullmatch(r'[1-9][0-9]*', max_envelope) or
            int(max_envelope) > 256 * 1024):
        raise ValueError('Invalid Relay v2 physical budget')
    frame = '\x00'.join(('pawtalk-relay-v2-physical-config-v1', split_digest,
                       max_envelope)).encode('ascii')
    return hashlib.sha256(frame).hexdigest()


def _image_digest(image):
    if type(image) is not str or not re.fullmatch(r'.+@sha256:[a-f0-9]{64}', image):
        raise ValueError('Invalid Relay v2 checkpoint image')
    return image.rsplit('@sha256:', 1)[1]


def _validate(record, key):
    if type(record) is not dict or set(record) != _FIELDS or type(record['schema']) is not int or record['schema'] != 1:
        raise ValueError('Invalid Relay v2 broker checkpoint')
    if (type(record['project']) is not str or not re.fullmatch(r'pawtalk-[a-f0-9]{12}', record['project']) or
            any(type(record[name]) is not str or not _HEX.fullmatch(record[name]) for name in
                ('relayId', 'generation', 'imageSha256', 'splitDigest', 'approvalDigest',
                 'physicalDigest', 'receiptSha256', 'mac'))):
        raise ValueError('Invalid Relay v2 broker checkpoint scope')
    prior = _relay_authority_head(record['predecessor'])
    successor = _relay_authority_head(record['successor'])
    _require_relay_successor(prior, successor)
    if (record['physicalDigest'] != physical_digest(record['splitDigest'], record['maxEnvelopeBytes']) or
            not hmac.compare_digest(record['mac'], mac(key, _DOMAIN,
                canonical_bytes({name: value for name, value in record.items() if name != 'mac'})))):
        raise ValueError('Relay v2 broker checkpoint authentication failed')
    return record


def make_checkpoint(marker, max_envelope, receipt, key):
    if type(marker) is not dict or type(receipt) is not dict:
        raise ValueError('Invalid Relay v2 broker checkpoint source')
    record = {'schema': 1, 'project': marker['project'], 'relayId': marker['relayId'],
              'generation': marker['generation'], 'imageSha256': _image_digest(marker['image']),
              'predecessor': marker['predecessor'], 'successor': marker['successor'],
              'splitDigest': marker['splitDigest'], 'approvalDigest': marker['approvalDigest'],
              'maxEnvelopeBytes': max_envelope,
              'physicalDigest': physical_digest(marker['splitDigest'], max_envelope),
              'receiptSha256': hashlib.sha256(canonical_bytes(receipt)).hexdigest()}
    record['mac'] = mac(key, _DOMAIN, canonical_bytes(record))
    return _validate(record, key)


def read_checkpoint(directory, key):
    raw = _read_relay_file(directory / FILE, _LIMIT, 'Relay v2 broker checkpoint')
    if raw is None:
        return None
    try:
        if not raw.endswith(b'\n') or len(raw) < 3:
            raise ValueError('Noncanonical Relay v2 broker checkpoint')
        record = loads(raw[:-1].decode('utf-8'))
        if canonical_bytes(record) + b'\n' != raw:
            raise ValueError('Noncanonical Relay v2 broker checkpoint')
        return _validate(record, key)
    except (UnicodeError, KeyError, TypeError, ValueError) as error:
        raise ValueError('Relay v2 broker checkpoint changed') from error


def require_checkpoint(directory, key, marker, max_envelope):
    record = read_checkpoint(directory, key)
    if record is None or any(record[name] != marker[name] for name in
                             ('project', 'relayId', 'generation', 'predecessor', 'successor',
                              'splitDigest', 'approvalDigest')) or record['imageSha256'] != _image_digest(marker['image']) or \
            record['maxEnvelopeBytes'] != max_envelope:
        raise ValueError('Relay v2 broker checkpoint does not match Host transition')
    return record


def retain_checkpoint(directory, key, record):
    _validate(record, key)
    previous = read_checkpoint(directory, key)
    if previous is not None:
        if {name: value for name, value in previous.items() if name not in ('receiptSha256', 'mac')} != \
                {name: value for name, value in record.items() if name not in ('receiptSha256', 'mac')}:
            raise ValueError('Relay v2 broker checkpoint scope changed')
        return previous
    raw = canonical_bytes(record) + b'\n'
    if len(raw) > _LIMIT:
        raise ValueError('Relay v2 broker checkpoint exceeds limit')
    atomic(directory / FILE, raw)
    observed = read_checkpoint(directory, key)
    if observed != record:
        raise ValueError('Relay v2 broker checkpoint write changed')
    return observed
