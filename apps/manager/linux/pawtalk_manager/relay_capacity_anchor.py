"""Isolated Host-only EAR-23 full-F-head anchor journal; no runtime caller.

An A record must be durably appended before its exact P intent. It detects a
current F head behind or divergent at the anchored revision. A alone cannot
prove ancestry of a higher F head after an undetected fork: the core F writer
must retain/attest transition lineage before production OPEN is permitted.
"""

import hmac
import os

from .config import lock
from .relay_capacity_records import (CapacityRecordError, ZERO_DIGEST, canonical_bytes,
                                     decimal, digest, hex_id, key_bytes, mac, verify_policy)
from .relay_capacity_store import (CapacityQuarantined, CapacityUnavailable, _create_file,
                                   _frame, _open_file, _read_file, _require_linux, _root, _scan)


ANCHOR_DOMAIN = 'pawtalk/relay-capacity/authority-anchor/v1'
ANCHOR_FIELDS = frozenset({'schemaVersion', 'hostAuthorityID', 'authorityEpoch', 'relayID',
                           'relayGeneration', 'capacityRevision', 'policyDigest',
                           'anchorFRevision', 'anchorFOperation', 'anchorFHead',
                           'previousAnchorDigest', 'anchorDigest', 'anchorMAC'})
ANCHOR_FILE = 'relay-capacity-authority-anchor.journal'


def _f_head(value):
    if (type(value) is not dict or value.keys() != {'revision', 'operation', 'digest'}
            or type(value['revision']) is not int or not 1 <= value['revision'] <= 2**53 - 1):
        raise CapacityRecordError('Invalid full Host authority head')
    hex_id(value['operation'])
    hex_id(value['digest'])
    return value


def _payload(record):
    return canonical_bytes({name: value for name, value in record.items()
                            if name not in ('anchorDigest', 'anchorMAC')})


def anchor_digest(record):
    return digest(ANCHOR_DOMAIN, _payload(record))


def make_anchor(policy, full_f_head, previous_digest, key):
    verify_policy(policy, key)
    full_f_head = _f_head(full_f_head)
    hex_id(previous_digest, allow_zero=True)
    if full_f_head['digest'] != policy['authorityAnchor']:
        raise CapacityRecordError('Capacity policy is not pinned to this full F head')
    record = {'schemaVersion': '1', 'hostAuthorityID': policy['hostAuthorityID'],
              'authorityEpoch': policy['authorityEpoch'], 'relayID': policy['relayID'],
              'relayGeneration': policy['relayGeneration'],
              'capacityRevision': policy['capacityRevision'], 'policyDigest': policy['policyDigest'],
              'anchorFRevision': str(full_f_head['revision']),
              'anchorFOperation': full_f_head['operation'], 'anchorFHead': full_f_head['digest'],
              'previousAnchorDigest': previous_digest}
    record['anchorDigest'] = anchor_digest(record)
    record['anchorMAC'] = mac(key, ANCHOR_DOMAIN, _payload(record))
    return record


def verify_anchor(record, key, policy=None):
    key_bytes(key)
    if type(record) is not dict or record.keys() != ANCHOR_FIELDS or record['schemaVersion'] != '1':
        raise CapacityRecordError('Invalid full F anchor fields')
    for name in ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                 'policyDigest', 'anchorFOperation', 'anchorFHead', 'anchorDigest', 'anchorMAC'):
        hex_id(record[name])
    hex_id(record['previousAnchorDigest'], allow_zero=True)
    decimal(record['capacityRevision'], positive=True)
    decimal(record['anchorFRevision'], positive=True)
    payload = _payload(record)
    if (record['anchorDigest'] != digest(ANCHOR_DOMAIN, payload)
            or not hmac.compare_digest(record['anchorMAC'], mac(key, ANCHOR_DOMAIN, payload))):
        raise CapacityRecordError('Unauthenticated full F anchor')
    if policy is not None:
        verify_policy(policy, key)
        if (any(record[name] != policy[name] for name in
                ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                 'capacityRevision', 'policyDigest')) or record['anchorFHead'] != policy['authorityAnchor']):
            raise CapacityRecordError('Full F anchor does not match policy intent')
    return record


def check_current_f_floor(record, current_f_head):
    """Detect only a lower/equal divergent F head; higher-fork ancestry is unproven."""
    current = _f_head(current_f_head)
    anchored = decimal(record['anchorFRevision'], positive=True)
    if current['revision'] < anchored or (current['revision'] == anchored and
                                           (current['operation'] != record['anchorFOperation'] or
                                            current['digest'] != record['anchorFHead'])):
        raise CapacityQuarantined('Core Host floor is behind or diverged from capacity anchor')
    return current['revision'] == anchored


class CapacityAnchorJournal:
    """Explicit Host-only A journal; never an OPEN or lineage oracle."""

    def __init__(self, control_root, key):
        _require_linux()
        self.control_root = _root(control_root)
        self.key = key_bytes(key)
        self.path = self.control_root / ANCHOR_FILE
        descriptor = _open_file(self.path, os.O_RDONLY)
        os.close(descriptor)

    @classmethod
    def initialize(cls, control_root, key):
        _require_linux()
        root = _root(control_root)
        key_bytes(key)
        with lock(root / 'operation.lock', timeout=5):
            _create_file(root / ANCHOR_FILE, b'')
        return cls(root, key)

    def _read_locked(self):
        records, torn = _scan('anchor', _read_file(self.path, 64 * 1024 * 1024), self.key)
        if torn:
            raise CapacityQuarantined('Incomplete full F anchor journal tail')
        previous = ZERO_DIGEST
        first = None
        last_f_revision = 0
        last_f_head = None
        for index, record in enumerate(records, 1):
            try:
                verify_anchor(record, self.key)
                if (decimal(record['capacityRevision']) != index or
                        record['previousAnchorDigest'] != previous):
                    raise CapacityRecordError('Full F anchor chain diverged')
                lineage = tuple(record[name] for name in
                                ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration'))
                if first is None:
                    first = lineage
                full_head = (record['anchorFOperation'], record['anchorFHead'])
                if (lineage != first or decimal(record['anchorFRevision']) < last_f_revision or
                        decimal(record['anchorFRevision']) == last_f_revision and full_head != last_f_head):
                    raise CapacityRecordError('Full F anchor lineage regressed')
                previous = record['anchorDigest']
                last_f_revision = decimal(record['anchorFRevision'])
                last_f_head = full_head
            except CapacityRecordError as error:
                raise CapacityQuarantined('Invalid full F anchor journal') from error
        return records

    def read(self):
        with lock(self.control_root / 'operation.lock', timeout=5):
            return self._read_locked()

    def append_before_policy(self, policy, full_f_head, verify_current_f):
        """Append A only; production needs one outer A→P→M→H operation fence.

        verify_current_f is an exact, nonblocking check of an already observed
        F snapshot under this method's lock. It must not wait on Server IPC.
        This isolated method does not hold the lock through P/M/H and must not
        be used as a production policy-commit coordinator.
        """
        if not callable(verify_current_f):
            raise CapacityRecordError('Current core F verification is required')
        with lock(self.control_root / 'operation.lock', timeout=5):
            return self.append_before_policy_locked(policy, full_f_head, verify_current_f)

    def append_before_policy_locked(self, policy, full_f_head, verify_current_f):
        """Private primitive; caller already owns the Host operation.lock."""
        if not callable(verify_current_f):
            raise CapacityRecordError('Current core F verification is required')
        records = self._read_locked()
        revision = decimal(policy['capacityRevision'])
        previous = (records[-2]['anchorDigest'] if len(records) > 1 else ZERO_DIGEST) if revision == len(records) else (
            records[-1]['anchorDigest'] if records else ZERO_DIGEST)
        proposed = make_anchor(policy, full_f_head, previous, self.key)
        if verify_current_f(full_f_head) is not True:
            raise CapacityUnavailable('Core F head is no longer exact')
        if revision == len(records):
            if records[-1] != proposed:
                raise CapacityQuarantined('Full F anchor retry changed exact intent')
            return proposed
        if revision != len(records) + 1:
            raise CapacityQuarantined('Full F anchor revision is not adjacent')
        frame = _frame('anchor', proposed, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short full F anchor journal write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return proposed
