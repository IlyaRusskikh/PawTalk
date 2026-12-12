"""Host-only, Linux-qualified witness for full Relay authority F transitions.

This journal is outside the Server backup and outside the Manager floor directory.
It does not prove anything if an attacker rolls back both Host roots together.
Windows durability and ACL qualification is pending; callers must keep its
capacity authorization gate closed there.
"""

import os
from pathlib import Path
import secrets

from .config import lock
from .platforms import sync_directory
from .relay_capacity_records import (CapacityRecordError, ZERO_DIGEST, canonical_bytes,
                                     decimal, digest, hex_id, key_bytes)
from .relay_capacity_store import (CapacityQuarantined, CapacityUnavailable, _create_file,
                                   _frame, _open_file, _read_file, _require_linux, _root, _scan)


DOMAIN = 'pawtalk/relay-authority/transition/v1'
FILE = 'relay-authority-transitions.journal'
KEY = 'relay-authority-transitions.key'
REQUIRED = 'relay-authority-witness-required'
MAX_BYTES = 64 * 1024 * 1024
FIELDS = frozenset({'schemaVersion', 'project', 'kind', 'relayIDBefore', 'generationBefore',
                    'revisionBefore', 'operationBefore', 'headBefore', 'relayIDAfter',
                    'generationAfter', 'revisionAfter', 'operationAfter', 'headAfter',
                    'previousDigest', 'transitionDigest'})


def _scope(floor):
    if type(floor) is not dict or floor.get('schema') != 2:
        raise CapacityQuarantined('Invalid core Host floor for authority lineage')
    authority = floor.get('authority')
    if type(authority) is not dict:
        raise CapacityQuarantined('Invalid core Host authority for lineage')
    project = floor.get('project')
    if type(project) is not str or not project.startswith('pawtalk-') or len(project) != 20:
        raise CapacityQuarantined('Invalid Host project for authority lineage')
    generation = authority.get('generation')
    hex_id(generation)
    relay_id = authority.get('relayId', ZERO_DIGEST)
    hex_id(relay_id, allow_zero=True)
    return project, relay_id, generation


def _head(value):
    if (type(value) is not dict or value.keys() != {'revision', 'operation', 'digest'}
            or type(value['revision']) is not int or not 1 <= value['revision'] <= 2**53 - 1):
        raise CapacityQuarantined('Invalid full core Host authority head')
    hex_id(value['operation'])
    hex_id(value['digest'])
    return value


def _endpoint(project, relay_id, generation, head):
    head = _head(head)
    return (project, relay_id, generation, head['revision'], head['operation'], head['digest'])


def _record(kind, before, after, previous):
    if kind not in ('GENESIS', 'ADVANCE', 'RESET'):
        raise CapacityQuarantined('Invalid Host authority transition kind')
    record = {'schemaVersion': '1', 'project': after[0], 'kind': kind,
              'relayIDBefore': before[1], 'generationBefore': before[2],
              'revisionBefore': str(before[3]), 'operationBefore': before[4], 'headBefore': before[5],
              'relayIDAfter': after[1], 'generationAfter': after[2],
              'revisionAfter': str(after[3]), 'operationAfter': after[4], 'headAfter': after[5],
              'previousDigest': previous}
    record['transitionDigest'] = digest(DOMAIN, canonical_bytes(record))
    return record


def _before(record):
    return (record['project'], record['relayIDBefore'], record['generationBefore'],
            decimal(record['revisionBefore'], positive=True), record['operationBefore'], record['headBefore'])


def _after(record):
    return (record['project'], record['relayIDAfter'], record['generationAfter'],
            decimal(record['revisionAfter'], positive=True), record['operationAfter'], record['headAfter'])


def _validate(records):
    previous_digest = ZERO_DIGEST
    previous_after = None
    generations = set()
    for index, record in enumerate(records):
        try:
            if (type(record) is not dict or record.keys() != FIELDS
                    or record['schemaVersion'] != '1' or record['kind'] not in ('GENESIS', 'ADVANCE', 'RESET')):
                raise CapacityRecordError('Invalid authority transition fields')
            for name in ('relayIDBefore', 'generationBefore', 'operationBefore', 'headBefore',
                         'relayIDAfter', 'generationAfter', 'operationAfter', 'headAfter',
                         'previousDigest', 'transitionDigest'):
                hex_id(record[name], allow_zero=name in ('relayIDBefore', 'relayIDAfter', 'previousDigest'))
            before, after = _before(record), _after(record)
            if (record['previousDigest'] != previous_digest or
                    record['transitionDigest'] != digest(DOMAIN, canonical_bytes(
                        {name: value for name, value in record.items() if name != 'transitionDigest'}))):
                raise CapacityRecordError('Invalid authority transition chain')
            if index == 0:
                if record['kind'] != 'GENESIS' or before != after:
                    raise CapacityRecordError('Missing exact authority genesis')
                generations.add(after[2])
            elif before != previous_after or record['kind'] == 'GENESIS':
                raise CapacityRecordError('Forked Host authority transition')
            elif record['kind'] == 'ADVANCE':
                if (before[:3] != after[:3] or after[3] != before[3] + 1 or
                        after[4] == before[4]):
                    raise CapacityRecordError('Invalid adjacent Host authority successor')
            elif before[2] == after[2] or after[3] != 1:
                raise CapacityRecordError('Invalid Host authority generation reset')
            if record['kind'] == 'RESET':
                if after[2] in generations:
                    raise CapacityRecordError('Relay generation was reused')
                generations.add(after[2])
            previous_digest, previous_after = record['transitionDigest'], after
        except (KeyError, TypeError, CapacityRecordError) as error:
            raise CapacityQuarantined('Invalid Host authority transition witness') from error
    return previous_after


class AuthorityLineage:
    """Use only while the caller owns the core Host operation.lock."""

    def __init__(self, floor_directory):
        _require_linux()
        self.floor_directory = Path(floor_directory).absolute()
        self.root = self.floor_directory.parent / 'pawtalk-relay-authority-witness'
        self.path = self.root / FILE
        self.key_path = self.root / KEY
        self.marker = self.floor_directory / REQUIRED

    def exists(self):
        return any(path.exists() or path.is_symlink() for path in (self.path, self.key_path))

    def required(self):
        present = self.marker.exists() or self.marker.is_symlink()
        parts = (self.root, self.path, self.key_path)
        if (self.root.is_symlink() or present != self.exists()
                or (present and not all(path.exists() and not path.is_symlink() for path in parts))):
            raise CapacityQuarantined('Missing Host authority witness or requirement marker')
        return present

    def _read(self):
        root = _root(self.root)
        key = key_bytes(_read_file(root / KEY, 32))
        records, torn = _scan('authority-lineage', _read_file(root / FILE, MAX_BYTES), key)
        if torn or not records:
            raise CapacityQuarantined('Incomplete Host authority transition witness')
        _validate(records)
        return records, key

    def _append(self, record, key):
        frame = _frame('authority-lineage', record, key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short authority transition write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def initialize_new(self, floor):
        """Provision-only: persist GENESIS before the core floor is first saved."""
        _require_linux()
        if self.exists():
            raise CapacityQuarantined('Host authority witness already exists')
        project, relay_id, generation = _scope(floor)
        point = _endpoint(project, relay_id, generation, floor['authority']['committed'])
        _create_file(self.marker, b'authority-lineage-v1\n')
        if not self.root.exists():
            self.root.mkdir(mode=0o700)
            sync_directory(self.root.parent)
        _root(self.root)
        key = secrets.token_bytes(32)
        key_bytes(key)
        _create_file(self.key_path, key)
        _create_file(self.path, b'')
        self._append(_record('GENESIS', point, point, ZERO_DIGEST), key)

    def initialize_existing(self, floor, verify_live):
        """Explicit migration only; caller holds operation.lock and verifies live Server."""
        if not callable(verify_live) or verify_live(floor) is not True:
            raise CapacityUnavailable('Exact live Server authority was not verified')
        if self.exists():
            raise CapacityQuarantined('Host authority witness already exists')
        self.initialize_new(floor)

    def check_floor(self, floor, *, allow_edge_ahead=False):
        records, _ = self._read()
        project, relay_id, generation = _scope(floor)
        point = _endpoint(project, relay_id, generation, floor['authority']['committed'])
        tail = _after(records[-1])
        if point == tail:
            return 'current'
        if allow_edge_ahead and len(records) > 1 and point == _before(records[-1]):
            target = {'revision': tail[3], 'operation': tail[4], 'digest': tail[5]}
            if (records[-1]['kind'] == 'ADVANCE' and floor['authority'].get('pending') == target):
                return 'edge-ahead'
            intent = floor['authority'].get('reset')
            if (records[-1]['kind'] == 'RESET' and type(intent) is dict and
                    intent.get('phase') == 'issued' and intent.get('head') == target and
                    intent.get('generation') == tail[2] and intent.get('relayId') == tail[1]):
                return 'edge-ahead'
        raise CapacityQuarantined('Core Host floor diverged from authority witness')

    def append_transition(self, before_floor, after_floor, kind):
        records, key = self._read()
        before_scope = _scope(before_floor)
        after_scope = _scope(after_floor)
        before = _endpoint(*before_scope, before_floor['authority']['committed'])
        after = _endpoint(*after_scope, after_floor['authority']['committed'])
        proposed = _record(kind, before, after, records[-1]['transitionDigest'])
        if before == _after(records[-1]):
            if kind == 'ADVANCE' and (before[:3] != after[:3] or after[3] != before[3] + 1):
                raise CapacityQuarantined('Nonadjacent Host authority transition')
            if kind == 'RESET' and (before[2] == after[2] or after[3] != 1):
                raise CapacityQuarantined('Invalid Host authority reset')
            _validate([*records, proposed])
            self._append(proposed, key)
            return 'appended'
        if len(records) > 1 and before == _before(records[-1]) and after == _after(records[-1]):
            if records[-1]['kind'] != kind:
                raise CapacityQuarantined('Authority transition retry changed kind')
            return 'already-appended'
        raise CapacityQuarantined('Host authority transition does not extend witness')

    def prove_ancestor(self, anchor_full_f, current_full_f, *, project, relay_id, generation):
        """Host-only predicate under operation.lock; never exports the witness MAC key."""
        records, _ = self._read()
        anchor = _endpoint(project, relay_id, generation, anchor_full_f)
        current = _endpoint(project, relay_id, generation, current_full_f)
        if current != _after(records[-1]):
            raise CapacityQuarantined('Current F head does not match Host witness')
        points = [_after(record) for record in records]
        matching = [index for index, point in enumerate(points) if point == anchor]
        if not matching or matching[0] > len(points) - 1:
            raise CapacityQuarantined('Historical F anchor is not an ancestor')
        return True
