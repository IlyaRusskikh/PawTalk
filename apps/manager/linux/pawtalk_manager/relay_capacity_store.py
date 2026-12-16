"""Fail-closed, isolated EAR-23 Host capacity journal prototype.

This module intentionally has no runtime or Relay activation caller. A verified
drain and current core Host authority must be supplied by a future integration.
Windows file durability/ACL semantics are not qualified here, so this writer
refuses Windows rather than presenting a synthetic pass as a production gate.
"""

import hmac
import os
from pathlib import Path
import secrets
import stat

from .config import lock
from .platforms import sync_directory
from .relay_capacity_records import (CapacityRecordError, ZERO_DIGEST, canonical_bytes,
    decode_canonical, decimal, head_digest, hex_id, key_bytes,
    make_head, make_policy, make_witness, mac, validate_context, validate_limits,
    verify_head, verify_policy, verify_witness, witness_digest)


_MAGIC = b'PTCAPJ1\0'
_VERSION = b'\x01'
_HEADER_SIZE = len(_MAGIC) + 1 + 4
_MAC_SIZE = 32
_MAX_RECORD = 8192
_FILE_MODE = 0o600
_DIR_MODE = 0o700
_NAMES = {'policy': 'relay-capacity-policy.journal',
          'head': 'relay-capacity-head.journal',
          'witness': 'relay-capacity-witness.journal'}


class CapacityQuarantined(CapacityRecordError):
    """The surviving Host records cannot safely authorize Relay."""


class CapacityUnavailable(CapacityRecordError):
    """Host capacity storage was not initialized or cannot be trusted."""


def _require_linux():
    if os.name != 'posix':
        raise CapacityUnavailable('Windows Host capacity durability is not qualified')


def _root(path):
    path = Path(path).absolute()
    try:
        if path.resolve(strict=True) != path:
            raise CapacityUnavailable('Host capacity directory traverses a symbolic link')
        entry = path.lstat()
    except OSError as error:
        raise CapacityUnavailable('Missing protected Host capacity directory') from error
    if (not stat.S_ISDIR(entry.st_mode) or stat.S_IMODE(entry.st_mode) != _DIR_MODE
            or entry.st_uid != os.geteuid()):
        raise CapacityUnavailable('Untrusted Host capacity directory')
    return path


def _open_file(path, flags):
    try:
        descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, _FILE_MODE)
    except OSError as error:
        raise CapacityUnavailable('Missing or inaccessible Host capacity file') from error
    entry = os.fstat(descriptor)
    if (not stat.S_ISREG(entry.st_mode) or stat.S_IMODE(entry.st_mode) != _FILE_MODE
            or entry.st_uid != os.geteuid() or entry.st_nlink != 1):
        os.close(descriptor)
        raise CapacityUnavailable('Untrusted Host capacity file')
    return descriptor


def _create_file(path, data):
    descriptor = _open_file(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    try:
        if data and os.write(descriptor, data) != len(data):
            raise CapacityUnavailable('Incomplete Host capacity initialization')
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    sync_directory(path.parent)


def _read_file(path, maximum):
    descriptor = _open_file(path, os.O_RDONLY)
    try:
        size = os.fstat(descriptor).st_size
        if size < 0 or size > maximum:
            raise CapacityUnavailable('Host capacity file exceeds its limit')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            data = stream.read(maximum + 1)
        if len(data) != size:
            raise CapacityUnavailable('Host capacity file changed while reading')
        return data
    finally:
        os.close(descriptor)


def _journal_domain(kind):
    return f'pawtalk/relay-capacity/{kind}/journal/v1'


def _frame(kind, record, key):
    payload = canonical_bytes(record)
    if not 0 < len(payload) <= _MAX_RECORD:
        raise CapacityRecordError('Host capacity record exceeds its limit')
    length = len(payload).to_bytes(4, 'big')
    tag = bytes.fromhex(mac(key, _journal_domain(kind), payload))
    return _MAGIC + _VERSION + length + payload + tag + length


def _scan(kind, data, key):
    records = []
    position = 0
    while position < len(data):
        remaining = len(data) - position
        if remaining < _HEADER_SIZE:
            return records, True
        if data[position:position + len(_MAGIC)] != _MAGIC or data[position + len(_MAGIC):position + len(_MAGIC) + 1] != _VERSION:
            raise CapacityQuarantined('Invalid Host capacity journal header')
        length = int.from_bytes(data[position + _HEADER_SIZE - 4:position + _HEADER_SIZE], 'big')
        if not 0 < length <= _MAX_RECORD:
            raise CapacityQuarantined('Invalid Host capacity journal record length')
        total = _HEADER_SIZE + length + _MAC_SIZE + 4
        if remaining < total:
            return records, True
        payload = data[position + _HEADER_SIZE:position + _HEADER_SIZE + length]
        tag = data[position + _HEADER_SIZE + length:position + _HEADER_SIZE + length + _MAC_SIZE]
        trailer = data[position + total - 4:position + total]
        expected = bytes.fromhex(mac(key, _journal_domain(kind), payload))
        if trailer != length.to_bytes(4, 'big') or not hmac.compare_digest(tag, expected):
            raise CapacityQuarantined('Host capacity journal authentication failed')
        try:
            records.append(decode_canonical(payload))
        except CapacityRecordError as error:
            raise CapacityQuarantined('Invalid Host capacity journal payload') from error
        position += total
    return records, False


class CapacityStore:
    """An explicit Host-only journal writer, never an authorization oracle."""

    def __init__(self, control_root, witness_root, key):
        self.control_root = _root(control_root)
        self.witness_root = _root(witness_root)
        if self.control_root == self.witness_root or self.control_root in self.witness_root.parents or self.witness_root in self.control_root.parents:
            raise CapacityUnavailable('Capacity witness must use a separate Host directory')
        self.key = key_bytes(key)
        self.paths = {'policy': self.control_root / _NAMES['policy'],
                      'head': self.control_root / _NAMES['head'],
                      'witness': self.witness_root / _NAMES['witness']}

    @classmethod
    def initialize(cls, control_root, witness_root):
        """Explicit first initialization. Any partial prior attempt stays closed."""
        _require_linux()
        control, witness = _root(control_root), _root(witness_root)
        key_path = control / 'relay-capacity.key'
        with lock(control / 'operation.lock', timeout=5):
            if any(path.exists() or path.is_symlink() for path in
                   (key_path, control / _NAMES['policy'], control / _NAMES['head'],
                    witness / _NAMES['witness'])):
                raise CapacityUnavailable('Capacity storage already exists or was partially initialized')
            key = secrets.token_bytes(32)
            key_bytes(key)
            _create_file(key_path, key)
            _create_file(control / _NAMES['policy'], b'')
            _create_file(witness / _NAMES['witness'], b'')
            _create_file(control / _NAMES['head'], b'')
            return cls.open(control, witness)

    @classmethod
    def open(cls, control_root, witness_root):
        _require_linux()
        control, witness = _root(control_root), _root(witness_root)
        key = _read_file(control / 'relay-capacity.key', 32)
        key_bytes(key)
        store = cls(control, witness, key)
        for path in store.paths.values():
            descriptor = _open_file(path, os.O_RDONLY)
            os.close(descriptor)
        return store

    def _records_locked(self):
        records = {}
        for kind, path in self.paths.items():
            data = _read_file(path, 64 * 1024 * 1024)
            entries, torn = _scan(kind, data, self.key)
            if torn:
                raise CapacityQuarantined('Incomplete Host capacity journal tail')
            records[kind] = entries
        return records

    def _state_locked(self, context=None):
        records = self._records_locked()
        policies, heads, witnesses = (records[kind] for kind in ('policy', 'head', 'witness'))
        if len(policies) < len(witnesses) or len(witnesses) < len(heads) or len(policies) - len(heads) > 1:
            raise CapacityQuarantined('Capacity journals disagree on revision')
        operations = set()
        for index, policy in enumerate(policies):
            try:
                verify_policy(policy, self.key)
                if policy['operationID'] in operations:
                    raise CapacityQuarantined('Capacity operation ID was reused')
                operations.add(policy['operationID'])
                if (decimal(policy['capacityRevision']) != index + 1 or
                        policy['previousHeadDigest'] != (head_digest(heads[index - 1]) if index else ZERO_DIGEST)):
                    raise CapacityQuarantined('Capacity policy chain is not monotone')
                if index and (any(policy[name] != policies[0][name] for name in
                                  ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')) or
                              decimal(policy['minimumRelayCapacityProtocol']) <
                              decimal(policies[index - 1]['minimumRelayCapacityProtocol'])):
                    raise CapacityQuarantined('Capacity authority lineage or protocol floor changed')
                if index < len(heads):
                    verify_head(heads[index], policy, self.key)
                if index < len(witnesses):
                    # A durable P already pins the exact historical anchor.
                    # Reconstruct the pending H from P after a crash even
                    # when a read caller has no live Host context yet.
                    pending_context = {name: policy[name] for name in
                                       ('hostAuthorityID', 'authorityEpoch', 'authorityAnchor',
                                        'relayID', 'relayGeneration', 'minimumRelayCapacityProtocol')}
                    head = heads[index] if index < len(heads) else make_head(pending_context, policy, self.key)
                    verify_witness(witnesses[index], policy, head, self.key)
                    if witnesses[index]['previousWitnessDigest'] != (witness_digest(witnesses[index - 1]) if index else ZERO_DIGEST):
                        raise CapacityQuarantined('Capacity witness chain is not monotone')
            except CapacityRecordError as error:
                raise CapacityQuarantined('Capacity journal contains an invalid record') from error
        if not policies:
            return {'status': 'empty', 'revision': 0, 'policy': None, 'head': None, 'witness': None}
        if context is not None:
            context = validate_context(context)
            if any(policies[-1][name] != context[name] for name in
                   ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')):
                raise CapacityQuarantined('Capacity record belongs to another Host or Relay generation')
        status = ('ready' if len(policies) == len(heads) == len(witnesses) else
                  'pending-head' if len(policies) == len(witnesses) else 'pending-policy')
        return {'status': status, 'revision': len(heads), 'policy': policies[-1],
                'head': heads[-1] if heads else None,
                'witness': witnesses[-1] if witnesses else None}

    def read(self, context=None):
        """Return internal consistency only; the current core floor is external."""
        _require_linux()
        with lock(self.control_root / 'operation.lock', timeout=5):
            return self._state_locked(context)

    def _append(self, kind, record):
        path = self.paths[kind]
        frame = _frame(kind, record, self.key)
        descriptor = _open_file(path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short Host capacity journal write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def commit_after_drain(self, context, limits, expected_revision, operation_id, verify_drained,
                           *, operator_plan=None):
        """Persist P, then M, then H after a nonblocking exact DRAINED check.

        Waiting for Server ACK must happen before this call. The predicate runs
        under operation.lock and must only recheck an already authenticated,
        pinned command token; it must never perform Host IPC or await ACK.
        This isolated prototype has no production caller or Host channel.
        """
        _require_linux()
        context, limits = validate_context(context), validate_limits(limits)
        hex_id(operation_id)
        if type(expected_revision) is not int or not 0 <= expected_revision < 2**53 - 1:
            raise CapacityRecordError('Invalid expected capacity revision')
        if not callable(verify_drained):
            raise CapacityRecordError('Verified Relay drain is required')
        with lock(self.control_root / 'operation.lock', timeout=5):
            return self.commit_after_drain_locked(context, limits, expected_revision, operation_id,
                                                  verify_drained, operator_plan=operator_plan)

    def commit_after_drain_locked(self, context, limits, expected_revision, operation_id, verify_drained,
                                  *, operator_plan=None):
        """Private primitive; caller already owns the Host operation.lock."""
        _require_linux()
        context, limits = validate_context(context), validate_limits(limits)
        hex_id(operation_id)
        if (type(expected_revision) is not int or not 0 <= expected_revision < 2**53 - 1
                or not callable(verify_drained)):
            raise CapacityRecordError('Invalid locked capacity transition')
        state = self._state_locked(context)
        current = state['revision']
        if state['head'] is not None and any(state['head'][name] != context[name] for name in
                                             ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')):
            raise CapacityQuarantined('Candidate belongs to another Host authority lineage')
        if state['status'] == 'ready' and current == expected_revision + 1:
            predecessor = state['policy']['previousHeadDigest']
        elif current == expected_revision:
            predecessor = head_digest(state['head']) if state['head'] else ZERO_DIGEST
        else:
            raise CapacityQuarantined('Stale or conflicting capacity revision')
        proposed = make_policy(context, limits, str(expected_revision + 1), predecessor, operation_id,
                               self.key, operator_plan=operator_plan)
        if state['status'] == 'ready' and current == expected_revision + 1:
            if state['policy'] != proposed:
                raise CapacityQuarantined('Operation ID or candidate differs from committed policy')
            return state
        if state['status'] not in ('ready', 'empty') and state['policy'] != proposed:
            raise CapacityQuarantined('Pending capacity intent differs from retry')
        if verify_drained() is not True:
            raise CapacityUnavailable('Current Relay drain is not verified')
        if state['status'] in ('ready', 'empty'):
            self._append('policy', proposed)
        head = make_head(context, proposed, self.key)
        if state['status'] != 'pending-head':
            prior = state['witness']
            witness = make_witness(proposed, head, witness_digest(prior) if prior else ZERO_DIGEST, self.key)
            self._append('witness', witness)
        elif state['witness']['capacityHeadDigest'] != head_digest(head):
            raise CapacityQuarantined('Pending witness pins another Host head')
        self._append('head', head)
        result = self._state_locked(context)
        if result['status'] != 'ready':
            raise CapacityQuarantined('Capacity commit did not reach a consistent head')
        return result
