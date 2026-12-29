"""Independent Host record for current Community disclosure authority.

This is deliberately separate from Relay recovery and from the legacy
policy-only floor. No ordinary Manager startup installs or initializes it.
The Server must close disclosure before any unobserved authority mutation.
"""

import re
from pathlib import Path

from .config import lock, save
from .release import _read_relay_record


FILE = 'relay-community-disclosure-authority.json'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_HEX32 = re.compile(r'[a-f0-9]{32}\Z')
_PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}\Z')


def _hex(value, pattern=_HEX64):
    return type(value) is str and pattern.fullmatch(value) is not None


def _head(value):
    if (type(value) is not dict or set(value) != {'sequence', 'operationId', 'authorityDigest'}
            or type(value['sequence']) is not int or not 1 <= value['sequence'] <= 2**53 - 1
            or not _hex(value['operationId']) or not _hex(value['authorityDigest'])):
        raise ValueError('Invalid Community disclosure authority head')
    return dict(value)


def _pending(value):
    if (type(value) is not dict or set(value) != {'nextSequence', 'operationId'}
            or type(value['nextSequence']) is not int or not 2 <= value['nextSequence'] <= 2**53 - 1
            or not _hex(value['operationId'])):
        raise ValueError('Invalid Community disclosure pending transition')
    return dict(value)


class CommunityDisclosureAuthority:
    """A durable, fail-closed witness outside the backed-up Server volume.

    A runtime is marked open before the Server can make changes. A later
    process cannot silently inherit its authority after a crash. Only a
    separately verified recovery operation may clear that ambiguity.
    """

    def __init__(self, directory, project, server_id, cutover_digest, relay_id, generation_id):
        self.directory = Path(directory)
        self.path = self.directory / FILE
        self.lock_file = self.directory / 'operation.lock'
        self.scope = {'project': project, 'serverId': server_id, 'cutoverDigest': cutover_digest,
                      'relayId': relay_id, 'generationId': generation_id}
        if (not self.directory.is_absolute() or self.directory.is_symlink()
                or not _hex(project, _PROJECT) or not _hex(server_id, _HEX32)
                or any(not _hex(value) for value in (cutover_digest, relay_id, generation_id))):
            raise ValueError('Invalid Community disclosure Host scope')

    def _read(self):
        record = _read_relay_record(self.path, 8192, 'Community disclosure Host authority')
        if record is None:
            raise ValueError('Community disclosure Host authority is missing')
        if (type(record) is not dict or set(record) !=
                {'schema', 'scope', 'phase', 'committed', 'pending', 'runtimeId'}
                or type(record['schema']) is not int or record['schema'] != 2
                or record['scope'] != self.scope or type(record['scope']) is not dict
                or record['phase'] not in ('clean', 'prepared', 'closed')):
            raise ValueError('Invalid Community disclosure Host authority')
        committed = _head(record['committed'])
        pending = record['pending']
        if record['phase'] == 'prepared':
            pending = _pending(pending)
            if pending['nextSequence'] != committed['sequence'] + 1:
                raise ValueError('Invalid Community disclosure successor sequence')
        elif pending is not None:
            raise ValueError('Unexpected Community disclosure pending transition')
        runtime = record['runtimeId']
        if runtime is not None and not _hex(runtime, _HEX32):
            raise ValueError('Invalid Community disclosure runtime identity')
        return record

    def current(self, runtime_id):
        if not _hex(runtime_id, _HEX32):
            raise ValueError('Invalid Community disclosure runtime identity')
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if record['phase'] != 'clean' or record['runtimeId'] != runtime_id:
                raise ValueError('Community disclosure authority is not current')
            return _head(record['committed'])

    def begin_runtime(self, runtime_id, expected_head):
        if not _hex(runtime_id, _HEX32):
            raise ValueError('Invalid Community disclosure runtime identity')
        expected = _head(expected_head)
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if (record['phase'] != 'clean' or record['runtimeId'] is not None
                    or record['committed'] != expected):
                raise ValueError('Community disclosure runtime needs verified recovery')
            record['runtimeId'] = runtime_id
            save(self.path, record)
            return _head(record['committed'])

    def prepare(self, runtime_id, predecessor, next_sequence, operation_id):
        prior = _head(predecessor)
        if (not _hex(runtime_id, _HEX32) or type(next_sequence) is not int
                or next_sequence != prior['sequence'] + 1 or next_sequence > 2**53 - 1
                or not _hex(operation_id) or operation_id == prior['operationId']):
            raise ValueError('Invalid Community disclosure transition')
        pending = {'nextSequence': next_sequence, 'operationId': operation_id}
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if record['runtimeId'] != runtime_id or record['committed'] != prior:
                raise ValueError('Community disclosure predecessor is not current')
            if record['phase'] == 'prepared' and record['pending'] == pending:
                return
            if record['phase'] != 'clean':
                raise ValueError('Another Community disclosure transition is pending')
            record.update(phase='prepared', pending=pending)
            save(self.path, record)

    def finalize(self, runtime_id, predecessor, successor, verify_committed):
        prior, next_head = _head(predecessor), _head(successor)
        if (not _hex(runtime_id, _HEX32) or not callable(verify_committed)
                or next_head['sequence'] != prior['sequence'] + 1
                or next_head['operationId'] == prior['operationId']):
            raise ValueError('Invalid Community disclosure finalize request')
        # Verification may inspect SQLite; do not hold the Host operation lock
        # while waiting on its writer. The exact Host state is checked again.
        if verify_committed(next_head) is not True:
            raise ValueError('Community disclosure committed head is unverified')
        with lock(self.lock_file, timeout=5):
            record = self._read()
            expected = {'nextSequence': next_head['sequence'], 'operationId': next_head['operationId']}
            if (record['runtimeId'] != runtime_id or record['phase'] != 'prepared'
                    or record['committed'] != prior or record['pending'] != expected):
                raise ValueError('Community disclosure finalize lacks exact durable proof')
            record.update(phase='clean', committed=next_head, pending=None)
            save(self.path, record)

    def end_runtime(self, runtime_id, committed, verify_committed):
        head = _head(committed)
        if not _hex(runtime_id, _HEX32) or not callable(verify_committed):
            raise ValueError('Invalid Community disclosure runtime closure')
        if verify_committed(head) is not True:
            raise ValueError('Community disclosure runtime closure is unverified')
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if (record['runtimeId'] != runtime_id or record['phase'] != 'clean'
                    or record['committed'] != head):
                raise ValueError('Community disclosure runtime cannot close cleanly')
            record['runtimeId'] = None
            save(self.path, record)

    def close(self):
        with lock(self.lock_file, timeout=5):
            record = self._read()
            record.update(phase='closed', pending=None)
            save(self.path, record)
