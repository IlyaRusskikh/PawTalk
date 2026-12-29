"""Independent, fail-closed Host floor for shared Community disclosure.

This store is deliberately not installed by the normal Manager. A future
qualified Community transition must PREPARE it before changing authority in
Server SQLite and FINALIZE only after verifying the exact committed head.
"""

import re
from pathlib import Path

from .config import lock, save
from .release import _read_relay_record


FILE = 'relay-community-disclosure-floor.json'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_SERVER = re.compile(r'[a-f0-9]{32}\Z')
_PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}\Z')


def _head(value):
    if (type(value) is not dict or set(value) != {'revision', 'digest'}
            or type(value['revision']) is not int or not 1 <= value['revision'] <= 2**53 - 1
            or type(value['digest']) is not str or not _HEX64.fullmatch(value['digest'])):
        raise ValueError('Invalid independent Community policy head')
    return dict(value)


def _record(value):
    if (type(value) is not dict or set(value) != {'schema', 'project', 'relayId', 'generation',
            'serverId', 'cutoverDigest', 'phase', 'committed', 'pending'}
            or type(value['schema']) is not int or value['schema'] != 1
            or type(value['project']) is not str or not _PROJECT.fullmatch(value['project'])
            or type(value['serverId']) is not str or not _SERVER.fullmatch(value['serverId'])
            or any(type(value[key]) is not str or not _HEX64.fullmatch(value[key])
                   for key in ('relayId', 'generation', 'cutoverDigest'))
            or value['phase'] not in ('clean', 'prepared', 'closed')):
        raise ValueError('Invalid independent Community policy floor')
    committed = _head(value['committed'])
    pending = value['pending']
    if value['phase'] == 'prepared':
        if (type(pending) is not dict or set(pending) != {'head', 'operation'}
                or type(pending['operation']) is not str or not _HEX64.fullmatch(pending['operation'])
                or _head(pending['head'])['revision'] != committed['revision'] + 1):
            raise ValueError('Invalid pending Community policy floor')
    elif pending is not None:
        raise ValueError('Unexpected pending Community policy floor')
    return value


class CommunityDisclosureFloor:
    """Host-owned file outside Server backup; no Server volume path is accepted."""

    def __init__(self, directory, project, relay_id, generation, server_id, cutover_digest):
        self.directory = Path(directory)
        self.path = self.directory / FILE
        self.lock_file = self.directory / 'operation.lock'
        self.scope = (project, relay_id, generation, server_id, cutover_digest)
        if (not self.directory.is_absolute() or self.directory.is_symlink() or
                type(project) is not str or not _PROJECT.fullmatch(project) or
                type(server_id) is not str or not _SERVER.fullmatch(server_id) or
                any(type(value) is not str or not _HEX64.fullmatch(value)
                    for value in (relay_id, generation, cutover_digest))):
            raise ValueError('Invalid Community disclosure Host scope')

    def _read(self):
        record = _read_relay_record(self.path, 4096, 'Community disclosure Host floor')
        if record is None:
            return None
        _record(record)
        if tuple(record[key] for key in ('project', 'relayId', 'generation', 'serverId', 'cutoverDigest')) != self.scope:
            raise ValueError('Community disclosure Host scope changed')
        return record

    def current(self):
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if record is None or record['phase'] != 'clean':
                raise ValueError('Community disclosure Host floor is not current')
            return dict(record['committed'])

    def prepare(self, predecessor, successor, operation):
        prior, next_head = _head(predecessor), _head(successor)
        if (next_head['revision'] != prior['revision'] + 1 or
                type(operation) is not str or not _HEX64.fullmatch(operation)):
            raise ValueError('Invalid Community disclosure transition')
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if record is None or record['phase'] not in ('clean', 'prepared') or record['committed'] != prior:
                raise ValueError('Community disclosure floor needs verified recovery')
            pending = {'head': next_head, 'operation': operation}
            if record['phase'] == 'prepared':
                if record['pending'] != pending:
                    raise ValueError('Another Community disclosure transition is pending')
                return
            record['phase'], record['pending'] = 'prepared', pending
            save(self.path, record)

    def finalize(self, predecessor, successor, operation, verify_committed):
        prior, next_head = _head(predecessor), _head(successor)
        if not callable(verify_committed):
            raise ValueError('Exact stopped Community policy proof is required')
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if (record is None or record['phase'] != 'prepared' or record['committed'] != prior or
                    record['pending'] != {'head': next_head, 'operation': operation}):
                raise ValueError('Community disclosure finalize lacks exact durable proof')
            if verify_committed(next_head) is not True:
                raise ValueError('Community disclosure committed head is unverified')
            record.update(phase='clean', committed=next_head, pending=None)
            save(self.path, record)

    def close(self):
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if record is None:
                return
            record.update(phase='closed', pending=None)
            save(self.path, record)
