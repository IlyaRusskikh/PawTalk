"""Independent Host record for current Community disclosure authority.

This is deliberately separate from Relay recovery and from the legacy
policy-only floor. No ordinary Manager startup installs or initializes it.
The Server must close disclosure before any unobserved authority mutation.
"""

import json
import os
import re
from pathlib import Path

from .config import lock, save
from .platforms import WINDOWS, sync_directory
from .release import _read_relay_record


FILE = 'relay-community-disclosure-authority.json'
ACTIVATED = 'relay-community-disclosure-activated.json'
MIGRATION = 'relay-community-disclosure-migration.json'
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
        marker = _read_relay_record(self.directory / ACTIVATED, 1024,
                                    'Community disclosure activation marker')
        if (type(marker) is not dict or set(marker) != {'schema', 'scope'}
                or type(marker['schema']) is not int or marker['schema'] != 1
                or marker['scope'] != self.scope):
            raise ValueError('Community disclosure activation marker is missing or invalid')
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

    def initialize(self, head, verify_projection):
        """One-time Host activation after an independently verified stopped snapshot.

        The caller must pin the live Server process and verify its exact SQLite
        projection. This method never treats a Server-supplied head as proof.
        A durable marker is written first: a crash before the authority record
        leaves disclosure closed and cannot be retried as a fresh installation.
        """
        expected = _head(head)
        if WINDOWS or not callable(verify_projection):
            raise ValueError('Independent Community disclosure projection required')
        with lock(self.lock_file, timeout=5):
            for path in (self.directory / ACTIVATED, self.path):
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise ValueError('Community disclosure activation needs verified recovery')
            if verify_projection(expected) is not True:
                raise ValueError('Community disclosure projection unverified')
            marker = json.dumps({'schema': 1, 'scope': self.scope},
                                sort_keys=True, separators=(',', ':')).encode('utf-8')
            descriptor = os.open(self.directory / ACTIVATED,
                                 os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(marker)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                sync_directory(self.directory)
            # Recheck after the irreversible marker. A changed snapshot must
            # leave the marker without an authority record and require recovery.
            if verify_projection(expected) is not True:
                raise ValueError('Community disclosure projection changed during activation')
            save(self.path, {'schema': 2, 'scope': self.scope, 'phase': 'clean',
                             'committed': expected, 'pending': None, 'runtimeId': None})

    def arm_initialization(self, operation_id):
        """Durably arm one explicit activation before the live Server writes genesis.

        The intent is irreversible through this API. A crash or failed proof
        leaves disclosure closed until an operator performs verified recovery.
        """
        if WINDOWS or not _hex(operation_id):
            raise ValueError('Invalid Community disclosure activation operation')
        with lock(self.lock_file, timeout=5):
            for path in (self.directory / ACTIVATED, self.path):
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise ValueError('Community disclosure activation needs verified recovery')
            marker = json.dumps({'schema': 2, 'scope': self.scope,
                                 'operationId': operation_id}, sort_keys=True,
                                separators=(',', ':')).encode('utf-8')
            descriptor = os.open(self.directory / ACTIVATED,
                                 os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(marker)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                sync_directory(self.directory)

    def arm_migration(self, operation_id):
        """One explicit old-projection migration, bound to the independent CLEAN head.

        The Server must verify the old SQLite projection before PREPARE. This
        Host intent cannot itself make a restored SQLite snapshot current.
        """
        if WINDOWS or not _hex(operation_id):
            raise ValueError('Invalid Community disclosure migration operation')
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if record['phase'] != 'clean' or record['runtimeId'] is not None:
                raise ValueError('Community disclosure migration needs a clean stopped Host')
            path = self.directory / MIGRATION
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise ValueError('Community disclosure migration intent already exists')
            save(path, {'schema': 1, 'scope': self.scope, 'operationId': operation_id,
                        'expectedHead': _head(record['committed'])})

    def migration_operation(self, record):
        """Return only an unused intent for this exact CLEAN Host predecessor."""
        intent = _read_relay_record(self.directory / MIGRATION, 2048,
                                    'Community disclosure migration intent')
        if intent is None:
            return None
        if (type(intent) is not dict or set(intent) !=
                {'schema', 'scope', 'operationId', 'expectedHead'}
                or type(intent['schema']) is not int or intent['schema'] != 1
                or intent['scope'] != self.scope or not _hex(intent['operationId'])):
            raise ValueError('Invalid Community disclosure migration intent')
        expected = _head(intent['expectedHead'])
        if record['phase'] != 'clean' or record['runtimeId'] is not None:
            return None
        return intent['operationId'] if record['committed'] == expected else None

    def finish_initialization(self, runtime_id, head, verify_projection):
        """Publish a clean Host head only after exact independent verification.

        The main Server writer guard must be registered before its genesis
        commit, so any concurrent Community mutation closes this proof.
        """
        expected = _head(head)
        if (WINDOWS or not _hex(runtime_id, _HEX32) or expected['sequence'] != 1
                or not callable(verify_projection)
                or verify_projection(expected) is not True):
            raise ValueError('Community disclosure genesis projection unverified')
        with lock(self.lock_file, timeout=5):
            marker = _read_relay_record(self.directory / ACTIVATED, 1024,
                                        'Community disclosure activation intent')
            try:
                self.path.lstat()
            except FileNotFoundError:
                record_exists = False
            else:
                record_exists = True
            if (type(marker) is not dict or set(marker) != {'schema', 'scope', 'operationId'}
                    or type(marker['schema']) is not int or marker['schema'] != 2
                    or marker['scope'] != self.scope or marker['operationId'] != expected['operationId']
                    or record_exists):
                raise ValueError('Community disclosure genesis needs verified recovery')
            if verify_projection(expected) is not True:
                raise ValueError('Community disclosure genesis changed before Host commit')
            # Keep the intent marker until the authority record is durable.
            # A crash in either order cannot publish a trusted empty record.
            save(self.path, {'schema': 2, 'scope': self.scope, 'phase': 'clean',
                             'committed': expected, 'pending': None, 'runtimeId': runtime_id})
            save(self.directory / ACTIVATED, {'schema': 1, 'scope': self.scope})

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

    def begin_migration(self, runtime_id, expected_head, operation_id):
        if not _hex(runtime_id, _HEX32) or not _hex(operation_id):
            raise ValueError('Invalid Community disclosure migration runtime')
        expected = _head(expected_head)
        with lock(self.lock_file, timeout=5):
            record = self._read()
            if (record['phase'] != 'clean' or record['runtimeId'] is not None
                    or record['committed'] != expected
                    or self.migration_operation(record) != operation_id):
                raise ValueError('Community disclosure migration needs armed clean Host')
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
            intent = _read_relay_record(self.directory / MIGRATION, 2048,
                                        'Community disclosure migration intent')
            if intent is not None and _head(intent.get('expectedHead')) == prior:
                if (set(intent) != {'schema', 'scope', 'operationId', 'expectedHead'}
                        or intent.get('schema') != 1 or intent.get('scope') != self.scope
                        or intent.get('operationId') != operation_id):
                    raise ValueError('Community disclosure migration operation differs')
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


def read_community_disclosure_launch_plan(directory, binding):
    """Return only an explicitly armed or clean Host scope for one launch.

    A missing, prepared, unclosed or damaged Host state never asks Server to
    open disclosure. The ordinary Community launch may continue separately.
    """
    if (type(binding) is not dict or set(binding) !=
            {'project', 'relayId', 'generation', 'runtimeId'}
            or not _hex(binding['project'], _PROJECT)
            or not _hex(binding['relayId']) or not _hex(binding['generation'])
            or not _hex(binding['runtimeId'], _HEX32)):
        raise ValueError('Invalid Community disclosure launch binding')
    root = Path(directory)
    marker = _read_relay_record(root / ACTIVATED, 1024,
                                'Community disclosure activation marker')
    if marker is None:
        try:
            (root / FILE).lstat()
        except FileNotFoundError:
            return None
        raise ValueError('Community disclosure Host authority lacks activation marker')
    scope = marker.get('scope') if type(marker) is dict else None
    if (type(scope) is not dict or set(scope) !=
            {'project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'}
            or scope['project'] != binding['project'] or scope['relayId'] != binding['relayId']
            or scope['generationId'] != binding['generation']):
        raise ValueError('Community disclosure launch scope changed')
    authority = CommunityDisclosureAuthority(root, scope['project'], scope['serverId'],
                                             scope['cutoverDigest'], scope['relayId'], scope['generationId'])
    def with_issuer(plan):
        from .relay_community_disclosure_attestation import read_host_key_identity
        try:
            identity = read_host_key_identity(root)
        except FileNotFoundError:
            plan.pop('migrationOperationId', None)
            return plan
        return {**plan, 'issuerPublicKey': identity['publicKey']}
    if (type(marker['schema']) is int and marker['schema'] == 2
            and set(marker) == {'schema', 'scope', 'operationId'}):
        if not _hex(marker['operationId']):
            raise ValueError('Invalid Community disclosure activation intent')
        try:
            (root / FILE).lstat()
        except FileNotFoundError:
            return with_issuer({'scope': scope, 'operationId': marker['operationId']})
        raise ValueError('Community disclosure activation was interrupted')
    if (type(marker['schema']) is int and marker['schema'] == 1
            and set(marker) == {'schema', 'scope'}):
        record = authority._read()
        if record['phase'] == 'clean' and record['runtimeId'] is None:
            plan = {'scope': scope, 'operationId': None}
            migration = authority.migration_operation(record)
            if migration is not None:
                plan['migrationOperationId'] = migration
            return with_issuer(plan)
        return None
    raise ValueError('Invalid Community disclosure activation marker')
