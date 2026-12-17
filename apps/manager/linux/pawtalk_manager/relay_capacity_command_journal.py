"""Isolated append-only Host C high-water; never an OPEN authority by itself."""

import os
from pathlib import Path
import re
import secrets

from .platforms import sync_directory
from .relay_capacity_identity import (CapacityHostIdentity, COMMAND_JOURNAL, COMMAND_KEY,
                                      COMMAND_ROOT_NAME, COMMAND_VIRGIN, canonical_schema_root)
from .relay_capacity_records import (CapacityRecordError, ZERO_DIGEST, canonical_bytes,
                                     decimal, digest, hex_id, key_bytes)
from .relay_capacity_store import (CapacityQuarantined, CapacityUnavailable, _create_file,
                                   _frame, _open_file, _read_file, _require_linux, _root, _scan)
from .relay_capacity_wire import command_bytes, command_digest


COMMAND_FILE = COMMAND_JOURNAL
COMMAND_RECORD_DOMAIN = 'pawtalk/relay-capacity/command-record/v1'
RESTART_SERVER_S_DOMAIN = 'pawtalk/relay-capacity/restart-server-s/v1'
COMMAND_FIELDS = {'schemaVersion', 'project', 'hostAuthorityID', 'authorityEpoch',
                  'phase', 'command', 'commandDigest', 'previousRecordDigest',
                  'recordDigest', 'observedServerRevision', 'observedServerDigest'}
RESTART_FIELDS = COMMAND_FIELDS | {'restartRuntimeInstanceID', 'restartSessionNonce',
                                   'restartFRevision', 'restartFOperation', 'restartFHead',
                                   'restartServerSDigest'}
RESTART_F_INTENT_FIELDS = COMMAND_FIELDS | {'restartRuntimeInstanceID', 'restartSessionNonce',
    'restartSourceFRevision', 'restartSourceFOperation', 'restartSourceFHead',
    'restartServerSDigest', 'renewOperationID'}
RESTART_F_INTENT_EPOCH_FIELDS = RESTART_F_INTENT_FIELDS | {
    'restartContainerID', 'restartContainerPID', 'restartContainerStartedAt'}
OPEN_EPOCH_FIELDS = COMMAND_FIELDS | {'containerID', 'containerPID', 'containerStartedAt'}
PHASES = ('DRAIN_INTENT', 'DRAINED', 'POLICY_COMMITTED', 'OPEN_INTENT', 'OPEN_CONFIRMED',
          'RETIRE_INTENT', 'RETIRED', 'RESTART_F_INTENT', 'RESTART_F_RETIRED',
          'RESTART_CLOSED')


def canonical_command_root(control_root):
    return Path(control_root).absolute().parent / COMMAND_ROOT_NAME


def record_digest(record):
    return digest(COMMAND_RECORD_DOMAIN, canonical_bytes({name: record[name] for name in record
                                                           if name != 'recordDigest'}))


def restart_server_s_digest(projection):
    """Commit an observed exact Server S, or its verified absence."""
    if projection is None:
        return ZERO_DIGEST
    fields = {'schemaVersion', 'hostAuthorityID', 'authorityEpoch', 'relayID',
              'relayGeneration', 'capacityRevision', 'policyDigest', 'capacityHeadDigest'}
    if type(projection) is not dict or projection.keys() != fields or projection['schemaVersion'] != '1':
        raise CapacityRecordError('Invalid restart Server S')
    for field in fields - {'schemaVersion', 'capacityRevision'}:
        hex_id(projection[field])
    decimal(projection['capacityRevision'], positive=True)
    return digest(RESTART_SERVER_S_DOMAIN, canonical_bytes(projection))


def _validate_record(record, project, identity, previous):
    if type(record) is not dict:
        raise CapacityQuarantined('Invalid Host command journal record')
    fields = (RESTART_FIELDS if record.get('phase') == 'RESTART_CLOSED' else
              RESTART_F_INTENT_EPOCH_FIELDS if record.get('phase') in
              ('RESTART_F_INTENT', 'RESTART_F_RETIRED') and
              record.get('schemaVersion') == '3' else
              RESTART_F_INTENT_FIELDS if record.get('phase') == 'RESTART_F_INTENT' else
              OPEN_EPOCH_FIELDS if record.get('phase') in ('RETIRE_INTENT', 'RETIRED') or
              record.get('phase') == 'OPEN_CONFIRMED' and
              record.get('schemaVersion') == '2' else COMMAND_FIELDS)
    schemas = (('2', '3') if record.get('phase') == 'RESTART_F_INTENT' else
               ('3',) if record.get('phase') == 'RESTART_F_RETIRED' else
               ('2',) if record.get('phase') == 'RESTART_CLOSED' else
               ('2',) if record.get('phase') in ('RETIRE_INTENT', 'RETIRED') else
               ('1', '2') if record.get('phase') == 'OPEN_CONFIRMED' else ('1',))
    if (record.keys() != fields or record.get('schemaVersion') not in schemas
            or record['project'] != project or record['phase'] not in PHASES
            or record['previousRecordDigest'] != previous):
        raise CapacityQuarantined('Invalid Host command journal record')
    if record['phase'] in ('OPEN_CONFIRMED', 'RETIRE_INTENT', 'RETIRED') and record['schemaVersion'] == '2':
        hex_id(record['containerID'])
        decimal(record['containerPID'], positive=True)
        if (type(record['containerStartedAt']) is not str or
                re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z',
                             record['containerStartedAt']) is None):
            raise CapacityQuarantined('Invalid confirmed Server container epoch')
    for field in ('hostAuthorityID', 'authorityEpoch'):
        if record[field] != identity[field]:
            raise CapacityQuarantined('Host command identity changed')
    for field in ('recordDigest', 'commandDigest'):
        hex_id(record[field])
    hex_id(record['previousRecordDigest'], allow_zero=True)
    decimal(record['observedServerRevision'])
    hex_id(record['observedServerDigest'], allow_zero=True)
    if record['phase'] == 'RESTART_CLOSED':
        for field in ('restartRuntimeInstanceID', 'restartSessionNonce', 'restartFOperation',
                      'restartFHead'):
            hex_id(record[field])
        decimal(record['restartFRevision'], positive=True)
        hex_id(record['restartServerSDigest'], allow_zero=True)
    if record['phase'] in ('RESTART_F_INTENT', 'RESTART_F_RETIRED'):
        for field in ('restartRuntimeInstanceID', 'restartSessionNonce',
                      'restartSourceFOperation', 'restartSourceFHead', 'renewOperationID'):
            hex_id(record[field])
        decimal(record['restartSourceFRevision'], positive=True)
        hex_id(record['restartServerSDigest'])
        if record['schemaVersion'] == '3':
            hex_id(record['restartContainerID'])
            decimal(record['restartContainerPID'], positive=True)
            if (type(record['restartContainerStartedAt']) is not str or
                    re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z',
                                 record['restartContainerStartedAt']) is None):
                raise CapacityQuarantined('Invalid restart Server container epoch')
    command_bytes(record['command'])
    if record['commandDigest'] != command_digest(record['command']) or record['recordDigest'] != record_digest(record):
        raise CapacityQuarantined('Host command journal digest changed')


class CapacityCommandJournal:
    def __init__(self, control_root, project, identity):
        _require_linux()
        self.control_root = _root(control_root)
        if (not isinstance(identity, CapacityHostIdentity) or identity.control_root != self.control_root
                or identity.record['project'] != project):
            raise CapacityUnavailable('Foreign Host identity for command journal')
        self.root = _root(canonical_command_root(self.control_root))
        self.project = project
        self.identity_source = identity
        self.identity = identity.current()
        self.key = key_bytes(_read_file(self.root / COMMAND_KEY, 32))
        self.path = self.root / COMMAND_FILE
        descriptor = _open_file(self.path, os.O_RDONLY)
        os.close(descriptor)
        self.read()

    @classmethod
    def initialize(cls, control_root, project, identity, *, verified_migration=None):
        _require_linux()
        control = _root(control_root)
        if identity.control_root != control or identity.record['project'] != project:
            raise CapacityUnavailable('Foreign Host identity for command journal')
        capacity_names = ('relay-capacity-policy.journal', 'relay-capacity-head.journal')
        if any((control / name).exists() or (control / name).is_symlink() for name in capacity_names):
            if not callable(verified_migration) or verified_migration() is not True:
                raise CapacityUnavailable('Existing capacity state needs explicit command migration')
        root = canonical_command_root(control)
        if root.exists() or root.is_symlink():
            raise CapacityUnavailable('Command journal already exists or initialization was interrupted')
        marker = _root(canonical_schema_root(control)) / COMMAND_VIRGIN
        if len(_read_file(marker, 32)) != 32:
            raise CapacityUnavailable('First capacity command witness is unavailable')
        root.mkdir(mode=0o700)
        sync_directory(root.parent)
        _root(root)
        _create_file(root / COMMAND_KEY, secrets.token_bytes(32))
        _create_file(root / COMMAND_FILE, b'')
        return cls(control, project, identity)

    def _records_locked(self):
        if self.identity != self._identity_current():
            raise CapacityQuarantined('Independent Host identity changed')
        records, torn = _scan('command', _read_file(self.path, 64 * 1024 * 1024), self.key)
        if torn:
            raise CapacityQuarantined('Incomplete Host command journal tail')
        previous = ZERO_DIGEST
        seen = []
        for record in records:
            _validate_record(record, self.project, self.identity, previous)
            self._validate_candidate(seen, record)
            previous = record['recordDigest']
            seen.append(record)
        return records

    def _identity_current(self):
        return self.identity_source.current()

    def read(self):
        from .config import lock
        with lock(self.control_root / 'operation.lock', timeout=5):
            return self._records_locked()

    def append_locked(self, phase, command, observed_server_revision, observed_server_digest,
                      *, verified_server_c=None, runtime_epoch=None):
        """Append exact transition while caller holds operation.lock.

        A fresh pinned Server S/C observation is mandatory for DRAIN_INTENT
        and OPEN_CONFIRMED; journals cannot testify to their own freshness.
        """
        command_bytes(command)
        if phase not in PHASES or phase in ('RETIRE_INTENT', 'RETIRED', 'RESTART_F_INTENT', 'RESTART_CLOSED'):
            raise CapacityRecordError('Unknown Host command phase')
        if runtime_epoch is not None and phase != 'OPEN_CONFIRMED':
            raise CapacityRecordError('Container epoch belongs to confirmed OPEN only')
        decimal(str(observed_server_revision))
        hex_id(observed_server_digest, allow_zero=True)
        records = self._records_locked()
        if phase in ('DRAIN_INTENT', 'OPEN_CONFIRMED') and (
                not callable(verified_server_c) or verified_server_c(command, observed_server_revision,
                                                                     observed_server_digest) is not True):
            raise CapacityUnavailable('Fresh pinned Server C observation is required')
        previous = records[-1]['recordDigest'] if records else ZERO_DIGEST
        record = {'schemaVersion': '1', 'project': self.project,
                  'hostAuthorityID': self.identity['hostAuthorityID'],
                  'authorityEpoch': self.identity['authorityEpoch'], 'phase': phase,
                  'command': dict(command), 'commandDigest': command_digest(command),
                  'previousRecordDigest': previous,
                  'observedServerRevision': str(observed_server_revision),
                  'observedServerDigest': observed_server_digest}
        if runtime_epoch is not None:
            if type(runtime_epoch) is not tuple or len(runtime_epoch) != 3:
                raise CapacityRecordError('Invalid confirmed Server container epoch')
            container_id, pid, started_at = runtime_epoch
            record.update(schemaVersion='2', containerID=container_id,
                          containerPID=str(pid), containerStartedAt=started_at)
        record['recordDigest'] = record_digest(record)
        # Validate the complete candidate chain before any durable append.
        _validate_record(record, self.project, self.identity, previous)
        self._validate_candidate(records, record)
        frame = _frame('command', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short Host command journal write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if phase == 'DRAIN_INTENT' and not records:
            marker = _root(canonical_schema_root(self.control_root)) / COMMAND_VIRGIN
            if len(_read_file(marker, 32)) != 32:
                raise CapacityQuarantined('First capacity command witness was lost')
            marker.unlink()
            sync_directory(marker.parent)
        return record

    def append_restart_f_intent_locked(self, runtime, session, source_f, s_digest,
                                       renew_operation, successor_epoch, *, verified_new_runtime,
                                       verified_host_policy, verified_server_fsc):
        """Pin one successor F operation before the new closed Server writes it."""
        for value in (runtime, session, renew_operation):
            hex_id(value)
        if type(source_f) is not dict or source_f.keys() != {'revision', 'operation', 'digest'}:
            raise CapacityRecordError('Invalid restart source F')
        revision = str(source_f['revision'])
        decimal(revision, positive=True)
        hex_id(source_f['operation'])
        hex_id(source_f['digest'])
        hex_id(s_digest)
        if (type(successor_epoch) is not tuple or len(successor_epoch) != 3 or
                type(successor_epoch[1]) is not int or successor_epoch[1] <= 1):
            raise CapacityRecordError('Invalid restart successor epoch')
        hex_id(successor_epoch[0])
        records = self._records_locked()
        if not records or records[-1]['phase'] not in (
                'RETIRED', 'RESTART_F_RETIRED', 'RESTART_F_INTENT'):
            raise CapacityQuarantined('Prior Relay process is not retired')
        last = records[-1]
        retired = records[-2] if last['phase'] == 'RESTART_F_INTENT' else last
        command = retired['command']
        if (runtime == command['runtimeInstanceID'] or session == command['sessionNonce'] or
                renew_operation == source_f['operation'] or
                retired['phase'] == 'RESTART_F_RETIRED' and
                (runtime == retired['restartRuntimeInstanceID'] or
                 session == retired['restartSessionNonce'] or
                 renew_operation == retired['renewOperationID']) or
                not all(callable(predicate) for predicate in
                    (verified_new_runtime, verified_host_policy, verified_server_fsc)) or
                verified_new_runtime(runtime, session) is not True or
                verified_host_policy(command, source_f) is not True or
                verified_server_fsc(runtime, session, source_f, s_digest,
                    retired['observedServerRevision'], retired['observedServerDigest']) is not True):
            raise CapacityUnavailable('Exact closed F renewal evidence is unavailable')
        record = {'schemaVersion': '3', 'project': self.project,
                  'hostAuthorityID': self.identity['hostAuthorityID'],
                  'authorityEpoch': self.identity['authorityEpoch'], 'phase': 'RESTART_F_INTENT',
                  'command': dict(command), 'commandDigest': command_digest(command),
                  'previousRecordDigest': retired['recordDigest'],
                  'observedServerRevision': retired['observedServerRevision'],
                  'observedServerDigest': retired['observedServerDigest'],
                  'restartRuntimeInstanceID': runtime, 'restartSessionNonce': session,
                  'restartSourceFRevision': revision,
                  'restartSourceFOperation': source_f['operation'],
                  'restartSourceFHead': source_f['digest'],
                  'restartServerSDigest': s_digest, 'renewOperationID': renew_operation,
                  'restartContainerID': successor_epoch[0],
                  'restartContainerPID': str(successor_epoch[1]),
                  'restartContainerStartedAt': successor_epoch[2]}
        record['recordDigest'] = record_digest(record)
        if last['phase'] == 'RESTART_F_INTENT':
            if record != last:
                raise CapacityQuarantined('Restart F intent differs from durable operation')
            return last
        _validate_record(record, self.project, self.identity, retired['recordDigest'])
        self._validate_candidate(records, record)
        frame = _frame('command', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short restart F intent write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return record

    def append_restart_f_retired_locked(self, verified_stopped_epoch):
        """Record exact process exit before replacing an interrupted F writer."""
        records = self._records_locked()
        if not records or records[-1]['phase'] not in (
                'RESTART_F_INTENT', 'RESTART_CLOSED', 'RESTART_F_RETIRED'):
            raise CapacityQuarantined('No interrupted restart F intent to retire')
        last = records[-1]
        if last['phase'] == 'RESTART_F_RETIRED':
            predecessor = records[-2]
            intent = records[-3] if predecessor['phase'] == 'RESTART_CLOSED' else predecessor
        else:
            intent = records[-2] if last['phase'] == 'RESTART_CLOSED' else last
        if intent['schemaVersion'] != '3':
            raise CapacityQuarantined('Legacy restart F intent has no exact process epoch')
        epoch = (intent['restartContainerID'], int(intent['restartContainerPID']),
                 intent['restartContainerStartedAt'])
        if not callable(verified_stopped_epoch) or verified_stopped_epoch(epoch) is not True:
            raise CapacityUnavailable('Exact restart F process exit is unverified')
        if last['phase'] == 'RESTART_F_RETIRED':
            return last
        record = dict(intent, phase='RESTART_F_RETIRED',
                      previousRecordDigest=last['recordDigest'])
        record['recordDigest'] = record_digest(record)
        _validate_record(record, self.project, self.identity, last['recordDigest'])
        self._validate_candidate(records, record)
        frame = _frame('command', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short restart F retirement write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return record

    def append_retire_intent_locked(self):
        """Record intent to stop one exact OPEN before replacing its process.

        This only closes authority. An old schema-v1 OPEN has no container
        epoch and cannot be retired through the automatic restart path.
        """
        records = self._records_locked()
        if records and records[-1]['phase'] == 'RETIRE_INTENT':
            return records[-1]
        if (not records or records[-1]['phase'] != 'OPEN_CONFIRMED' or
                records[-1]['schemaVersion'] != '2'):
            raise CapacityUnavailable('No exact installed OPEN to retire')
        old = records[-1]
        record = {'schemaVersion': '2', 'project': self.project,
                  'hostAuthorityID': self.identity['hostAuthorityID'],
                  'authorityEpoch': self.identity['authorityEpoch'],
                  'phase': 'RETIRE_INTENT', 'command': dict(old['command']),
                  'commandDigest': old['commandDigest'],
                  'previousRecordDigest': old['recordDigest'],
                  'observedServerRevision': old['observedServerRevision'],
                  'observedServerDigest': old['observedServerDigest'],
                  'containerID': old['containerID'],
                  'containerPID': old['containerPID'],
                  'containerStartedAt': old['containerStartedAt']}
        record['recordDigest'] = record_digest(record)
        _validate_record(record, self.project, self.identity, old['recordDigest'])
        self._validate_candidate(records, record)
        frame = _frame('command', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short Host retirement intent write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return record

    def append_retired_locked(self, verified_old_runtime_closed):
        """Confirm the intent's exact process is stopped with restart disabled."""
        records = self._records_locked()
        if records and records[-1]['phase'] == 'RETIRED':
            return records[-1]
        if not records or records[-1]['phase'] != 'RETIRE_INTENT':
            raise CapacityUnavailable('No exact retirement intent to confirm')
        intent = records[-1]
        epoch = (intent['containerID'], int(intent['containerPID']), intent['containerStartedAt'])
        if not callable(verified_old_runtime_closed) or verified_old_runtime_closed(epoch) is not True:
            raise CapacityUnavailable('Prior Relay process exit is unconfirmed')
        record = dict(intent, phase='RETIRED', previousRecordDigest=intent['recordDigest'])
        record['recordDigest'] = record_digest(record)
        _validate_record(record, self.project, self.identity, intent['recordDigest'])
        self._validate_candidate(records, record)
        frame = _frame('command', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short Host retired process write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return record

    def append_restart_closed_locked(self, runtime, session, f_head, s_digest,
                                     observed_server_revision, observed_server_digest,
                                     *, verified_old_runtime_closed, verified_new_runtime,
                                     verified_host_policy, verified_server_fsc):
        """Permanently close one prior OPEN for a new process; never issue OPEN.

        The caller holds operation.lock and supplies nonblocking, fresh pinned
        predicates. An existing barrier is retried only for identical evidence.
        This barrier does not authorize OPEN; F, P and C must be verified
        separately before a successor command can be issued.
        """
        for value in (runtime, session):
            hex_id(value)
        if type(f_head) is not dict or f_head.keys() != {'revision', 'operation', 'digest'}:
            raise CapacityRecordError('Invalid restart F head')
        revision = str(f_head['revision'])
        decimal(revision, positive=True)
        hex_id(f_head['operation'])
        hex_id(f_head['digest'])
        hex_id(s_digest, allow_zero=True)
        observed_server_revision = str(observed_server_revision)
        decimal(observed_server_revision)
        hex_id(observed_server_digest, allow_zero=True)
        records = self._records_locked()
        if not records or records[-1]['phase'] not in ('RESTART_F_INTENT', 'RESTART_CLOSED'):
            raise CapacityQuarantined('No restartable Host OPEN')
        last = records[-1]
        intent = records[-2] if last['phase'] == 'RESTART_CLOSED' else last
        retired = records[-3] if last['phase'] == 'RESTART_CLOSED' else records[-2]
        command = intent['command']
        if (runtime == command['runtimeInstanceID'] or session == command['sessionNonce']
                or not all(callable(predicate) for predicate in
                           (verified_old_runtime_closed, verified_new_runtime,
                            verified_host_policy, verified_server_fsc))
                or verified_old_runtime_closed(retired) is not True
                or verified_new_runtime(runtime, session) is not True
                or verified_host_policy(command, f_head) is not True
                or verified_server_fsc(runtime, session, f_head, s_digest,
                                       observed_server_revision, observed_server_digest) is not True):
            raise CapacityUnavailable('Exact closed restart evidence is unavailable')
        record = {'schemaVersion': '2', 'project': self.project,
                  'hostAuthorityID': self.identity['hostAuthorityID'],
                  'authorityEpoch': self.identity['authorityEpoch'], 'phase': 'RESTART_CLOSED',
                  'command': dict(command), 'commandDigest': command_digest(command),
                  'previousRecordDigest': intent['recordDigest'],
                  'observedServerRevision': observed_server_revision,
                  'observedServerDigest': observed_server_digest,
                  'restartRuntimeInstanceID': runtime, 'restartSessionNonce': session,
                  'restartFRevision': revision, 'restartFOperation': f_head['operation'],
                  'restartFHead': f_head['digest'], 'restartServerSDigest': s_digest}
        record['recordDigest'] = record_digest(record)
        if last['phase'] == 'RESTART_CLOSED':
            if record != last:
                raise CapacityQuarantined('Restart barrier differs from durable intent')
            return last
        _validate_record(record, self.project, self.identity, intent['recordDigest'])
        self._validate_candidate(records, record)
        frame = _frame('command', record, self.key)
        descriptor = _open_file(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            if os.write(descriptor, frame) != len(frame):
                raise CapacityUnavailable('Short restart barrier write')
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return record

    def _validate_candidate(self, records, record):
        # Reuse the same chain validator on the exact candidate without writing.
        # A compact in-memory check avoids accepting a phase that a later read
        # would quarantine. This does not read a second, possibly changed file.
        last = records[-1] if records else None
        phase, command = record['phase'], record['command']
        if (command['hostAuthorityID'] != self.identity['hostAuthorityID']
                or command['authorityEpoch'] != self.identity['authorityEpoch']
                or last is not None and any(command[name] != last['command'][name]
                                            for name in ('hostAuthorityID', 'authorityEpoch',
                                                         'relayID', 'relayGeneration'))):
            raise CapacityQuarantined('Command belongs to another Host or Relay generation')
        if last is None:
            if (phase != 'DRAIN_INTENT' or command['desiredState'] != 'DRAIN'
                    or command['commandRevision'] != '1'
                    or record['observedServerRevision'] != '0' or record['observedServerDigest'] != ZERO_DIGEST):
                raise CapacityQuarantined('First command requires verified empty Server C')
            return
        if phase == 'RESTART_F_RETIRED':
            intent = records[-2] if last['phase'] == 'RESTART_CLOSED' else last
            if (last['phase'] not in ('RESTART_F_INTENT', 'RESTART_CLOSED') or
                    intent['phase'] != 'RESTART_F_INTENT' or intent['schemaVersion'] != '3' or
                    any(record[name] != value for name, value in intent.items()
                        if name not in ('phase', 'previousRecordDigest', 'recordDigest'))):
                raise CapacityQuarantined('Restart F retirement changed exact intent')
            return
        if phase == 'RESTART_CLOSED':
            old_revision, old_digest = (last['command']['commandRevision'], last['commandDigest'])
            predecessor = (last['observedServerRevision'], last['observedServerDigest'])
            observed = (record['observedServerRevision'], record['observedServerDigest'])
            allowed = {(old_revision, old_digest)}
            if (last['phase'] != 'RESTART_F_INTENT' or
                    command != last['command'] or
                    record['restartRuntimeInstanceID'] == command['runtimeInstanceID'] or
                    record['restartSessionNonce'] == command['sessionNonce'] or
                    record['restartRuntimeInstanceID'] != last['restartRuntimeInstanceID'] or
                    record['restartSessionNonce'] != last['restartSessionNonce'] or
                    record['restartFOperation'] != last['renewOperationID'] or
                    decimal(record['restartFRevision']) !=
                    decimal(last['restartSourceFRevision']) + 1 or
                    record['restartFHead'] == last['restartSourceFHead'] or
                    record['restartServerSDigest'] != last['restartServerSDigest'] or
                    observed not in allowed or
                    (record['restartServerSDigest'] == ZERO_DIGEST) !=
                    (observed == ('0', ZERO_DIGEST))):
                raise CapacityQuarantined('Restart barrier lacks exact closed predecessor')
            return
        if phase == 'RESTART_F_INTENT':
            if (last['phase'] not in ('RETIRED', 'RESTART_F_RETIRED') or
                    command != last['command'] or
                    record['observedServerRevision'] != last['observedServerRevision'] or
                    record['observedServerDigest'] != last['observedServerDigest'] or
                    record['restartRuntimeInstanceID'] == command['runtimeInstanceID'] or
                    record['restartSessionNonce'] == command['sessionNonce'] or
                    record['renewOperationID'] == record['restartSourceFOperation']):
                raise CapacityQuarantined('Restart F intent lacks retired predecessor')
            if last['phase'] == 'RESTART_F_RETIRED':
                already_closed = len(records) >= 2 and records[-2]['phase'] == 'RESTART_CLOSED'
                same_source = (record['restartSourceFRevision'] ==
                    last['restartSourceFRevision'] and
                    record['restartSourceFOperation'] == last['restartSourceFOperation'] and
                    record['restartSourceFHead'] == last['restartSourceFHead'])
                committed_successor = (
                    decimal(record['restartSourceFRevision']) ==
                    decimal(last['restartSourceFRevision']) + 1 and
                    record['restartSourceFOperation'] == last['renewOperationID'] and
                    record['restartSourceFHead'] != last['restartSourceFHead'])
                if (not (committed_successor if already_closed else
                         same_source or committed_successor) or
                        record['restartRuntimeInstanceID'] == last['restartRuntimeInstanceID'] or
                        record['restartSessionNonce'] == last['restartSessionNonce'] or
                        record['restartContainerID'] == last['restartContainerID'] or
                        record['renewOperationID'] == last['renewOperationID'] or
                        record['restartServerSDigest'] != last['restartServerSDigest']):
                    raise CapacityQuarantined('Restart F successor does not supersede retired process')
            return
        if phase == 'RETIRE_INTENT':
            if (last['phase'] != 'OPEN_CONFIRMED' or last['schemaVersion'] != '2' or
                    command != last['command'] or
                    any(record[name] != last[name] for name in
                        ('containerID', 'containerPID', 'containerStartedAt',
                         'observedServerRevision', 'observedServerDigest'))):
                raise CapacityQuarantined('Retirement lacks exact confirmed container epoch')
            return
        if phase == 'RETIRED':
            if (last['phase'] != 'RETIRE_INTENT' or command != last['command'] or
                    any(record[name] != last[name] for name in
                        ('containerID', 'containerPID', 'containerStartedAt',
                         'observedServerRevision', 'observedServerDigest'))):
                raise CapacityQuarantined('Retirement confirmation changed exact process')
            return
        if phase == 'DRAIN_INTENT':
            if (last['phase'] not in ('OPEN_CONFIRMED', 'RESTART_CLOSED') or command['desiredState'] != 'DRAIN'
                    or decimal(command['commandRevision']) != decimal(last['command']['commandRevision']) + 1
                    or record['observedServerRevision'] != last['command']['commandRevision']
                    or record['observedServerDigest'] != last['commandDigest']):
                raise CapacityQuarantined('New DRAIN does not extend confirmed Server C')
            if last['phase'] == 'RESTART_CLOSED' and (
                    command['runtimeInstanceID'] != last['restartRuntimeInstanceID'] or
                    command['sessionNonce'] != last['restartSessionNonce'] or
                    command['hostAuthorityHead'] != last['restartFHead'] or
                    decimal(command['capacityRevision']) !=
                    decimal(last['command']['capacityRevision']) + 1):
                raise CapacityQuarantined('Restart DRAIN does not bind the closed successor')
        elif phase == 'OPEN_INTENT':
            if (last['phase'] != 'POLICY_COMMITTED' or command['desiredState'] != 'OPEN'
                    or decimal(command['commandRevision']) != decimal(last['command']['commandRevision']) + 1
                    or any(command[name] != last['command'][name] for name in
                           ('hostAuthorityID', 'authorityEpoch', 'hostAuthorityHead', 'relayID',
                            'relayGeneration', 'capacityRevision', 'policyDigest',
                            'runtimeInstanceID', 'sessionNonce'))):
                raise CapacityQuarantined('OPEN does not follow exact policy')
        else:
            expected = {'DRAINED': 'DRAIN_INTENT', 'POLICY_COMMITTED': 'DRAINED',
                        'OPEN_CONFIRMED': 'OPEN_INTENT'}.get(phase)
            if last['phase'] != expected or command != last['command']:
                raise CapacityQuarantined('Command phase changed')
        if phase == 'OPEN_CONFIRMED':
            if (record['observedServerRevision'] != command['commandRevision']
                    or record['observedServerDigest'] != record['commandDigest']):
                raise CapacityQuarantined('OPEN lacks exact Server C')
        elif phase != 'DRAIN_INTENT' and (record['observedServerRevision'] != last['observedServerRevision'] or
                                          record['observedServerDigest'] != last['observedServerDigest']):
            raise CapacityQuarantined('Server C predecessor changed')
