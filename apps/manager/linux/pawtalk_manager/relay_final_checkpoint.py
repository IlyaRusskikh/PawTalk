"""Private durable checkpoint publication and write-resumption boundary."""

from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
import hashlib
import json
import math
import os
import secrets
import sqlite3
import stat
from time import monotonic

from .config import lock
from .controller import _relay_host_binding_scope, _relay_observation_integer, _remaining_relay_host_window
from .platforms import secure
from .relay_checkpoint import (
    _check_host_checkpoint_scope_locked, _check_host_locked, _check_owner, _exact, _hex, _receipt_context,
    verify_staged_relay_checkpoint,
)
from .release import loads


_STATE_FILE = 'relay-final-checkpoint.sqlite'
_LOCK_FILE = 'relay-final-checkpoint.lock'
_STATE_LIMIT = 4096


@dataclass(frozen=True)
class _CheckpointRequest:
    binding: tuple[str, str, str, str]
    head: tuple[int, str, str]
    operation_id: str
    state_binding: str

    def wire(self):
        return {'Binding': dict(zip(('project', 'relayId', 'generation', 'runtimeId'), self.binding)),
                'Head': dict(zip(('revision', 'operation', 'digest'), self.head)),
                'OperationID': self.operation_id, 'StateBinding': self.state_binding}


def _request_record(value):
    _exact(value, {'Binding', 'Head', 'OperationID', 'StateBinding'})
    return _CheckpointRequest(*_receipt_context(value))


@dataclass(frozen=True)
class _CheckpointRecord:
    revision: int
    phase: str
    request: _CheckpointRequest
    receipt_mac: str
    manifest_digest: str

    def encode(self):
        return json.dumps({'revision': self.revision, 'phase': self.phase, 'request': self.request.wire(),
                           'receiptMAC': self.receipt_mac, 'manifestSHA256': self.manifest_digest},
                          separators=(',', ':'), sort_keys=True)


def _read_record(database):
    result = database.execute('SELECT value FROM checkpoint_state WHERE id = 1 AND length(value) <= ?', (_STATE_LIMIT,)).fetchone()
    if result is None:
        raise ValueError('Missing durable Relay checkpoint state')
    return _parse_checkpoint_record(loads(result[0]))


def _parse_checkpoint_record(state):
    _exact(state, {'revision', 'phase', 'request', 'receiptMAC', 'manifestSHA256'})
    if (not _relay_observation_integer(state['revision']) or state['phase'] not in ('final', 'retired', 'writable', 'invalid')
            or not _hex(state['receiptMAC'], 64) or not _hex(state['manifestSHA256'], 64)):
        raise ValueError('Invalid durable Relay checkpoint state')
    return _CheckpointRecord(state['revision'], state['phase'], _request_record(state['request']),
                             state['receiptMAC'], state['manifestSHA256'])


def _write_record(database, previous, following):
    if not _relay_observation_integer(following.revision):
        raise ValueError('Relay checkpoint revision exhausted')
    if previous is None:
        database.execute('INSERT INTO checkpoint_state(id, value) VALUES (1, ?)', (following.encode(),))
    else:
        updated = database.execute('UPDATE checkpoint_state SET value = ? WHERE id = 1 AND value = ?',
                                   (following.encode(), previous.encode()))
        if updated.rowcount != 1:
            raise ValueError('Durable Relay checkpoint state changed')


def _file_info(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError('Unsafe durable Relay checkpoint state file')
    return info


@contextmanager
def _checkpoint_transaction(path, deadline, *, create=False):
    # The surrounding Manager authority owns this directory and holds the
    # independent checkpoint operation lock. A missing state on resume is
    # never created. SQLite may recover a regular rollback journal itself.
    existing = _file_info(path)
    if _file_info(path.with_name(path.name + '-wal')) is not None or _file_info(path.with_name(path.name + '-shm')) is not None:
        raise ValueError('Unexpected Relay checkpoint WAL state')
    journal = _file_info(path.with_name(path.name + '-journal'))
    created = False
    if existing is None:
        if not create or journal is not None:
            raise ValueError('Missing durable Relay checkpoint state')
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(descriptor)
        if os.name == 'nt':
            secure(path)
        created = True
    timeout = _remaining_relay_host_window(deadline, 'checkpoint')
    with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=timeout, isolation_level=None)) as database:
        database.execute('PRAGMA trusted_schema=OFF')
        database.execute('PRAGMA synchronous=EXTRA')
        if (database.execute('PRAGMA journal_mode').fetchone() != ('delete',)
                or database.execute('PRAGMA synchronous').fetchone() != (3,)):
            raise ValueError('Relay checkpoint durability policy was not applied')
        database.execute('BEGIN IMMEDIATE')
        if created:
            database.execute('CREATE TABLE checkpoint_state(id INTEGER PRIMARY KEY CHECK(id = 1), value TEXT NOT NULL) STRICT')
        yield database, created
        _remaining_relay_host_window(deadline, 'checkpoint')
        database.commit()


def _manifest_bytes(files):
    value = [[list(file.path), file.size, file.digest] for file in files]
    return json.dumps(value, separators=(',', ':')).encode('ascii')


def _manifest_digest(files):
    return hashlib.sha256(_manifest_bytes(files)).hexdigest()


def _read_durable_checkpoint_record(controller, deadline, *, read_only=False):
    """Reopen committed state without accepting a writer's in-memory result."""
    controller.relay_recovery._require_admin()
    path = controller.directory / _STATE_FILE
    if read_only:
        if (_file_info(path) is None
                or any(_file_info(path.with_name(path.name + suffix)) is not None
                       for suffix in ('-journal', '-wal', '-shm'))):
            raise ValueError('Relay checkpoint state needs verification or recovery')
        timeout = _remaining_relay_host_window(deadline, 'checkpoint')
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=timeout)) as database:
            database.execute('PRAGMA trusted_schema=OFF')
            return _read_record(database)
    with _checkpoint_transaction(path, deadline) as (database, _):
        return _read_record(database)


def _invalidate_checkpoint_for_writer_launch_locked(controller, deadline):
    """Forget restore eligibility before admitting a new qualified writer.

    The supervisor holds the checkpoint lock and operation lock in that order
    through launch. A failed launch leaves the old archive ineligible.
    """
    controller.relay_recovery._require_admin()
    _invalidate_durable_checkpoint_locked(controller.directory, deadline)


def _invalidate_durable_checkpoint_locked(directory, deadline):
    path = directory / _STATE_FILE
    if _file_info(path) is None:
        for suffix in ('-journal', '-wal', '-shm'):
            if _file_info(path.with_name(path.name + suffix)) is not None:
                raise ValueError('Missing durable Relay checkpoint state with journal files')
        return
    with _checkpoint_transaction(path, deadline) as (database, _):
        prior = _read_record(database)
        if prior.phase != 'writable':
            _write_record(database, prior, replace(prior, revision=prior.revision + 1, phase='writable'))


class _RelayFinalCheckpointPublisher:
    """Compose only with the trusted local supervisor and its pinned streams.

    A capture scope must fence new writes before invoking the Server producer,
    retain that same fence and independently durable Manager-owned component
    bytes through publication, and stay paused on exit, including failures.
    Its require_current must make continuity loss sticky for this exact
    request object. A resume scope similarly proves the exact paused owner
    and cannot release a writer except through resume_writes. Neither scope
    can be replaced by a receipt, PID, user assertion or process liveness.

    This contract has no production wiring and does not approve backup export.
    Stored state is not independently sufficient to open a restored Relay.
    """

    def __init__(self, controller, supervisor):
        self._controller = controller
        self._supervisor = supervisor
        self._path = controller.directory / _STATE_FILE

    @contextmanager
    def _serialized(self, deadline):
        self._controller.relay_recovery._require_admin()
        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            raise ValueError('Invalid Relay checkpoint deadline')
        remaining = _remaining_relay_host_window(deadline, 'checkpoint')
        with lock(self._controller.directory / _LOCK_FILE, timeout=remaining):
            yield

    def publish(self, *, binding, head, state_binding, attachment_limit, total_limit, broker_limit, deadline):
        if (not all(_relay_observation_integer(limit) for limit in (attachment_limit, total_limit, broker_limit))
                or broker_limit > total_limit):
            raise ValueError('Invalid durable Relay checkpoint limits')
        request = _request_record({'Binding': binding, 'Head': head,
                                   'OperationID': secrets.token_hex(16), 'StateBinding': state_binding})
        with self._serialized(deadline):
            prior = None
            if _file_info(self._path) is not None:
                with _checkpoint_transaction(self._path, deadline) as (database, _):
                    prior = _read_record(database)
                # The prior writable row is a revision floor only. The new
                # request still proves its exact live runtime and Host Anchor.
                if prior.phase != 'writable':
                    raise ValueError('Durable Relay checkpoint owner or phase changed')
            return self._publish(request, prior, attachment_limit, total_limit, broker_limit, deadline)

    def _publish(self, request, prior, attachment_limit, total_limit, broker_limit, deadline):
        with self._supervisor.hold_capture(request, deadline) as capture:
            # This attempt identity is assigned by Manager, passed to the
            # pinned capture scope and used only inside the scope that got it.
            def require():
                return capture.require_current(request)

            _check_owner(require, deadline)
            wire = request.wire()
            raw = capture.produce_checkpoint(request, deadline)
            proof = verify_staged_relay_checkpoint(
                self._controller, raw, binding=wire['Binding'], head=wire['Head'], operation_id=request.operation_id,
                state_binding=request.state_binding, secret=capture.secret, attachment_limit=attachment_limit,
                total_limit=total_limit, broker_limit=broker_limit, deadline=deadline,
                require_live=require, open_component=capture.open_component)
            if capture.require_durable_components(request, proof.files, deadline) is not None:
                raise ValueError('Relay checkpoint components were not durably retained')
            with lock(self._controller.relay_recovery.lock_file,
                      timeout=_remaining_relay_host_window(deadline, 'checkpoint')):
                _check_host_locked(self._controller, proof, require, deadline)
                with _checkpoint_transaction(self._path, deadline, create=True) as (database, created):
                    current = None if created else _read_record(database)
                    if current != prior:
                        raise ValueError('Durable Relay checkpoint owner or phase changed')
                    result = _CheckpointRecord(1 if created else prior.revision + 1, 'final', request,
                                               proof.receipt_mac, _manifest_digest(proof.files))
                    _check_owner(require, deadline)
                    protect = getattr(capture, 'protect_publication', None)
                    if protect is not None:
                        protect(request)
                    _write_record(database, prior, result)
                try:
                    _check_owner(require, deadline)
                    bind = getattr(capture, 'bind_final_checkpoint', None)
                    if bind is not None and bind(request, result, deadline) is not None:
                        raise ValueError('Unable to bind retained Relay checkpoint capture')
                except (OSError, ValueError, sqlite3.Error):
                    # Never return a possibly stale publication. The
                    # supervisor keeps the writer stopped if verification or
                    # this separate invalidation fails after commit.
                    with _checkpoint_transaction(self._path, monotonic()+5) as (database, _):
                        _write_record(database, result, replace(result, revision=result.revision + 1, phase='invalid'))
                    raise
            return result

    def resume(self, *, binding, revision, operation_id, deadline):
        if not _relay_observation_integer(revision) or not _hex(operation_id, 32):
            raise ValueError('Invalid Relay checkpoint resumption request')
        expected_scope = _relay_host_binding_scope(binding, 'resume')
        with self._serialized(deadline):
            with _checkpoint_transaction(self._path, deadline) as (database, _):
                prior = _read_record(database)
            if (prior.phase != 'final' or prior.revision != revision or prior.request.operation_id != operation_id
                    or prior.request.binding != expected_scope):
                raise ValueError('Relay checkpoint resumption does not match current final owner')
            request = prior.request
            with self._supervisor.hold_resume(request, deadline) as paused:
                def require():
                    return paused.require_current(request)

                with lock(self._controller.relay_recovery.lock_file,
                          timeout=_remaining_relay_host_window(deadline, 'checkpoint')):
                    _check_host_locked(self._controller, request, require, deadline)
                    with _checkpoint_transaction(self._path, deadline) as (database, _):
                        following = replace(prior, revision=prior.revision + 1, phase='writable')
                        _check_owner(require, deadline)
                        _write_record(database, prior, following)
                # This is the first call allowed to let the runtime write.
                # Any failure from here preserves the durable invalidation.
                _check_owner(require, deadline)
                if paused.resume_writes(request, deadline) is not None:
                    raise ValueError('Unable to resume the exact Relay writer')
                return following

    def record_retirement(self, record, stop_writer, deadline, *, before_commit=None):
        """Only the pinned capture can stop the writer with its fence still held."""
        with self._serialized(deadline):
            if record.phase != 'final' or _read_durable_checkpoint_record(self._controller, deadline) != record:
                raise ValueError('Relay checkpoint retirement does not match the exact final record')
            # A graceful Server shutdown may need the authority responder.
            # Keep resumption serialized, without holding operation.lock here.
            if stop_writer(record.request, deadline) is not None:
                raise ValueError('Relay checkpoint writer retirement was not confirmed')
            with lock(self._controller.relay_recovery.lock_file,
                      timeout=_remaining_relay_host_window(deadline, 'checkpoint retirement')):
                _check_host_checkpoint_scope_locked(self._controller, record.request)
                retired = replace(record, revision=record.revision + 1, phase='retired')
                if before_commit is not None:
                    before_commit(retired, deadline)
                with _checkpoint_transaction(self._path, deadline) as (database, _):
                    _write_record(database, record, retired)
                return retired
