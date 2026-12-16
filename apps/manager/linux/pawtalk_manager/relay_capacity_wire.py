"""Isolated Linux Host capacity control lane; no Relay activation caller.

The socket belongs to the Host service, rather than a particular Server process.
Every exchange must still be pinned to the current Compose process by its caller.
The transport key is ephemeral and independent of the Host record MAC key.
"""

from collections import deque
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import select
import secrets
import socket
import stat
import struct
from threading import Condition
from time import monotonic

from .relay_capacity_records import (CapacityRecordError, ZERO_DIGEST, canonical_bytes,
                                     decode_canonical, decimal, digest, hex_id, mac,
                                     _object_pairs)


COMMAND_DOMAIN = 'pawtalk/relay-capacity/command/v1'
REQUEST_DOMAIN = 'pawtalk/relay-capacity/control-request/v1'
RESPONSE_DOMAIN = 'pawtalk/relay-capacity/control-response/v1'
OBSERVATION_REQUEST_DOMAIN = 'pawtalk/relay-capacity/observation-request/v1'
QUALIFIED_REQUEST_DOMAIN = 'pawtalk/relay-capacity/qualified-request/v1'
BOOTSTRAP_REQUEST_DOMAIN = 'pawtalk/relay-capacity/bootstrap-request/v1'
OPERATOR_PLAN_REQUEST_DOMAIN = 'pawtalk/relay-capacity/operator-plan-request/v1'
INTAKE_PAUSE_REQUEST_DOMAIN = 'pawtalk/relay-capacity/intake-pause-request/v1'
RESTART_F_REQUEST_DOMAIN = 'pawtalk/relay-capacity/restart-f-request/v1'
SCHEMA_REQUEST_DOMAIN = 'pawtalk/relay-capacity/schema-request/v1'
SERVER_MOUNT = '/run/pawtalk/relay-capacity'
RUNTIME_ID_DOMAIN = b'pawtalk/relay-capacity/runtime-instance/v1\n'
SESSION_NONCE_DOMAIN = b'pawtalk/relay-capacity/session-nonce/v1\n'
MAX_FRAME = 4096
MAX_COMMAND = 4096
MAX_EXCHANGE_SECONDS = 5
MAX_DRAIN_SECONDS = 120
_COMMAND_KEYS = frozenset({'wireVersion', 'commandRevision', 'operationID', 'desiredState',
                           'hostAuthorityID', 'authorityEpoch', 'hostAuthorityHead',
                           'relayID', 'relayGeneration', 'capacityRevision', 'policyDigest',
                           'runtimeInstanceID', 'sessionNonce'})
_REQUEST_KEYS = frozenset({'wireVersion', 'kind', 'runtimeInstanceID', 'requestNonce',
                           'commandRevision', 'commandDigest', 'sessionNonce', 'operationID',
                           'state', 'mac'})
_RESPONSE_KEYS = _REQUEST_KEYS | {'command'}
_PROOF_RESPONSE_KEYS = _RESPONSE_KEYS | {'proof'}
_OPERATOR_PLAN_RESPONSE_KEYS = _RESPONSE_KEYS | {'operatorPlan', 'operatorPlanDigest', 'policyDigest'}
_INTAKE_PAUSE_RESPONSE_KEYS = _RESPONSE_KEYS | {'pausedIngress', 'fDigest', 'sDigest', 'cDigest', 'policyDigest'}
_RESTART_F_RESPONSE_KEYS = _RESPONSE_KEYS | {'restart'}
_RESTART_F_FIELDS = {'phase', 'sourceFRevision', 'sourceFOperation', 'sourceFHead',
                     'serverSDigest', 'sourceCRevision', 'sourceCDigest',
                     'brokerBudgetDigest', 'renewOperationID', 'intentDigest'}
_OBSERVATION_REQUEST_KEYS = _REQUEST_KEYS | {'observationNonce', 'observation'}
_QUALIFIED_REQUEST_KEYS = _OBSERVATION_REQUEST_KEYS
_CHALLENGE_RESPONSE_KEYS = _RESPONSE_KEYS | {'observationNonce', 'observationScope'}
_SCHEMA_REQUEST_KEYS = frozenset({'wireVersion', 'kind', 'runtimeInstanceID', 'sessionNonce',
                                  'requestNonce', 'operationID', 'state', 'fRevision',
                                  'fOperation', 'fDigest', 'ddlDigest', 'preparedDigest', 'mac'})
_EMPTY = {'commandRevision': '0', 'commandDigest': ZERO_DIGEST,
          'operationID': ZERO_DIGEST}


class CapacityWireError(ValueError):
    """The neutral Host exchange cannot authorize a Relay state change."""


def neutral_runtime_ids(binding, transport_key):
    """Derive scoped opaque IDs from the exact mounted Compose launch binding."""
    patterns = {'project': r'pawtalk-[a-f0-9]{12}', 'relayId': r'[a-f0-9]{64}',
                'generation': r'[a-f0-9]{64}', 'runtimeId': r'[a-f0-9]{32}'}
    if (type(binding) is not dict or binding.keys() != patterns.keys()
            or type(transport_key) is not bytes or len(transport_key) != 32
            or any(type(binding[name]) is not str or re.fullmatch(pattern, binding[name]) is None
                   for name, pattern in patterns.items())):
        raise CapacityWireError('Invalid neutral capacity runtime binding')
    raw = json.dumps({name: binding[name] for name in patterns},
                     separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return (hashlib.sha256(RUNTIME_ID_DOMAIN + raw).hexdigest(),
            hmac.digest(transport_key, SESSION_NONCE_DOMAIN + raw, 'sha256').hex())


def _check_exact(value, fields):
    if type(value) is not dict or value.keys() != fields:
        raise CapacityWireError('Invalid capacity wire fields')


def command_bytes(command):
    """Return the exact Go C bytes; no policy or Host authority is inferred."""
    _check_exact(command, _COMMAND_KEYS)
    if any(type(value) is not str for value in command.values()) or command['wireVersion'] != '1':
        raise CapacityWireError('Invalid capacity command strings')
    for name in ('commandRevision', 'capacityRevision'):
        decimal(command[name], positive=True)
    for name in _COMMAND_KEYS - {'wireVersion', 'commandRevision', 'capacityRevision', 'desiredState'}:
        hex_id(command[name])
    if command['desiredState'] not in ('DRAIN', 'OPEN'):
        raise CapacityWireError('Invalid capacity command state')
    raw = canonical_bytes(command)
    if len(raw) > MAX_COMMAND:
        raise CapacityWireError('Capacity command exceeds wire limit')
    return raw


def command_digest(command):
    return digest(COMMAND_DOMAIN, command_bytes(command))


def _signed(value, key, domain):
    raw = canonical_bytes(value)
    return {**value, 'mac': mac(key, domain, raw)}


def _verify_signed(value, key, domain, fields):
    _check_exact(value, fields)
    given = hex_id(value['mac'])
    payload = {name: item for name, item in value.items() if name != 'mac'}
    if not hmac.compare_digest(given, mac(key, domain, canonical_bytes(payload))):
        raise CapacityWireError('Capacity transport authentication failed')


def _decode_nullable_observation(raw):
    """Allow JSON null only at observed S/C for first S genesis.

    The common Host record decoder remains string-only. This narrow exception
    preserves exact canonical bytes and duplicate-key rejection before HMAC.
    """
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_object_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                CapacityWireError('Invalid observation JSON constant')))
    except (UnicodeError, json.JSONDecodeError, TypeError) as error:
        raise CapacityWireError('Invalid observation JSON') from error
    _check_exact(value, _OBSERVATION_REQUEST_KEYS)
    if value['kind'] not in ('OBSERVE', 'GET_CAPACITY', 'BOOTSTRAP_CAPACITY', 'GET_OPERATOR_PLAN'):
        raise CapacityWireError('Nullable values are restricted to observed requests')
    observed = value['observation']
    if observed.keys() not in ({'scope', 'f', 's', 'c'},
                               {'scope', 'f', 's', 'c', 'brokerBudgets'}):
        raise CapacityWireError('Invalid observed Server fields')
    if (observed['s'] is not None or observed['c'] is not None):
        raise CapacityWireError('Only a wholly absent initial S/C may be null')

    def strings_only(node):
        return type(node) is str or type(node) is dict and all(
            type(name) is str and strings_only(child) for name, child in node.items())

    strict = dict(value, observation=dict(observed, s='__NULL_S__', c='__NULL_C__'))
    if not strings_only(strict) or canonical_bytes(value) != raw:
        raise CapacityWireError('Noncanonical nullable observation')
    return value


def _read_frame(connection, deadline):
    header = bytearray()
    while len(header) < 4:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise CapacityWireError('Capacity Host exchange expired')
        connection.settimeout(remaining)
        part = connection.recv(4 - len(header))
        if not part:
            break
        header.extend(part)
    if len(header) != 4:
        raise CapacityWireError('Incomplete capacity frame header')
    length = int.from_bytes(header, 'big')
    if not 0 < length <= MAX_FRAME:
        raise CapacityWireError('Capacity frame exceeds limit')
    parts = bytearray()
    while len(parts) < length:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise CapacityWireError('Capacity Host exchange expired')
        connection.settimeout(remaining)
        part = connection.recv(length - len(parts))
        if not part:
            raise CapacityWireError('Incomplete capacity frame body')
        parts.extend(part)
    raw = bytes(parts)
    try:
        return decode_canonical(raw)
    except CapacityRecordError:
        return _decode_nullable_observation(raw)


def _write_frame(connection, record, deadline):
    body = canonical_bytes(record)
    if len(body) > MAX_FRAME:
        raise CapacityWireError('Capacity response exceeds frame limit')
    if monotonic() >= deadline:
        raise CapacityWireError('Capacity Host exchange expired')
    connection.settimeout(deadline - monotonic())
    connection.sendall(len(body).to_bytes(4, 'big') + body)


class NeutralCapacityWire:
    """RAM-only mailbox; integration owns durable P→M→H writes.

    `current_runtime(runtime, session_nonce, peer)` pins a peer and the active
    Host session to the live Compose process. `authorize_open`
    must be an already-qualified, nonblocking Host snapshot predicate: it must
    never wait for Host IPC or operation.lock. Both callbacks run outside the
    mailbox condition; the caller must revalidate before a durable commit.
    """

    def __init__(self, transport_key, current_runtime, authorize_open, proof_provider=None,
                 observation_cache=None, schema_provider=None, observation_guard=None,
                 operator_plan_provider=None, intake_pause_provider=None,
                 restart_f_provider=None):
        if (type(transport_key) is not bytes or len(transport_key) != 32
                or not callable(current_runtime) or not callable(authorize_open)
                or proof_provider is not None and not callable(proof_provider)
                or operator_plan_provider is not None and not callable(operator_plan_provider)
                or intake_pause_provider is not None and not callable(intake_pause_provider)
                or restart_f_provider is not None and not callable(restart_f_provider)
                or schema_provider is not None and not callable(schema_provider)
                or observation_guard is not None and not callable(observation_guard)):
            raise CapacityWireError('Invalid neutral capacity transport owner')
        self.key = transport_key
        self.current_runtime = current_runtime
        self.authorize_open = authorize_open
        self.proof_provider = proof_provider
        self.operator_plan_provider = operator_plan_provider
        self.intake_pause_provider = intake_pause_provider
        self.restart_f_provider = restart_f_provider
        self.observation_cache = observation_cache
        self.schema_provider = schema_provider
        self.observation_guard = observation_guard
        self._condition = Condition()
        self._command = None
        self._epoch = 0
        self._drained = False
        self._seen = set()
        self._recent = deque()

    def publish(self, command):
        command_bytes(command)
        if command['desiredState'] == 'OPEN' and self.authorize_open(command) is not True:
            raise CapacityWireError('Current Host capacity authority is unavailable')
        with self._condition:
            if self._command is not None:
                if self._command != command:
                    raise CapacityWireError('Another capacity command is pending')
                return self._epoch
            self._command = dict(command)
            self._epoch += 1
            self._drained = False
            self._condition.notify_all()
            return self._epoch

    def clear(self, command):
        command_bytes(command)
        with self._condition:
            if self._command != command:
                raise CapacityWireError('Capacity command changed before clearing')
            self._command = None
            self._epoch += 1
            self._drained = False
            self._condition.notify_all()

    def wait_drained(self, command, timeout=MAX_DRAIN_SECONDS, *, ticket=None):
        """Wait outside Manager operation.lock; revalidate authority after return."""
        command_bytes(command)
        if type(timeout) not in (int, float) or not 0 < timeout <= MAX_DRAIN_SECONDS:
            raise CapacityWireError('Invalid capacity drain deadline')
        deadline = monotonic() + timeout
        with self._condition:
            epoch = self._epoch if ticket is None else ticket
            while self._epoch == epoch and self._command == command and not self._drained:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(remaining)
            return self._epoch == epoch and self._command == command and self._drained

    def is_drained(self, command, ticket):
        """Nonblocking exact RAM ACK check for an outer Host operation fence."""
        command_bytes(command)
        with self._condition:
            return self._epoch == ticket and self._command == command and self._drained

    @contextmanager
    def drained_lease(self, command, ticket):
        """Pin one ACK occurrence while Host durably writes A→P→M→H.

        The caller already owns operation.lock. `publish`, `clear` and ACK
        cannot change this mailbox until the lease exits. Callbacks used by
        the Host write must be nonblocking and must not enter this mailbox or
        wait for Server IPC. The ACK wait itself occurs before this lease.
        """
        command_bytes(command)
        with self._condition:
            if self._epoch != ticket or self._command != command or not self._drained:
                raise CapacityWireError('Exact drained command occurrence was lost')
            yield lambda: self._epoch == ticket and self._command == command and self._drained

    def exchange(self, request, peer):
        """Process one authenticated exchange after SO_PEERCRED pinning."""
        if type(request) is not dict:
            raise CapacityWireError('Invalid capacity request')
        if request.get('kind') in ('SCHEMA_PREPARE', 'SCHEMA_CONFIRM'):
            return self._exchange_schema(request, peer)
        if request.get('kind') == 'GET_RESTART_F':
            return self._exchange_restart_f(request, peer)
        observation_kind = request.get('kind') in ('OBSERVE_CHALLENGE', 'OBSERVE')
        kind = request.get('kind')
        _verify_signed(request, self.key,
            OBSERVATION_REQUEST_DOMAIN if kind == 'OBSERVE' else
            BOOTSTRAP_REQUEST_DOMAIN if kind == 'BOOTSTRAP_CAPACITY' else
            OPERATOR_PLAN_REQUEST_DOMAIN if kind == 'GET_OPERATOR_PLAN' else
            INTAKE_PAUSE_REQUEST_DOMAIN if kind == 'GET_INTAKE_PAUSE' else
            QUALIFIED_REQUEST_DOMAIN if kind == 'GET_CAPACITY' else REQUEST_DOMAIN,
            _OBSERVATION_REQUEST_KEYS if kind == 'OBSERVE' else
            _QUALIFIED_REQUEST_KEYS if kind in ('GET_CAPACITY', 'BOOTSTRAP_CAPACITY', 'GET_OPERATOR_PLAN', 'GET_INTAKE_PAUSE') else _REQUEST_KEYS)
        if observation_kind:
            return self._exchange_observation(request, peer)
        if request['wireVersion'] != '1' or request['kind'] not in ('POLL', 'DRAINED', 'GET_CAPACITY', 'BOOTSTRAP_CAPACITY', 'GET_OPERATOR_PLAN', 'GET_INTAKE_PAUSE'):
            raise CapacityWireError('Invalid capacity request kind')
        runtime = hex_id(request['runtimeInstanceID'])
        nonce = hex_id(request['requestNonce'])
        hex_id(request['sessionNonce'], allow_zero=True)
        if not self.current_runtime(runtime, request['sessionNonce'], peer):
            raise CapacityWireError('Stale or foreign Community runtime')
        with self._condition:
            observed = self._command
        if (request['kind'] == 'POLL' and observed is not None
                and observed['runtimeInstanceID'] == runtime
                and observed['sessionNonce'] == request['sessionNonce']
                and observed['desiredState'] == 'OPEN'
                and self.authorize_open(observed) is not True):
            raise CapacityWireError('Current Host capacity authority is unavailable')
        proof = None
        if request['kind'] in ('GET_CAPACITY', 'BOOTSTRAP_CAPACITY', 'GET_OPERATOR_PLAN', 'GET_INTAKE_PAUSE'):
            if (self.proof_provider is None or self.observation_cache is None
                    or request['kind'] == 'GET_OPERATOR_PLAN' and self.operator_plan_provider is None
                    or request['kind'] == 'GET_INTAKE_PAUSE' and self.intake_pause_provider is None
                    or observed is None or observed['desiredState'] != 'OPEN'
                    or observed['runtimeInstanceID'] != runtime or request['state'] != 'OPEN'
                    or request['commandRevision'] != observed['commandRevision']
                    or request['commandDigest'] != command_digest(observed)
                    or request['operationID'] != observed['operationID']
                    or request['sessionNonce'] != observed['sessionNonce']):
                raise CapacityWireError('Capacity proof does not match the current OPEN command')
            with self._condition:
                if self._command is not observed or nonce in self._seen:
                    raise CapacityWireError('Replayed or changed capacity proof request')
                self._seen.add(nonce)
                self._recent.append(nonce)
                if len(self._recent) > 4096:
                    self._seen.remove(self._recent.popleft())
            checked, expiry = self.observation_cache.consume(runtime,
                request['sessionNonce'], peer, request['observationNonce'],
                request['observation'])
            if (request['kind'] == 'BOOTSTRAP_CAPACITY' or
                    request['kind'] == 'GET_OPERATOR_PLAN' and checked['s'] is None):
                # This distinct authenticated request can witness only the
                # initial empty S/C. The durable OPEN_INTENT and F/P/M/H checks
                # remain in proof_provider; this response never opens Relay.
                if (checked['s'] is not None or checked['c'] is not None
                        or observed['capacityRevision'] != '1'):
                    raise CapacityWireError('Bootstrap requires the first absent Server projection')
            elif checked['s'] is None or checked['c'] is None:
                raise CapacityWireError('First Server projection is not witnessed')
            # Keep the independent OPEN gate. Its cached view cannot replace
            # the request-local F/S/C predicates used by the locked proof.
            if self.authorize_open(observed) is not True:
                raise CapacityWireError('Current Host capacity authority is unavailable')
            predicates = self.observation_cache.bound_predicates(runtime,
                request['sessionNonce'], peer, checked, expiry, self.current_runtime)
            proof = self.proof_provider(observed, nonce, peer, predicates)
            if (type(proof) is not dict or proof.get('requestNonce') != nonce
                    or proof.get('commandDigest') != command_digest(observed)
                    or proof.get('kind') != 'CAPACITY_PROOF'):
                raise CapacityWireError('Host capacity proof is unavailable')
            if not self.current_runtime(runtime, request['sessionNonce'], peer):
                raise CapacityWireError('Community runtime changed during proof')
            if request['kind'] == 'GET_OPERATOR_PLAN':
                plan = self.operator_plan_provider(observed, proof, peer, checked)
                if (type(plan) is not dict or plan.keys() !=
                        {'operatorPlan', 'operatorPlanDigest', 'policyDigest'} or
                        plan['policyDigest'] != proof['policyDigest']):
                    raise CapacityWireError('Current v2 operator plan is unavailable')
            if request['kind'] == 'GET_INTAKE_PAUSE':
                if checked['s'] is None or checked['c'] is None:
                    raise CapacityWireError('Intake pause requires current Server S/C')
                pause = self.intake_pause_provider(observed, proof, peer, checked)
                expected = {'pausedIngress': '1', 'fDigest': checked['f']['digest'],
                            'sDigest': checked['s']['capacityHeadDigest'],
                            'cDigest': checked['c']['commandDigest'],
                            'policyDigest': proof['policyDigest']}
                if pause != expected:
                    raise CapacityWireError('Current exact intake pause is unavailable')
        with self._condition:
            if self._command is not observed:
                raise CapacityWireError('Capacity command changed during authorization')
            if request['kind'] not in ('GET_CAPACITY', 'BOOTSTRAP_CAPACITY', 'GET_OPERATOR_PLAN', 'GET_INTAKE_PAUSE'):
                if nonce in self._seen:
                    raise CapacityWireError('Replayed capacity request')
                self._seen.add(nonce)
                self._recent.append(nonce)
                if len(self._recent) > 4096:
                    self._seen.remove(self._recent.popleft())
            command = self._command
            if request['kind'] == 'POLL':
                if (any(request[name] != value for name, value in _EMPTY.items())
                        or request['state'] != 'NONE'):
                    raise CapacityWireError('POLL carries an unauthorized command claim')
                kind = ('COMMAND' if command is not None and
                        command['runtimeInstanceID'] == runtime and
                        command['sessionNonce'] == request['sessionNonce'] else 'IDLE')
            elif request['kind'] in ('GET_CAPACITY', 'BOOTSTRAP_CAPACITY', 'GET_OPERATOR_PLAN', 'GET_INTAKE_PAUSE'):
                if command is not observed:
                    raise CapacityWireError('OPEN command changed during proof construction')
                kind = ('OPERATOR_PLAN' if request['kind'] == 'GET_OPERATOR_PLAN' else
                        'INTAKE_PAUSE' if request['kind'] == 'GET_INTAKE_PAUSE' else 'PROOF')
            else:
                if (command is None or command['desiredState'] != 'DRAIN'
                        or command['runtimeInstanceID'] != runtime or request['state'] != 'CLOSED'
                        or request['commandRevision'] != command['commandRevision']
                        or request['operationID'] != command['operationID']
                        or request['sessionNonce'] != command['sessionNonce']
                        or request['commandDigest'] != command_digest(command)):
                    raise CapacityWireError('DRAINED does not match the current exact command')
                self._drained = True
                self._condition.notify_all()
                kind = 'ACCEPTED'
            active = command if kind == 'COMMAND' else None
            fields = {'wireVersion': '1', 'kind': kind, 'runtimeInstanceID': runtime,
                      'requestNonce': nonce, 'commandRevision': active['commandRevision'] if active else request['commandRevision'],
                      'commandDigest': command_digest(active) if active else request['commandDigest'],
                      'sessionNonce': active['sessionNonce'] if active else request['sessionNonce'],
                      'operationID': active['operationID'] if active else request['operationID'],
                      'state': active['desiredState'] if active else request['state'],
                      'command': active or {}}
            if kind == 'PROOF':
                fields['command'] = {}
                fields['proof'] = proof
            elif kind == 'OPERATOR_PLAN':
                fields['command'] = {}
                fields.update(plan)
            elif kind == 'INTAKE_PAUSE':
                fields['command'] = {}
                fields.update(pause)
            return _signed(fields, self.key, RESPONSE_DOMAIN)

    def _exchange_restart_f(self, request, peer):
        """Issue one Host-journaled F operation to an exact closed runtime."""
        if self.restart_f_provider is None or self.observation_cache is None:
            raise CapacityWireError('Host restart F authority is unavailable')
        _verify_signed(request, self.key, RESTART_F_REQUEST_DOMAIN,
                       _QUALIFIED_REQUEST_KEYS)
        runtime = hex_id(request['runtimeInstanceID'])
        session = hex_id(request['sessionNonce'])
        nonce = hex_id(request['requestNonce'])
        if (request['wireVersion'] != '1' or request['state'] != 'CLOSED' or
                any(request[name] != value for name, value in _EMPTY.items()) or
                self.current_runtime(runtime, session, peer) is not True):
            raise CapacityWireError('Foreign or malformed restart F request')
        with self._condition:
            if self._command is not None or nonce in self._seen:
                raise CapacityWireError('Restart F requires an idle exact process')
            self._seen.add(nonce)
            self._recent.append(nonce)
            if len(self._recent) > 4096:
                self._seen.remove(self._recent.popleft())
        checked, expiry = self.observation_cache.consume(runtime, session, peer,
            request['observationNonce'], request['observation'])
        if checked['s'] is None or checked['c'] is None:
            raise CapacityWireError('Restart F requires existing Server S/C')
        restart = self.restart_f_provider(runtime, session, peer, checked, expiry)
        if restart is not None:
            _check_exact(restart, _RESTART_F_FIELDS)
            if restart['phase'] not in ('INTENT', 'CLOSED'):
                raise CapacityWireError('Invalid Host restart F phase')
            decimal(restart['sourceFRevision'], positive=True)
            decimal(restart['sourceCRevision'], positive=True)
            for name in _RESTART_F_FIELDS - {'phase', 'sourceFRevision', 'sourceCRevision'}:
                hex_id(restart[name])
        if self.current_runtime(runtime, session, peer) is not True:
            raise CapacityWireError('Restart F runtime changed')
        with self._condition:
            if self._command is not None:
                raise CapacityWireError('Capacity command appeared during F renewal')
        fields = {'wireVersion': '1', 'kind': 'RESTART_F' if restart else 'RESTART_NONE',
                  'runtimeInstanceID': runtime, 'requestNonce': nonce,
                  **_EMPTY, 'sessionNonce': session, 'state': 'CLOSED', 'command': {}}
        if restart:
            fields['restart'] = restart
        return _signed(fields, self.key, RESPONSE_DOMAIN)

    def _exchange_schema(self, request, peer):
        """A distinct closed-only lane; the installed owner supplies durable intent."""
        if self.schema_provider is None:
            raise CapacityWireError('Host schema transition is unavailable')
        _verify_signed(request, self.key, SCHEMA_REQUEST_DOMAIN, _SCHEMA_REQUEST_KEYS)
        if request['wireVersion'] != '1' or request['kind'] not in ('SCHEMA_PREPARE', 'SCHEMA_CONFIRM'):
            raise CapacityWireError('Invalid schema transition request')
        for field in ('runtimeInstanceID', 'sessionNonce', 'requestNonce', 'operationID',
                      'fOperation', 'fDigest', 'ddlDigest'):
            hex_id(request[field])
        decimal(request['fRevision'], positive=True)
        hex_id(request['preparedDigest'], allow_zero=True)
        preparing = request['kind'] == 'SCHEMA_PREPARE'
        expected_state = 'ABSENT' if preparing else 'EMPTY'
        if (request['state'] != expected_state or
                (request['preparedDigest'] == ZERO_DIGEST) != preparing or
                not self.current_runtime(request['runtimeInstanceID'], request['sessionNonce'], peer)):
            raise CapacityWireError('Foreign or stale schema transition')
        with self._condition:
            nonce = request['requestNonce']
            if nonce in self._seen:
                raise CapacityWireError('Replayed schema transition')
            self._seen.add(nonce)
            self._recent.append(nonce)
            if len(self._recent) > 4096:
                self._seen.remove(self._recent.popleft())
        result = self.schema_provider(dict(request), peer)
        expected_phase = 'SCHEMA_PREPARED' if preparing else 'SCHEMA_CONFIRMED'
        if (type(result) is not dict or result.get('phase') != expected_phase or
                result.get('operationID') != request['operationID'] or
                result.get('runtimeInstanceID') != request['runtimeInstanceID'] or
                result.get('sessionNonce') != request['sessionNonce'] or
                result.get('fRevision') != request['fRevision'] or
                result.get('fOperation') != request['fOperation'] or
                result.get('fDigest') != request['fDigest'] or
                result.get('ddlDigest') != request['ddlDigest']):
            raise CapacityWireError('Host schema journal did not commit exact operation')
        record_digest = hex_id(result.get('recordDigest'))
        if not self.current_runtime(request['runtimeInstanceID'], request['sessionNonce'], peer):
            raise CapacityWireError('Server changed during schema transition')
        fields = {name: value for name, value in request.items() if name != 'mac'}
        fields['kind'] = result['phase']
        fields['recordDigest'] = record_digest
        return _signed(fields, self.key, RESPONSE_DOMAIN)

    def _exchange_observation(self, request, peer):
        if self.observation_cache is None or request['wireVersion'] != '1':
            raise CapacityWireError('Server observation is unavailable')
        runtime = hex_id(request['runtimeInstanceID'])
        session = hex_id(request['sessionNonce'])
        nonce = hex_id(request['requestNonce'])
        if (request['kind'] not in ('OBSERVE_CHALLENGE', 'OBSERVE')
                or any(request[name] != value for name, value in _EMPTY.items())
                or request['state'] != 'NONE'
                or self.current_runtime(runtime, session, peer) is not True):
            raise CapacityWireError('Foreign or malformed Server observation')
        if self.observation_guard is not None and self.observation_guard() is not True:
            raise CapacityWireError('Host schema confirmation is unavailable')
        with self._condition:
            if nonce in self._seen:
                raise CapacityWireError('Replayed Server observation request')
            self._seen.add(nonce)
            self._recent.append(nonce)
            if len(self._recent) > 4096:
                self._seen.remove(self._recent.popleft())
        if request['kind'] == 'OBSERVE_CHALLENGE':
            challenge = self.observation_cache.challenge(runtime, session, peer)
            kind = 'CHALLENGE'
        else:
            self.observation_cache.observe(runtime, session, peer,
                request['observationNonce'], request['observation'])
            challenge = None
            kind = 'OBSERVED'
        if self.current_runtime(runtime, session, peer) is not True:
            raise CapacityWireError('Server runtime changed during observation')
        fields = {'wireVersion': '1', 'kind': kind, 'runtimeInstanceID': runtime,
                  'requestNonce': nonce, **_EMPTY, 'sessionNonce': session,
                  'state': 'NONE', 'command': {}}
        if challenge is not None:
            fields['observationNonce'] = challenge
            fields['observationScope'] = self.observation_cache.scope()
        return _signed(fields, self.key, RESPONSE_DOMAIN)

    def serve_connection(self, connection):
        with connection:
            deadline = monotonic() + MAX_EXCHANGE_SECONDS
            try:
                if not hasattr(socket, 'SO_PEERCRED'):
                    raise CapacityWireError('Linux peer credentials unavailable')
                pid, uid, gid = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if uid != 65532 or gid != 65532 or pid <= 1:
                    raise CapacityWireError('Foreign capacity socket peer')
                _write_frame(connection, self.exchange(_read_frame(connection, deadline), (pid, uid, gid)), deadline)
            except (OSError, ValueError, CapacityRecordError):
                return


@contextmanager
def neutral_capacity_listener(runtime_root, server_gid=65532):
    """Create a process-neutral socket in a dedicated mount directory.

    The supervisor owns this context. It may attach multiple successive Server
    process lifetimes; a lost listener never grants Relay access. The caller
    must pin each SO_PEERCRED pid to its current Compose container.
    """
    if os.name != 'posix' or os.geteuid() != 0 or server_gid != 65532:
        raise CapacityWireError('Linux root Host authority is required')
    root = Path(runtime_root).absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root_fd = os.open(root, flags)
    try:
        info = os.fstat(root_fd)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise CapacityWireError('Untrusted neutral runtime root')
        # A persistent directory inode keeps an existing Docker bind mount
        # connected when this Host service restarts. Only the socket/key rotate.
        owner_fd = os.open('capacity-owner.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                           0o600, dir_fd=root_fd)
        try:
            owner = os.fstat(owner_fd)
            if (not stat.S_ISREG(owner.st_mode) or owner.st_uid != 0 or owner.st_nlink != 1
                    or stat.S_IMODE(owner.st_mode) != 0o600):
                raise CapacityWireError('Untrusted neutral Host owner lock')
            try:
                fcntl.flock(owner_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CapacityWireError('Another neutral Host listener owns the mount') from error
            try:
                os.mkdir('capacity', 0o700, dir_fd=root_fd)
                fresh = True
            except FileExistsError:
                fresh = False
            directory = root / 'capacity'
            directory_fd = os.open('capacity', flags, dir_fd=root_fd)
            try:
                run = os.fstat(directory_fd)
                if fresh:
                    os.fchown(directory_fd, 0, server_gid)
                    os.fchmod(directory_fd, 0o750)
                elif (run.st_uid != 0 or run.st_gid != server_gid
                      or stat.S_IMODE(run.st_mode) != 0o750):
                    raise CapacityWireError('Untrusted retained neutral mount')
                for name, kind in (('capacity.sock', stat.S_ISSOCK), ('runtime.key', stat.S_ISREG)):
                    try:
                        old = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if old.st_uid != 0 or old.st_nlink != 1 or not kind(old.st_mode):
                        raise CapacityWireError('Untrusted retained neutral endpoint')
                    os.unlink(name, dir_fd=directory_fd)
                key = secrets.token_bytes(32)
                key_fd = os.open('runtime.key', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=directory_fd)
                try:
                    if os.write(key_fd, key) != 32:
                        raise CapacityWireError('Short neutral runtime key write')
                    os.fchown(key_fd, 0, server_gid)
                    os.fchmod(key_fd, 0o640)
                finally:
                    os.close(key_fd)
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    listener.bind(f'/proc/self/fd/{directory_fd}/capacity.sock')
                    endpoint_fd = os.open('capacity.sock', os.O_PATH | os.O_NOFOLLOW, dir_fd=directory_fd)
                    try:
                        if not stat.S_ISSOCK(os.fstat(endpoint_fd).st_mode):
                            raise CapacityWireError('Invalid neutral runtime socket')
                        endpoint = f'/proc/self/fd/{endpoint_fd}'
                        os.chown(endpoint, 0, server_gid)
                        os.chmod(endpoint, 0o660)
                    finally:
                        os.close(endpoint_fd)
                    listener.listen(4)
                    yield directory, listener, key
                finally:
                    listener.close()
            finally:
                for name in ('capacity.sock', 'runtime.key'):
                    try:
                        os.unlink(name, dir_fd=directory_fd)
                    except FileNotFoundError:
                        pass
                os.close(directory_fd)
        finally:
            os.close(owner_fd)
    finally:
        os.close(root_fd)


def neutral_compose_mount(directory):
    """Opt-in Compose fragment only; callers must preserve Community command."""
    directory = Path(directory)
    if not directory.is_absolute() or directory.name != 'capacity' or directory.resolve(strict=True) != directory:
        raise CapacityWireError('Invalid neutral capacity mount source')
    run = directory.stat()
    key = (directory / 'runtime.key').lstat()
    endpoint = (directory / 'capacity.sock').lstat()
    if (not stat.S_ISDIR(run.st_mode) or run.st_uid != 0 or run.st_gid != 65532
            or stat.S_IMODE(run.st_mode) != 0o750 or not stat.S_ISREG(key.st_mode)
            or key.st_uid != 0 or key.st_gid != 65532 or stat.S_IMODE(key.st_mode) != 0o640
            or not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != 0
            or endpoint.st_gid != 65532 or stat.S_IMODE(endpoint.st_mode) != 0o660):
        raise CapacityWireError('Untrusted neutral capacity mount source')
    return {'services': {'server': {'volumes': [{'type': 'bind', 'source': str(directory),
             'target': SERVER_MOUNT, 'read_only': True, 'bind': {'create_host_path': False}}]}}}


def serve_neutral_capacity_process(listener, wire, process, cancellation):
    """Serve only the pidfd-pinned Compose process; caller owns all lifetimes.

    A matching UID/GID is insufficient because another unprivileged process
    could connect to the socket. The Host compares the kernel peer PID to the
    exact process attached through Docker and keeps its pidfd live throughout
    each exchange. Closing the service or losing the process cannot grant OPEN.
    """
    if not isinstance(wire, NeutralCapacityWire) or not callable(getattr(cancellation, 'is_set', None)):
        raise CapacityWireError('Unqualified neutral capacity process service')
    process.require_live()
    process_fd, listener_fd = process.fileno(), listener.fileno()
    if process_fd < 0 or listener_fd < 0 or process_fd == listener_fd:
        raise CapacityWireError('Invalid neutral capacity process descriptors')
    listener.setblocking(False)
    watcher = select.poll()
    watcher.register(process_fd, select.POLLIN)
    watcher.register(listener_fd, select.POLLIN)
    while not cancellation.is_set():
        events = dict(watcher.poll(200))
        if process_fd in events or events.get(listener_fd, 0) & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
            return
        if not events.get(listener_fd, 0) & select.POLLIN:
            continue
        process.require_live()
        try:
            connection, _ = listener.accept()
        except BlockingIOError:
            continue
        with connection:
            try:
                peer = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if peer != process.peer:
                    continue
                process.require_live()
                wire.serve_connection(connection)
                process.require_live()
            except (OSError, ValueError):
                continue
