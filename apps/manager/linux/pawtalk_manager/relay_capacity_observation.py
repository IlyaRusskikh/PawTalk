"""Short-lived, process-pinned Server F/budget/S/C observations for EAR-23.

An observation is a prerequisite to Host decisions, not a lease on Server
state. The Server must recheck F and S/C in its writer transaction before OPEN.
The first Host capacity policy requires both pinned broker budgets in this
same verified snapshot.
"""

from collections import OrderedDict
from copy import deepcopy
from threading import Lock
from time import monotonic
import secrets

from .relay_capacity_records import ZERO_DIGEST, decimal, hex_id
from .relay_capacity_wire import CapacityWireError, command_bytes, command_digest


_F_FIELDS = {'revision', 'operation', 'digest'}
_S_FIELDS = {'schemaVersion', 'hostAuthorityID', 'authorityEpoch', 'relayID',
             'relayGeneration', 'capacityRevision', 'policyDigest', 'capacityHeadDigest'}
_C_FIELDS = {'commandRevision', 'commandDigest', 'command'}
_SCOPE_FIELDS = {'hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration'}
_DEVICE_BUDGET_FIELDS = {'streamID', 'maxRecords', 'maxBytes', 'payloadOverheadBytes', 'markerBytes'}
_FIRST_BUDGET_FIELDS = {'maxEnvelopeBytes', 'maxReservedBytes', 'maxReservations',
                        'maxRetainedReservations', 'resolutions'}
MAX_AGE = 5
MAX_CHALLENGES = 256


def validate_observation(value, *, scope=None):
    if (type(value) is not dict or value.keys() not in
            ({'scope', 'f', 's', 'c'}, {'scope', 'f', 's', 'c', 'brokerBudgets'})):
        raise CapacityWireError('Invalid Server observation fields')
    broker_budgets = value.get('brokerBudgets')
    if 'brokerBudgets' in value:
        if type(broker_budgets) is not dict or broker_budgets.keys() not in (
                {'state'}, {'state', 'device', 'firstContact'}):
            raise CapacityWireError('Invalid broker budget observation')
        state = broker_budgets['state']
        if state == 'ABSENT':
            if broker_budgets.keys() != {'state'}:
                raise CapacityWireError('Absent broker budget has unexpected fields')
        elif state == 'PINNED':
            if broker_budgets.keys() != {'state', 'device', 'firstContact'}:
                raise CapacityWireError('Pinned broker budget is incomplete')
            device, first = broker_budgets['device'], broker_budgets['firstContact']
            if (type(device) is not dict or device.keys() != _DEVICE_BUDGET_FIELDS or
                    type(first) is not dict or first.keys() != _FIRST_BUDGET_FIELDS):
                raise CapacityWireError('Invalid broker budget fields')
            if (type(device['streamID']) is not str or
                    not device['streamID'].startswith('PAWTALK_MAILBOX_') or
                    len(device['streamID']) != len('PAWTALK_MAILBOX_') + 64):
                raise CapacityWireError('Invalid broker stream')
            hex_id(device['streamID'][len('PAWTALK_MAILBOX_'):])
            numbers = {name: decimal(device[name], positive=True) for name in
                       _DEVICE_BUDGET_FIELDS - {'streamID'}}
            first_numbers = {name: decimal(first[name], positive=name != 'maxRetainedReservations')
                             for name in _FIRST_BUDGET_FIELDS - {'resolutions'}}
            if (first['resolutions'] not in ('0', '1') or
                    numbers['payloadOverheadBytes'] >= numbers['maxBytes'] or
                    numbers['markerBytes'] > numbers['maxBytes'] or
                    first_numbers['maxReservedBytes'] < first_numbers['maxEnvelopeBytes'] or
                    first_numbers['maxEnvelopeBytes'] >
                    numbers['maxBytes'] - numbers['payloadOverheadBytes']):
                raise CapacityWireError('Invalid broker budget bounds')
            retained = max(first_numbers['maxReservations'], first_numbers['maxRetainedReservations'])
            records = retained * (2 if first['resolutions'] == '1' else 1)
            capacity = (first_numbers['maxReservedBytes'] +
                        first_numbers['maxReservations'] * numbers['payloadOverheadBytes'] +
                        records * numbers['markerBytes'])
            if records > 2**63 - 1 or capacity > 2**63 - 1:
                raise CapacityWireError('Broker budget overflows Server capacity')
        else:
            raise CapacityWireError('Invalid broker budget state')
    observed_scope = value['scope']
    if type(observed_scope) is not dict or observed_scope.keys() != _SCOPE_FIELDS:
        raise CapacityWireError('Invalid observed Server scope')
    for field in _SCOPE_FIELDS:
        hex_id(observed_scope[field])
    if scope is not None and observed_scope != scope:
        raise CapacityWireError('Observed Server scope changed')
    f, s, c = value['f'], value['s'], value['c']
    if type(f) is not dict or f.keys() != _F_FIELDS:
        raise CapacityWireError('Invalid observed Server F')
    decimal(f['revision'], positive=True)
    hex_id(f['operation'])
    hex_id(f['digest'])
    if (s is None) != (c is None):
        raise CapacityWireError('Server S/C observation is incomplete')
    if s is not None:
        if type(s) is not dict or s.keys() != _S_FIELDS or s['schemaVersion'] != '1':
            raise CapacityWireError('Invalid observed Server S')
        for field in ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                      'policyDigest', 'capacityHeadDigest'):
            hex_id(s[field])
        decimal(s['capacityRevision'], positive=True)
        if type(c) is not dict or c.keys() != _C_FIELDS:
            raise CapacityWireError('Invalid observed Server C')
        decimal(c['commandRevision'], positive=True)
        hex_id(c['commandDigest'])
        command_bytes(c['command'])
        if (c['command']['commandRevision'] != c['commandRevision']
                or command_digest(c['command']) != c['commandDigest']
                or any(c['command'][field] != s[field] for field in
                       ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration',
                        'capacityRevision', 'policyDigest'))):
            raise CapacityWireError('Observed Server S/C diverged')
        if scope is not None and any(s[field] != scope[field] for field in _SCOPE_FIELDS):
            raise CapacityWireError('Observed Server S/C belongs to another Host scope')
    checked = {'scope': dict(observed_scope), 'f': dict(f), 's': None if s is None else dict(s),
               'c': None if c is None else {'commandRevision': c['commandRevision'],
                                           'commandDigest': c['commandDigest'],
                                           'command': dict(c['command'])}}
    if 'brokerBudgets' in value:
        checked['brokerBudgets'] = deepcopy(broker_budgets)
    return checked


class CapacityObservationCache:
    """One-use Host challenges and bounded RAM-only exact observations."""

    def __init__(self, scope_provider, *, clock=monotonic):
        if not callable(clock) or not callable(scope_provider):
            raise CapacityWireError('Invalid scoped observation owner')
        self.scope_provider = scope_provider
        self.initial_scope = self.scope()
        self.clock = clock
        self._lock = Lock()
        self._challenges = OrderedDict()
        self._observed = None
        self._issue_seq = 0
        self._accepted_seq = 0

    def challenge(self, runtime, session, peer):
        hex_id(runtime)
        hex_id(session)
        scope = self.scope()
        with self._lock:
            now = self.clock()
            self._expire(now)
            nonce = secrets.token_hex(32)
            self._issue_seq += 1
            self._challenges[nonce] = (runtime, session, peer, now, scope, self._issue_seq)
            while len(self._challenges) > MAX_CHALLENGES:
                self._challenges.popitem(last=False)
            return nonce

    def observe(self, runtime, session, peer, nonce, value):
        self.consume(runtime, session, peer, nonce, value)

    def consume(self, runtime, session, peer, nonce, value):
        """Consume one challenge and return exact request-local evidence and expiry."""
        hex_id(nonce)
        with self._lock:
            now = self.clock()
            original = self._challenges.pop(nonce, None)
            if (original is None or original[:3] != (runtime, session, peer)
                    or now < original[3] or now - original[3] > MAX_AGE):
                raise CapacityWireError('Server observation challenge expired or changed')
        current_scope = self.scope()
        if current_scope != original[4]:
            raise CapacityWireError('Installed Host scope changed after challenge')
        checked = validate_observation(value, scope=current_scope)
        with self._lock:
            if original[5] <= self._accepted_seq:
                raise CapacityWireError('Older Server observation cannot replace a newer snapshot')
            self._accepted_seq = original[5]
            self._observed = (runtime, session, peer, now, checked)
        return deepcopy(checked), original[3] + MAX_AGE

    def snapshot(self, runtime, session, peer):
        self.scope()
        with self._lock:
            now = self.clock()
            observed = self._observed
            if (observed is None or observed[:3] != (runtime, session, peer)
                    or now < observed[3] or now - observed[3] > MAX_AGE):
                return None
            return deepcopy(observed[4])

    def scope(self):
        value = self.scope_provider()
        if type(value) is not dict or value.keys() != _SCOPE_FIELDS:
            raise CapacityWireError('Current installed Host scope is unavailable')
        for item in value.values():
            hex_id(item)
        if hasattr(self, 'initial_scope') and value != self.initial_scope:
            raise CapacityWireError('Installed Host scope changed')
        return dict(value)

    def predicates(self, peer, current_runtime):
        """Nonblocking callbacks; current_runtime must pin the live peer PID."""
        if not callable(current_runtime):
            raise CapacityWireError('Missing live Server runtime verifier')

        def exact(command):
            runtime, session = command['runtimeInstanceID'], command['sessionNonce']
            if current_runtime(runtime, session, peer) is not True:
                return None
            observed = self.snapshot(runtime, session, peer)
            return observed if current_runtime(runtime, session, peer) is True else None

        def live_f(command, head, candidate_peer):
            if candidate_peer != peer:
                return False
            observation = exact(command)
            return observation is not None and observation['f'] == {
                'revision': str(head['revision']), 'operation': head['operation'],
                'digest': head['digest']}

        def server_c(command, revision, digest):
            observation = exact(command)
            if observation is None:
                return False
            c = observation['c']
            return ((str(revision), digest) == ('0', ZERO_DIGEST) if c is None else
                    (c['commandRevision'], c['commandDigest']) == (str(revision), digest))

        def server_s(command, projection):
            observation = exact(command)
            return observation is not None and observation['s'] == projection

        return live_f, server_c, server_s

    def bound_predicates(self, runtime, session, peer, observation, expiry, current_runtime):
        """Predicates for one authenticated GET; concurrent observations cannot replace them."""
        if not callable(current_runtime) or type(expiry) not in (int, float):
            raise CapacityWireError('Invalid bound Server observation')
        checked = validate_observation(observation, scope=self.scope())

        def exact(command):
            now = self.clock()
            if (command['runtimeInstanceID'] != runtime or command['sessionNonce'] != session
                    or now < expiry - MAX_AGE or now > expiry
                    or current_runtime(runtime, session, peer) is not True):
                return None
            return checked if current_runtime(runtime, session, peer) is True else None

        def live_f(command, head, candidate_peer):
            observed = exact(command) if candidate_peer == peer else None
            return observed is not None and observed['f'] == {
                'revision': str(head['revision']), 'operation': head['operation'],
                'digest': head['digest']}

        def server_c(command, revision, digest):
            observed = exact(command)
            if observed is None:
                return False
            c = observed['c']
            return ((str(revision), digest) == ('0', ZERO_DIGEST) if c is None else
                    (c['commandRevision'], c['commandDigest']) == (str(revision), digest))

        def server_s(command, projection):
            observed = exact(command)
            return observed is not None and observed['s'] == projection

        return live_f, server_c, server_s

    def _expire(self, now):
        for nonce, (_, _, _, created, _, _) in tuple(self._challenges.items()):
            if now < created or now - created > MAX_AGE:
                del self._challenges[nonce]
