"""Host-owned Relay deny evidence. This store has no legacy protocol entry point."""
import hashlib
import hmac
import json
import re
from pathlib import Path

from .config import atomic, lock
from .controller import (RelayRecoveryAuthority, _relay_authority_head, _relay_authority_quarantined,
                         _relay_host_mac, _relay_reset_intent, _require_relay_host_secret)
from .release import RELAY_DENY_POLICY_FILE, RELAY_DENY_POLICY_MARKER, _read_relay_file, loads


_DOMAIN = 'pawtalk-manager-relay-deny-policy-v1'
_HEX = re.compile(r'[a-f0-9]{64}')
_PROJECT = re.compile(r'pawtalk-[a-f0-9]{12}')
_MAX_INTEGER = (1 << 53) - 1
# Match the Server's separate moderation row allowance. Each canonical row
# consumes at most 109 bytes, including its delimiter.
_MAX_ROWS = 100_000
_MAX_BYTES = 12_000_000


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def deny_policy_digest(rows):
    return hashlib.sha256(_encoded(rows).encode('ascii')).hexdigest()


def _id(value):
    return isinstance(value, str) and _HEX.fullmatch(value) is not None


def _integer(value, minimum=1):
    return type(value) is int and minimum <= value <= _MAX_INTEGER


def _rows(rows, limit):
    if type(rows) is not list or len(rows) > limit:
        raise ValueError('Invalid Relay deny policy size')
    previous = ''
    validated = []
    for row in rows:
        if (type(row) is not list or len(row) != 4 or not _id(row[0]) or row[0] <= previous
                or type(row[1]) is not bool or not _integer(row[2]) or not _integer(row[3])):
            raise ValueError('Invalid Relay deny policy row')
        previous = row[0]
        validated.append(row.copy())
    return validated


def _apply_change(rows, change, limit):
    if change is None:
        return rows
    if (type(change) is not dict or set(change) != {'profileId', 'expectedRevision', 'banned', 'changedAtMs'}
            or not _id(change['profileId']) or not _integer(change['expectedRevision'], 0)
            or type(change['banned']) is not bool or not _integer(change['changedAtMs'])):
        raise ValueError('Invalid Relay deny policy change')
    profile, expected = change['profileId'], change['expectedRevision']
    entries = {row[0]: row for row in rows}
    old = entries.get(profile, [profile, False, 0, 0])
    if old[2] != expected or old[1] == change['banned'] or change['changedAtMs'] < old[3]:
        raise ValueError('Relay deny policy revision changed')
    entries[profile] = [profile, change['banned'], expected + 1, change['changedAtMs']]
    return _rows([entries[key] for key in sorted(entries)], limit)


class RelayDenyPolicy:
    """Protected Manager state scoped to one registered Relay installation.

    The key belongs to protected Host storage, independent of Server and the
    short-lived runtime key. A negotiated caller must verify the live Server
    projection and authorize the operator before supplying a proposed change.
    No upgrade, reset, or runtime path calls this store before negotiation.

    Stage the projection before Host PREPARE. Advance it only after the actual
    Host Anchor commits the exact successor. An already staged transition can
    be retried exactly. Any other operation fails closed until reconciliation.
    """

    def __init__(self, directory, project, relay_id, key, *, max_rows):
        if (not isinstance(project, str) or not _PROJECT.fullmatch(project) or not _id(relay_id)
                or type(max_rows) is not int or not 1 <= max_rows <= _MAX_ROWS):
            raise ValueError('Invalid Relay deny policy scope')
        _require_relay_host_secret(key, 'deny policy')
        self._authority = RelayRecoveryAuthority(directory)
        self._path = Path(directory) / RELAY_DENY_POLICY_FILE
        self._marker = Path(directory) / RELAY_DENY_POLICY_MARKER
        self._project = project
        self._relay_id = relay_id
        self._key = key
        self._max_rows = max_rows

    def establish_verified(self, generation, checkpoint, rows, policy_digest):
        """Explicit first activation with independently verified, current rows.

        Calling this after evidence loss requires a separate verified recovery
        procedure. Neither a missing file nor a Server backup authorizes it.
        """
        checkpoint = _relay_authority_head(checkpoint)
        rows = _rows(rows, self._max_rows)
        if deny_policy_digest(rows) != policy_digest:
            raise ValueError('Relay deny policy does not match the verified projection')
        self._authority._require_admin()
        with lock(self._authority.lock_file, timeout=5):
            self._require_confirmed_anchor(generation, checkpoint)
            for path in (self._marker, self._path):
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue
                raise ValueError('Relay deny policy already activated')
            # A partial first publication must enter verified recovery, even
            # when the actual policy file never appeared.
            atomic(self._marker, self._activation())
            self._save({'schema': 1, 'project': self._project, 'relayId': self._relay_id,
                        'generation': generation, 'head': checkpoint, 'rows': rows, 'pending': None})

    def current(self, generation, checkpoint):
        """Read only a clean projection matching the independent Host Anchor."""
        checkpoint = _relay_authority_head(checkpoint)
        self._authority._require_admin()
        with lock(self._authority.lock_file, timeout=5):
            state = self._read()
            self._require_confirmed_anchor(generation, checkpoint)
            if state['generation'] != generation or state['head'] != checkpoint or state['pending'] is not None:
                raise ValueError('Relay deny policy requires reconciliation')
            return self._projection(state['rows'])

    def prepare(self, generation, predecessor, successor, policy_digest, *, change=None):
        """Stage a single CAS moderation change or a head advance with unchanged policy."""
        return self._prepare(generation, predecessor, generation, successor, policy_digest, change)

    def prepare_reset(self, previous_generation, predecessor, generation, successor, policy_digest):
        """Seal the same Relay's policy for an independently authorized reset."""
        if generation == previous_generation:
            raise ValueError('Relay deny policy reset requires a new generation')
        return self._prepare(previous_generation, predecessor, generation, successor, policy_digest, None)

    def _staged_reset_rows_locked(self, previous_generation, predecessor, generation, successor, policy_digest):
        state = self._read()
        proposed = {'generation': generation, 'head': successor, 'policyDigest': policy_digest, 'change': None}
        if (state['generation'] != previous_generation or state['head'] != predecessor or
                state['pending'] != proposed or generation == previous_generation):
            raise ValueError('Missing exact staged Relay deny policy')
        return self._pending_rows(state, proposed)

    def _prepare(self, previous_generation, predecessor, generation, successor, policy_digest, change):
        predecessor, successor = _relay_authority_head(predecessor), _relay_authority_head(successor)
        if type(change) is dict:
            change = change.copy()
        proposed = {'generation': generation, 'head': successor, 'policyDigest': policy_digest, 'change': change}
        self._authority._require_admin()
        with lock(self._authority.lock_file, timeout=5):
            state = self._read()
            if state['generation'] != previous_generation or state['head'] != predecessor:
                raise ValueError('Relay deny policy predecessor changed')
            if state['pending'] not in (None, proposed):
                raise ValueError('Another Relay deny policy transition is pending')
            rows = self._pending_rows(state, proposed)
            anchor = self._anchor(previous_generation)
            if (_relay_authority_head(anchor['committed']) != predecessor
                    or anchor['pending'] not in (None, successor)):
                raise ValueError('Relay deny policy does not match the pending Host Anchor')
            if generation == previous_generation:
                if _relay_authority_quarantined(anchor) or 'reset' in anchor:
                    raise ValueError('Relay deny policy authority is quarantined')
                if anchor['pending'] is not None and state['pending'] is None:
                    raise ValueError('Host PREPARE has no staged deny policy')
            else:
                if not _relay_authority_quarantined(anchor) or anchor['pending'] is not None:
                    raise ValueError('Relay deny policy reset requires clean quarantine')
                if 'reset' in anchor:
                    intent = _relay_reset_intent(anchor)
                    if (state['pending'] is None or intent['relayId'] != self._relay_id
                            or intent['generation'] != generation or intent['head'] != successor):
                        raise ValueError('Relay deny policy reset does not match the Host intent')
            if state['pending'] is None:
                state['pending'] = proposed
                self._save(state)
            return self._projection(rows)

    def reconcile_committed(self, generation, checkpoint):
        """Complete an interrupted publication with exact committed Host evidence."""
        checkpoint = _relay_authority_head(checkpoint)
        self._authority._require_admin()
        with lock(self._authority.lock_file, timeout=5):
            state = self._read()
            self._require_confirmed_anchor(generation, checkpoint)
            pending = state['pending']
            if pending is None:
                if state['generation'] != generation or state['head'] != checkpoint:
                    raise ValueError('Relay deny policy checkpoint changed')
                return self._projection(state['rows'])
            if pending['generation'] != generation or pending['head'] != checkpoint:
                raise ValueError('Relay deny policy transition remains unverified')
            rows = self._pending_rows(state, pending)
            state.update(generation=generation, head=checkpoint, rows=rows, pending=None)
            self._save(state)
            return self._projection(rows)

    def _anchor(self, generation):
        if not _id(generation):
            raise ValueError('Invalid Relay deny policy generation')
        anchor = self._authority._read_scoped(self._project, generation, require_artifact=True,
                                              relay_id=self._relay_id)['authority']
        if anchor.get('relayId') != self._relay_id or 'genesisAvailable' in anchor:
            raise ValueError('Relay deny policy requires a registered Host Anchor')
        return anchor

    def _require_confirmed_anchor(self, generation, checkpoint):
        anchor = self._anchor(generation)
        if (_relay_authority_quarantined(anchor) or 'reset' in anchor or anchor['pending'] is not None
                or _relay_authority_head(anchor['committed']) != checkpoint):
            raise ValueError('Relay deny policy has no exact committed Host Anchor')

    def _pending_rows(self, state, pending):
        if (type(pending) is not dict or set(pending) != {'generation', 'head', 'policyDigest', 'change'}
                or not _id(pending['generation']) or not _id(pending['policyDigest'])):
            raise ValueError('Invalid pending Relay deny policy')
        successor = _relay_authority_head(pending['head'])
        predecessor = state['head']
        reset = pending['generation'] != state['generation']
        revision = 1 if reset else predecessor['revision'] + 1
        if (successor['revision'] != revision or successor['operation'] == predecessor['operation']
                or (reset and pending['change'] is not None)):
            raise ValueError('Invalid Relay deny policy successor')
        rows = _apply_change(state['rows'], pending['change'], self._max_rows)
        if deny_policy_digest(rows) != pending['policyDigest']:
            raise ValueError('Relay deny policy successor projection changed')
        return rows

    def _read(self):
        try:
            marker = _read_relay_file(self._marker, 1024, 'Relay deny policy activation')
            if marker is None or not hmac.compare_digest(marker, self._activation()):
                raise ValueError('Missing or invalid Relay deny policy activation')
            raw = _read_relay_file(self._path, _MAX_BYTES, 'Relay deny policy')
            if raw is None:
                raise ValueError('Missing Relay deny policy')
            envelope = loads(raw.decode('ascii'))
            if type(envelope) is not dict or set(envelope) != {'state', 'mac'} or not _id(envelope['mac']):
                raise ValueError('Invalid Relay deny policy envelope')
            state = envelope['state']
            if not hmac.compare_digest(envelope['mac'], self._mac(state)):
                raise ValueError('Relay deny policy authentication failed')
            if (type(state) is not dict or set(state) != {'schema', 'project', 'relayId', 'generation', 'head', 'rows', 'pending'}
                    or type(state['schema']) is not int or state['schema'] != 1 or state['project'] != self._project
                    or state['relayId'] != self._relay_id or not _id(state['generation'])
                    or raw != self._encode_envelope(state, envelope['mac'])):
                raise ValueError('Invalid Relay deny policy state')
            _relay_authority_head(state['head'])
            _rows(state['rows'], self._max_rows)
            if state['pending'] is not None:
                self._pending_rows(state, state['pending'])
            return state
        except (OSError, ValueError, RecursionError) as error:
            raise ValueError('Relay deny policy evidence unavailable') from error

    def _mac(self, state):
        return _relay_host_mac(self._key, _DOMAIN, (_encoded(state),))

    def _activation(self):
        state = {'schema': 1, 'project': self._project, 'relayId': self._relay_id}
        mac = _relay_host_mac(self._key, _DOMAIN + '-activation', (_encoded(state),))
        return self._encode_envelope(state, mac)

    @staticmethod
    def _encode_envelope(state, mac):
        return (_encoded({'state': state, 'mac': mac}) + '\n').encode('ascii')

    def _save(self, state):
        raw = self._encode_envelope(state, self._mac(state))
        if len(raw) > _MAX_BYTES:
            raise ValueError('Relay deny policy is too large')
        atomic(self._path, raw)

    @staticmethod
    def _projection(rows):
        return {'policyDigest': deny_policy_digest(rows), 'rows': rows}
