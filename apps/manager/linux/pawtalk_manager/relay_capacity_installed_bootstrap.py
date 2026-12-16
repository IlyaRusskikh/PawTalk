"""Explicit empty Linux Host capacity initialization for one pinned Server.

Only completed, independently witnessed phases may be continued after a
crash. Partial command or store files remain quarantined. No policy, command
or Relay OPEN is created here.
"""

from .controller import RelayRecoveryAuthority
from .platforms import sync_directory
from .relay_capacity_anchor import CapacityAnchorJournal, ANCHOR_FILE
from .relay_capacity_command_journal import CapacityCommandJournal, canonical_command_root
from .relay_capacity_identity import COMMAND_VIRGIN, canonical_schema_root
from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
from .relay_capacity_schema_journal import CapacitySchemaJournal
from .relay_capacity_store import CapacityStore, CapacityUnavailable, _read_file, _root
from .relay_capacity_wire import NeutralCapacityWire, neutral_runtime_ids
from .release import RELAY_DENY_POLICY_PROTOCOL


def initialize_installed_empty_capacity(control_root, process, binding, wire):
    """Create C, P/M/H, A after exact F and empty Server S/C.

    An empty authenticated C journal and surviving one-use witness prove that
    no first DRAIN_INTENT was issued. Missing or torn members of a started
    phase are never silently repaired or replaced.
    """
    if not isinstance(wire, NeutralCapacityWire) or wire.observation_cache is None:
        raise CapacityUnavailable('Installed capacity observation is unavailable')
    identity = InstalledCapacityHostIdentity(control_root)
    scope = identity.current_scope()
    runtime, session = neutral_runtime_ids(binding, wire.key)
    peer = process.peer
    if (scope['relayID'] != binding['relayId'] or
            scope['relayGeneration'] != binding['generation'] or
            wire.current_runtime(runtime, session, peer) is not True):
        raise CapacityUnavailable('Installed capacity runtime changed')
    schema = CapacitySchemaJournal(identity.control_root, identity.record['project'], identity)

    def require_current():
        process.require_live()
        if identity.current_scope() != scope or wire.current_runtime(runtime, session, peer) is not True:
            raise CapacityUnavailable('Installed Host scope changed')
        records = schema.read()
        if (len(records) != 2 or records[-1]['phase'] != 'SCHEMA_CONFIRMED' or
                records[-1]['relayID'] != binding['relayId'] or
                records[-1]['relayGeneration'] != binding['generation']):
            raise CapacityUnavailable('First Server schema is unconfirmed')
        observed = wire.observation_cache.snapshot(runtime, session, peer)
        budgets = None if observed is None else observed.get('brokerBudgets')
        if (observed is None or observed['s'] is not None or observed['c'] is not None or
                type(budgets) is not dict or budgets.get('state') not in ('ABSENT', 'PINNED') or
                budgets.get('state') == 'ABSENT' and budgets.keys() != {'state'}):
            raise CapacityUnavailable('Fresh Server broker state and empty S/C are unavailable')
        recovery = RelayRecoveryAuthority(identity.control_root)
        floor = recovery._read(identity.record['project'], binding['generation'],
                               require_artifact=True, relay_id=binding['relayId'])
        authority = floor['authority']
        head = authority['committed']
        if (authority['pending'] is not None or authority.get('quarantined') or
                authority.get('genesisAvailable') is True or not recovery._lineage_available() or
                observed['f'] != {'revision': str(head['revision']), 'operation': head['operation'],
                                  'digest': head['digest']}):
            raise CapacityUnavailable('Fresh Server F differs from installed Host F')
        if floor['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
            from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
            from .relay_deny_policy_bootstrap import read_key
            key = read_key(identity.control_root)
            if key is None:
                raise CapacityUnavailable('Current deny policy anchor is unavailable')
            policy = RelayDenyPolicy(identity.control_root, binding['project'],
                                     binding['relayId'], key, max_rows=_MAX_ROWS)
            state = policy._read()
            policy._require_confirmed_anchor(binding['generation'], head)
            if (state['generation'] != binding['generation'] or state['head'] != head or
                    state['pending'] is not None):
                raise CapacityUnavailable('Deny policy changed during capacity initialization')

    require_current()
    control = identity.control_root
    marker = _root(canonical_schema_root(control)) / COMMAND_VIRGIN
    command_root = canonical_command_root(control)
    if not command_root.exists() and not command_root.is_symlink():
        # C must be first. Its one-use witness makes the later empty store
        # distinguishable from a lost first policy command.
        require_current()
        command = CapacityCommandJournal.initialize(control, identity.record['project'], identity)
    else:
        command = CapacityCommandJournal(control, identity.record['project'], identity)
    if command.read() or len(_read_file(marker, 32)) != 32:
        raise CapacityUnavailable('First capacity command was already used')

    witness = control.parent / 'pawtalk-relay-capacity-witness'
    if not witness.exists() and not witness.is_symlink():
        require_current()
        witness.mkdir(mode=0o700)
        sync_directory(witness.parent)
    witness = _root(witness)
    key_path = control / 'relay-capacity.key'
    if not key_path.exists() and not key_path.is_symlink():
        require_current()
        store = CapacityStore.initialize(control, witness)
    else:
        store = CapacityStore.open(control, witness)
    if store.read()['status'] != 'empty':
        raise CapacityUnavailable('Host capacity policy is no longer empty')

    anchor_path = control / ANCHOR_FILE
    if not anchor_path.exists() and not anchor_path.is_symlink():
        require_current()
        anchor = CapacityAnchorJournal.initialize(control, store.key)
    else:
        anchor = CapacityAnchorJournal(control, store.key)
    if anchor.read() or command.read() or store.read()['status'] != 'empty':
        raise CapacityUnavailable('Initial Host capacity journals are not empty')
    require_current()
    return {'status': 'ready'}
