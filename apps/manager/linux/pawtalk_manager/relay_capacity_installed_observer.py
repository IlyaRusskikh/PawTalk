"""Installed Host capacity observation and conditional coordinator lane.

An existing exact Host identity always permits only qualified observation.
Complete, reconciled Host journals can additionally attach the isolated
capacity coordinator; ordinary Community startup still has no qualified
Server owner/OPEN path. First identity creation is separately witnessed.
"""

from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
from .relay_capacity_observation import CapacityObservationCache
from .relay_capacity_schema_journal import CapacitySchemaJournal, SCHEMA_DDL_DIGEST
from .relay_capacity_store import CapacityUnavailable
from .relay_capacity_wire import NeutralCapacityWire, neutral_runtime_ids


def installed_closed_observer_factory(control_root):
    identity = InstalledCapacityHostIdentity(control_root)
    identity.current_scope()

    def factory(process, binding, transport_key, runtime_id, session_nonce):
        scope = identity.current_scope()
        expected_runtime, expected_session = neutral_runtime_ids(binding, transport_key)
        if (scope['relayID'] != binding['relayId'] or
                scope['relayGeneration'] != binding['generation'] or
                (runtime_id, session_nonce) != (expected_runtime, expected_session)):
            raise CapacityUnavailable('Installed capacity observation scope changed')
        peer = process.peer

        def current_runtime(runtime, session, candidate_peer):
            if (runtime, session, candidate_peer) != (runtime_id, session_nonce, peer):
                return False
            try:
                process.require_live()
            except (OSError, ValueError):
                return False
            return True

        cache = CapacityObservationCache(identity.current_scope)
        journal = CapacitySchemaJournal(control_root, identity.record['project'], identity)

        def schema_confirmed():
            # A Server table may exist after a lost Host confirmation reply.
            # Never make that ambiguous transition usable as Host evidence.
            process.require_live()
            records = journal.read()
            return (len(records) == 2 and records[-1]['phase'] == 'SCHEMA_CONFIRMED' and
                    records[-1]['relayID'] == binding['relayId'] and
                    records[-1]['relayGeneration'] == binding['generation'])

        def schema_provider(request, candidate_peer):
            # The request is authenticated by the neutral wire and bound to
            # this exact pidfd. The schema claim comes from Server; F must
            # also match the independent current Host recovery authority.
            from .config import lock
            from .controller import RelayRecoveryAuthority
            from .release import RELAY_DENY_POLICY_PROTOCOL
            if candidate_peer != peer or request['ddlDigest'] != SCHEMA_DDL_DIGEST:
                raise CapacityUnavailable('Foreign schema transition')
            process.require_live()
            with lock(identity.control_root / 'operation.lock', timeout=5):
                recovery = RelayRecoveryAuthority(identity.control_root)
                record = recovery._read(identity.record['project'], binding['generation'],
                                        require_artifact=True, relay_id=binding['relayId'])
                authority = record['authority']
                head = authority['committed']
                if record['minimumProtocol'] >= RELAY_DENY_POLICY_PROTOCOL:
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
                        raise CapacityUnavailable('Deny policy changed during schema transition')

                def current_f(candidate):
                    process.require_live()
                    return (authority['pending'] is None and not authority.get('quarantined') and
                            authority.get('genesisAvailable') is not True and
                            recovery._lineage_available() and
                            candidate['fRevision'] == str(head['revision']) and
                            candidate['fOperation'] == head['operation'] and
                            candidate['fDigest'] == head['digest'] and
                            candidate['relayID'] == binding['relayId'] and
                            candidate['relayGeneration'] == binding['generation'] and
                            candidate['runtimeInstanceID'] == runtime_id and
                            candidate['sessionNonce'] == session_nonce)

                def schema_state(candidate, expected):
                    process.require_live()
                    return current_f(candidate) and request['state'] == expected

                if request['kind'] == 'SCHEMA_PREPARE':
                    result = journal.prepare_locked(binding['relayId'], binding['generation'],
                        request['operationID'], runtime_id, session_nonce,
                        {'revision': request['fRevision'], 'operation': request['fOperation'],
                         'digest': request['fDigest']},
                        verified_current_f=current_f,
                        verified_schema_absent=lambda candidate: schema_state(candidate, 'ABSENT'))
                else:
                    records = journal._records_locked()
                    if (len(records) != 1 or records[0]['recordDigest'] != request['preparedDigest'] or
                            records[0]['operationID'] != request['operationID']):
                        raise CapacityUnavailable('Foreign schema confirmation')
                    result = journal.confirm_locked(records[0], verified_current_f=current_f,
                        verified_schema_empty=lambda candidate: schema_state(candidate, 'EMPTY'))
                process.require_live()
                return result

        # A separately initialized P/M/H/A/C set may qualify this exact
        # process for a first Host transition. Missing or partial files keep
        # the ordinary Community process on its observation-only lane.
        qualified = None
        try:
            from .config import lock
            from .controller import RelayRecoveryAuthority
            from .relay_capacity_anchor import CapacityAnchorJournal
            from .relay_capacity_command_journal import CapacityCommandJournal
            from .relay_capacity_coordinator import CapacityCoordinator
            from .relay_capacity_store import CapacityStore
            from .relay_capacity_records import head_digest
            witness = identity.control_root.parent / 'pawtalk-relay-capacity-witness'
            store = CapacityStore.open(identity.control_root, witness)
            anchors = CapacityAnchorJournal(identity.control_root, store.key)
            commands = CapacityCommandJournal(identity.control_root, identity.record['project'], identity)
            recovery = RelayRecoveryAuthority(identity.control_root)
            if not schema_confirmed():
                raise CapacityUnavailable('First Server schema is unconfirmed')
            state = store.read()
            anchor_records = anchors.read()
            command_records = commands.read()
            if (state['status'] == 'empty' and (anchor_records or command_records)) or (
                    state['status'] == 'ready' and len(anchor_records) != state['revision']) or (
                    state['status'] not in ('empty', 'ready')):
                raise CapacityUnavailable('Installed capacity journals are not reconciled')
            runtime_epoch = getattr(process, 'compose_epoch', None)
            if (type(runtime_epoch) is not tuple or len(runtime_epoch) != 3 or
                    runtime_epoch[1] != peer[0]):
                raise CapacityUnavailable('Exact installed Server process epoch is unavailable')

            def authorize_open(command):
                if (command.get('relayID') != binding['relayId'] or
                        command.get('relayGeneration') != binding['generation'] or
                        command.get('hostAuthorityID') != scope['hostAuthorityID'] or
                        command.get('authorityEpoch') != scope['authorityEpoch'] or
                        not current_runtime(command['runtimeInstanceID'], command['sessionNonce'], peer)):
                    return False
                try:
                    with lock(identity.control_root / 'operation.lock', timeout=0):
                        if not schema_confirmed_locked():
                            return False
                        record = recovery._read(identity.record['project'], binding['generation'],
                            require_artifact=True, relay_id=binding['relayId'])
                        authority = record['authority']
                        state = store._state_locked()
                        journal_records = commands._records_locked()
                        return (authority['pending'] is None and not authority.get('quarantined') and
                            authority.get('genesisAvailable') is not True and recovery._lineage_available() and
                            authority['committed']['digest'] == command['hostAuthorityHead'] and
                            state['status'] == 'ready' and state['policy']['policyDigest'] == command['policyDigest'] and
                            state['policy']['capacityRevision'] == command['capacityRevision'] and
                            head_digest(state['head']) == state['witness']['capacityHeadDigest'] and
                            bool(journal_records) and journal_records[-1]['phase'] in ('OPEN_INTENT', 'OPEN_CONFIRMED') and
                            journal_records[-1]['command'] == command)
                except (OSError, ValueError):
                    return False

            def schema_confirmed_locked():
                records = journal._records_locked()
                return (len(records) == 2 and records[-1]['phase'] == 'SCHEMA_CONFIRMED' and
                        records[-1]['relayID'] == binding['relayId'] and
                        records[-1]['relayGeneration'] == binding['generation'])

            qualified = (store, anchors, commands, recovery, CapacityCoordinator)
        except (OSError, ValueError):
            pass

        wire = NeutralCapacityWire(transport_key, current_runtime,
                                   authorize_open if qualified is not None else lambda _command: False,
                                   observation_cache=cache, schema_provider=schema_provider,
                                   observation_guard=schema_confirmed)
        if qualified is not None:
            store, anchors, commands, recovery, coordinator_type = qualified
            live_f, server_c, server_s = cache.predicates(peer, current_runtime)

            def pinned_budgets(command, head, candidate_peer):
                if candidate_peer != peer:
                    return None
                runtime, session = command['runtimeInstanceID'], command['sessionNonce']
                if current_runtime(runtime, session, peer) is not True:
                    return None
                observed = cache.snapshot(runtime, session, peer)
                if (observed is None or observed['f'] != {
                        'revision': str(head['revision']), 'operation': head['operation'],
                        'digest': head['digest']} or
                        current_runtime(runtime, session, peer) is not True):
                    return None
                return observed.get('brokerBudgets')

            wire.installed_coordinator = coordinator_type(recovery, store, anchors, wire,
                identity.record['project'], peer, identity, commands,
                lambda command, candidate_peer: current_runtime(command['runtimeInstanceID'],
                    command['sessionNonce'], candidate_peer), live_f, server_c, server_s,
                pinned_budgets, runtime_epoch=runtime_epoch)
            wire.proof_provider = wire.installed_coordinator.proof_provider
            wire.operator_plan_provider = wire.installed_coordinator.operator_plan_provider
        return wire

    return factory
