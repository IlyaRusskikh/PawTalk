"""Installed Host capacity observation and conditional coordinator lane.

An existing exact Host identity always permits only qualified observation.
Complete, reconciled Host journals can additionally attach the isolated
capacity coordinator. An exact retired generation can renew its Server owner
through the closed restart lane. First identity creation is separately witnessed.
"""

import logging
import os
import secrets
from pathlib import Path
from time import monotonic

from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
from .relay_capacity_observation import CapacityObservationCache
from .relay_capacity_schema_journal import CapacitySchemaJournal, SCHEMA_DDL_DIGEST
from .relay_capacity_store import CapacityUnavailable
from .relay_capacity_wire import CapacityWireError, NeutralCapacityWire, neutral_runtime_ids


def refresh_live_observation_after_drain(runtime_root, process, runtime_epoch, cache,
                                         runtime_id, session_nonce, peer, predecessor, candidate):
    """Rechallenge the same Server after DRAIN, before any successor Host write."""
    from .relay_checkpoint_operator import (
        observe_relay_checkpoint_operator, request_relay_capacity_observation)
    process.require_live()
    if getattr(process, 'compose_epoch', None) != runtime_epoch:
        raise CapacityUnavailable('Live capacity process epoch changed after DRAIN')
    exact = observe_relay_checkpoint_operator(runtime_root, os.getpid())
    if request_relay_capacity_observation(runtime_root, os.getpid(), exact) != {
            'status': 'observed'}:
        raise CapacityUnavailable('Fresh Server observation after DRAIN is unavailable')
    refreshed = cache.snapshot(runtime_id, session_nonce, peer)
    if (refreshed != predecessor or refreshed['f'] != {
            'revision': str(candidate['new_f']['revision']),
            'operation': candidate['new_f']['operation'],
            'digest': candidate['new_f']['digest']}):
        raise CapacityUnavailable('Server F/S/C changed during live capacity DRAIN')
    process.require_live()
    if getattr(process, 'compose_epoch', None) != runtime_epoch:
        raise CapacityUnavailable('Live capacity process epoch changed after DRAIN')


def installed_closed_observer_factory(control_root, runtime_root=None):
    identity = InstalledCapacityHostIdentity(control_root)
    identity.current_scope()
    runtime_root = None if runtime_root is None else Path(runtime_root)
    if runtime_root is not None and not runtime_root.is_absolute():
        raise CapacityUnavailable('Live capacity refresh needs an absolute supervisor runtime')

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
            recovering_drain = (len(command_records) >= 3 and
                command_records[-1]['phase'] == 'DRAINED' and
                command_records[-3]['phase'] == 'RESTART_CLOSED' and
                len(anchor_records) == state['revision'] + 1)
            recovering_policy = (state['status'] in ('pending-policy', 'pending-head') and
                recovering_drain)
            recovering_anchor = state['status'] == 'ready' and recovering_drain
            if (state['status'] == 'empty' and (anchor_records or command_records)) or (
                    state['status'] == 'ready' and len(anchor_records) != state['revision'] and
                    not recovering_anchor) or (
                    state['status'] not in ('empty', 'ready') and not recovering_policy):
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

            def restart_f_provider(runtime, session, candidate_peer, checked, expiry):
                """Bind one closed successor F to retained P and exact old S/C."""
                from .config import lock
                from .relay_capacity_anchor import verify_anchor
                from .relay_capacity_command_journal import restart_server_s_digest
                from .relay_capacity_operator_plan import broker_budget_digest
                from .relay_capacity_records import decimal, head_digest
                from .relay_capacity_store import CapacityQuarantined
                if (candidate_peer != peer or current_runtime(runtime, session, peer) is not True
                        or monotonic() >= expiry or checked.get('brokerBudgets', {}).get('state') != 'PINNED'):
                    raise CapacityUnavailable('Closed successor runtime is unverified')
                with lock(identity.control_root / 'operation.lock', timeout=5):
                    process.require_live()
                    if monotonic() >= expiry:
                        raise CapacityUnavailable('Restart observation expired')
                    journal_records = commands._records_locked()
                    if not journal_records or journal_records[-1]['phase'] not in (
                            'RETIRED', 'RESTART_F_RETIRED', 'RESTART_F_INTENT'):
                        if journal_records and journal_records[-1]['phase'] == 'RESTART_CLOSED':
                            return None
                        return None
                    last = journal_records[-1]
                    retired = journal_records[-2] if last['phase'] == 'RESTART_F_INTENT' else last
                    command = retired['command']
                    state = store._state_locked()
                    anchor_records = anchors._read_locked()
                    floor = recovery._read(identity.record['project'], binding['generation'],
                        require_artifact=True, relay_id=binding['relayId'])
                    authority = floor['authority']
                    current_f = authority['committed']
                    if (authority['pending'] is not None or authority.get('quarantined') or
                            authority.get('genesisAvailable') is True or
                            not recovery._lineage_available() or
                            checked['f'] != {'revision': str(current_f['revision']),
                                'operation': current_f['operation'], 'digest': current_f['digest']} or
                            checked['c'] != {'commandRevision': command['commandRevision'],
                                'commandDigest': retired['commandDigest'], 'command': command} or
                            state['status'] != 'ready' or state['policy'] is None or
                            state['policy']['schemaVersion'] != '2' or
                            broker_budget_digest(checked['brokerBudgets']) !=
                            state['policy']['operatorPlan']['brokerBudgetDigest'] or
                            state['policy']['policyDigest'] != command['policyDigest'] or
                            state['policy']['capacityRevision'] != command['capacityRevision'] or
                            checked['s'] != {'schemaVersion': '1',
                                'hostAuthorityID': state['policy']['hostAuthorityID'],
                                'authorityEpoch': state['policy']['authorityEpoch'],
                                'relayID': state['policy']['relayID'],
                                'relayGeneration': state['policy']['relayGeneration'],
                                'capacityRevision': state['policy']['capacityRevision'],
                                'policyDigest': state['policy']['policyDigest'],
                                'capacityHeadDigest': head_digest(state['head'])} or
                            not anchor_records or len(anchor_records) != state['revision'] or
                            not current_runtime(runtime, session, peer)):
                        raise CapacityQuarantined('Restart F lacks retained Host P or Server S/C')
                    verify_anchor(anchor_records[-1], store.key, state['policy'])
                    recovery.lineage.prove_ancestor(
                        {'revision': decimal(anchor_records[-1]['anchorFRevision'], positive=True),
                         'operation': anchor_records[-1]['anchorFOperation'],
                         'digest': anchor_records[-1]['anchorFHead']}, current_f,
                        project=identity.record['project'], relay_id=binding['relayId'],
                        generation=binding['generation'])
                    s_digest = restart_server_s_digest(checked['s'])
                    if last['phase'] == 'RESTART_F_RETIRED':
                        already_closed = (journal_records[-2]['phase'] == 'RESTART_CLOSED')
                        unchanged = (checked['f']['revision'] == last['restartSourceFRevision'] and
                            checked['f']['operation'] == last['restartSourceFOperation'] and
                            checked['f']['digest'] == last['restartSourceFHead'])
                        exact_successor = (
                            decimal(checked['f']['revision']) ==
                                decimal(last['restartSourceFRevision']) + 1 and
                            checked['f']['operation'] == last['renewOperationID'] and
                            checked['f']['digest'] != last['restartSourceFHead'])
                        if not (exact_successor if already_closed else unchanged or exact_successor):
                            raise CapacityQuarantined('Retired restart F has another successor')
                    if last['phase'] in ('RETIRED', 'RESTART_F_RETIRED'):
                        source = dict(checked['f'])
                        last = commands.append_restart_f_intent_locked(runtime, session,
                            source, s_digest, secrets.token_hex(32), runtime_epoch,
                            verified_new_runtime=lambda r, s: (r, s) == (runtime, session) and
                                current_runtime(r, s, peer),
                            verified_host_policy=lambda c, f: c == command and f == source,
                            verified_server_fsc=lambda r, s, f, sd, cr, cd:
                                (r, s, f, sd, cr, cd) == (runtime, session, source,
                                    s_digest, retired['observedServerRevision'],
                                    retired['observedServerDigest']))
                    else:
                        if (last['restartRuntimeInstanceID'] != runtime or
                                last['restartSessionNonce'] != session or
                                last['restartServerSDigest'] != s_digest):
                            raise CapacityQuarantined('Restart F intent belongs to another process')
                    source = {'revision': last['restartSourceFRevision'],
                              'operation': last['restartSourceFOperation'],
                              'digest': last['restartSourceFHead']}
                    phase = 'INTENT'
                    if checked['f'] != source:
                        if (decimal(checked['f']['revision']) != decimal(source['revision']) + 1 or
                                checked['f']['operation'] != last['renewOperationID'] or
                                checked['f']['digest'] == source['digest']):
                            raise CapacityQuarantined('Restart F advanced outside the pinned operation')
                        f_head = {'revision': checked['f']['revision'],
                                  'operation': checked['f']['operation'], 'digest': checked['f']['digest']}
                        commands.append_restart_closed_locked(runtime, session, f_head,
                            s_digest, retired['observedServerRevision'],
                            retired['observedServerDigest'],
                            verified_old_runtime_closed=lambda record: record == retired,
                            verified_new_runtime=lambda r, s: (r, s) == (runtime, session) and
                                current_runtime(r, s, peer),
                            verified_host_policy=lambda c, f: c == command and f == f_head,
                            verified_server_fsc=lambda r, s, f, sd, cr, cd:
                                (r, s, f, sd, cr, cd) == (runtime, session, f_head,
                                    s_digest, retired['observedServerRevision'],
                                    retired['observedServerDigest']))
                        phase = 'CLOSED'
                    return {'phase': phase, 'sourceFRevision': source['revision'],
                            'sourceFOperation': source['operation'], 'sourceFHead': source['digest'],
                            'serverSDigest': s_digest,
                            'sourceCRevision': retired['observedServerRevision'],
                            'sourceCDigest': retired['observedServerDigest'],
                            'brokerBudgetDigest': state['policy']['operatorPlan']['brokerBudgetDigest'],
                            'renewOperationID': last['renewOperationID'],
                            'intentDigest': last['recordDigest']}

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
            wire.restart_f_provider = restart_f_provider

            if runtime_root is not None:
                def live_refresh_driver(cancellation):
                    """Requalify changed F on this exact process; never reuse old OPEN."""
                    from .config import lock
                    from .relay_capacity_anchor import verify_anchor
                    from .relay_capacity_live_refresh import live_refresh_candidate, retire_live_predecessor
                    from .relay_capacity_records import decimal, head_digest
                    from .relay_checkpoint_operator import (
                        observe_relay_checkpoint_operator, request_relay_capacity_observation)
                    while not cancellation.wait(1):
                        try:
                            process.require_live()
                            with lock(identity.control_root / 'operation.lock', timeout=5):
                                records = commands._records_locked()
                                if not records or records[-1]['phase'] != 'OPEN_CONFIRMED':
                                    continue
                                floor = recovery._read(identity.record['project'], binding['generation'],
                                    require_artifact=True, relay_id=binding['relayId'])
                                if floor['authority']['committed']['digest'] == records[-1]['command']['hostAuthorityHead']:
                                    continue
                            exact = observe_relay_checkpoint_operator(runtime_root, os.getpid())
                            if request_relay_capacity_observation(runtime_root, os.getpid(), exact) != {
                                    'status': 'observed'}:
                                continue
                        except (OSError, ValueError):
                            # The checkpoint endpoint may not yet be published.
                            # No observation means no new Host authority.
                            continue
                        except Exception as error:
                            # A malformed installed observation must not tear
                            # down Community through the supervisor worker.
                            logging.warning('DM Relay live F observer remains closed: %s', type(error).__name__)
                            return
                        try:
                            with lock(identity.control_root / 'operation.lock', timeout=5):
                                process.require_live()
                                if (getattr(process, 'compose_epoch', None) != runtime_epoch or
                                        not current_runtime(runtime_id, session_nonce, peer)):
                                    raise CapacityUnavailable('Live capacity process epoch changed')
                                records = commands._records_locked()
                                if not records or records[-1]['phase'] != 'OPEN_CONFIRMED':
                                    continue
                                state = store._state_locked()
                                floor = recovery._read(identity.record['project'], binding['generation'],
                                    require_artifact=True, relay_id=binding['relayId'])
                                authority = floor['authority']
                                if authority['pending'] is not None:
                                    continue
                                if (authority.get('quarantined') or authority.get('genesisAvailable') is True or
                                        not recovery._lineage_available()):
                                    raise CapacityUnavailable('Live capacity Host F is unverified')
                                current_f = authority['committed']
                                observed = cache.snapshot(runtime_id, session_nonce, peer)
                                candidate = live_refresh_candidate(records, state, observed, current_f,
                                    relay_id=binding['relayId'], generation=binding['generation'],
                                    runtime=runtime_id, session=session_nonce)
                                if candidate is None:
                                    continue
                                anchors_now = anchors._read_locked()
                                if (len(anchors_now) != state['revision'] or
                                        state['witness']['capacityHeadDigest'] != head_digest(state['head']) or
                                        not live_f(candidate['predecessor']['command'], current_f, peer)):
                                    raise CapacityUnavailable('Live capacity F/S/C is unverified')
                                verify_anchor(anchors_now[-1], store.key, state['policy'])
                                recovery.lineage.prove_ancestor({
                                    'revision': decimal(anchors_now[-1]['anchorFRevision'], positive=True),
                                    'operation': anchors_now[-1]['anchorFOperation'],
                                    'digest': anchors_now[-1]['anchorFHead']}, current_f,
                                    project=identity.record['project'], relay_id=binding['relayId'],
                                    generation=binding['generation'])
                                process.require_live()
                                # This process still has its former OPEN in the
                                # neutral wire. The signed successor F proves
                                # that OPEN is now closed; retire exactly that
                                # command before publishing a new DRAIN.
                                retire_live_predecessor(wire, candidate)
                            wire.installed_coordinator.apply_after_drain(
                                binding['relayId'], binding['generation'], candidate['limits'],
                                candidate['expected_revision'], secrets.token_hex(32), secrets.token_hex(32),
                                candidate['command_revision'], runtime_id, session_nonce, timeout=30,
                                operator_plan=candidate['operator_plan'],
                                post_drain_observe=lambda: refresh_live_observation_after_drain(
                                    runtime_root, process, runtime_epoch, cache, runtime_id, session_nonce,
                                    peer, observed, candidate))
                        except (OSError, ValueError) as error:
                            # An interrupted Host transition leaves the Relay
                            # closed. It must not be interpreted as permission
                            # to reconstruct a different DRAIN or OPEN.
                            reason = str(error) if isinstance(error, (CapacityWireError, CapacityUnavailable)) else type(error).__name__
                            logging.warning('DM Relay live F refresh remains closed: %s', reason)
                            return
                        except Exception as error:
                            logging.warning('DM Relay live F refresh remains closed: %s', type(error).__name__)
                            return

                wire.live_refresh_driver = live_refresh_driver

            def restart_driver(cancellation):
                """Issue P2/C only after the exact successor F barrier is durable."""
                from .config import lock
                from .relay_capacity_records import decimal
                while not cancellation.wait(0.2):
                    try:
                        process.require_live()
                        with lock(identity.control_root / 'operation.lock', timeout=5):
                            records = commands._records_locked()
                            if not records:
                                return
                            phase = records[-1]['phase']
                            if phase in ('RETIRED', 'RESTART_F_RETIRED', 'RESTART_F_INTENT'):
                                continue
                            offsets = {'DRAIN_INTENT': 2, 'DRAINED': 3,
                                       'POLICY_COMMITTED': 4, 'OPEN_INTENT': 5}
                            if phase != 'RESTART_CLOSED' and phase not in offsets:
                                return
                            barrier = records[-1] if phase == 'RESTART_CLOSED' else records[-offsets[phase]]
                            if barrier['phase'] != 'RESTART_CLOSED':
                                return
                            if ((barrier['restartRuntimeInstanceID'],
                                    barrier['restartSessionNonce']) != (runtime_id, session_nonce)):
                                return
                            state = store._state_locked()
                            if (state['status'] not in ('ready', 'pending-policy', 'pending-head') or
                                    state['policy'] is None or
                                    state['policy']['schemaVersion'] != '2'):
                                return
                            policy = state['policy']
                            if phase == 'RESTART_CLOSED':
                                if (state['status'] != 'ready' or
                                        policy['capacityRevision'] != barrier['command']['capacityRevision'] or
                                        policy['policyDigest'] != barrier['command']['policyDigest']):
                                    return
                                revision = decimal(policy['capacityRevision'], positive=True)
                                command_revision = decimal(
                                    barrier['command']['commandRevision'], positive=True) + 1
                                operation_id, open_operation_id = secrets.token_hex(32), secrets.token_hex(32)
                                resume = False
                            else:
                                drain = records[-(offsets[phase] - 1)]['command']
                                if ((drain['runtimeInstanceID'], drain['sessionNonce']) !=
                                        (runtime_id, session_nonce)):
                                    return
                                revision = decimal(drain['capacityRevision'], positive=True) - 1
                                command_revision = decimal(drain['commandRevision'], positive=True)
                                if (decimal(policy['capacityRevision'], positive=True) not in
                                        (revision, revision + 1) or
                                        decimal(policy['capacityRevision'], positive=True) == revision + 1 and
                                        policy['policyDigest'] != drain['policyDigest']):
                                    return
                                operation_id = drain['operationID']
                                open_operation_id = (records[-1]['command']['operationID']
                                    if phase == 'OPEN_INTENT' else secrets.token_hex(32))
                                resume = True
                        wire.installed_coordinator.apply_after_drain(
                            binding['relayId'], binding['generation'], policy['limits'],
                            revision, operation_id, open_operation_id,
                            command_revision, runtime_id, session_nonce, timeout=120,
                            operator_plan=policy['operatorPlan'], resume=resume)
                        return
                    except (OSError, ValueError) as error:
                        # Reinspect the durable tail and reuse its exact DRAIN
                        # operation after any interrupted stage.
                        try:
                            records = commands.read()
                            tail = records[-1] if records else None
                            if tail is None:
                                retryable = False
                            elif tail['phase'] == 'RESTART_CLOSED':
                                retryable = ((tail['restartRuntimeInstanceID'],
                                    tail['restartSessionNonce']) == (runtime_id, session_nonce))
                            elif tail['phase'] in ('DRAIN_INTENT', 'DRAINED',
                                    'POLICY_COMMITTED', 'OPEN_INTENT'):
                                retryable = ((tail['command']['runtimeInstanceID'],
                                    tail['command']['sessionNonce']) == (runtime_id, session_nonce))
                            else:
                                retryable = False
                        except (OSError, ValueError):
                            retryable = False
                        if retryable and not cancellation.wait(2):
                            continue
                        logging.warning('DM Relay restart policy remains closed: %s',
                                        type(error).__name__)
                        return

            if command_records and command_records[-1]['phase'] in (
                    'RETIRED', 'RESTART_F_RETIRED', 'RESTART_F_INTENT',
                    'RESTART_CLOSED', 'DRAIN_INTENT',
                    'DRAINED', 'POLICY_COMMITTED', 'OPEN_INTENT'):
                wire.restart_driver = restart_driver
        return wire

    return factory
