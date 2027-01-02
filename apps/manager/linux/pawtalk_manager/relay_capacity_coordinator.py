"""EAR-23 Host capacity transition coordinator for a pinned installed Server.

One Host operation lock covers A→P→M→H and the durable C command journal. The
authenticated DRAINED wait is outside it. An incomplete command after Host
restart leaves Relay closed until its exact state is reconciled. The caller
must supply independent, durable Host identity and pinned preobserved
runtime/Server-F/budget/S/C predicates.
"""

from .config import lock
from .controller import RelayRecoveryAuthority
from .relay_capacity_anchor import CapacityAnchorJournal, verify_anchor
from .relay_capacity_command_journal import CapacityCommandJournal
from .relay_capacity_identity import CapacityHostIdentity
from .relay_capacity_proof import make_capacity_proof
from .relay_capacity_records import (ZERO_DIGEST, decimal, head_digest, hex_id,
                                     make_policy, validate_limits)
from .relay_capacity_store import CapacityQuarantined, CapacityStore, CapacityUnavailable
from .relay_capacity_wire import (CapacityWireError, NeutralCapacityWire,
                                  command_bytes)


class CapacityCoordinator:
    """Explicit, fail-closed prototype over a single live Manager process."""

    def __init__(self, floor, store, anchors, wire, project, peer, identity, commands,
                 current_runtime, verified_live_server_f, verified_server_c, verified_server_s,
                 observed_broker_budgets, runtime_epoch=None):
        if (not isinstance(floor, RelayRecoveryAuthority) or not isinstance(store, CapacityStore)
                or not isinstance(anchors, CapacityAnchorJournal)
                or not isinstance(wire, NeutralCapacityWire) or floor.directory != store.control_root
                or not isinstance(identity, CapacityHostIdentity)
                or not isinstance(commands, CapacityCommandJournal)
                or anchors.control_root != store.control_root
                or identity.control_root != store.control_root or commands.control_root != store.control_root
                or store.witness_root != store.control_root.parent / 'pawtalk-relay-capacity-witness'
                or not isinstance(project, str) or not project
                or type(peer) is not tuple or len(peer) != 3
                or not all(type(item) is int and item > 0 for item in peer)
                or not all(callable(item) for item in
                           (current_runtime, verified_live_server_f, verified_server_c,
                            verified_server_s, observed_broker_budgets))):
            raise CapacityWireError('Unqualified Host capacity coordinator')
        self.floor, self.store, self.anchors, self.wire = floor, store, anchors, wire
        self.project, self.peer = project, peer
        self.host_identity = identity.current
        self.commands = commands
        self.current_runtime = current_runtime
        self.verified_live_server_f = verified_live_server_f
        self.verified_server_c = verified_server_c
        self.verified_server_s = verified_server_s
        self.observed_broker_budgets = observed_broker_budgets
        self.runtime_epoch = runtime_epoch

    def _identity_locked(self):
        identity = self.host_identity()
        if (type(identity) is not dict or identity.keys() != {'hostAuthorityID', 'authorityEpoch'}):
            raise CapacityUnavailable('Independent Host identity is unavailable')
        for value in identity.values():
            hex_id(value)
        return identity

    def _floor_locked(self, relay_id, generation):
        record = self.floor._read(self.project, generation, require_artifact=True, relay_id=relay_id)
        authority = record['authority']
        if (authority['pending'] is not None or authority.get('genesisAvailable') is True
                or authority.get('quarantined') or 'reset' in authority
                or not self.floor._lineage_available()):
            raise CapacityQuarantined('Core Host authority is not clean and witnessed')
        return authority['committed']

    def _planned_locked(self, relay_id, generation, limits, expected_revision, operation_id,
                        command_revision, runtime, session, operator_plan=None):
        from .relay_capacity_operator_plan import broker_budget_digest
        identity = self._identity_locked()
        current_f = self._floor_locked(relay_id, generation)
        context = {**identity, 'authorityAnchor': current_f['digest'],
                   'relayID': relay_id, 'relayGeneration': generation,
                   'minimumRelayCapacityProtocol': '2' if operator_plan is not None else '1'}
        state = self.store._state_locked(context)
        anchors = self.anchors._read_locked()
        if state['status'] == 'ready' and state['revision'] == expected_revision + 1:
            previous = state['policy']['previousHeadDigest']
        elif state['revision'] == expected_revision:
            previous = head_digest(state['head']) if state['head'] else ZERO_DIGEST
        else:
            raise CapacityQuarantined('Stale or incomplete capacity policy')
        policy = make_policy(context, limits, str(expected_revision + 1), previous,
                             operation_id, self.store.key, operator_plan=operator_plan)
        if state['status'] not in ('ready', 'empty') and state['policy'] != policy:
            raise CapacityQuarantined('Pending capacity intent differs from requested change')
        if state['status'] == 'ready' and state['revision'] == expected_revision + 1 and state['policy'] != policy:
            raise CapacityQuarantined('Committed capacity policy differs from retry')
        if anchors:
            last = anchors[-1]
            if len(anchors) not in (expected_revision, expected_revision + 1):
                raise CapacityQuarantined('Capacity F anchor revision diverged')
            if len(anchors) == expected_revision + 1:
                verify_anchor(last, self.store.key, policy)
            else:
                prior = state['head']
                if prior is None or last['capacityRevision'] != str(expected_revision):
                    raise CapacityQuarantined('Prior capacity F anchor is missing')
                self.floor.lineage.prove_ancestor(
                    {'revision': decimal(last['anchorFRevision'], positive=True),
                     'operation': last['anchorFOperation'], 'digest': last['anchorFHead']},
                    current_f, project=self.project, relay_id=relay_id, generation=generation)
        elif expected_revision != 0:
            raise CapacityQuarantined('Current capacity F anchor was lost')
        command = {'wireVersion': '1', 'commandRevision': str(command_revision),
                   'operationID': operation_id, 'desiredState': 'DRAIN',
                   'hostAuthorityID': identity['hostAuthorityID'],
                   'authorityEpoch': identity['authorityEpoch'],
                   'hostAuthorityHead': current_f['digest'], 'relayID': relay_id,
                   'relayGeneration': generation, 'capacityRevision': str(expected_revision + 1),
                   'policyDigest': policy['policyDigest'], 'runtimeInstanceID': runtime,
                   'sessionNonce': session}
        command_bytes(command)
        if (self.current_runtime(command, self.peer) is not True
                or self.verified_live_server_f(command, current_f, self.peer) is not True):
            raise CapacityUnavailable('Current Server runtime or F head is unverified')
        if expected_revision == 0:
            budgets = self.observed_broker_budgets(command, current_f, self.peer)
            if type(budgets) is not dict or budgets.get('state') != 'PINNED':
                raise CapacityUnavailable('First capacity policy requires pinned broker budgets')
            if (operator_plan is not None and
                    broker_budget_digest(budgets) != operator_plan['brokerBudgetDigest']):
                raise CapacityUnavailable('Operator plan pins another broker budget')
            device, first = budgets['device'], budgets['firstContact']
            if operator_plan is not None:
                selected = operator_plan['friendRequest']
                for name in ('maxEnvelopeBytes', 'maxReservedBytes', 'maxReservations',
                             'maxRetainedReservations'):
                    if decimal(selected[name]) > decimal(first[name]):
                        raise CapacityUnavailable('First-contact choice exceeds pinned broker budget')
                if selected['resolutions'] == '1' and first['resolutions'] != '1':
                    raise CapacityUnavailable('First-contact resolutions exceed pinned broker budget')
            overhead = decimal(device['payloadOverheadBytes'], positive=True)
            marker = decimal(device['markerBytes'], positive=True)
            max_bytes = decimal(device['maxBytes'], positive=True)
            reserved = decimal(first['maxReservedBytes'], positive=True)
            reservations = decimal(first['maxReservations'], positive=True)
            retained = max(reservations, decimal(first['maxRetainedReservations']))
            records = retained * (2 if first['resolutions'] == '1' else 1)
            physical_bytes = max_bytes + reserved + reservations * overhead + records * marker
            if decimal(limits['maxQueuedBytes'], positive=True) > physical_bytes:
                raise CapacityUnavailable('First capacity policy exceeds pinned broker byte capacity')
        return context, current_f, policy, command

    def apply_after_drain(self, relay_id, generation, limits, expected_revision,
                          operation_id, open_operation_id, command_revision,
                          runtime, session, *, timeout=120, operator_plan=None,
                          resume=False, post_drain_observe=None):
        """Return exact OPEN C, or leave Relay closed on every failure.

        The caller must separately authenticate and persist command high-water
        on Server. A resume reuses only the exact durable restart command and
        still requires the live runtime, F and a current DRAIN acknowledgement.
        """
        limits = validate_limits(limits)
        if operator_plan is not None:
            from .relay_capacity_operator_plan import validate_operator_plan
            validate_operator_plan(operator_plan, limits)
        for value in (relay_id, generation, operation_id, open_operation_id, runtime, session):
            hex_id(value)
        if (open_operation_id == operation_id or type(resume) is not bool or
                (post_drain_observe is not None and not callable(post_drain_observe)) or
                type(expected_revision) is not int
                or not 0 <= expected_revision < 2**53 - 1 or type(command_revision) is not int
                or not 1 <= command_revision < 2**53 - 1):
            raise CapacityWireError('Invalid capacity operation revision')
        with lock(self.store.control_root / 'operation.lock', timeout=5):
            context, current_f, policy, drain = self._planned_locked(
                relay_id, generation, limits, expected_revision, operation_id,
                command_revision, runtime, session, operator_plan)
            journal = self.commands._records_locked()
            prior_host = self.store._state_locked()
            if resume:
                phase = journal[-1]['phase'] if journal else None
                offset = {'DRAIN_INTENT': 2, 'DRAINED': 3,
                          'POLICY_COMMITTED': 4, 'OPEN_INTENT': 5}.get(phase)
                if (offset is None or len(journal) < offset or
                        journal[-offset]['phase'] != 'RESTART_CLOSED'):
                    raise CapacityQuarantined('No exact restart command to reconcile')
                barrier = journal[-offset]
                pending = journal[-1]
                if (barrier['restartRuntimeInstanceID'] != runtime or
                        barrier['restartSessionNonce'] != session or
                        barrier['restartFHead'] != current_f['digest'] or
                        barrier['restartFRevision'] != str(current_f['revision']) or
                        barrier['restartFOperation'] != current_f['operation'] or
                        pending['observedServerRevision'] !=
                            barrier['command']['commandRevision'] or
                        pending['observedServerDigest'] != barrier['commandDigest']):
                    raise CapacityQuarantined('Restart command changed its closed predecessor')
                recorded_drain = journal[-(offset - 1)]['command']
                if recorded_drain != drain:
                    raise CapacityQuarantined('Restart command differs from retained policy')
                if phase == 'OPEN_INTENT':
                    opened = dict(drain, commandRevision=str(command_revision + 1),
                                  operationID=open_operation_id, desiredState='OPEN')
                    if (pending['command'] != opened or prior_host['status'] != 'ready' or
                            prior_host['policy'] != policy or
                            len(self.anchors._read_locked()) != prior_host['revision']):
                        raise CapacityQuarantined('Pending OPEN differs from committed policy')
                elif (pending['command'] != drain or
                        self.verified_server_c(drain,
                            pending['observedServerRevision'],
                            pending['observedServerDigest']) is not True):
                    raise CapacityUnavailable('Restart Server C predecessor is unverified')
            else:
                if journal and journal[-1]['phase'] not in ('OPEN_CONFIRMED', 'RESTART_CLOSED'):
                    raise CapacityQuarantined('Unreconciled durable Host command cannot be reissued')
                phase = None
            if journal and not resume:
                previous_command = journal[-1]['command']
                if (prior_host['status'] != 'ready' or prior_host['policy'] is None
                        or previous_command['capacityRevision'] != prior_host['policy']['capacityRevision']
                        or previous_command['policyDigest'] != prior_host['policy']['policyDigest']):
                    raise CapacityQuarantined('Host command high-water trails capacity policy')
                if journal[-1]['phase'] == 'RESTART_CLOSED' and (
                        current_f['digest'] != journal[-1]['restartFHead'] or
                        str(current_f['revision']) != journal[-1]['restartFRevision'] or
                        current_f['operation'] != journal[-1]['restartFOperation'] or
                        runtime != journal[-1]['restartRuntimeInstanceID'] or
                        session != journal[-1]['restartSessionNonce']):
                    raise CapacityQuarantined('Restart F or exact runtime changed before policy')
            elif not journal and prior_host['status'] != 'empty':
                raise CapacityQuarantined('Existing Host policy has no command high-water')
            if resume:
                observed_revision = barrier['command']['commandRevision']
                observed_digest = barrier['commandDigest']
            else:
                predecessor = journal[-1]['command'] if journal else None
                observed_revision = predecessor['commandRevision'] if predecessor else '0'
                observed_digest = journal[-1]['commandDigest'] if predecessor else ZERO_DIGEST
                self.commands.append_locked('DRAIN_INTENT', drain, observed_revision, observed_digest,
                    verified_server_c=self.verified_server_c)
        if phase == 'OPEN_INTENT':
            with self.wire._condition:
                pending_wire = self.wire._command
            if pending_wire == drain:
                self.wire.clear(drain)
            elif pending_wire not in (None, opened):
                raise CapacityQuarantined('Another Relay command replaced pending OPEN')
            self.wire.publish(opened)
            return opened
        ticket = self.wire.publish(drain)
        if not self.wire.wait_drained(drain, timeout=timeout, ticket=ticket):
            raise CapacityUnavailable('Exact Relay DRAINED acknowledgement is unavailable')
        # A process-bound observation can expire while the old owner drains.
        # Refresh outside operation.lock and before the durable Host writes;
        # the second planned check still verifies exact F/S/C and runtime.
        if post_drain_observe is not None:
            post_drain_observe()
        with lock(self.store.control_root / 'operation.lock', timeout=5):
            repeated_context, repeated_f, repeated_policy, repeated_drain = self._planned_locked(
                relay_id, generation, limits, expected_revision, operation_id,
                command_revision, runtime, session, operator_plan)
            if (repeated_context != context or repeated_f != current_f
                    or repeated_policy != policy or repeated_drain != drain
                    or not self.wire.is_drained(drain, ticket) or
                    resume and self.commands._records_locked()[-1]['phase'] != phase):
                raise CapacityQuarantined('Host or Relay changed after DRAINED')
            with self.wire.drained_lease(drain, ticket) as still_drained:
                if phase in (None, 'DRAIN_INTENT'):
                    self.commands.append_locked('DRAINED', drain, observed_revision, observed_digest)
                # The live-F predicate was checked immediately above. It must
                # be a pure preobserved check; the lease forbids mailbox or
                # Server IPC reentry during durable Host writes.
                if phase in (None, 'DRAIN_INTENT', 'DRAINED'):
                    self.anchors.append_before_policy_locked(policy, current_f,
                        lambda head: head == current_f and self.verified_live_server_f(drain, head, self.peer))
                    result = self.store.commit_after_drain_locked(context, limits, expected_revision,
                        operation_id, still_drained, operator_plan=operator_plan)
                    if result['status'] != 'ready' or result['policy'] != policy:
                        raise CapacityQuarantined('Capacity policy did not commit exactly')
                    self.commands.append_locked('POLICY_COMMITTED', drain, observed_revision, observed_digest)
                else:
                    committed = self.store._state_locked()
                    if (committed['status'] != 'ready' or committed['policy'] != policy or
                        len(self.anchors._read_locked()) != expected_revision + 1):
                        raise CapacityQuarantined('Committed restart policy is unavailable')
                opened = dict(drain, commandRevision=str(command_revision + 1),
                              operationID=open_operation_id, desiredState='OPEN')
                command_bytes(opened)
                self.commands.append_locked('OPEN_INTENT', opened, observed_revision, observed_digest)
        self.wire.clear(drain)
        # Host authority may have changed since releasing operation.lock.
        # The wire's OPEN predicate and GET proof must independently recheck.
        self.wire.publish(opened)
        return opened

    def confirm_open(self, command):
        """Record exact S/C only after a fresh pinned Server observation."""
        command_bytes(command)
        if command['desiredState'] != 'OPEN':
            raise CapacityWireError('Only exact OPEN C can be confirmed')
        with lock(self.store.control_root / 'operation.lock', timeout=5):
            journal = self.commands._records_locked()
            if not journal or journal[-1]['phase'] != 'OPEN_INTENT' or journal[-1]['command'] != command:
                raise CapacityQuarantined('No pending exact OPEN intent')
            self._identity_locked()
            current_f = self._floor_locked(command['relayID'], command['relayGeneration'])
            if (current_f['digest'] != command['hostAuthorityHead']
                    or self.current_runtime(command, self.peer) is not True
                    or self.verified_live_server_f(command, current_f, self.peer) is not True):
                raise CapacityUnavailable('OPEN runtime or F changed before confirmation')
            state = self.store._state_locked()
            anchors = self.anchors._read_locked()
            if (state['status'] != 'ready' or not anchors or len(anchors) != state['revision']
                    or state['policy']['policyDigest'] != command['policyDigest']):
                raise CapacityQuarantined('OPEN policy is not current')
            verify_anchor(anchors[-1], self.store.key, state['policy'])
            self.floor.lineage.prove_ancestor(
                {'revision': decimal(anchors[-1]['anchorFRevision'], positive=True),
                 'operation': anchors[-1]['anchorFOperation'], 'digest': anchors[-1]['anchorFHead']},
                current_f, project=self.project, relay_id=command['relayID'],
                generation=command['relayGeneration'])
            projection = {'schemaVersion': '1', 'hostAuthorityID': state['policy']['hostAuthorityID'],
                'authorityEpoch': state['policy']['authorityEpoch'],
                'relayID': state['policy']['relayID'],
                'relayGeneration': state['policy']['relayGeneration'],
                'capacityRevision': state['policy']['capacityRevision'],
                'policyDigest': state['policy']['policyDigest'],
                'capacityHeadDigest': head_digest(state['head'])}
            # Both Server predicates inspect already pinned live observations.
            # They must not call Server IPC or reenter operation.lock here.
            if self.verified_server_s(command, projection) is not True:
                raise CapacityUnavailable('Exact committed Server S observation is unavailable')
            return self.commands.append_locked('OPEN_CONFIRMED', command,
                command['commandRevision'], self.commands_digest(command),
                verified_server_c=self.verified_server_c, runtime_epoch=self.runtime_epoch)

    @staticmethod
    def commands_digest(command):
        from .relay_capacity_wire import command_digest
        return command_digest(command)

    def proof_provider(self, command, nonce, peer, predicates):
        if (peer != self.peer or type(predicates) is not tuple or len(predicates) != 3
                or not all(callable(predicate) for predicate in predicates)):
            raise CapacityWireError('Unqualified capacity proof peer or observation')
        command_bytes(command)
        # A first or renewed Server S/C is committed while Relay is closed.
        # Only its freshly observed exact C may finish the Host OPEN_INTENT.
        if self.verified_server_c(command, command['commandRevision'],
                                  self.commands_digest(command)) is True:
            try:
                self.confirm_open(command)
            except CapacityQuarantined:
                # Another exact request may already have confirmed it. The
                # proof below independently checks the current Host journal.
                pass
        return make_capacity_proof(self.store, self.anchors, self.floor, self.project,
            command, nonce, peer, self.current_runtime, predicates[0],
            self.host_identity, self.commands, predicates[1], predicates[2])

    def operator_plan_provider(self, command, proof, peer, checked):
        """Release only the plan pinned by a fresh exact Host proof."""
        from .relay_capacity_operator_plan import broker_budget_digest
        if (peer != self.peer or self.current_runtime(command, peer) is not True
                or type(checked) is not dict or 'brokerBudgets' not in checked):
            raise CapacityWireError('Foreign operator plan session')
        with lock(self.store.control_root / 'operation.lock', timeout=5):
            state = self.store._state_locked()
            journal = self.commands._records_locked()
            if (state['status'] != 'ready' or state['policy']['schemaVersion'] != '2'
                    or not journal or journal[-1]['phase'] not in ('OPEN_INTENT', 'OPEN_CONFIRMED')
                    or journal[-1]['command'] != command
                    or state['policy']['policyDigest'] != proof['policyDigest']
                    or state['policy']['capacityRevision'] != proof['capacityRevision']
                    or broker_budget_digest(checked['brokerBudgets']) !=
                       state['policy']['operatorPlan']['brokerBudgetDigest']
                    or self.current_runtime(command, peer) is not True):
                raise CapacityWireError('Current v2 operator plan is unavailable')
            return {name: state['policy'][name] for name in
                    ('operatorPlan', 'operatorPlanDigest', 'policyDigest')}
