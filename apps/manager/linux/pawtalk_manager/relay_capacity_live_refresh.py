"""Select an exact same-process capacity refresh after a signed Server F advance.

This module makes no Host decision. The caller separately verifies the live
process, independent Host lineage, and the fresh signed observation before
passing the returned inputs to CapacityCoordinator.apply_after_drain().
"""


def live_refresh_candidate(records, state, observed, current_f, *,
                           relay_id, generation, runtime, session):
    if not records or records[-1].get('phase') != 'OPEN_CONFIRMED':
        return None
    last = records[-1]
    command = last.get('command')
    policy = state.get('policy') if type(state) is dict else None
    witness = state.get('witness') if type(state) is dict else None
    if (type(command) is not dict or type(policy) is not dict or type(witness) is not dict or
            state.get('status') != 'ready' or policy.get('schemaVersion') != '2' or
            command.get('desiredState') != 'OPEN' or
            command.get('relayID') != relay_id or command.get('relayGeneration') != generation or
            command.get('runtimeInstanceID') != runtime or command.get('sessionNonce') != session or
            command.get('capacityRevision') != policy.get('capacityRevision') or
            command.get('policyDigest') != policy.get('policyDigest') or
            last.get('observedServerRevision') != command.get('commandRevision') or
            last.get('observedServerDigest') != last.get('commandDigest')):
        raise ValueError('Live capacity refresh has no exact confirmed predecessor')
    if type(current_f) is not dict or current_f.keys() != {'revision', 'operation', 'digest'}:
        raise ValueError('Live capacity refresh has no exact Host F')
    if current_f['digest'] == command.get('hostAuthorityHead'):
        return None
    if type(observed) is not dict or observed.get('f') != {
            'revision': str(current_f['revision']), 'operation': current_f['operation'],
            'digest': current_f['digest']}:
        return None
    expected_s = {'schemaVersion': '1', 'hostAuthorityID': policy.get('hostAuthorityID'),
                  'authorityEpoch': policy.get('authorityEpoch'), 'relayID': relay_id,
                  'relayGeneration': generation,
                  'capacityRevision': policy['capacityRevision'],
                  'policyDigest': policy['policyDigest'],
                  'capacityHeadDigest': witness.get('capacityHeadDigest')}
    expected_c = {'commandRevision': command['commandRevision'],
                  'commandDigest': last['commandDigest'], 'command': command}
    expected_scope = {'hostAuthorityID': policy.get('hostAuthorityID'),
                      'authorityEpoch': policy.get('authorityEpoch'),
                      'relayID': relay_id, 'relayGeneration': generation}
    if (observed.get('s') != expected_s or observed.get('c') != expected_c or
            observed.get('scope') != expected_scope):
        return None
    try:
        revision = int(policy['capacityRevision'])
        next_command = int(command['commandRevision']) + 1
    except (TypeError, ValueError, OverflowError) as error:
        raise ValueError('Invalid live capacity revision') from error
    if revision < 1 or next_command < 2 or next_command > 2**53 - 1:
        raise ValueError('Live capacity revision exceeded safe range')
    return {'expected_revision': revision, 'command_revision': next_command,
            'limits': policy['limits'], 'operator_plan': policy['operatorPlan'],
            'predecessor': last, 'new_f': current_f}


def retire_live_predecessor(wire, candidate):
    predecessor = candidate['predecessor']
    if predecessor.get('phase') != 'OPEN_CONFIRMED' or predecessor['command'].get('desiredState') != 'OPEN':
        raise ValueError('Live refresh has no confirmed OPEN to retire')
    # The wire enforces exact equality with its still-pending old OPEN. A
    # missing or changed occurrence must stop this transition, not be skipped.
    wire.clear(predecessor['command'])
