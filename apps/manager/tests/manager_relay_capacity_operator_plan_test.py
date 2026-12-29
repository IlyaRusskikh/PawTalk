"""Exact v2 Host plan authentication and bounded operator choices."""

import copy
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock

from pawtalk_manager.relay_capacity_operator_plan import (broker_budget_digest,
    operator_plan_digest, validate_operator_plan, SECTIONS)
from pawtalk_manager.relay_capacity_records import (CapacityRecordError, ZERO_DIGEST,
    canonical_bytes, make_head, make_policy, make_witness, verify_head, verify_policy,
    verify_witness)
from pawtalk_manager.relay_capacity_wire import (CapacityWireError, NeutralCapacityWire,
    INTAKE_PAUSE_REQUEST_DOMAIN, OPERATOR_PLAN_REQUEST_DOMAIN,
    _signed, _write_frame, command_digest)
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityStore


KEY = bytes(range(1, 33))
CONTEXT = {'hostAuthorityID': '1' * 64, 'authorityEpoch': '2' * 64,
           'authorityAnchor': '3' * 64, 'relayID': '4' * 64,
           'relayGeneration': '5' * 64, 'minimumRelayCapacityProtocol': '2'}
LIMITS = {'maxProfiles': '50', 'maxConnections': '25', 'maxAttachmentBytes': '2000000000',
          'maxQueuedBytes': '128000000', 'messageTTLMs': '1209600000'}
BUDGETS = {'state': 'PINNED', 'device': {
    'streamID': 'PAWTALK_MAILBOX_' + 'a' * 64, 'maxRecords': '1000', 'maxBytes': '123846400',
    'payloadOverheadBytes': '512', 'markerBytes': '512'}, 'firstContact': {
    'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000', 'maxReservations': '100',
    'maxRetainedReservations': '100', 'resolutions': '1'}}


def plan(budgets=BUDGETS):
    return {'admission': {'reservedMembers': '50', 'activePerProfile': '2',
            'activePerIssuer': '10', 'storedRecords': '100', 'grantMaxLifetimeMs': '1209600000'},
        'sessions': {'maxPending': '25', 'maxInFlight': '25'},
        'attachments': {'maxFileBytes': '2000000000', 'maxSenderReservedBytes': '200000000', 'maxReservations': '25',
            'maxRetainedReservations': '25', 'maxSenderReservations': '5', 'maxSenderRetained': '5'},
        'friendRequest': {'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000',
            'maxReservations': '100', 'maxRetainedReservations': '100', 'maxTTLms': '1209600000',
            'resolutions': '1', 'maxStoredCodes': '100', 'maxUsesPerCode': '10',
            'codeMaxLifetimeMs': '1209600000'},
        'signalPreKeys': {'maxTotal': '100', 'maxPerDevice': '20'},
        'directConsent': {'maxOffers': '100', 'maxPairs': '100', 'challengeTTLms': '60000',
            'maxLeaseMs': '120000', 'policyDigest': 'b' * 64,
            'siblingMaxCollections': '10', 'siblingCollectionTTLms': '60000',
            'readReceiptCapability': '1', 'standbyCapability': '1', 'fileGalleryCapability': '1'},
        'rosterPublication': {'maxWindowMs': '60000', 'maxStoredProfiles': '50'},
        'enrollment': {'intentTTLms': '60000', 'grantTTLms': '120000',
            'maxPending': '25', 'maxPerSession': '5'},
        'checkpoint': {'maxAttachments': '25', 'maxBrokerBytes': '128000000',
            'retainUntilRelease': '1'},
        'pressure': {'cpuHigh': '90', 'cpuLow': '70', 'memoryHigh': '90',
            'memoryLow': '70', 'diskLowBytes': '1000000', 'diskHighBytes': '2000000',
            'intervalMs': '1000'},
        'intakeControl': {'maxResponseBytes': '4096'},
        'grantInactivity': {'idleMs': '60000', 'drainMs': '120000',
            'trackGrantActivity': '1'},
        'brokerBudgetDigest': broker_budget_digest(budgets)}


class OperatorPlanTest(unittest.TestCase):
    def test_preaccept_requires_separate_signed_bounded_operator_leaf(self):
        legacy = plan()
        old_digest = operator_plan_digest(legacy, LIMITS)
        selected = copy.deepcopy(legacy)
        selected['preaccept'] = {'maxCapabilities': '2', 'maxRetainedEvents': '4',
                                 'maxEventsPerCapability': '2', 'maxEnvelopeBytes': '4096',
                                 'maxReservedBytes': '8192', 'maxTTLms': '60000'}
        self.assertNotEqual(operator_plan_digest(selected, LIMITS), old_digest)
        self.assertEqual(validate_operator_plan(selected, LIMITS)['preaccept'], selected['preaccept'])
        combined = copy.deepcopy(selected)
        combined['typing'] = {'typingEnabled': '1', 'maxWaiters': '2', 'maxConnections': '3'}
        self.assertEqual(validate_operator_plan(combined, LIMITS)['preaccept'], selected['preaccept'])
        protected = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, '6' * 64,
                                KEY, operator_plan=selected)
        verify_policy(protected, KEY)
        altered = copy.deepcopy(protected)
        altered['operatorPlan']['preaccept']['maxReservedBytes'] = '8193'
        with self.assertRaises(CapacityRecordError):
            verify_policy(altered, KEY)
        for field, invalid in {'maxCapabilities': '0', 'maxRetainedEvents': '100001',
                               'maxEventsPerCapability': '5', 'maxEnvelopeBytes': '262145',
                               'maxReservedBytes': '128000001', 'maxTTLms': '1209600001'}.items():
            broken = copy.deepcopy(selected)
            broken['preaccept'][field] = invalid
            with self.assertRaises(CapacityRecordError):
                validate_operator_plan(broken, LIMITS)

    def test_typing_plan_uses_separate_digest_and_bounded_host_budget(self):
        legacy = plan()
        old_digest = operator_plan_digest(legacy, LIMITS)
        enabled = copy.deepcopy(legacy)
        enabled['typing'] = {'typingEnabled': '1', 'maxWaiters': '2', 'maxConnections': '3'}
        self.assertNotEqual(operator_plan_digest(enabled, LIMITS), old_digest)
        self.assertEqual(operator_plan_digest(enabled, LIMITS),
                         '1470a90ee371f4e08e946e1405849c26804e69f2df94d9dbc0ac5da7fa0ac9c4')
        self.assertEqual(validate_operator_plan(enabled, LIMITS)['typing'], enabled['typing'])
        protected = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, '6' * 64,
                                KEY, operator_plan=enabled)
        self.assertEqual(protected['schemaVersion'], '2')
        verify_policy(protected, KEY)
        altered = copy.deepcopy(protected)
        altered['operatorPlan']['typing']['maxConnections'] = '4'
        with self.assertRaises(CapacityRecordError):
            verify_policy(altered, KEY)
        for invalid in ({'typingEnabled': '0', 'maxWaiters': '2', 'maxConnections': '3'},
                        {'typingEnabled': '1', 'maxWaiters': '2', 'maxConnections': '2'},
                        {'typingEnabled': '1', 'maxWaiters': '1025', 'maxConnections': '1026'},
                        {'typingEnabled': '1', 'maxWaiters': '2', 'maxConnections': '26'}):
            broken = copy.deepcopy(enabled)
            broken['typing'] = invalid
            with self.assertRaises(CapacityRecordError):
                validate_operator_plan(broken, LIMITS)
        disabled = copy.deepcopy(legacy)
        disabled['typing'] = {'typingEnabled': '0', 'maxWaiters': '0', 'maxConnections': '0'}
        validate_operator_plan(disabled, LIMITS)

    def test_explicit_preview_plan_requires_new_signed_digest(self):
        legacy = plan()
        self.assertEqual(legacy['directConsent']['fileGalleryCapability'], '1')
        old_digest = operator_plan_digest(legacy, LIMITS)
        selected = copy.deepcopy(legacy)
        selected['directConsent']['filePreviewCapability'] = '0'
        self.assertNotEqual(selected['directConsent'].keys(), SECTIONS['directConsent'])
        self.assertNotEqual(operator_plan_digest(selected, LIMITS), old_digest)
        selected['directConsent']['filePreviewCapability'] = '1'
        self.assertNotEqual(operator_plan_digest(selected, LIMITS), old_digest)
        self.assertEqual(operator_plan_digest(selected, LIMITS),
                         '1d20b012c8f0822716b5c27a81dd8043327371b1304b53813155fc44c8a886bb')
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, '6' * 64,
                             KEY, operator_plan=selected)
        self.assertEqual(policy['schemaVersion'], '2')
        verify_policy(policy, KEY)
        changed = copy.deepcopy(policy)
        changed['operatorPlan']['directConsent']['filePreviewCapability'] = '0'
        with self.assertRaises(CapacityRecordError):
            verify_policy(changed, KEY)
        changed = copy.deepcopy(policy)
        del changed['operatorPlan']['directConsent']['filePreviewCapability']
        with self.assertRaises(CapacityRecordError):
            verify_policy(changed, KEY)
        selected['directConsent']['fileGalleryCapability'] = '0'
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan(selected, LIMITS)
        selected['directConsent']['fileGalleryCapability'] = '1'
        selected['directConsent']['filePreviewCapability'] = '2'
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan(selected, LIMITS)

    @unittest.skipUnless(os.name == 'posix', 'Linux Host journal only')
    def test_preview_plan_transition_does_not_trust_restored_old_witness(self):
        with TemporaryDirectory() as root:
            control, witness = Path(root) / 'control', Path(root) / 'witness'
            control.mkdir(mode=0o700)
            witness.mkdir(mode=0o700)
            store = CapacityStore.initialize(control, witness)
            first = store.commit_after_drain(CONTEXT, LIMITS, 0, '6' * 64,
                lambda: True, operator_plan=plan())
            old_witness = store.paths['witness'].read_bytes()
            selected = plan()
            selected['directConsent']['filePreviewCapability'] = '1'
            second = store.commit_after_drain(CONTEXT, LIMITS, 1, '7' * 64,
                lambda: True, operator_plan=selected)
            self.assertEqual(first['policy']['schemaVersion'], '2')
            self.assertEqual(second['policy']['schemaVersion'], '2')
            self.assertNotEqual(first['policy']['operatorPlanDigest'],
                                second['policy']['operatorPlanDigest'])
            store.paths['witness'].write_bytes(old_witness)
            with self.assertRaises(CapacityQuarantined):
                store.read()
    @unittest.skipUnless(os.name == 'posix', 'Linux Host journal only')
    def test_v2_journal_rollback_and_protocol_floor(self):
        with TemporaryDirectory() as root:
            control, witness = Path(root) / 'control', Path(root) / 'witness'
            control.mkdir(mode=0o700)
            witness.mkdir(mode=0o700)
            store = CapacityStore.initialize(control, witness)
            first = store.commit_after_drain(CONTEXT, LIMITS, 0, '6' * 64,
                lambda: True, operator_plan=plan())
            self.assertEqual(first['policy']['schemaVersion'], '2')
            prior = store.paths['witness'].read_bytes()
            second = store.commit_after_drain(CONTEXT, LIMITS, 1, '7' * 64,
                lambda: True, operator_plan=plan())
            self.assertEqual(second['revision'], 2)
            with self.assertRaises(CapacityQuarantined):
                store.commit_after_drain(dict(CONTEXT, minimumRelayCapacityProtocol='1'),
                    LIMITS, 2, '8' * 64, lambda: True)
            store.paths['witness'].write_bytes(prior)
            with self.assertRaises(CapacityQuarantined):
                store.read()

    def test_v2_chain_and_each_leaf_tamper(self):
        selected = plan()
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, '6' * 64, KEY,
                             operator_plan=selected)
        head = make_head(CONTEXT, policy, KEY)
        witness = make_witness(policy, head, ZERO_DIGEST, KEY)
        verify_policy(policy, KEY)
        verify_head(head, policy, KEY)
        verify_witness(witness, policy, head, KEY)
        for section, values in selected.items():
            if isinstance(values, dict):
                for name in values:
                    with self.subTest(section=section, name=name):
                        changed = copy.deepcopy(policy)
                        changed['operatorPlan'][section][name] = ('1' if values[name] != '1' else '2')
                        with self.assertRaises(CapacityRecordError):
                            verify_policy(changed, KEY)
            else:
                changed = copy.deepcopy(policy)
                changed['operatorPlan'][section] = 'c' * 64
                with self.assertRaises(CapacityRecordError):
                    verify_policy(changed, KEY)

    def test_v1_v2_mismatch_and_exact_bounds(self):
        selected = plan()
        with self.assertRaises(CapacityRecordError):
            make_policy(dict(CONTEXT, minimumRelayCapacityProtocol='1'), LIMITS,
                        '1', ZERO_DIGEST, '6' * 64, KEY, operator_plan=selected)
        v1 = make_policy(dict(CONTEXT, minimumRelayCapacityProtocol='1'), LIMITS,
                         '1', ZERO_DIGEST, '6' * 64, KEY)
        verify_policy(v1, KEY)
        with self.assertRaises(CapacityRecordError):
            verify_policy(dict(v1, schemaVersion='2'), KEY)
        self.assertLessEqual(len(canonical_bytes(selected)), 1900)
        self.assertLessEqual(len(canonical_bytes(make_policy(CONTEXT, LIMITS,
            '1', ZERO_DIGEST, '6' * 64, KEY, operator_plan=selected))), 4096)
        changed = copy.deepcopy(selected)
        changed['grantInactivity']['trackGrantActivity'] = '0'
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan(changed, LIMITS)
        changed = copy.deepcopy(selected)
        changed['directConsent']['siblingCollectionTTLms'] = str((2**63 - 1) // 1_000_000 + 1)
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan(changed, LIMITS)
        changed = copy.deepcopy(selected)
        changed['attachments']['maxSenderReservedBytes'] = '2000000001'
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan(changed, LIMITS)
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan(selected,
                dict(LIMITS, maxQueuedBytes=selected['friendRequest']['maxReservedBytes']))
        self.assertEqual(len(operator_plan_digest(selected, LIMITS)), 64)

    def test_budget_is_exact_and_oversize_fails(self):
        self.assertNotEqual(broker_budget_digest(BUDGETS),
                            broker_budget_digest({**BUDGETS, 'device':
                                {**BUDGETS['device'], 'maxBytes': '160000001'}}))
        selected = plan()
        selected['admission']['storedRecords'] = '9' * 15
        self.assertLessEqual(len(canonical_bytes(selected)), 1900)
        with self.assertRaises(CapacityRecordError):
            validate_operator_plan({**selected, 'unknown': '1'}, LIMITS)
        connection = Mock()
        with self.assertRaisesRegex(CapacityWireError, 'frame limit'):
            _write_frame(connection, {'operatorPlan': 'x' * 4096}, monotonic() + 1)
        connection.sendall.assert_not_called()

    def test_operator_wire_binds_session_command_and_proof(self):
        selected = plan()
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, '6' * 64, KEY,
                             operator_plan=selected)
        runtime, session, peer = '7' * 64, '8' * 64, (1234, 65532, 65532)
        command = {'wireVersion': '1', 'commandRevision': '2', 'operationID': '9' * 64,
            'desiredState': 'OPEN', 'hostAuthorityID': CONTEXT['hostAuthorityID'],
            'authorityEpoch': CONTEXT['authorityEpoch'], 'hostAuthorityHead': CONTEXT['authorityAnchor'],
            'relayID': CONTEXT['relayID'], 'relayGeneration': CONTEXT['relayGeneration'],
            'capacityRevision': '1', 'policyDigest': policy['policyDigest'],
            'runtimeInstanceID': runtime, 'sessionNonce': session}

        class Cache:
            def consume(self, *args):
                if args[:3] != (runtime, session, peer):
                    raise CapacityWireError('Foreign observation')
                return {'s': None, 'c': None, 'brokerBudgets': BUDGETS}, 999999999

            def bound_predicates(self, *args):
                return (lambda *_: True,) * 3

        wire = NeutralCapacityWire(KEY, lambda r, s, p: (r, s, p) == (runtime, session, peer),
            lambda _: True, lambda c, n, p, predicates: {'kind': 'CAPACITY_PROOF',
                'requestNonce': n, 'commandDigest': command_digest(c),
                'policyDigest': policy['policyDigest']}, observation_cache=Cache(),
            operator_plan_provider=lambda c, proof, p, checked: {name: policy[name] for name in
                ('operatorPlan', 'operatorPlanDigest', 'policyDigest')})
        wire.publish(command)
        body = {'wireVersion': '1', 'kind': 'GET_OPERATOR_PLAN', 'runtimeInstanceID': runtime,
            'requestNonce': 'a' * 64, 'commandRevision': '2',
            'commandDigest': command_digest(command), 'sessionNonce': session,
            'operationID': command['operationID'], 'state': 'OPEN',
            'observationNonce': 'b' * 64, 'observation': {}}
        response = wire.exchange(_signed(body, KEY, OPERATOR_PLAN_REQUEST_DOMAIN), peer)
        self.assertEqual(response['kind'], 'OPERATOR_PLAN')
        self.assertEqual(response['operatorPlanDigest'], operator_plan_digest(selected, LIMITS))
        self.assertLessEqual(len(canonical_bytes(response)), 4096)
        with self.assertRaises(CapacityWireError):
            wire.exchange(_signed(dict(body, requestNonce='c' * 64), KEY,
                                  OPERATOR_PLAN_REQUEST_DOMAIN), (9999, 65532, 65532))
        with self.assertRaises(CapacityWireError):
            wire.exchange(_signed(dict(body, requestNonce='d' * 64,
                                       sessionNonce='f' * 64), KEY,
                                  OPERATOR_PLAN_REQUEST_DOMAIN), peer)
        with self.assertRaises(CapacityWireError):
            wire.exchange(_signed(dict(body, requestNonce='e' * 64,
                                       commandRevision='1'), KEY,
                                  OPERATOR_PLAN_REQUEST_DOMAIN), peer)

    def test_intake_pause_proof_rechecks_sc_and_current_open(self):
        runtime, session, peer = '7' * 64, '8' * 64, (1234, 65532, 65532)
        command = {'wireVersion': '1', 'commandRevision': '2', 'operationID': '9' * 64,
            'desiredState': 'OPEN', 'hostAuthorityID': '1' * 64,
            'authorityEpoch': '2' * 64, 'hostAuthorityHead': '3' * 64,
            'relayID': '4' * 64, 'relayGeneration': '5' * 64,
            'capacityRevision': '1', 'policyDigest': '6' * 64,
            'runtimeInstanceID': runtime, 'sessionNonce': session}
        checked = {'f': {'digest': '3' * 64},
                   's': {'capacityHeadDigest': 'a' * 64},
                   'c': {'commandDigest': 'b' * 64}}
        class Cache:
            def consume(self, *args):
                if args[:3] != (runtime, session, peer):
                    raise CapacityWireError('Foreign observation')
                return checked, 999999999
            def bound_predicates(self, *args):
                return (lambda *_: True,) * 3
        expected = {'pausedIngress': '1', 'fDigest': '3' * 64,
                    'sDigest': 'a' * 64, 'cDigest': 'b' * 64,
                    'policyDigest': '6' * 64}
        state = {'paused': True, 'race': False}
        def pause_provider(*_):
            if state['race']:
                wire.clear(command)
            return dict(expected, pausedIngress='1' if state['paused'] else '0')
        wire = NeutralCapacityWire(KEY, lambda r, s, p: (r, s, p) == (runtime, session, peer),
            lambda _: True, lambda c, n, p, predicates: {'kind': 'CAPACITY_PROOF',
                'requestNonce': n, 'commandDigest': command_digest(c),
                'policyDigest': c['policyDigest']}, observation_cache=Cache(),
            intake_pause_provider=pause_provider)
        wire.publish(command)
        body = {'wireVersion': '1', 'kind': 'GET_INTAKE_PAUSE', 'runtimeInstanceID': runtime,
            'requestNonce': 'c' * 64, 'commandRevision': '2',
            'commandDigest': command_digest(command), 'sessionNonce': session,
            'operationID': command['operationID'], 'state': 'OPEN',
            'observationNonce': 'd' * 64, 'observation': {}}
        self.assertEqual(wire.exchange(_signed(body, KEY, INTAKE_PAUSE_REQUEST_DOMAIN), peer)['pausedIngress'], '1')
        checked['c']['commandDigest'] = 'e' * 64
        with self.assertRaisesRegex(CapacityWireError, 'intake pause'):
            wire.exchange(_signed(dict(body, requestNonce='e' * 64), KEY, INTAKE_PAUSE_REQUEST_DOMAIN), peer)
        checked['c']['commandDigest'] = 'b' * 64
        state['paused'] = False
        with self.assertRaisesRegex(CapacityWireError, 'intake pause'):
            wire.exchange(_signed(dict(body, requestNonce='f' * 64), KEY, INTAKE_PAUSE_REQUEST_DOMAIN), peer)
        state['paused'], state['race'] = True, True
        with self.assertRaisesRegex(CapacityWireError, 'changed during authorization'):
            wire.exchange(_signed(dict(body, requestNonce='1' * 64), KEY, INTAKE_PAUSE_REQUEST_DOMAIN), peer)


if __name__ == '__main__':
    unittest.main()
