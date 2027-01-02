"""Selection checks for the installed F8-only stopped migration fixture."""

import copy
import hashlib
import unittest

from f8_installed_qa import policy_for_installed_split, select_live_preaccept_budget


class F8InstalledSelectionTests(unittest.TestCase):
    def test_live_selection_covers_full_holder_audience_without_extending_baseline(self):
        from manager_relay_capacity_operator_plan_test import LIMITS, plan
        initial = plan()
        selected = select_live_preaccept_budget(initial, LIMITS)
        self.assertNotIn('preaccept', initial)
        budget = selected['preaccept']
        self.assertEqual(int(budget['maxRetainedEvents']), 37 * 16)
        self.assertEqual(int(budget['maxReservedBytes']), 2 * 37 * 16 * 8192)
        with self.assertRaises(ValueError):
            select_live_preaccept_budget(initial, {**LIMITS, 'messageTTLMs': '899999'})

    def setUp(self):
        self.relay_id, self.generation = 'a' * 64, 'b' * 64
        v1 = 'PAWTALK_MAILBOX_' + hashlib.sha256(
            ('pawtalk-mailbox-stream\x00' + self.relay_id + '\x00' + self.generation).encode()).hexdigest()
        self.selection = {'schemaVersion': '2', 'relayID': self.relay_id,
                          'relayGeneration': self.generation,
                          'limits': {'maxQueuedBytes': '123803600'},
                          'brokerBudgets': {
                              'device': {'streamID': v1, 'maxRecords': '1000',
                                         'maxBytes': '119650000', 'payloadOverheadBytes': '512',
                                         'markerBytes': '512'},
                              'firstContact': {'maxEnvelopeBytes': '4096',
                                               'maxReservedBytes': '4000000',
                                               'maxReservations': '100',
                                               'maxRetainedReservations': '100',
                                               'resolutions': '1'}}}

    def policy(self, choice=None):
        return policy_for_installed_split(choice or self.selection,
                                          self.relay_id, self.generation)

    def test_exact_v1_and_positive_v2_fit_host_checkpoint(self):
        policy = self.policy()
        self.assertEqual(policy['previousV1'], self.selection['brokerBudgets']['device'])
        self.assertEqual(policy['nextV1'], policy['previousV1'])
        self.assertEqual(policy['v2']['maxBytes'], '4000000')
        self.assertEqual(policy['firstContactBytes'], '4153600')
        self.assertEqual(policy['totalStoreBytes'], '127803600')

    def test_full_original_v1_has_no_f8_headroom(self):
        choice = copy.deepcopy(self.selection)
        choice['brokerBudgets']['device']['maxBytes'] = '123846400'
        choice['limits']['maxQueuedBytes'] = '128000000'
        with self.assertRaisesRegex(ValueError, 'headroom'):
            self.policy(choice)

    def test_live_v2_reserves_the_signed_payload_and_broker_overhead_before_v1_launch(self):
        from manager_relay_capacity_operator_plan_test import LIMITS, plan
        choice = copy.deepcopy(self.selection)
        choice['operatorPlan'] = select_live_preaccept_budget(plan(), LIMITS)
        with self.assertRaisesRegex(ValueError, 'headroom'):
            self.policy(choice)
        choice['brokerBudgets']['device']['maxBytes'] = '112846400'
        choice['limits']['maxQueuedBytes'] = '117000000'
        policy = self.policy(choice)
        self.assertEqual(policy['v2']['maxBytes'], '11000000')
        self.assertEqual(policy['v2']['maxRecords'], '1200')
        self.assertEqual(policy['totalStoreBytes'], '128000000')
        choice['operatorPlan']['preaccept']['maxReservedBytes'] = '11000000'
        with self.assertRaisesRegex(ValueError, 'headroom'):
            self.policy(choice)

    def test_wrong_relay_or_logical_overcommit_is_rejected(self):
        choice = copy.deepcopy(self.selection)
        choice['relayGeneration'] = 'c' * 64
        with self.assertRaisesRegex(ValueError, 'installed Relay'):
            self.policy(choice)
        choice = copy.deepcopy(self.selection)
        choice['limits']['maxQueuedBytes'] = '123803601'
        with self.assertRaisesRegex(ValueError, 'headroom'):
            self.policy(choice)


if __name__ == '__main__':
    unittest.main()
