"""An operator selection is process-bound but never itself an OPEN authority."""

import json
import os
import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from manager_relay_capacity_operator_plan_test import BUDGETS, LIMITS, plan
from pawtalk_manager.relay_capacity_operator_plan import broker_budget_digest
from pawtalk_manager.relay_capacity_records import canonical_bytes
from pawtalk_manager.relay_operator_launch_plan import (_decode, clear_launch_plan,
    launch_plan_file, read_staged_plan, require_first_policy_selection,
    require_launch_plan, stage_plan)


class OperatorLaunchPlanTest(unittest.TestCase):
    def selection(self):
        return {'schemaVersion': '2', 'relayID': '4' * 64,
                'relayGeneration': '5' * 64, 'limits': LIMITS, 'operatorPlan': plan(),
                'brokerBudgets': BUDGETS}

    def test_requires_exact_operator_input_and_scope(self):
        selection = self.selection()
        raw = canonical_bytes(selection)
        self.assertEqual(_decode(raw), selection)
        with self.assertRaises(ValueError):
            _decode(json.dumps(selection, indent=2).encode())
        with self.assertRaises(ValueError):
            _decode(raw[:-1] + b',"limits":{}}')
        changed = copy.deepcopy(selection)
        changed['brokerBudgets']['device']['maxBytes'] = '160000001'
        with self.assertRaises(ValueError):
            _decode(canonical_bytes(changed))
        for max_bytes in ('64000000', '160000000'):
            changed = copy.deepcopy(selection)
            changed['brokerBudgets']['device']['maxBytes'] = max_bytes
            changed['operatorPlan']['brokerBudgetDigest'] = broker_budget_digest(
                changed['brokerBudgets'])
            with self.subTest(max_bytes=max_bytes), self.assertRaisesRegex(
                    ValueError, 'Logical queue and physical broker capacity differ'):
                _decode(canonical_bytes(changed))
        changed = copy.deepcopy(selection)
        changed['operatorPlan']['friendRequest']['maxReservations'] = '99'
        with self.assertRaises(ValueError):
            _decode(canonical_bytes(changed))
        with TemporaryDirectory() as root, patch('os.geteuid', return_value=0):
            stage_plan(root, raw)
            self.assertEqual(read_staged_plan(root, '4' * 64, '5' * 64), selection)
            with self.assertRaises(ValueError):
                read_staged_plan(root, '6' * 64, '5' * 64)
            request = {'schemaVersion': '2', 'relayId': '4' * 64,
                       'generation': '5' * 64, 'limits': LIMITS,
                       'operatorPlan': plan()}
            self.assertEqual(require_first_policy_selection(root, request), selection)
            altered = copy.deepcopy(request)
            altered['operatorPlan']['sessions']['maxPending'] = '2'
            with self.assertRaises(ValueError):
                require_first_policy_selection(root, altered)
            altered = dict(request, generation='6' * 64)
            with self.assertRaises(ValueError):
                require_first_policy_selection(root, altered)

    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'requires root-owned mount')
    def test_exact_launch_binding_file_and_tamper(self):
        selection = self.selection()
        binding = {'project': 'pawtalk-' + 'a' * 12, 'relayId': '4' * 64,
                   'generation': '5' * 64, 'runtimeId': 'b' * 32}
        with TemporaryDirectory() as root:
            with launch_plan_file(root, selection, binding, bytes(range(32))) as raw:
                self.assertLessEqual(len(raw), 4096)
                self.assertEqual(require_launch_plan(root, raw), None)
                payload = json.loads(raw)
                self.assertEqual(payload['binding']['relayID'], binding['relayId'])
                self.assertEqual(payload['operatorPlan'], selection['operatorPlan'])
                self.assertEqual(payload['brokerBudgets'], selection['brokerBudgets'])
                with self.assertRaises(ValueError):
                    require_launch_plan(root, b'changed')
            self.assertFalse((Path(root) / 'plan.json').exists())
            clear_launch_plan(root)


if __name__ == '__main__':
    unittest.main()
