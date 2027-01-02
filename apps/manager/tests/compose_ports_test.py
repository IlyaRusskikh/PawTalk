"""Regression coverage for the disposable Compose fixture's port allocation."""
from contextlib import closing
import socket
import unittest
from unittest.mock import patch
import compose_integration as fixture
from manager_relay_capacity_operator_plan_test import LIMITS, BUDGETS, plan
from pawtalk_manager.relay_capacity_operator_plan import validate_operator_plan


class ComposePortTests(unittest.TestCase):
    def test_f8_checkpoint_accepts_stock_roster_with_reserved_v2_headroom(self):
        from pawtalk_manager.relay_operator_launch_plan import _decode, canonical_bytes
        limits, budgets = fixture.qa_initial_capacity_choice(LIMITS, BUDGETS, 119650000)
        operator = fixture.qa_roster_operator_choice(plan(budgets), True)
        operator['checkpoint']['maxBrokerBytes'] = limits['maxQueuedBytes']
        selection = {'schemaVersion': '2', 'relayID': 'a' * 64, 'relayGeneration': 'b' * 64,
                     'limits': limits, 'brokerBudgets': budgets, 'operatorPlan': operator}
        self.assertEqual(_decode(canonical_bytes(selection)), selection)

    def test_stock_roster_window_is_a_distinct_valid_host_operator_choice(self):
        short = plan()
        stock = fixture.qa_roster_operator_choice(short, True)
        self.assertEqual(short['rosterPublication']['maxWindowMs'], '60000')
        self.assertEqual(stock['rosterPublication']['maxWindowMs'], '1800000')
        self.assertEqual(fixture.qa_roster_operator_choice(short), short)
        self.assertEqual(validate_operator_plan(stock, LIMITS), stock)
        fixture.qa_require_roster_window(short)
        fixture.qa_require_roster_window(stock, True)
        with self.assertRaises(ValueError):
            fixture.qa_require_roster_window(short, True)

    def test_confirmed_host_waits_for_server_router_without_masking_other_status(self):
        def closed(_expected):
            raise AssertionError(503)
        self.assertFalse(fixture.qa_successor_router_ready(lambda: True, closed))
        with self.assertRaises(AssertionError):
            fixture.qa_successor_router_ready(lambda: False, closed)
        with self.assertRaises(AssertionError):
            fixture.qa_successor_router_ready(lambda: True,
                lambda _expected: (_ for _ in ()).throw(AssertionError(403)))
        self.assertTrue(fixture.qa_successor_router_ready(lambda: True, lambda _expected: None))

    def test_test_only_initial_capacity_budget_preserves_b38_default(self):
        limits, budgets = fixture.qa_initial_capacity_choice(LIMITS, BUDGETS)
        self.assertEqual(limits['maxQueuedBytes'], '128000000')
        self.assertEqual(budgets['device']['maxBytes'], '123846400')
        smaller, reserved = fixture.qa_initial_capacity_choice(LIMITS, BUDGETS, 119650000)
        self.assertEqual(smaller['maxQueuedBytes'], '123803600')
        self.assertEqual(reserved['device']['maxBytes'], '119650000')
        self.assertEqual(LIMITS['maxQueuedBytes'], '128000000')
        self.assertEqual(BUDGETS['device']['maxBytes'], '123846400')
        with self.assertRaises(ValueError):
            fixture.qa_initial_capacity_choice(LIMITS, BUDGETS, 119650001)

    def test_entire_group_avoids_ephemeral_source_ports(self):
        with patch.object(fixture.preflight,'check_ports') as check:
            port=fixture.choose_room_port(ephemeral_range=(32768,60999),candidates=[32767,32768,40000,60999,61000])
        self.assertEqual(port,61000)
        check.assert_called_once_with(61000)

    def test_registry_port_is_excluded_even_inside_a_candidate_group(self):
        with patch.object(fixture.preflight,'check_ports') as check:
            port=fixture.choose_room_port(exclude=(20002,),ephemeral_range=(32768,60999),candidates=[20000,22000])
        self.assertEqual(port,22000)
        check.assert_called_once_with(22000)

    def test_existing_tcp_and_udp_listeners_are_not_selected(self):
        ephemeral=(32768,65535)
        first=fixture.choose_room_port(ephemeral_range=ephemeral)
        second=fixture.choose_room_port(exclude=range(first,first+4),ephemeral_range=ephemeral)
        for offset,kind in [(0,socket.SOCK_STREAM),(1,socket.SOCK_STREAM),(2,socket.SOCK_DGRAM),(3,socket.SOCK_STREAM)]:
            with self.subTest(offset=offset),closing(socket.socket(socket.AF_INET,kind)) as listener:
                listener.bind(('0.0.0.0',first+offset))
                if kind==socket.SOCK_STREAM:listener.listen(1)
                selected=fixture.choose_room_port(ephemeral_range=ephemeral,candidates=[first,second])
                self.assertEqual(selected,second)

    def test_occupied_groups_fail_before_installation(self):
        with patch.object(fixture.preflight,'check_ports',side_effect=ValueError('occupied')):
            with self.assertRaisesRegex(RuntimeError,'No free room port group'):
                fixture.choose_room_port(ephemeral_range=(32768,60999),candidates=[20000,22000])


if __name__=='__main__':unittest.main()
