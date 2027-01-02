"""Independent F8 intent and exact stopped worker wire."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_capacity_records import canonical_bytes
from pawtalk_manager.relay_f7_lease_marker_record import (make_marker, migration_budget,
                                                          read_marker, validate_budget)
from pawtalk_manager.relay_f7_lease_marker_wire import (make_commit_request,
    make_plan_request, make_verify_head_request, verify_commit_response,
    verify_head_response, verify_plan_response)
from pawtalk_manager.release import RELAY_F7_LEASE_MARKER


class F7LeaseMarkerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.state = {'project': 'pawtalk-' + '1' * 12, 'image': 'image@sha256:' + '2' * 64}
        self.authority = {'relayId': '3' * 64, 'generation': '4' * 64}
        self.prior = {'revision': 7, 'operation': '5' * 64, 'digest': '6' * 64}
        self.next = {'revision': 8, 'operation': '7' * 64, 'digest': '8' * 64}
        self.key = b'k' * 32
        self.floor = {'authority': self.authority}
        self.binding = {'project': self.state['project'], 'relayId': self.authority['relayId'],
                        'generation': self.authority['generation'], 'runtimeId': 'a' * 32}

    def test_exact_authenticated_marker_and_budget(self):
        marker = make_marker(self.state, self.authority, self.prior, self.next, '9' * 64,
                             'b' * 64, 'c' * 64, self.key)
        path = self.directory / RELAY_F7_LEASE_MARKER
        path.write_bytes(canonical_bytes(marker))
        self.assertEqual(read_marker(self.directory, self.state, self.floor, self.key), marker)
        self.assertEqual(migration_budget(), marker['f7Budget'])
        for field, value in (('maxAudienceCount', 18), ('maxEventsPerCapability', 15),
                             ('maxEnvelopeBytes', 65537), ('maxCapabilityLifetimeMs', 900001)):
            with self.assertRaises(ValueError):
                validate_budget({**migration_budget(), field: value})
        for field in ('maxAudienceCount', 'maxEventsPerCapability', 'maxEnvelopeBytes',
                      'maxCapabilityLifetimeMs'):
            altered = dict(marker['f7Budget'], **{field: marker['f7Budget'][field] + 1})
            path.write_bytes(canonical_bytes({**marker, 'f7Budget': altered}))
            with self.assertRaises(ValueError):
                read_marker(self.directory, self.state, self.floor, self.key)
        for altered in ({**marker, 'mac': '0' * 64}, {**marker, 'image': 'other'},
                        {**marker, 'f7Budget': {**marker['f7Budget'], 'maxAudienceCount': 18}}):
            path.write_bytes(canonical_bytes(altered))
            with self.assertRaises(ValueError):
                read_marker(self.directory, self.state, self.floor, self.key)
        path.write_bytes(canonical_bytes(marker).replace(b'"schema":1', b'"schema":1,"schema":1'))
        with self.assertRaises(ValueError):
            read_marker(self.directory, self.state, self.floor, self.key)

    def test_distinct_stopped_plan_commit_and_head_mac(self):
        plan = make_plan_request(self.binding, self.prior, self.next['operation'], self.key)
        plan_reply = {name: plan[name] for name in ('version', 'binding', 'head', 'operation', 'nonce')}
        plan_reply['successor'] = self.next
        fields = (*self.binding.values(), plan['nonce'], '1', '7', self.prior['operation'],
                  self.prior['digest'], self.next['operation'], '8', self.next['operation'],
                  self.next['digest'])
        plan_reply['mac'] = _relay_host_mac(self.key,
            'pawtalk-relay-f7-lease-marker-plan-response-v1', fields)
        self.assertEqual(verify_plan_response(plan, plan_reply, self.key), self.next)
        commit = make_commit_request(self.binding, self.prior, self.next, self.key)
        commit_reply = {name: commit[name] for name in ('version', 'binding', 'head',
                                                        'operation', 'nonce', 'successor')}
        fields = (*self.binding.values(), commit['nonce'], '1', '7', self.prior['operation'],
                  self.prior['digest'], self.next['operation'], '8', self.next['operation'],
                  self.next['digest'])
        commit_reply['mac'] = _relay_host_mac(self.key,
            'pawtalk-relay-f7-lease-marker-commit-response-v1', fields)
        self.assertEqual(verify_commit_response(commit, commit_reply, self.key), self.next)
        check = make_verify_head_request(self.binding, self.next, self.key)
        check_reply = {name: check[name] for name in ('version', 'binding', 'head',
                                                      'operation', 'nonce')}
        fields = (*self.binding.values(), check['nonce'], '1', '8', self.next['operation'],
                  self.next['digest'], self.next['operation'])
        check_reply['mac'] = _relay_host_mac(self.key,
            'pawtalk-relay-f7-lease-marker-verify-head-response-v1', fields)
        self.assertEqual(verify_head_response(check, check_reply, self.key), self.next)
        with self.assertRaises(ValueError):
            verify_commit_response(commit, {**commit_reply, 'mac': plan_reply['mac']}, self.key)
        with self.assertRaises(ValueError):
            verify_head_response(check, {**check_reply, 'head': self.prior}, self.key)

    def test_protocol8_broker_cross_language_mac_vector(self):
        fields = ('pawtalk-000000000001', 'a' * 64, 'b' * 64, 'c' * 32,
                  '7', 'f' * 64, '2' * 64, '1' * 64,
                  '4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38',
                  '1024', 'f02886b834219712638e457bbaad3abf82460a0592336939e962097fd4dedb52')
        key = bytes([9]) + bytes(31)
        self.assertEqual(_relay_host_mac(key,
            'pawtalk-relay-f7-lease-marker-broker-verify-request-v1', fields),
            '3b32422246a68de3d4bb79010bff70aeec786d5b785ab66d869b2ef5ddc550ee')
        self.assertEqual(_relay_host_mac(key,
            'pawtalk-relay-f7-lease-marker-broker-verify-response-v1',
            (*fields, '3' * 64, '1')),
            '373542e81dadc9a9006afcfaee92a2c0fe0a901fbec18a795013a70371a2f7ec')
