"""F8 live policy read binds the retained approval to the exact Host head."""

from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
import manager_relay_v2_budget_policy_test as policy_fixture
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_v2_budget_live_read import (REQUEST_DOMAIN, RESPONSE_DOMAIN,
    read_live_budget)
from pawtalk_manager.relay_v2_budget_policy import split_digest


class LiveBudgetReadTests(unittest.TestCase):
    def test_windows_host_request_frame_vector(self):
        fields = ('pawtalk-000000000001', 'a' * 64, 'b' * 64, 'c' * 32,
                  '8', 'd' * 64, 'e' * 64, 'f' * 64,
                  '1800000000000', '1800000005000')
        self.assertEqual(_relay_host_mac(bytes([1]) + bytes(31), REQUEST_DOMAIN, fields),
                         '8152c264e70a461ac4964e89de3005772f6049f28bf56bcb26ab45aa4efde619')

    def test_exact_approval_and_changed_digest(self):
        fixture = policy_fixture.V2BudgetPolicyTests()
        fixture.setUp()
        with tempfile.TemporaryDirectory() as directory:
            binding = {'project': 'pawtalk-' + '1' * 12,
                       'relayId': fixture.scope['relayId'],
                       'generation': fixture.scope['generation'],
                       'runtimeId': 'c' * 32}
            head = {'revision': 8, 'operation': 'd' * 64, 'digest': 'e' * 64}
            floor = {'minimumProtocol': 8, 'authority': {'committed': head,
                'pending': None, 'quarantined': None, 'reset': None,
                'wipe': None, 'genesisAvailable': None}}
            state = {'project': binding['project']}
            digest = split_digest(fixture.scope, fixture.policy)
            approved = {'policy': fixture.policy, 'splitDigest': digest}
            marker = {'successor': head, 'brokerPhysicalDigest': 'f' * 64}
            checkpoint = {'physicalDigest': marker['brokerPhysicalDigest']}
            secret = b'k' * 32
            now = time.time_ns() // 1_000_000
            request = {'version': 1, 'binding': binding, 'head': head,
                       'nonce': '0' * 64, 'issuedAtMs': now,
                       'expiresAtMs': now + 5000, 'mac': '0' * 64}
            fields = (binding['project'], binding['relayId'], binding['generation'],
                      binding['runtimeId'], str(head['revision']), head['operation'],
                      head['digest'], request['nonce'], str(now), str(now + 5000))
            request['mac'] = _relay_host_mac(secret, REQUEST_DOMAIN, fields)

            class Authority:
                def __init__(self):
                    self.directory = Path(directory)
                    self.lock_file = self.directory / 'operation.lock'

                def _require_admin(self):
                    pass

                def _read(self, *args, **kwargs):
                    return floor

            def qualified(*args, live=False):
                self.assertTrue(live)
                return marker, approved, None, '4096', checkpoint

            with patch('pawtalk_manager.relay_v2_budget_live_read.read_relay_installation',
                       return_value=state), patch(
                       'pawtalk_manager.relay_v2_budget_live_read.qualified_host_marker',
                       side_effect=qualified):
                response = read_live_budget(Authority(), binding, request, secret,
                    now, time.monotonic() + 5, lambda: None)
                self.assertEqual(response['policy'], fixture.policy)
                self.assertEqual(response['policyDigest'], digest)
                self.assertEqual(response['mac'], _relay_host_mac(secret, RESPONSE_DOMAIN,
                    (*fields, digest, '4096', checkpoint['physicalDigest'])))
                approved['splitDigest'] = '9' * 64
                with self.assertRaisesRegex(ValueError, 'approval digest changed'):
                    read_live_budget(Authority(), binding, request, secret,
                        now, time.monotonic() + 5, lambda: None)


if __name__ == '__main__':
    unittest.main()
