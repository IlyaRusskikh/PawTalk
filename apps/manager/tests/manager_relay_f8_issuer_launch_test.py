"""Protocol 8 issuer selection follows the exact Host disclosure plan."""

import base64
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import controller


class F8IssuerLaunchTests(unittest.TestCase):
    def test_selects_only_clean_exact_host_key(self):
        issuer = base64.urlsafe_b64encode(b'k' * 32).rstrip(b'=').decode('ascii')
        floor = {'minimumProtocol': controller.RELAY_F7_LEASE_PROTOCOL}
        authority = {'pending': None}
        plan = {'issuerPublicKey': issuer}
        reader = 'pawtalk_manager.relay_community_disclosure_attestation.read_host_key_identity'
        with patch(reader, return_value={'publicKey': issuer}):
            self.assertEqual(controller._selected_friend_decision_issuer(
                Path('/host'), floor, authority, plan), issuer)
            for candidate in (None, {}, {'issuerPublicKey': 'other'}):
                self.assertIsNone(controller._selected_friend_decision_issuer(
                    Path('/host'), floor, authority, candidate))
            self.assertIsNone(controller._selected_friend_decision_issuer(
                Path('/host'), floor, {'pending': {'operation': 'x'}}, plan))
        with patch(reader, side_effect=ValueError('damaged')):
            self.assertIsNone(controller._selected_friend_decision_issuer(
                Path('/host'), floor, authority, plan))


if __name__ == '__main__':
    unittest.main()
