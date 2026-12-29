"""The legacy Windows reset stream must not bypass protected Host deny policy."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import relay_host_worker, release


class WindowsResetProtocolGateTests(unittest.TestCase):
    def test_protected_offer_is_refused_before_any_reset_proposal(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            owner = SimpleNamespace(directory=directory, state_file=directory / 'installed.json')
            floor = {'schema': 2, 'minimumProtocol': 3, 'authority': {}}
            with (patch.object(relay_host_worker, '_read_relay_file', return_value=b'{}'),
                  patch.object(relay_host_worker, 'read_relay_recovery_floor', return_value=floor),
                  self.assertRaisesRegex(ValueError, 'deny-policy worker')):
                with relay_host_worker._windows_reset_offer_locked(owner, 1, {}):
                    self.fail('Protected floor reached the operator offer')

    def test_protected_floor_is_refused_before_operator_offer(self):
        with TemporaryDirectory() as root:
            for floor in ({'minimumProtocol': 3}, {'minimumProtocol': 4},
                          {'minimumProtocol': True}, {'minimumProtocol': None}):
                with self.subTest(floor=floor), self.assertRaises(ValueError):
                    relay_host_worker._require_legacy_windows_reset_protocol(Path(root), floor)

    def test_partial_deny_policy_publication_blocks_legacy_reset(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            for name in (release.RELAY_DENY_POLICY_MARKER, release.RELAY_DENY_POLICY_FILE,
                         release.RELAY_DENY_POLICY_KEY):
                path = directory / name
                path.write_bytes(b'partial')
                with self.subTest(name=name), self.assertRaises(ValueError):
                    relay_host_worker._require_legacy_windows_reset_protocol(directory, {'minimumProtocol': 2})
                path.unlink()
            relay_host_worker._require_legacy_windows_reset_protocol(directory, {'minimumProtocol': 2})


if __name__ == '__main__':
    unittest.main()
