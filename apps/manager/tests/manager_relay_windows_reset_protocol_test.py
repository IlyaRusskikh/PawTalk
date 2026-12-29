"""The legacy Windows reset stream must not bypass protected Host deny policy."""

from pathlib import Path
from contextlib import contextmanager
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import relay_host_worker, release
from pawtalk_manager import native


class WindowsResetProtocolGateTests(unittest.TestCase):
    def test_protected_inspection_only_emits_stopped_plan(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            project = 'pawtalk-' + '1' * 12
            relay_id, generation = '2' * 64, '3' * 64
            state = {'project': project, 'volume': project, 'image': 'pinned-image', 'relayRoomRestoreOperation': ''}
            floor = {'schema': 2, 'project': project, 'minimumProtocol': 3,
                     'authority': {'relayId': relay_id, 'generation': generation, 'quarantined': True,
                                   'pending': None, 'committed': {'revision': 7, 'operation': '4' * 64,
                                                                  'digest': '5' * 64}}}
            controller = SimpleNamespace(directory=directory, state_file=directory / 'installed.json',
                                         journal=SimpleNamespace(exists=lambda: False),
                                         _read_relay_reset_operation=lambda: None,
                                         runtime=SimpleNamespace(data=lambda _: directory / 'room'))
            @contextmanager
            def pinned(_):
                yield {'volumeSerial': 'a' * 8, 'fileIndex': 'b' * 16}
            with (patch.object(relay_host_worker, 'has_relay_native_host_evidence', return_value=True),
                  patch.object(relay_host_worker, '_read_relay_file', return_value=b'{}'),
                  patch.object(relay_host_worker, 'loads', return_value=state),
                  patch.object(relay_host_worker, 'read_relay_recovery_floor', return_value=floor),
                  patch.object(relay_host_worker, 'require_relay_recovery_artifact'),
                  patch.object(relay_host_worker, '_windows_kernel', return_value=object()),
                  patch.object(native, '_windows_file_information', return_value=SimpleNamespace(
                      serial=1, indexHigh=2, indexLow=3)),
                  patch.object(native, '_pin_candidate_directory', pinned),
                  patch.object(relay_host_worker, '_windows_installed_plan_locked', return_value={
                      'relayId': relay_id, 'generation': generation, 'installedSHA256': '6' * 64,
                      'serverSHA256': '7' * 64})):
                with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}) as (offer, witness):
                    self.assertEqual(offer['mode'], 'new')
                    self.assertEqual(offer['previousGeneration'], generation)
                    self.assertEqual(offer['room'], witness['room'])
                    self.assertEqual(len(offer['proposal']), 64)
                operation = {'schema': 1, 'project': project, 'image': state['image'], 'volume': project,
                             'previousRelayId': relay_id, 'previousGeneration': generation, 'relayId': relay_id,
                             'generation': '8' * 64, 'head': {'revision': 1, 'operation': '9' * 64,
                                                               'digest': 'a' * 64}, 'resume': False,
                             'windowsConsent': {'proposal': 'b' * 64, 'witness': witness}}
                controller._read_relay_reset_operation = lambda: operation
                with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}) as (retry, _):
                    self.assertEqual((retry['mode'], retry['proposal']), ('resume', 'b' * 64))
                operation['windowsConsent']['witness'] = {'foreign': True}
                with self.assertRaisesRegex(ValueError, 'consent changed'):
                    with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}):
                        self.fail('Changed consent was accepted')
                controller._read_relay_reset_operation = lambda: None
                floor['authority']['pending'] = {'revision': 8}
                with self.assertRaisesRegex(ValueError, 'clean quarantine'):
                    with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}):
                        self.fail('Protected proposal ignored pending Host authority')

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
