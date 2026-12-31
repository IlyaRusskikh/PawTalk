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
from pawtalk_manager.controller import Controller


class WindowsResetProtocolGateTests(unittest.TestCase):
    def test_protected_inspection_releases_lock_before_native_qualification(self):
        with TemporaryDirectory() as root:
            held = {'lock': False, 'fence': False}
            controller = SimpleNamespace(directory=Path(root), relay_recovery=SimpleNamespace(
                _require_admin=lambda: None, lock_file=Path(root) / 'operation.lock'))

            @contextmanager
            def stopped(*_):
                held['fence'] = True
                try:
                    yield 1
                finally:
                    held['fence'] = False

            @contextmanager
            def operation_lock(*_, **__):
                self.assertFalse(held['lock'])
                held['lock'] = True
                try:
                    yield
                finally:
                    held['lock'] = False

            @contextmanager
            def offer(*_):
                self.assertTrue(held['fence'] and held['lock'])
                yield {'proposal': 'a' * 64}, {}

            def read(_):
                self.assertTrue(held['fence'])
                self.assertFalse(held['lock'], 'native Host cannot acquire operation.lock while Python holds it')
                return b'qualified'

            incoming = SimpleNamespace(read=lambda count: b'')
            with (patch.object(relay_host_worker, '_read_windows_plan_request', return_value=(Path(root), {'root': root})),
                  patch.object(relay_host_worker, 'Controller', return_value=controller),
                  patch.object(native, '_inherited_recovery_fence', stopped),
                  patch.object(relay_host_worker, 'lock', operation_lock),
                  patch.object(relay_host_worker, 'read_relay_recovery_floor', return_value={'minimumProtocol': 3}),
                  patch.object(relay_host_worker, '_windows_protected_reset_offer_locked', offer),
                  patch.object(relay_host_worker, '_write_windows_plan', side_effect=lambda *_: self.assertTrue(held['lock'])),
                  patch.object(relay_host_worker, '_read_frame', read)):
                relay_host_worker._inspect_reset_plan(root, 1, incoming, object())
            self.assertFalse(held['fence'] or held['lock'])

    def test_completed_protected_consent_is_only_a_new_candidate_after_exact_result(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            project, relay_id = 'pawtalk-' + '1' * 12, '2' * 64
            generation, operation_id = '3' * 64, '4' * 64
            state = {'project': project}
            authority = {'relayId': relay_id, 'generation': generation}
            witness = {'installed': '8' * 64, 'server': '9' * 64,
                       'fence': {'volumeSerial': 'a' * 8, 'fileIndex': 'b' * 16},
                       'room': {'volumeSerial': 'c' * 8, 'fileIndex': 'd' * 16}}
            operation = {'schema': 1, 'project': project, 'image': 'pinned-image', 'volume': project,
                         'previousRelayId': relay_id, 'relayId': relay_id, 'generation': generation,
                         'previousGeneration': '5' * 64, 'resume': False,
                         'head': {'revision': 1, 'operation': operation_id, 'digest': '6' * 64},
                         'windowsConsent': {'proposal': '7' * 64, 'witness': witness}}
            result = {'schema': 1, 'project': project, 'relayId': relay_id, 'generation': generation,
                      'operationId': operation_id, 'recordedAtMs': 1}
            (directory / ('relay-reset-result-' + operation_id + '.json')).write_text('{}')
            with (patch.object(relay_host_worker, 'read_relay_reset_result', return_value=result),
                  patch.object(relay_host_worker, 'read_relay_reset_result_by_id', return_value=result)):
                self.assertTrue(relay_host_worker._windows_completed_protected_reset(
                    directory, operation, state, authority))
                self.assertFalse(relay_host_worker._windows_completed_protected_reset(
                    directory, operation | {'generation': '8' * 64}, state, authority))
                self.assertFalse(relay_host_worker._windows_completed_protected_reset(
                    directory, operation | {'windowsConsent': {'proposal': '7' * 64}}, state, authority))
                incomplete = dict(operation)
                incomplete.pop('image')
                self.assertFalse(relay_host_worker._windows_completed_protected_reset(
                    directory, incomplete, state, authority))
                v5 = operation | {'schema': 2, 'resetProtocol': 5,
                                  'previousHead': {'revision': 9, 'operation': 'a' * 64, 'digest': 'b' * 64}}
                self.assertTrue(relay_host_worker._windows_completed_protected_reset(
                    directory, v5, state, authority))
                v6 = v5 | {'resetProtocol': 6}
                self.assertTrue(relay_host_worker._windows_completed_protected_reset(
                    directory, v6, state, authority))
                self.assertFalse(relay_host_worker._windows_completed_protected_reset(
                    directory, v5 | {'previousHead': operation['head']}, state, authority))
                (directory / ('relay-reset-result-' + operation_id + '.json')).unlink()
                self.assertFalse(relay_host_worker._windows_completed_protected_reset(
                    directory, operation, state, authority))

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

    def test_decision_reset_offer_binds_exact_protocol_and_old_head(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            project, relay_id, generation = 'pawtalk-' + '1' * 12, '2' * 64, '3' * 64
            head = {'revision': 7, 'operation': '4' * 64, 'digest': '5' * 64}
            state = {'project': project, 'volume': project, 'image': 'pinned-image',
                     'relayRoomRestoreOperation': ''}
            floor = {'schema': 2, 'project': project, 'minimumProtocol': 5,
                     'authority': {'relayId': relay_id, 'generation': generation,
                                   'quarantined': True, 'pending': None, 'committed': head}}
            holder = {'operation': None}
            controller = SimpleNamespace(directory=directory, state_file=directory / 'installed.json',
                                         journal=SimpleNamespace(exists=lambda: False),
                                         _read_relay_reset_operation=lambda: holder['operation'],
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
                      'relayId': relay_id, 'generation': generation,
                      'installedSHA256': '6' * 64, 'serverSHA256': '7' * 64})):
                with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}) as (offer, witness):
                    self.assertEqual((offer['resetProtocol'], offer['previousHead']), (5, head))
                holder['operation'] = {'schema': 2, 'project': project, 'image': state['image'],
                                       'volume': project, 'previousRelayId': relay_id,
                                       'previousGeneration': generation, 'relayId': relay_id,
                                       'generation': '8' * 64, 'head': {'revision': 1, 'operation': '9' * 64,
                                                                      'digest': 'a' * 64}, 'resume': False,
                                       'resetProtocol': 5, 'previousHead': head,
                                       'windowsConsent': {'proposal': offer['proposal'], 'witness': witness}}
                with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}) as (retry, _):
                    self.assertEqual((retry['mode'], retry['proposal']), ('resume', offer['proposal']))
                floor['authority']['committed'] = {'revision': 8, 'operation': 'b' * 64, 'digest': 'c' * 64}
                with self.assertRaisesRegex(ValueError, 'consent changed'):
                    with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}):
                        self.fail('Stale v5 authority was accepted')
                floor['minimumProtocol'] = 6
                floor['authority']['committed'] = head
                holder['operation'] = None
                with relay_host_worker._windows_protected_reset_offer_locked(controller, 1, {}) as (f6, _):
                    self.assertEqual((f6['resetProtocol'], f6['previousHead']), (6, head))

    def test_decision_reset_journal_preserves_old_head_and_protocol(self):
        with TemporaryDirectory() as root:
            project, relay_id, previous, generation = ('pawtalk-' + '1' * 12, '2' * 64,
                                                       '3' * 64, '4' * 64)
            old_head = {'revision': 8, 'operation': '5' * 64, 'digest': '6' * 64}
            new_head = {'revision': 1, 'operation': '7' * 64, 'digest': '8' * 64}
            authority = {'relayId': relay_id, 'generation': previous, 'quarantined': True,
                         'pending': None, 'committed': old_head}
            floor = {'schema': 2, 'project': project, 'minimumProtocol': 5, 'authority': authority}
            state = {'project': project, 'image': 'pinned-image', 'volume': project}
            manager = SimpleNamespace(directory=Path(root), journal=SimpleNamespace(exists=lambda: False),
                                      _relay_restore_for_reset=lambda *_: None,
                                      relay_recovery=SimpleNamespace(_read_reset_locked=lambda *_: {'authority': authority}))
            with (patch('pawtalk_manager.controller.read_relay_installation', return_value=state),
                  patch('pawtalk_manager.controller.read_relay_recovery_floor', return_value=floor),
                  patch('pawtalk_manager.controller.has_relay_native_host_evidence', return_value=True),
                  patch('pawtalk_manager.controller.require_relay_recovery_artifact')):
                _, scope, _ = Controller._validate_relay_reset_locked(
                    manager, relay_id, previous, relay_id, generation, None, windows=True)
                self.assertEqual((scope['schema'], scope['resetProtocol'], scope['previousHead']),
                                 (2, 5, old_head))
                operation = {**scope, 'head': new_head, 'resume': False,
                             'windowsConsent': {'proposal': '9' * 64, 'witness': {}}}
                Controller._validate_relay_reset_locked(
                    manager, relay_id, previous, relay_id, generation, operation, windows=True)
                with self.assertRaisesRegex(ValueError, 'different managed room or scope'):
                    Controller._validate_relay_reset_locked(
                        manager, relay_id, previous, relay_id, generation,
                        operation | {'resetProtocol': 4}, windows=True)
                with self.assertRaisesRegex(ValueError, 'different managed room or scope'):
                    Controller._validate_relay_reset_locked(
                        manager, relay_id, previous, relay_id, generation,
                        operation | {'previousHead': new_head}, windows=True)
                floor['minimumProtocol'] = 6
                _, f6_scope, _ = Controller._validate_relay_reset_locked(
                    manager, relay_id, previous, relay_id, generation, None, windows=True)
                self.assertEqual((f6_scope['schema'], f6_scope['resetProtocol'], f6_scope['previousHead']),
                                 (2, 6, old_head))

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
