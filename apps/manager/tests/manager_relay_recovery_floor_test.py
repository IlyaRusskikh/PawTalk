"""Managed compatibility boundaries for the local Relay floor."""

from contextlib import ExitStack, contextmanager, nullcontext
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli, config, controller, native, relay_deny_policy, relay_deny_policy_bootstrap, relay_host_worker, release as recovery, runtime
from pawtalk_manager.release import IMAGE


requires_linux_root = unittest.skipUnless(sys.platform == 'linux' and getattr(os, 'geteuid', lambda: -1)() == 0,
                                         'Linux root is required for Relay Compose bootstrap')
LOCAL_DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
LOCAL_CONTEXT = b'unix:///var/run/docker.sock\n'


class RecoveryFloorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.control = self.root / 'var/lib/pawtalk-manager'
        self.control.mkdir(parents=True)
        self.floor = self.control / recovery.FLOOR_FILE
        self.project = 'pawtalk-' + '1' * 12
        self.digest = 'sha256:' + 'a' * 64
        self.archive = 'b' * 64
        self.state = {
            'project': self.project, 'volume': self.project,
            'image': IMAGE + '@' + self.digest, 'windows': {'sha256': self.archive},
        }

    def write_floor(self, protocol=2, **fields):
        self.floor.write_text(json.dumps(dict(schema=1, project=self.project,
                                              minimumProtocol=protocol) | fields), encoding='utf-8')

    def check(self, state=None, *, windows=False):
        recovery.require_compatible_relay_server(self.control, self.state if state is None else state,
                                                 windows=windows)

    def test_existing_community_can_launch_without_a_relay_floor(self):
        self.check()
        self.check(windows=True)
        for windows in (False, True):
            with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                self.check(dict(self.state, relayRecoveryActivated=True), windows=windows)
        self.assertFalse(self.floor.exists())

    def test_native_windows_lineage_fences_relay_but_preserves_qualified_community(self):
        for name in (recovery.RELAY_HOST_CUTOVER_FILE, recovery.RELAY_HOST_LINEAGE_FILE):
            with self.subTest(name=name):
                witness = self.control / name
                witness.write_bytes(b'partial native witness or migration intent')
                try:
                    self.assertTrue(recovery.has_relay_recovery_evidence(self.control))
                    with self.assertRaisesRegex(ValueError, 'native Host authority'):
                        recovery.require_legacy_relay_authority(self.control, None)
                    with self.assertRaisesRegex(ValueError, 'Native Relay Host authority'):
                        self.check(windows=True)
                    with patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                                      {'compose': set(), 'windows': {self.archive}}):
                        self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=True),
                                         'community-only')
                finally:
                    witness.unlink()

    def test_f7_community_only_requires_schema5_aware_bridge_artifact(self):
        self.write_floor(protocol=7)
        old = self.archive
        current = 'c' * 64
        qualified = {'compose': set(), 'windows': {old, current}}
        protocols = {'compose': {}, 'windows': {old: 6, current: 7}}
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', protocols),
              patch.object(native.NativeRuntime, 'verify_image'),
              patch.object(native.subprocess, 'Popen') as spawn):
            with self.assertRaises(ValueError):
                recovery.community_start_mode(self.control, self.state, windows=True)
            (self.control / 'runtime.json').write_text(json.dumps({'state': self.state, 'config': {}}))
            with self.assertRaises(ValueError):
                native.serve(self.root)
            spawn.assert_not_called()
            selected = dict(self.state, windows={'sha256': current})
            self.assertEqual(recovery.community_start_mode(self.control, selected, windows=True),
                             'community-only')
            self.write_floor(protocol=2)
            (self.control / recovery.RELAY_V2_BUDGET_APPROVAL).write_bytes(b'pending F7 selection')
            with self.assertRaises(ValueError):
                recovery.community_start_mode(self.control, self.state, windows=True)
            self.assertEqual(recovery.community_start_mode(self.control, selected, windows=True),
                             'community-only')
            (self.control / recovery.RELAY_V2_BUDGET_APPROVAL).unlink()
            (self.control / 'relay-v2-broker-checkpoint-v1.json').write_bytes(b'retained Host checkpoint')
            with self.assertRaises(ValueError):
                recovery.community_start_mode(self.control, self.state, windows=True)

    def test_f7_compose_community_only_rejects_old_server_image(self):
        self.write_floor(protocol=7)
        old = 'sha256:' + 'a' * 64
        current = 'sha256:' + 'c' * 64
        qualified = {'compose': {old, current}, 'windows': set()}
        protocols = {'compose': {old: 6, current: 7}, 'windows': {}}
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', protocols)):
            with self.assertRaises(ValueError):
                recovery.community_start_mode(self.control, self.state, windows=False)
            selected = dict(self.state, image=IMAGE + '@' + current)
            self.assertEqual(recovery.community_start_mode(self.control, selected, windows=False),
                             'community-only')

    def test_f8_intent_and_floor_fence_protocol7_community_bridge(self):
        old = 'sha256:' + 'a' * 64
        current = 'sha256:' + 'c' * 64
        qualified = {'compose': {old, current}, 'windows': {self.archive, 'c' * 64}}
        protocols = {'compose': {old: 7, current: 8},
                     'windows': {self.archive: 7, 'c' * 64: 8}}
        self.write_floor(protocol=7)
        marker = self.control / recovery.RELAY_F7_LEASE_MARKER
        marker.write_bytes(b'pending F8 intent')
        with patch.object(controller, 'admin', return_value=True):
            with self.assertRaisesRegex(ValueError, 'closes Relay startup'):
                controller.RelayRecoveryAuthority(self.control).require_deny_policy_startup(
                    self.state, {'project': self.project, 'relayId': 'd' * 64,
                                 'generation': 'e' * 64}, {'minimumProtocol': 7})
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', protocols)):
            self.assertTrue(recovery.has_relay_f7_lease_marker_evidence(self.control))
            for windows in (False, True):
                with self.assertRaises(ValueError):
                    recovery.community_start_mode(self.control, self.state, windows=windows)
                selected = (dict(self.state, windows={'sha256': 'c' * 64}) if windows else
                            dict(self.state, image=IMAGE + '@' + current))
                self.assertEqual(recovery.community_start_mode(self.control, selected, windows=windows),
                                 'community-only')
            marker.unlink()
            self.write_floor(protocol=8)
            for windows in (False, True):
                with self.assertRaises(ValueError):
                    recovery.community_start_mode(self.control, self.state, windows=windows)

    def test_f7_supervisor_fallback_keeps_only_exact_community_bridge(self):
        self.write_floor(protocol=7)
        (self.control / 'relay-v2-broker-checkpoint-v1.json').write_bytes(b'damaged checkpoint')
        current = 'sha256:' + 'c' * 64
        selected = dict(self.state, image=IMAGE + '@' + current)
        (self.control / 'installed.json').write_text(json.dumps(selected), encoding='utf-8')
        runtime_owner = Mock()
        manager = controller.Controller(self.root, runtime=runtime_owner)
        with patch.object(manager.relay_recovery, '_require_admin'), \
                patch.object(manager, 'config', return_value={}), \
                patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                             {'compose': {self.digest, current}, 'windows': set()}), \
                patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                             {'compose': {self.digest: 6, current: 7}, 'windows': {}}):
            self.assertTrue(manager.start_f7_community_only())
            runtime_owner.start.assert_called_once_with(selected, {})
            runtime_owner.start.reset_mock()
            (self.control / 'relay-v2-broker-checkpoint-v1.json').unlink()
            self.assertTrue(manager.start_f7_community_only())
            runtime_owner.start.assert_called_once_with(selected, {})
            runtime_owner.start.reset_mock()
            stale = dict(selected, image=IMAGE + '@' + self.digest)
            (self.control / 'installed.json').write_text(json.dumps(stale), encoding='utf-8')
            self.assertFalse(manager.start_f7_community_only())
            runtime_owner.start.assert_not_called()

    def test_partial_native_host_key_directory_is_not_a_fresh_installation(self):
        key_directory = self.control / 'relay-host-authority'
        key_directory.mkdir()
        self.assertTrue(recovery.has_relay_native_host_evidence(self.control))
        self.assertTrue(recovery.has_relay_recovery_evidence(self.control))
        with self.assertRaisesRegex(ValueError, 'native Host authority'):
            recovery.require_legacy_relay_authority(self.control, None)
        with self.assertRaisesRegex(ValueError, 'Native Relay Host authority'):
            self.check(windows=True)
        with patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                          {'compose': set(), 'windows': {self.archive}}):
            self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=True),
                             'community-only')

    def test_preaccept_migration_fences_v3_and_requires_exact_v4_artifact_and_host(self):
        marker = self.control / recovery.RELAY_PREACCEPT_MARKER
        marker.write_bytes(b'partial migration intent')
        self.assertTrue(recovery.has_relay_recovery_evidence(self.control))
        with self.assertRaisesRegex(ValueError, 'pre-accept Host protocol'):
            recovery.require_legacy_relay_authority(self.control, None)
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.check()
        self.write_floor(protocol=3)
        with self.assertRaisesRegex(ValueError, 'protocol floor'):
            self.check()
        self.write_floor(protocol=4)
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {self.digest: 3}, 'windows': {self.archive: 3}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.check()
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.check(windows=True)
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {self.digest: 4}, 'windows': {self.archive: 4}}):
            for windows in (False, True):
                with self.assertRaisesRegex(ValueError, 'startup is not qualified'):
                    self.check(windows=windows)
        with patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                          {'compose': {self.digest}, 'windows': {self.archive}}):
            for windows in (False, True):
                self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=windows),
                                 'community-only')
        marker.unlink()
        with self.assertRaisesRegex(ValueError, 'migration is incomplete'):
            self.check()

    def test_preaccept_prepared_host_floor_stays_closed_after_partial_publication(self):
        (self.control / recovery.RELAY_PROVISIONED_FILE).write_text(
            json.dumps({'schema': 1, 'project': self.project}), encoding='utf-8')
        head = {'revision': 1, 'operation': 'a' * 64, 'digest': 'b' * 64}
        successor = {'revision': 2, 'operation': 'c' * 64, 'digest': 'd' * 64}
        self.write_floor(protocol=3, authority={'relayId': 'e' * 64, 'generation': 'f' * 64,
                                                'committed': head, 'pending': successor})
        retained = json.loads(self.floor.read_text(encoding='utf-8'))
        retained['schema'] = 2
        self.floor.write_text(json.dumps(retained), encoding='utf-8')
        (self.control / recovery.RELAY_PREACCEPT_MARKER).write_bytes(b'partial v4 migration')
        self.assertEqual(recovery.read_relay_recovery_floor(self.control)['authority']['pending'], successor)
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                          {'compose': {self.digest: 4}, 'windows': {self.archive: 4}}):
            for windows in (False, True):
                with self.assertRaisesRegex(ValueError, 'startup is not qualified'):
                    self.check(windows=windows)

    def test_windows_legacy_floor_writer_rejects_first_capacity_identity_or_schema_intent(self):
        authority = controller.RelayRecoveryAuthority(self.control)
        for name in ('pawtalk-host-identity', 'pawtalk-relay-capacity-schema'):
            with self.subTest(name=name):
                root = self.control.parent / name
                root.mkdir()
                try:
                    with patch.object(controller, 'WINDOWS', True):
                        with self.assertRaisesRegex(ValueError, 'qualified Host capacity authority'):
                            authority._require_legacy_windows_floor_writer()
                finally:
                    root.rmdir()

    def test_partial_capacity_publication_fences_legacy_relay_but_allows_qualified_community(self):
        # These roots outlive different backup/reset scopes. Even one surviving
        # file is evidence of a policy transition, never a new-install signal.
        evidence = (
            self.control / 'relay-capacity-operator-intent.v1.json',
            self.control / 'relay-capacity-runtime-rebound.v1.json',
            self.control / 'relay-capacity-first-intent.v1.json',
            self.control / 'relay-capacity.key',
            self.control / 'relay-capacity-policy.journal',
            self.control / 'relay-capacity-head.journal',
            self.control / 'relay-capacity-authority-anchor.journal',
            self.control.parent / 'pawtalk-relay-capacity-witness' / 'relay-capacity-witness.journal',
            self.control.parent / 'pawtalk-relay-capacity-command' / 'relay-capacity-command.journal',
            self.control.parent / 'pawtalk-relay-capacity-command' / 'relay-capacity-command.key',
            self.control.parent / 'pawtalk-host-identity' / 'relay-capacity-identity.json',
        )
        qualified = {'compose': {self.digest}, 'windows': {self.archive}}
        for path in evidence:
            with self.subTest(path=path):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'partial or corrupt')
                try:
                    self.assertTrue(recovery.has_relay_recovery_evidence(self.control))
                    with self.assertRaisesRegex(ValueError, 'negotiated capacity policy bridge'):
                        recovery.require_legacy_relay_authority(self.control, None)
                    with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                        self.check()
                    with patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified):
                        for windows in (False, True):
                            self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=windows),
                                             'community-only')
                finally:
                    path.unlink()
                    if path.parent != self.control:
                        path.parent.rmdir()
            self.assertFalse(recovery.has_relay_capacity_evidence(self.control))
        for name in ('pawtalk-relay-capacity-witness', 'pawtalk-relay-capacity-command',
                     'pawtalk-relay-capacity-schema', 'pawtalk-host-identity'):
            with self.subTest(empty_root=name):
                root = self.control.parent / name
                root.mkdir()
                try:
                    self.assertTrue(recovery.has_relay_capacity_evidence(self.control))
                    with self.assertRaisesRegex(ValueError, 'negotiated capacity policy bridge'):
                        recovery.require_legacy_relay_authority(self.control, None)
                finally:
                    root.rmdir()

    def test_community_bridge_requires_exact_separately_qualified_artifact(self):
        self.write_floor(protocol=99)
        # A retained F7 plan is a downgrade fence, not authority to open Relay.
        (self.control / recovery.RELAY_V2_BUDGET_APPROVAL).write_bytes(b'pending F7 plan')
        for windows in (False, True):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                recovery.community_start_mode(self.control, self.state, windows=windows)
        qualified = {'compose': {self.digest}, 'windows': {self.archive}}
        protocols = {'compose': {self.digest: 8}, 'windows': {self.archive: 8}}
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', protocols)):
            for windows in (False, True):
                self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=windows),
                                 'community-only')
            with self.assertRaises(ValueError):
                recovery.community_start_mode(self.control, dict(self.state, localPackage=True), windows=True)
            with self.assertRaises(ValueError):
                recovery.community_start_mode(self.control, dict(self.state, image=IMAGE + '@sha256:' + 'c' * 64),
                                              windows=False)
            self.floor.write_text('{bad json', encoding='utf-8')
            self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=False),
                             'community-only')
            self.assertEqual(recovery.community_start_mode(self.control, self.state, windows=True),
                             'community-only')

    def test_exact_bridge_launches_community_without_relay_authority(self):
        self.write_floor(protocol=99)
        (self.control / recovery.RELAY_V2_BUDGET_APPROVAL).write_bytes(b'pending F7 plan')
        selected = dict(self.state, version='1.2.3')
        (self.control / 'runtime.json').write_text(json.dumps({'state': selected, 'config': {}}), encoding='utf-8')
        qualified = {'compose': {self.digest}, 'windows': {self.archive}}
        protocols = {'compose': {self.digest: 8}, 'windows': {self.archive: 8}}
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', protocols)):
            compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
            with patch.object(runtime.subprocess, 'run') as command:
                command.return_value.returncode = 1
                with self.assertRaisesRegex(RuntimeError, 'Compose command failed: stop'):
                    compose.compose(self.state, {}, 'restart', 'server')
                self.assertFalse((self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE).exists())
                command.reset_mock()
                command.return_value.returncode = 0
                command.return_value.stdout = b''
                compose.compose(self.state, {'PAWTALK_RELAY_INHERITED': 'private'}, 'restart', 'server')
                arguments = command.call_args.args[0]
                self.assertEqual(command.call_args_list[0].args[0][-2:], ['stop', 'server'])
                self.assertIn('--force-recreate', arguments)
                self.assertEqual(command.call_args.kwargs['input'], runtime._COMMUNITY_ONLY_COMPOSE_OVERRIDE)
                self.assertNotIn('PAWTALK_RELAY_INHERITED', command.call_args.kwargs['env'])
            # The two platform launches share this synthetic directory only.
            # A real installation cannot reuse a Compose barrier on Windows.
            (self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE).unlink()
            with patch.object(native.NativeRuntime, 'verify_image'), patch.object(native.subprocess, 'Popen') as spawn:
                spawn.return_value.poll.return_value = 0
                spawn.return_value.wait.return_value = 0
                with patch.dict(os.environ, {'PAWTALK_RELAY_INHERITED': 'private'}):
                    native.check_windows_community_start(self.root)
                    with self.assertRaisesRegex(ValueError, 'bridge is missing'):
                        native.serve(self.root)
                    spawn.assert_not_called()
                    recovery.record_community_only_bridge(self.control, selected, windows=True)
                    with patch('pawtalk_manager.config.save', side_effect=PermissionError('LocalService cannot write')):
                        native.check_windows_community_start_ready(self.root)
                        self.assertEqual(native.serve(self.root), 0)
                self.assertEqual(spawn.call_args.args[0][-1], 'community-only-v1')
                self.assertNotIn('PAWTALK_RELAY_INHERITED', spawn.call_args.kwargs['env'])
            with self.assertRaisesRegex(ValueError, 'Community-only bridge requires Relay requalification'):
                self.check()
            self.assertTrue((self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE).exists())
            self.write_floor(protocol=2)
            with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                              {'compose': {self.digest: 3}, 'windows': {self.archive: 3}}):
                for windows in (False, True):
                    with self.assertRaisesRegex(ValueError, 'Community-only bridge requires Relay requalification'):
                        self.check(windows=windows)
            (self.control / 'installed.json').write_text(json.dumps(self.state), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Community-only bridge requires Relay requalification'):
                controller.Controller(self.root)._qualified_relay_authority_locked()

    def test_windows_community_barrier_is_exact_and_monotonic(self):
        self.floor.write_bytes(b'{damaged floor')
        state = dict(self.state, version='1.2.3')
        (self.control / 'runtime.json').write_text(json.dumps({'state': state, 'config': {}}))
        marker = self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                           {'compose': set(), 'windows': {self.archive, 'c' * 64}}),
              patch.object(native.NativeRuntime, 'verify_image')):
            with self.assertRaisesRegex(ValueError, 'bridge is missing'):
                native.check_windows_community_start_ready(self.root)
            recovery.record_community_only_bridge(self.control, state, windows=True)
            original = marker.read_bytes()
            recovery.record_community_only_bridge(self.control, state, windows=True)
            self.assertEqual(marker.read_bytes(), original)
            native.check_windows_community_start_ready(self.root)
            for corrupted in (original + b'garbage',
                              json.dumps(json.loads(original) | {'unexpected': True}).encode(),
                              json.dumps(json.loads(original) | {'windowsSha256': 1}).encode(),
                              json.dumps(json.loads(original) | {'image': 'foreign'}).encode()):
                marker.write_bytes(corrupted)
                with self.assertRaises(ValueError):
                    native.check_windows_community_start_ready(self.root)
            marker.write_bytes(original)
            changed = dict(state, windows={'sha256': 'c' * 64})
            (self.control / 'runtime.json').write_text(json.dumps({'state': changed, 'config': {}}))
            with self.assertRaisesRegex(ValueError, 'does not match the selected Server'):
                native.check_windows_community_start_ready(self.root)
            with patch.object(native.subprocess, 'Popen') as spawn:
                with self.assertRaisesRegex(ValueError, 'does not match the selected Server'):
                    native.serve(self.root)
                spawn.assert_not_called()

    def test_direct_windows_host_preflight_publishes_only_under_free_host_lock(self):
        self.floor.write_bytes(b'{damaged floor')
        state = dict(self.state, version='1.2.3')
        (self.control / 'runtime.json').write_text(json.dumps({'state': state, 'config': {}}))
        marker = self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                           {'compose': set(), 'windows': {self.archive}}),
              patch.object(native.NativeRuntime, 'verify_image')):
            with config.lock(self.control / 'operation.lock'):
                with self.assertRaisesRegex(ValueError, 'Another PawTalk operation is running'):
                    native.prepare_windows_community_start(self.root)
            self.assertFalse(marker.exists())
            native.prepare_windows_community_start(self.root)
            first = marker.read_bytes()
            with config.lock(self.control / 'operation.lock'):
                native.prepare_windows_community_start(self.root)
            self.assertEqual(marker.read_bytes(), first)

    def test_windows_automatic_scm_restart_without_host_barrier_fails_closed(self):
        self.floor.write_bytes(b'{damaged floor')
        state = dict(self.state, version='1.2.3')
        (self.control / 'runtime.json').write_text(json.dumps({'state': state, 'config': {}}))
        marker = self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                           {'compose': set(), 'windows': {self.archive}}),
              patch.object(native.NativeRuntime, 'verify_image'),
              patch.object(native.subprocess, 'Popen') as spawn,
              patch('pawtalk_manager.config.save', side_effect=PermissionError('LocalService cannot write'))):
            # SCM recovery runs the service child directly, without calling
            # the privileged start-server preflight.
            with self.assertRaisesRegex(ValueError, 'bridge is missing'):
                native.serve(self.root)
            self.assertFalse(marker.exists())
            spawn.assert_not_called()

    def test_windows_community_barrier_write_failure_prevents_scm_start(self):
        self.floor.write_bytes(b'{damaged floor')
        state = dict(self.state, version='1.2.3')
        manager = native.NativeRuntime(self.root)
        marker = self.control / recovery.COMMUNITY_ONLY_BRIDGE_FILE
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS',
                           {'compose': set(), 'windows': {self.archive}}),
              patch.object(manager, 'check_volume'),
              patch.object(manager, 'verify_image'),
              patch.object(native, 'host') as host,
              patch('pawtalk_manager.config.save', side_effect=PermissionError('protected control ACL'))):
            host.return_value.returncode = 1
            with self.assertRaisesRegex(PermissionError, 'protected control ACL'):
                manager.start(state, {})
            self.assertFalse(marker.exists())
            self.assertEqual([call.args[0] for call in host.call_args_list], ['status-server'])

    def test_windows_bridge_stops_previous_owner_before_start(self):
        self.write_floor(protocol=99)
        (self.control / recovery.RELAY_V2_BUDGET_APPROVAL).write_bytes(b'pending F7 plan')
        qualified = {'compose': set(), 'windows': {self.archive}}
        protocols = {'compose': {}, 'windows': {self.archive: 8}}
        windows = native.NativeRuntime(self.root)
        with (patch.object(recovery, 'COMMUNITY_ONLY_BRIDGE_ARTIFACTS', qualified),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', protocols),
              patch.object(windows, 'prepare') as prepare, patch.object(native, 'host') as host_call):
            host_call.side_effect = [SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)]
            with self.assertRaisesRegex(RuntimeError, 'Unable to stop previous Relay owner'):
                windows.start(self.state, {})
            prepare.assert_not_called()
            self.assertEqual([call.args[0] for call in host_call.call_args_list],
                             ['status-server', 'stop-server'])
            host_call.reset_mock(side_effect=True)
            host_call.side_effect = [SimpleNamespace(returncode=0)] * 4
            windows.start(self.state, {})
            prepare.assert_called_once()
            self.assertEqual([call.args[0] for call in host_call.call_args_list],
                             ['status-server', 'stop-server', 'install-server', 'start-server'])

    def test_floor_requires_an_exact_qualified_artifact_and_protocol(self):
        self.write_floor()
        for platform in (False, True):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.check(dict(self.state, relayRecoveryProtocol=99), windows=platform)
        qualified = {'compose': {self.digest: 2}, 'windows': {self.archive: 3}}
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', qualified):
            self.check()
            self.check(windows=True)
            with self.assertRaisesRegex(ValueError, 'Unverified Server package'):
                self.check(dict(self.state, localPackage=self.archive), windows=True)
            with self.assertRaisesRegex(ValueError, 'another installation'):
                self.check(dict(self.state, project='pawtalk-' + '2' * 12))
            self.write_floor(protocol=3)
            self.check(windows=True)
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.check()

    def test_partial_relay_recovery_records_preserve_the_startup_fence(self):
        for name in (recovery.RELAY_PROVISIONED_FILE, 'relay-final-checkpoint.sqlite',
                     'relay-reset-operation.json', 'relay-restore-receipt.json'):
            evidence = self.control / name
            evidence.write_bytes(b'partial fixture record')
            try:
                for windows in (False, True):
                    with self.subTest(name=name, windows=windows):
                        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                            self.check(windows=windows)
                self.assertEqual(evidence.read_bytes(), b'partial fixture record')
            finally:
                evidence.unlink()
        self.check()
        self.check(windows=True)

    def test_retained_deny_policy_prevents_ordinary_launch_below_its_protocol(self):
        artifacts = {'compose': {self.digest: 2}, 'windows': {self.archive: 2}}
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', artifacts):
            for name in (recovery.RELAY_DENY_POLICY_MARKER, recovery.RELAY_DENY_POLICY_FILE,
                         recovery.RELAY_DENY_POLICY_KEY):
                evidence = self.control / name
                evidence.write_bytes(b'partial or restored policy evidence')
                try:
                    for windows in (False, True):
                        with self.subTest(evidence=name, windows=windows, floor='missing'):
                            with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                                self.check(windows=windows)
                        with self.subTest(evidence=name, windows=windows, floor='old'):
                            self.write_floor(protocol=2)
                            restored_floor = self.floor.read_bytes()
                            platform, digest = ('windows', self.archive) if windows else ('compose', self.digest)
                            try:
                                with self.assertRaisesRegex(ValueError, 'protocol floor'):
                                    self.check(windows=windows)
                                artifacts[platform][digest] = 3
                                self.check(windows=windows)
                                self.assertEqual(self.floor.read_bytes(), restored_floor)
                                self.assertEqual(evidence.read_bytes(), b'partial or restored policy evidence')
                            finally:
                                self.floor.unlink()
                                artifacts[platform][digest] = 2
                finally:
                    evidence.unlink()

    def test_windows_provision_uses_qualified_installed_genesis_command_before_writing_floor(self):
        state = dict(self.state, version='0.16.1')
        manager = controller.Controller(self.root, runtime=native.NativeRuntime(self.root))
        manager.state_file.write_text(json.dumps(state), encoding='utf-8')
        data = manager.runtime.data(state)
        data.mkdir(parents=True)
        data.with_name(data.name + '.owner').write_text(self.project, encoding='ascii')
        binary = manager.runtime.binary(state)
        binary.parent.mkdir(parents=True)
        image = b'synthetic installed executable for launch-boundary test'
        binary.write_bytes(image)
        digest = hashlib.sha256(image).hexdigest()
        marker = binary.with_name('verified.json')
        marker.write_text(json.dumps({'sha256': self.archive, 'files': {name: digest for name in native.SERVER_FILES}}),
                          encoding='utf-8')
        scope = ['c' * 64, 'd' * 64, 'e' * 64]
        head = {'digest': 'f' * 64, 'revision': 1, 'operation': scope[2]}
        write_marker = self.control / recovery.RELAY_PROVISIONED_FILE

        def invoke(*args, **options):
            self.assertEqual(args, ([str(binary), 'serve', 'relay-genesis-plan', *scope],))
            self.assertEqual(options['cwd'], binary.parent)
            self.assertEqual(options['stdin'], subprocess.DEVNULL)
            self.assertEqual(options['env']['PAWTALK_DATA_DIR'], str(data))
            self.assertFalse(self.floor.exists())
            self.assertFalse(write_marker.exists())
            return SimpleNamespace(returncode=0, stdout=json.dumps(head).encode())

        with (patch.object(controller, 'WINDOWS', True), patch.object(controller.sys, 'platform', 'win32'),
              patch.object(controller, 'admin', return_value=True), patch.object(native, 'admin', return_value=True),
              patch.object(manager, 'config', return_value={}), patch.object(controller.secrets, 'token_hex', return_value=scope[2]),
              patch.object(native.subprocess, 'run', side_effect=invoke) as process):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                manager.provision_relay_authority(*scope[:2])
            with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {self.archive: 2}}):
                binary.write_bytes(b'changed executable')
                with self.assertRaisesRegex(ValueError, 'executable changed'):
                    manager.provision_relay_authority(*scope[:2])
                process.assert_not_called()
                binary.write_bytes(image)
                result = manager.provision_relay_authority(*scope[:2])
                with self.assertRaisesRegex(ValueError, 'already exists'):
                    manager.provision_relay_authority(*scope[:2])
                process.assert_called_once()
        self.assertEqual(result, {'relayId': scope[0], 'generation': scope[1], 'committed': head,
                                  'pending': None, 'genesisAvailable': True})
        self.assertEqual(recovery.read_relay_recovery_floor(self.control)['authority'], result)
        self.assertEqual(json.loads(manager.state_file.read_text()), state)

    @unittest.skipUnless(sys.platform == 'win32' and os.environ.get('PAWTALK_TEST_RELAY_GENESIS_SERVER_EXE'),
                         'requires the native Windows Server genesis command')
    def test_windows_provision_runs_native_server_genesis_without_touching_room(self):
        state = dict(self.state, version='0.16.1')
        manager = controller.Controller(self.root, runtime=native.NativeRuntime(self.root))
        manager.state_file.write_text(json.dumps(state), encoding='utf-8')
        data = manager.runtime.data(state)
        data.mkdir(parents=True)
        data.with_name(data.name + '.owner').write_text(self.project, encoding='ascii')
        binary = manager.runtime.binary(state)
        binary.parent.mkdir(parents=True)
        shutil.copyfile(Path(os.environ['PAWTALK_TEST_RELAY_GENESIS_SERVER_EXE']), binary)
        with binary.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        binary.with_name('verified.json').write_text(json.dumps({
            'sha256': self.archive, 'files': {name: digest for name in native.SERVER_FILES},
        }), encoding='utf-8')
        relay_id, generation, operation = 'c' * 64, 'd' * 64, 'e' * 64
        with (patch.object(controller, 'admin', return_value=True), patch.object(native, 'admin', return_value=True),
              patch.object(manager, 'config', return_value={}), patch.object(controller.secrets, 'token_hex', return_value=operation),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {self.archive: 2}})):
            result = manager.provision_relay_authority(relay_id, generation)
        self.assertEqual((result['relayId'], result['generation']), (relay_id, generation))
        self.assertEqual(result['committed']['revision'], 1)
        self.assertEqual(result['committed']['operation'], operation)
        self.assertRegex(result['committed']['digest'], r'^[a-f0-9]{64}$')
        self.assertEqual(recovery.read_relay_recovery_floor(self.control)['authority'], result)
        self.assertEqual(list(data.iterdir()), [])

    def test_windows_relay_plan_uses_only_the_exact_installed_snapshot(self):
        state = dict(self.state, version='0.16.1', identity='4'*64, serverManifest='fixture signed receipt')
        manager = controller.Controller(self.root, runtime=native.NativeRuntime(self.root))
        installed = json.dumps(state).encode()
        manager.state_file.write_bytes(installed)
        manager.etc.mkdir(parents=True)
        trust = {'server': {'test': 'test release key'}}
        (manager.etc/'trust.json').write_text(json.dumps(trust), encoding='utf-8')
        volume = manager.runtime.data(state)
        volume.mkdir(parents=True)
        owner = volume.with_name(volume.name+'.owner')
        owner.write_text(self.project, encoding='ascii')
        binary = manager.runtime.binary(state)
        binary.parent.mkdir(parents=True)
        files = dict.fromkeys(native.SERVER_FILES, 'd'*64)
        for path, data in ((binary, b'Server fixture'), (binary.with_name('livekit-server.exe'), b'LiveKit fixture')):
            path.write_bytes(data)
            files[path.name] = hashlib.sha256(data).hexdigest()
        binary.with_name('verified.json').write_text(json.dumps({'sha256': self.archive, 'files': files}), encoding='utf-8')
        relay_id, generation, operation = 'c'*64, 'd'*64, 'e'*64
        authority = {'relayId': relay_id, 'generation': generation, 'pending': None,
                     'committed': {'revision': 1, 'operation': operation, 'digest': '6'*64}, 'genesisAvailable': True}
        self.write_floor(schema=2, authority=authority)
        (self.control/recovery.RELAY_PROVISIONED_FILE).write_text(json.dumps({'schema': 1, 'project': self.project}),
                                                                encoding='utf-8')
        request = {'schema': relay_host_worker._PLAN_SCHEMA, 'root': str(self.root.resolve()),
                   'nonce': '7'*32, 'runtimeId': '8'*32}

        def inspect(payload=request, *, suffix=b'', migration=False):
            source, output = BytesIO(), BytesIO()
            relay_host_worker._write_frame(source, json.dumps(payload).encode())
            source.write(suffix)
            source.seek(0)
            relay_host_worker._inspect_plan(source, output, migration=migration)
            output.seek(0)
            response = json.loads(relay_host_worker._read_frame(output))
            self.assertEqual(output.read(), b'')
            return response

        with (patch.object(relay_host_worker, 'Controller', return_value=manager),
              patch.object(controller, 'WINDOWS', True),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {self.archive: 2}}),
              patch.object(relay_host_worker, 'verify_snapshot') as verify):
            self.assertEqual(inspect(), {
                **request, 'project': self.project, 'relayId': relay_id, 'generation': generation,
                'genesis': operation, 'version': state['version'], 'volume': state['volume'],
                'archiveSHA256': self.archive, 'serverSHA256': files[binary.name], 'livekitSHA256': files['livekit-server.exe'],
                'installedSHA256': hashlib.sha256(installed).hexdigest(),
            })
            verify.assert_called_once_with({'state': state}, trust)
            legacy_observation = inspect(dict(request, schema=relay_host_worker._OBSERVATION_PLAN_SCHEMA))
            self.assertEqual(legacy_observation['authorityMode'], 'legacy')
            self.assertEqual(legacy_observation['floorSHA256'], hashlib.sha256(self.floor.read_bytes()).hexdigest())
            config.write_config(manager.etc/'config.env', {'PAWTALK_PUBLIC_IP': '127.0.0.1'})
            runtime_plan = inspect(dict(request, schema=relay_host_worker._RUNTIME_PLAN_SCHEMA))
            self.assertEqual(runtime_plan['configSHA256'], hashlib.sha256((manager.etc/'config.env').read_bytes()).hexdigest())
            self.assertEqual((runtime_plan['publicIP'], runtime_plan['port'], runtime_plan['chatMaxMB'], runtime_plan['updateProxy']),
                             ('127.0.0.1', '18443', '128', 'true'))
            native_marker = self.control / recovery.RELAY_HOST_CUTOVER_FILE
            native_marker.write_text('pending native cutover', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'requires observation plan v2'):
                inspect()
            observation = inspect(dict(request, schema=relay_host_worker._OBSERVATION_PLAN_SCHEMA))
            self.assertEqual(observation['authorityMode'], 'native')
            self.assertEqual(observation['floorSHA256'], hashlib.sha256(self.floor.read_bytes()).hexdigest())
            self.assertEqual(observation['relayId'], relay_id)
            native_runtime = inspect(dict(request, schema=relay_host_worker._RUNTIME_PLAN_SCHEMA))
            self.assertEqual(native_runtime['authorityMode'], 'native')
            self.assertEqual(native_runtime['configSHA256'], runtime_plan['configSHA256'])
            recovery.RELAY_RECOVERY_ARTIFACTS['windows'][self.archive] = 3
            pending_authority = dict(authority, pending={'revision': 2, 'operation': '9'*64,
                                                          'digest': 'a'*64})
            pending_authority.pop('genesisAvailable')
            self.write_floor(protocol=3, schema=2, authority=pending_authority)
            migration_marker = {
                'schema': 1, 'kind': 'preaccept', 'project': self.project,
                'relayId': relay_id, 'generation': generation,
                'imageSha256': files[binary.name],
                'predecessor': authority['committed'], 'successor': pending_authority['pending'],
                'policyDigest': 'b'*64, 'mac': 'c'*64,
            }
            (self.control/'relay-preaccept-migration-v1.json').write_text(json.dumps(migration_marker), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'not clean'):
                inspect(dict(request, schema=relay_host_worker._RUNTIME_PLAN_SCHEMA))
            resumed = inspect(dict(request, schema=relay_host_worker._RUNTIME_PLAN_SCHEMA), migration=True)
            self.assertEqual(resumed['serverSHA256'], migration_marker['imageSha256'])
            self.assertEqual(resumed['authorityMode'], 'native')
            wrong_image = dict(migration_marker, imageSha256='0'*64)
            (self.control/'relay-preaccept-migration-v1.json').write_text(json.dumps(wrong_image), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'another Server image'):
                inspect(dict(request, schema=relay_host_worker._RUNTIME_PLAN_SCHEMA), migration=True)
            (self.control/'relay-preaccept-migration-v1.json').unlink()
            with self.assertRaisesRegex(ValueError, 'marker is unavailable'):
                inspect(dict(request, schema=relay_host_worker._RUNTIME_PLAN_SCHEMA), migration=True)
            self.write_floor(schema=2, authority=authority)
            native_marker.unlink()
            with self.assertRaisesRegex(ValueError, 'request frame'):
                inspect(suffix=b'extra')
            with self.assertRaisesRegex(ValueError, 'plan request'):
                inspect(dict(request, runtimeId=request['nonce']))
            with self.assertRaisesRegex(ValueError, 'plan request'):
                inspect(dict(request, exe='pawtalk-server.exe'))
            manager.journal.write_text('{}', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'Manager transaction'):
                inspect()
            manager.journal.unlink()
            self.write_floor(schema=2, authority=dict(authority, quarantined=True))
            with self.assertRaisesRegex(ValueError, 'quarantined'):
                inspect()
            self.write_floor(schema=2, authority=authority)
            verify.side_effect = ValueError('fixture signature denied')
            with self.assertRaisesRegex(ValueError, 'signature denied'):
                inspect()
            verify.side_effect = None
            owner.write_text('pawtalk-'+'9'*12, encoding='ascii')
            with self.assertRaisesRegex(ValueError, 'ownership mismatch'):
                inspect()
            owner.write_text(self.project, encoding='ascii')
            binary.with_name('livekit-server.exe').write_bytes(b'altered media executable')
            with self.assertRaisesRegex(ValueError, 'executable changed'):
                inspect()

    def test_windows_migration_inspection_requires_exact_retained_intent(self):
        holder = SimpleNamespace(directory=self.control)
        prior = {'revision': 8, 'operation': 'a' * 64, 'digest': 'b' * 64}
        after = {'revision': 9, 'operation': 'c' * 64, 'digest': 'd' * 64}
        authority = {'relayId': 'e' * 64, 'generation': 'f' * 64,
                     'committed': prior, 'pending': None}
        marker = {'schema': 1, 'kind': 'preaccept', 'project': self.project,
                  'relayId': authority['relayId'], 'generation': authority['generation'],
                  'imageSha256': '1' * 64, 'predecessor': prior, 'successor': after,
                  'policyDigest': '2' * 64, 'mac': '3' * 64}
        path = self.control / 'relay-preaccept-migration-v1.json'
        state = {'project': self.project}
        floor = {'minimumProtocol': 3}
        with self.assertRaisesRegex(ValueError, 'marker is unavailable'):
            relay_host_worker._windows_migration_marker_locked(holder, state, floor, authority)
        path.write_text(json.dumps(marker), encoding='utf-8')
        self.assertEqual(relay_host_worker._windows_migration_marker_locked(holder, state, floor, authority), marker)
        authority['pending'] = after
        self.assertEqual(relay_host_worker._windows_migration_marker_locked(holder, state, floor, authority), marker)
        authority.update(committed=after, pending=None)
        floor['minimumProtocol'] = 4
        self.assertEqual(relay_host_worker._windows_migration_marker_locked(holder, state, floor, authority), marker)
        authority['committed'] = prior
        with self.assertRaisesRegex(ValueError, 'does not match Host authority'):
            relay_host_worker._windows_migration_marker_locked(holder, state, floor, authority)
        authority['committed'] = after
        path.write_text(json.dumps(dict(marker, generation='0' * 64)), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'Invalid Windows Relay migration marker'):
            relay_host_worker._windows_migration_marker_locked(holder, state, floor, authority)

    def test_windows_migration_intents_are_one_way_protocol_evidence(self):
        provisioned = self.control / recovery.RELAY_PROVISIONED_FILE
        provisioned.write_text(json.dumps({'schema': 1, 'project': self.project}), encoding='utf-8')
        authority = {'relayId': 'c' * 64, 'generation': 'd' * 64, 'pending': None,
                     'committed': {'revision': 2, 'operation': 'e' * 64, 'digest': 'f' * 64}}
        self.write_floor(protocol=4, schema=2, authority=authority)
        with self.assertRaisesRegex(ValueError, 'pre-accept Host migration is incomplete'):
            recovery.read_relay_recovery_floor(self.control)
        preaccept = self.control / 'relay-preaccept-migration-v1.json'
        preaccept.write_bytes(b'partial Windows intent')
        self.assertTrue(recovery.has_relay_preaccept_evidence(self.control))
        self.assertEqual(recovery.read_relay_recovery_floor(self.control)['minimumProtocol'], 4)
        self.write_floor(protocol=5, schema=2, authority=authority)
        with self.assertRaisesRegex(ValueError, 'decision-head Host migration is incomplete'):
            recovery.read_relay_recovery_floor(self.control)
        decision = self.control / 'relay-decision-migration-v1.json'
        decision.write_bytes(b'partial Windows intent')
        self.assertTrue(recovery.has_relay_decision_evidence(self.control))
        self.assertEqual(recovery.read_relay_recovery_floor(self.control)['minimumProtocol'], 5)
        decision.unlink()
        with self.assertRaisesRegex(ValueError, 'decision-head Host migration is incomplete'):
            recovery.read_relay_recovery_floor(self.control)

    def test_prelaunch_refuses_legacy_windows_plan_before_qualifying_executables(self):
        manager = controller.Controller(self.root, runtime=native.NativeRuntime(self.root))
        state = self.state | {'identity': '4' * 64, 'version': '0.16.1'}
        manager.state_file.write_text(json.dumps(state), encoding='utf-8')
        marker = self.control / recovery.RELAY_DENY_POLICY_MARKER
        (self.control / recovery.RELAY_PROVISIONED_FILE).write_text(json.dumps({'schema': 1, 'project': self.project}),
                                                                  encoding='utf-8')
        authority = {'relayId': 'c' * 64, 'generation': 'd' * 64, 'pending': None,
                     'committed': {'revision': 1, 'operation': 'e' * 64, 'digest': '6' * 64}}
        request = {'schema': relay_host_worker._PLAN_SCHEMA, 'root': str(self.root.resolve()),
                   'nonce': '7' * 32, 'runtimeId': '8' * 32}
        with (patch.object(relay_host_worker, 'Controller', return_value=manager),
              patch.object(controller, 'WINDOWS', True),
              patch.object(controller, 'admin', return_value=True),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {self.archive: 3}}),
              patch.object(relay_host_worker, '_qualify_windows_relay_files',
                           side_effect=AssertionError('Legacy plan reached executable qualification')) as qualify):
            for protocol in (3, 2):
                with self.subTest(protocol=protocol):
                    self.write_floor(protocol=protocol, schema=2, authority=authority)
                    if protocol == 2:
                        marker.write_bytes(b'preserved activation evidence')
                    source, output = BytesIO(), BytesIO()
                    relay_host_worker._write_frame(source, json.dumps(request).encode())
                    source.seek(0)
                    # The current closed-launch path checks the protected deny
                    # policy key before rejecting the legacy plan. Both
                    # failures must precede executable qualification. The
                    # synthetic Windows ACL can deny that key on a non-SYSTEM runner.
                    with self.assertRaisesRegex(ValueError,
                            'Relay deny policy (startup key is missing|key unavailable)|requires the negotiated deny policy bridge'):
                        relay_host_worker._inspect_plan(source, output)
                    self.assertEqual(output.getvalue(), b'')
            qualify.assert_not_called()

    def test_invalid_or_unsafe_host_record_is_denied(self):
        invalid = (
            b'{"schema":1,"schema":1}',
            b'{"schema":1,"project":"' + self.project.encode() + b'","minimumProtocol":true}',
            b' ' * 4097,
        )
        for raw in invalid:
            with self.subTest(raw=raw[:100]):
                self.floor.write_bytes(raw)
                with self.assertRaises(ValueError):
                    self.check()
        self.floor.unlink()
        self.floor.mkdir()
        with self.assertRaisesRegex(ValueError, 'Unsafe Relay recovery floor'):
            self.check()

    def test_linux_managed_launch_and_restart_reject_recognizably_older_server(self):
        self.write_floor()
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        with patch.object(runtime.subprocess, 'run') as run:
            for action in ('up', 'restart', 'start'):
                with self.assertRaisesRegex(ValueError, 'protocol floor'):
                    compose.compose(self.state, {}, action, 'server')
            run.assert_not_called()
            run.return_value.returncode = 0
            run.return_value.stdout = b''
            compose.compose(self.state, {}, 'stop', 'server')
            run.assert_called_once()


    def test_stale_owned_linux_container_cannot_restart_using_qualified_selection(self):
        self.write_floor()
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        qualified = {'compose': {self.digest: 2}, 'windows': {}}
        expected_id = 'sha256:' + '6' * 64
        old_id = 'sha256:' + '7' * 64
        def docker(args, **_options):
            if args[1] == 'context':
                return LOCAL_CONTEXT
            if args[3] == 'ps':
                return b''
            return expected_id.encode() + b'\n'

        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', qualified):
            with patch.object(compose, 'container', return_value={'Image': old_id}) as container:
                with patch.object(runtime, 'run', side_effect=docker) as inspect:
                    with patch.object(runtime.subprocess, 'run') as compose_run:
                        for action in ('restart', 'start'):
                            with self.assertRaisesRegex(ValueError, 'does not match the qualified image'):
                                compose.compose(self.state, {}, action, 'server')
                        compose_run.assert_not_called()
                        container.return_value = {'Image': expected_id, 'Mounts': [
                            {'Destination': '/data', 'Type': 'volume', 'Name': self.state['volume'], 'RW': True},
                        ]}
                        compose_run.return_value.returncode = 0
                        compose_run.return_value.stdout = b''
                        compose.compose(self.state, {}, 'restart', 'server')
                        compose_run.assert_called_once()
                    self.assertEqual(inspect.call_args.args[0][-1], self.state['image'])

    def test_windows_service_child_does_not_ignore_known_activation_in_installed_state(self):
        selected = self.control / 'runtime.json'
        installed = self.control / 'installed.json'
        activated = dict(self.state, relayRecoveryActivated=True)
        with patch.object(native.NativeRuntime, 'verify_image') as verify:
            with patch.object(native.subprocess, 'Popen') as spawn:
                for actual, recorded in ((self.state, activated), (activated, self.state)):
                    selected.write_text(json.dumps(dict(state=actual, config={})), encoding='utf-8')
                    installed.write_text(json.dumps(recorded), encoding='utf-8')
                    for launch in (native.check_windows_community_start, native.serve):
                        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                            launch(self.root)
                verify.assert_not_called()
                spawn.assert_not_called()

    def test_windows_prepare_and_service_child_check_before_process_launch(self):
        self.write_floor()
        selected = self.control / 'runtime.json'
        selected.write_text(json.dumps(dict(state=self.state, config={})), encoding='utf-8')
        windows = native.NativeRuntime(self.root)
        with patch.object(windows, 'check_volume') as volume:
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                windows.prepare(self.state, {})
            volume.assert_not_called()
        self.assertEqual(json.loads(selected.read_text())['state'], self.state)
        with patch.object(native.NativeRuntime, 'verify_image') as verify:
            with patch.object(native.subprocess, 'Popen') as spawn:
                with self.assertRaisesRegex(ValueError, 'protocol floor'):
                    native.serve(self.root)
                verify.assert_not_called()
                spawn.assert_not_called()

    def test_windows_read_only_start_preflight_checks_the_actual_child_selection(self):
        state = dict(self.state, version='1.2.3')
        selected = self.control / 'runtime.json'
        selected.write_text(json.dumps(dict(state=state, config={})), encoding='utf-8')
        marker = self.control / recovery.RELAY_DENY_POLICY_MARKER
        marker.write_bytes(b'retained policy')
        self.write_floor(protocol=2)
        server = native.NativeRuntime(self.root).binary(state)
        server.parent.mkdir(parents=True)
        server.write_bytes(b'qualified fixture image')
        receipt = server.parent / 'verified.json'
        receipt.write_text(json.dumps({'sha256': self.archive,
            'files': {server.name: hashlib.sha256(server.read_bytes()).hexdigest()}}), encoding='utf-8')
        protected = (self.floor, marker, selected, server, receipt)
        before = [file.read_bytes() for file in protected]
        command = ['--root', str(self.root), 'check-windows-community-start']

        with (patch.object(cli, 'WINDOWS', True),
              patch.object(cli, 'protect') as protect,
              patch.object(cli, 'lock') as lock,
              patch.object(native.subprocess, 'Popen') as spawn,
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'windows': {self.archive: 3}})):
            self.assertEqual(cli.main(command), 0)
            self.assertEqual([file.read_bytes() for file in protected], before)
            protect.assert_not_called()
            lock.assert_not_called()
            spawn.assert_not_called()
            server.write_bytes(b'changed fixture image')
            for check in (native.check_windows_community_start, native.serve):
                with self.assertRaisesRegex(ValueError, 'Installed Server files changed'):
                    check(self.root)
            spawn.assert_not_called()

    def test_retained_policy_fences_compose_and_windows_before_launch(self):
        selected = self.control / 'runtime.json'
        selected.write_text(json.dumps(dict(state=self.state, config={})), encoding='utf-8')
        (self.control / recovery.RELAY_DENY_POLICY_MARKER).write_bytes(b'interrupted policy publication')
        windows = native.NativeRuntime(self.root)
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        artifacts = {'compose': {self.digest: 2}, 'windows': {self.archive: 2}}
        with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', artifacts),
              patch.object(windows, 'check_volume') as volume,
              patch.object(native.NativeRuntime, 'verify_image') as verify,
              patch.object(native.subprocess, 'Popen') as spawn,
              patch.object(runtime.subprocess, 'run') as docker):
            for floor, error in ((None, 'Missing Relay recovery floor'), (2, 'protocol floor')):
                with self.subTest(floor=floor):
                    if floor is not None:
                        self.write_floor(protocol=floor)
                    for launch in (lambda: windows.prepare(self.state, {}), lambda: native.serve(self.root),
                                   lambda: native.check_windows_community_start(self.root),
                                   lambda: compose.start(self.state, {}), lambda: compose.compose(self.state, {}, 'restart', 'server')):
                        with self.assertRaisesRegex(ValueError, error):
                            launch()
            volume.assert_not_called()
            verify.assert_not_called()
            spawn.assert_not_called()
            docker.assert_not_called()
        self.assertEqual(json.loads(selected.read_text())['state'], self.state)

    @contextmanager
    def relay_launch_fixture(self):
        binding = {'runtimeId': '3' * 32, 'generation': '2' * 64, 'relayId': '1' * 64, 'project': self.project}
        self.write_floor(schema=2, authority={'generation': binding['generation'], 'pending': None,
                                              'committed': {'revision': 1, 'operation': '5' * 64, 'digest': '6' * 64}})
        (self.control / recovery.RELAY_PROVISIONED_FILE).write_text(
            json.dumps({'schema': 1, 'project': self.project}), encoding='utf-8')
        runtime_root = self.root / 'ipc'
        runtime_root.mkdir(mode=0o700)
        authority = controller.RelayRecoveryAuthority(self.control)
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 2}, 'windows': {}}),
              authority.runtime_socket(runtime_root, 65532) as (run_directory, _listener, secret)):
            yield compose, run_directory, binding, secret

    def checkpoint_stage_fixture(self, runtime_id):
        parent = self.root / 'checkpoint-stage-host'
        parent.mkdir(mode=0o700)
        stage = parent / ('checkpoint-stage-' + runtime_id)
        stage.mkdir(mode=0o700)
        os.chown(stage, 65532, 65532)
        return stage

    def checkpoint_mount_fixture(self, snapshot, binding, stage):
        snapshot['Config']['Env'] = ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]
        snapshot['Mounts'].append({'Type': 'bind', 'Source': str(stage), 'Destination': runtime.RELAY_CHECKPOINT_STAGE_MOUNT,
                                  'RW': True})
        return snapshot

    @requires_linux_root
    def test_relay_capacity_mount_binds_exact_neutral_listener(self):
        from pawtalk_manager.relay_capacity_wire import neutral_capacity_listener
        with (self.relay_launch_fixture() as (compose, authority, binding, _secret),
              neutral_capacity_listener(self.root / 'ipc') as (capacity, _listener, _key)):
            info = {'Config': {'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]}, 'Mounts': [
                {'Type': 'bind', 'Source': str(authority), 'Destination': runtime.RELAY_RUNTIME_MOUNT, 'RW': False},
                {'Type': 'bind', 'Source': str(capacity), 'Destination': runtime.RELAY_CAPACITY_MOUNT, 'RW': False},
            ]}
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', return_value=info)):
                self.assertIs(compose.start_relay(self.state, {}, authority, binding,
                                                 capacity_directory=capacity), info)
            mounted = json.loads(launch.call_args.kwargs['_override'])['services']['server']['volumes'][-1]
            self.assertEqual(mounted, {'type': 'bind', 'source': str(capacity),
                                      'target': runtime.RELAY_CAPACITY_MOUNT, 'read_only': True,
                                      'bind': {'create_host_path': False}})
            for change in ({'RW': True}, {'Source': str(authority)},
                           {'Destination': runtime.RELAY_CAPACITY_MOUNT + '/child'}):
                altered = deepcopy(info)
                altered['Mounts'][-1].update(change)
                with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                      patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose'),
                      patch.object(compose, 'container', return_value=altered)):
                    with self.assertRaisesRegex(ValueError, 'neutral capacity mount'):
                        compose.start_relay(self.state, {}, authority, binding, capacity_directory=capacity)
            with self.assertRaisesRegex(ValueError, 'Unexpected Relay capacity mount'):
                runtime._require_relay_capacity_mount(info, None)

    @requires_linux_root
    def test_relay_capacity_source_replaced_during_launch_is_rejected(self):
        from pawtalk_manager.relay_capacity_wire import neutral_capacity_listener
        with (self.relay_launch_fixture() as (compose, authority, binding, _secret),
              neutral_capacity_listener(self.root / 'ipc') as (capacity, _listener, _key)):
            replaced = False
            def replace_source(*_args, **_options):
                nonlocal replaced
                if not replaced:
                    capacity.rename(capacity.with_name('capacity-old'))
                    capacity.mkdir(mode=0o750)
                    os.chown(capacity, 0, 65532)
                    replaced = True
                return b''
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'),
                  patch.object(compose, 'compose', side_effect=replace_source)):
                with self.assertRaises((ValueError, FileNotFoundError)):
                    compose.start_relay(self.state, {}, authority, binding, capacity_directory=capacity)

    @requires_linux_root
    def test_closed_observation_only_recreates_verified_partial_launch_without_capacity(self):
        from pawtalk_manager.relay_capacity_wire import neutral_capacity_listener
        with (self.relay_launch_fixture() as (compose, authority, binding, _secret),
              neutral_capacity_listener(self.root / 'ipc') as (capacity, _listener, _key)):
            base = {'Config': {'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]},
                    'Mounts': [{'Type': 'bind', 'Source': str(authority),
                                'Destination': runtime.RELAY_RUNTIME_MOUNT, 'RW': False}]}
            bad = deepcopy(base)
            bad['Mounts'].append({'Type': 'bind', 'Source': str(capacity),
                                  'Destination': runtime.RELAY_CAPACITY_MOUNT, 'RW': True})
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', side_effect=[bad, base])):
                result = compose.start_relay(self.state, {}, authority, binding,
                    capacity_directory=capacity, capacity_observation_only=True)
            self.assertIs(result[runtime.RELAY_CAPACITY_FALLBACK_MARKER], True)
            self.assertEqual(launch.call_count, 2)
            second = json.loads(launch.call_args.kwargs['_override'])['services']['server']['volumes']
            self.assertEqual(len(second), 1)
            self.assertEqual(second[0]['target'], runtime.RELAY_RUNTIME_MOUNT)
            unrelated = deepcopy(bad)
            unrelated['Mounts'][0]['RW'] = True
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', return_value=unrelated)):
                with self.assertRaisesRegex(ValueError, 'read-only authority mount'):
                    compose.start_relay(self.state, {}, authority, binding,
                        capacity_directory=capacity, capacity_observation_only=True)
            self.assertEqual(launch.call_count, 1)

    @requires_linux_root
    def test_capacity_prelaunch_source_failure_never_mutates_compose(self):
        with self.relay_launch_fixture() as (compose, authority, binding, _secret):
            missing = self.root / 'missing-capacity' / 'capacity'
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch):
                with self.assertRaises(runtime.RelayCapacityPrelaunchUnavailable):
                    compose.start_relay(self.state, {}, authority, binding,
                        capacity_directory=missing, capacity_observation_only=True)
            launch.assert_not_called()

    @requires_linux_root
    def test_relay_checkpoint_launch_mounts_only_new_stage_writable(self):
        with self.relay_launch_fixture() as (compose, authority, binding, _secret):
            stage = self.checkpoint_stage_fixture(binding['runtimeId'])
            info = self.checkpoint_mount_fixture({'Config': {}, 'Mounts': [
                {'Type': 'bind', 'Source': str(authority), 'Destination': runtime.RELAY_RUNTIME_MOUNT, 'RW': False},
            ]}, binding, stage)
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', return_value=info)):
                self.assertIs(compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage), info)
            override = json.loads(launch.call_args.kwargs['_override'])['services']['server']
            self.assertEqual(override['volumes'], [
                {'type': 'bind', 'source': str(authority), 'target': runtime.RELAY_RUNTIME_MOUNT,
                 'read_only': True, 'bind': {'create_host_path': True}},
                {'type': 'bind', 'source': str(stage), 'target': runtime.RELAY_CHECKPOINT_STAGE_MOUNT,
                 'read_only': False, 'bind': {'create_host_path': False}},
            ])
            self.assertEqual(set(override['environment']), {'PAWTALK_RELAY_HOST_BINDING'})
            self.assertEqual({entry.name for entry in authority.iterdir()}, {'authority.sock', 'runtime.key'})
            info['Config']['Env'] = ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(dict(binding, generation='f' * 64))]
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose'),
                  patch.object(compose, 'container', return_value=info)):
                with self.assertRaisesRegex(ValueError, 'Host runtime binding'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)
            info['Config']['Env'] = ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]
            info['Mounts'][0]['RW'] = True
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose'),
                  patch.object(compose, 'container', return_value=info)):
                with self.assertRaisesRegex(ValueError, 'read-only authority mount'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)

            def replace_stage(*_args, **_options):
                stage.rename(stage.with_name('previous-stage'))
                stage.mkdir(mode=0o700)
                os.chown(stage, 65532, 65532)

            info['Mounts'][0]['RW'] = False
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose', side_effect=replace_stage),
                  patch.object(compose, 'container', return_value=info)):
                with self.assertRaisesRegex(ValueError, 'staging identity'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)

    @requires_linux_root
    def test_relay_checkpoint_launch_rejects_aliased_unowned_and_reused_stage(self):
        with self.relay_launch_fixture() as (compose, authority, binding, _secret):
            stage = self.checkpoint_stage_fixture(binding['runtimeId'])
            alias_root = self.root / 'checkpoint-stage-alias'
            alias_root.symlink_to(stage.parent, target_is_directory=True)
            with (patch.object(compose, 'relay_reset_daemon') as daemon, patch.object(compose, 'compose') as launch):
                for candidate in (stage.parent / ('checkpoint-stage-' + 'e' * 32), alias_root / stage.name,
                                  authority.parent / stage.name, str(stage) + '/missing'):
                    with self.subTest(candidate=candidate), self.assertRaises((ValueError, OSError)):
                        compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=candidate)
                stage.chmod(0o770)
                with self.assertRaisesRegex(ValueError, 'identity or permissions'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)
                stage.chmod(0o700)
                os.chown(stage, 0, 0)
                with self.assertRaisesRegex(ValueError, 'identity or permissions'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)
                os.chown(stage, 65532, 65532)
                (stage / 'previous-contents').write_bytes(b'reused')
                with self.assertRaisesRegex(ValueError, 'empty staging directory'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)
                launch.assert_not_called()
                daemon.assert_not_called()

    @requires_linux_root
    def test_relay_checkpoint_state_binding_must_match_launch_and_process_environment(self):
        variable, digest = 'PAWTALK_RELAY_CHECKPOINT_STATE_BINDING=', 'e' * 64
        with self.relay_launch_fixture() as (compose, authority, binding, _secret):
            stage = self.checkpoint_stage_fixture(binding['runtimeId'])
            _, image_id, snapshot = self.relay_process_fixture(preserve_floor=True)
            snapshot['Mounts'][0]['Source'] = str(authority)
            self.checkpoint_mount_fixture(snapshot, binding, stage)
            snapshot['Config']['Env'].append(variable + digest)
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', return_value=snapshot)):
                with self.assertRaisesRegex(ValueError, 'Invalid Relay checkpoint installed state binding'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_state_binding=digest)
                launch.assert_not_called()
                compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage,
                                    checkpoint_state_binding=digest)
            environment = json.loads(launch.call_args.kwargs['_override'])['services']['server']['environment']
            self.assertEqual(environment[variable[:-1]], digest)

            with self.mock_relay_process(image_id, [snapshot, deepcopy(snapshot)]) as (compose, _, _, process, _):
                with compose.relay_process(self.state, {}, authority, checkpoint_directory=stage,
                                           checkpoint_state_binding=digest, checkpoint_binding=binding) as attached:
                    self.assertIs(attached, process.return_value)
            for state_fields in ([], [variable + 'f' * 64], [variable + digest, variable + digest]):
                changed = deepcopy(snapshot)
                changed['Config']['Env'][1:] = state_fields
                with self.subTest(state_fields=state_fields), self.mock_relay_process(
                        image_id, [snapshot, changed]) as (compose, _, _, process, _):
                    with self.assertRaisesRegex(ValueError, 'installed state does not match'):
                        with compose.relay_process(self.state, {}, authority, checkpoint_directory=stage,
                                                   checkpoint_state_binding=digest, checkpoint_binding=binding):
                            self.fail('an omitted, wrong or duplicate checkpoint state digest was accepted')
                    process.return_value.close.assert_called_once()

    @requires_linux_root
    def test_terminal_checkpoint_launch_requests_no_restart_and_checks_docker_policy(self):
        with self.relay_launch_fixture() as (compose, authority, binding, _secret):
            stage = self.checkpoint_stage_fixture(binding['runtimeId'])
            _, _, snapshot = self.relay_process_fixture(preserve_floor=True)
            snapshot['Mounts'][0]['Source'] = str(authority)
            self.checkpoint_mount_fixture(snapshot, binding, stage)
            snapshot['Mounts'].append(dict(Type='volume', Name=self.state['volume'], Destination='/data', RW=True))
            snapshot['HostConfig']['RestartPolicy'] = {'Name': 'unless-stopped'}
            snapshot['RestartCount'] = 0
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', return_value=snapshot)):
                with self.assertRaisesRegex(ValueError, 'restart policy disabled'):
                    compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage, terminal_checkpoint=True)
                options = json.loads(launch.call_args.kwargs['_override'])['services']['server']
                self.assertEqual(options['restart'], 'no')
                snapshot['HostConfig']['RestartPolicy']['Name'] = 'no'
                compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage, terminal_checkpoint=True)
                compose.start_relay(self.state, {}, authority, binding, checkpoint_directory=stage)
                self.assertNotIn('restart', json.loads(launch.call_args.kwargs['_override'])['services']['server'])

    def test_terminal_checkpoint_observes_same_docker_epoch_before_and_after_exit(self):
        _, _, live = self.relay_process_fixture()
        live['State']['Status'] = 'running'
        live['HostConfig']['RestartPolicy'] = {'Name': 'no'}
        live['RestartCount'] = 0
        volume = self.state['volume']
        live['Mounts'].append(dict(Type='volume', Name=volume, Destination='/data', RW=True))
        epoch = (live['Id'], live['State']['Pid'], live['State']['StartedAt'])
        exited = deepcopy(live)
        exited['State'].update(Pid=0, Status='exited', Running=False, ExitCode=0)
        with (patch.dict(os.environ, {'DOCKER_HOST': 'tcp://different-daemon.invalid:2375'}),
              patch.object(runtime, 'run', side_effect=[json.dumps([record]).encode() for record in (live, live, exited)]) as inspect,
              ThreadPoolExecutor(max_workers=1) as worker):
            worker.submit(runtime._verify_terminal_relay_epoch, epoch, volume, stopped=False, deadline=time.monotonic()+2).result()
            worker.submit(runtime._verify_terminal_relay_epoch, epoch, volume, stopped=True, deadline=time.monotonic()+2).result()
        self.assertEqual([call.args for call in inspect.call_args_list], [([*LOCAL_DOCKER, 'inspect', live['Id']],)] * 3)
        for call in inspect.call_args_list:
            self.assertNotIn('DOCKER_HOST', call.kwargs['env'])
        changed = deepcopy(exited)
        changed['State']['StartedAt'] = 'replacement'
        other_volume = deepcopy(exited)
        other_volume['Mounts'][-1]['Name'] = volume + '-other'
        nonzero = {**exited, 'State': {**exited['State'], 'ExitCode': 1}}
        for rejected in (changed, {**exited, 'RestartCount': 1}, other_volume, nonzero):
            with (self.subTest(snapshot=rejected), patch.object(runtime, 'run', return_value=json.dumps([rejected]).encode()),
                  self.assertRaisesRegex(ValueError, 'Terminal Relay checkpoint')):
                runtime._verify_terminal_relay_epoch(epoch, volume, stopped=True, deadline=time.monotonic()+2)

        automatic = deepcopy(live)
        automatic['HostConfig']['RestartPolicy']['Name'] = 'unless-stopped'
        with patch.object(runtime, 'run', side_effect=[json.dumps([automatic]).encode(), b'', json.dumps([live]).encode()]) as docker:
            runtime._verify_terminal_relay_epoch(epoch, volume, stopped=False, disable_restart=True, deadline=time.monotonic()+2)
        self.assertEqual([call.args[0] for call in docker.call_args_list], [
            [*LOCAL_DOCKER, 'inspect', live['Id']], [*LOCAL_DOCKER, 'update', '--restart=no', live['Id']],
            [*LOCAL_DOCKER, 'inspect', live['Id']],
        ])
        automatic['State']['StartedAt'] = 'replacement'
        with (patch.object(runtime, 'run', return_value=json.dumps([automatic]).encode()) as docker,
              self.assertRaisesRegex(ValueError, 'epoch changed')):
            runtime._verify_terminal_relay_epoch(epoch, volume, stopped=False, disable_restart=True, deadline=time.monotonic()+2)
        docker.assert_called_once()

    def test_retired_room_export_is_local_read_only_and_requires_offline_volume(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        seen = []
        deadline = time.monotonic()+5
        process = SimpleNamespace(require_stopped_checkpoint_writer=lambda volume, end: seen.append((volume, end)))
        stream = BytesIO()
        info = json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()
        with (patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, info, b'', info, b'']) as run,
              patch.object(runtime, '_write_bounded_volume_export') as export):
            compose.export_retired_relay_volume(self.state, stream, process=process, deadline=deadline, byte_limit=1024)
            commands = [call.args[0] for call in run.call_args_list[1:]]
            self.assertEqual([args[3] for args in commands], ['volume', 'ps', 'volume', 'ps'])
            self.assertTrue(all(args[:3] == LOCAL_DOCKER for args in commands))
            self.assertEqual(export.call_args.args[0][:4], [*LOCAL_DOCKER, 'run'])
            self.assertIn('type=volume,source='+self.state['volume']+',target=/data,readonly', export.call_args.args[0])
            self.assertEqual(export.call_args.args[0][-5:], ['-C', '/data', '-cf', '-', '.'])
            self.assertIs(export.call_args.args[1], stream)
            self.assertEqual(export.call_args.kwargs['byte_limit'], 1024)
        self.assertEqual(seen, [(self.state['volume'], deadline)] * 2)
        with (patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, info, b'busy\n']) as run,
              self.assertRaisesRegex(ValueError, 'volume is in use')):
            compose.export_retired_relay_volume(self.state, stream, process=process, deadline=deadline, byte_limit=1024)
        self.assertEqual(run.call_count, 3)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux pipe poll required')
    def test_retired_room_stream_does_not_write_past_the_byte_limit(self):
        command = [sys.executable, '-B', '-c', 'import sys; sys.stdout.buffer.write(b"x" * 65537)']
        staged = BytesIO()
        runtime._write_bounded_volume_export(command, staged, deadline=time.monotonic()+5, byte_limit=65537)
        self.assertEqual(staged.getvalue(), b'x' * 65537)
        staged = BytesIO()
        with self.assertRaisesRegex(ValueError, 'exceeds its byte limit'):
            runtime._write_bounded_volume_export(command, staged, deadline=time.monotonic()+5, byte_limit=65536)
        self.assertLessEqual(staged.tell(), 65536)

    @requires_linux_root
    def test_relay_start_attaches_one_readonly_stdin_override_and_resolves_owned_server(self):
        config = {'PAWTALK_PUBLIC_IP': '203.0.113.10'}
        before, after = 'a' * 64, 'b' * 64
        inspected = []
        launches = []
        labels = {'io.pawtalk.managed': 'compose-v1', 'com.docker.compose.project': self.project}

        def docker(args, **_options):
            if args[1] == 'context':
                return LOCAL_CONTEXT
            self.assertEqual(args[:3], LOCAL_DOCKER)
            if args[3] == 'ps':
                return b''
            if args[3:5] == ['volume', 'inspect']:
                self.assertEqual(args[-1], self.state['volume'])
                return json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()
            self.assertEqual(args[3], 'inspect')
            inspected.append(args[-1])
            return json.dumps([{'Id': args[-1], 'Config': {'Labels': labels,
                'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]},
                'Mounts': [{'Type': 'bind', 'Source': str(run_directory),
                            'Destination': runtime.RELAY_RUNTIME_MOUNT, 'RW': False}]}]).encode()

        def compose_run(args, **options):
            if 'up' in args:
                launches.append((args, options))
                return SimpleNamespace(returncode=0, stdout=b'docker fixture output')
            self.assertNotIn('input', options)
            self.assertEqual(args[-4:], ['ps', '-a', '-q', 'server'])
            identifier = after if launches else before
            return SimpleNamespace(returncode=0, stdout=(identifier + '\n').encode())

        with (self.relay_launch_fixture() as (compose, run_directory, binding, secret),
              patch.object(runtime, 'run', side_effect=docker),
              patch.object(runtime.subprocess, 'run', side_effect=compose_run)):
            self.assertEqual(compose.start_relay(self.state, config, run_directory, binding)['Id'], after)
        self.assertEqual(inspected, [before, after])
        self.assertEqual(len(launches), 1)
        command, options = launches[0]
        self.assertEqual(command, [*LOCAL_DOCKER, 'compose', '--project-name', self.project, '--file', str(compose.template),
                                   '--file', '-', '--env-file', '/dev/null', 'up', '-d', '--no-deps', '--force-recreate', 'server'])
        canonical = json.dumps({key: binding[key] for key in ('project', 'relayId', 'generation', 'runtimeId')}, separators=(',', ':'))
        self.assertEqual(json.loads(options['input']), {'services': {'server': {
            'environment': {'PAWTALK_RELAY_HOST_BINDING': canonical},
            'volumes': [{'type': 'bind', 'source': str(run_directory), 'target': '/run/pawtalk/relay-authority',
                         'read_only': True, 'bind': {'create_host_path': True}}],
        }}})
        self.assertEqual(options['env']['PAWTALK_IMAGE'], self.state['image'])
        self.assertEqual(options['env']['PAWTALK_DATA_VOLUME'], self.state['volume'])
        self.assertNotIn('PAWTALK_RELAY_HOST_BINDING', options['env'])
        self.assertNotIn(secret, options['input'])
        self.assertNotIn(secret.hex().encode(), options['input'])
        self.assertEqual(config, {'PAWTALK_PUBLIC_IP': '203.0.113.10'})

    @requires_linux_root
    def test_relay_start_requires_exact_authority_mount_and_binding_without_checkpoint_stage(self):
        with self.relay_launch_fixture() as (compose, directory, binding, _secret):
            base = {'Config': {'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]},
                    'Mounts': [{'Type': 'bind', 'Source': str(directory),
                                'Destination': runtime.RELAY_RUNTIME_MOUNT, 'RW': False}]}
            with (patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose'),
                  patch.object(compose, 'container', return_value=base)):
                self.assertIs(compose.start_relay(self.state, {}, directory, binding), base)
            bad = []
            for field, value in (('RW', True), ('Source', str(directory.parent)), ('Type', 'volume')):
                changed = deepcopy(base)
                changed['Mounts'][0][field] = value
                bad.append(changed)
            missing = deepcopy(base)
            missing['Mounts'] = []
            bad.append(missing)
            for env in ([], base['Config']['Env'] * 2,
                        ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(dict(binding, generation='f' * 64))],
                        ['PAWTALK_RELAY_HOST_BINDING={"project":"pawtalk-' + 'f' * 12 + '",' + json.dumps(binding)[1:]]):
                changed = deepcopy(base)
                changed['Config']['Env'] = env
                bad.append(changed)
            for changed in bad:
                with (self.subTest(changed=changed),
                    patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                    patch.object(compose, '_check_managed_start'), patch.object(compose, 'compose'),
                    patch.object(compose, 'container', return_value=changed)):
                    with self.assertRaisesRegex(ValueError, 'authority mount|Host runtime binding'):
                        compose.start_relay(self.state, {}, directory, binding)

    @requires_linux_root
    def test_relay_process_rechecks_exact_binding_without_checkpoint_stage(self):
        directory, image_id, snapshot = self.relay_process_fixture()
        binding = {'project': self.project, 'relayId': '1' * 64, 'generation': '2' * 64, 'runtimeId': '3' * 32}
        snapshot['Config']['Env'] = ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]
        with self.mock_relay_process(image_id, [snapshot, deepcopy(snapshot)]) as (compose, _, _, proc, _):
            with compose.relay_process(self.state, {}, directory, runtime_binding=binding) as pinned:
                self.assertIs(pinned, proc.return_value)
        changed = deepcopy(snapshot)
        changed['Config']['Env'] = ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(dict(binding, runtimeId='f' * 32))]
        with self.mock_relay_process(image_id, [changed]) as (compose, _, _, proc, _):
            with self.assertRaisesRegex(ValueError, 'Host runtime binding'):
                with compose.relay_process(self.state, {}, directory, runtime_binding=binding):
                    self.fail('mismatched no-stage binding reached a pinned Relay process')
            proc.assert_not_called()
        with (self.mock_relay_process(image_id, [snapshot]) as (compose, _, _, proc, _),
            patch.object(runtime, 'read_relay_recovery_floor', return_value={'minimumProtocol': 3}),
            patch.object(runtime, 'require_compatible_relay_server', return_value=True)):
            with self.assertRaisesRegex(ValueError, 'requires the exact Host runtime binding'):
                with compose.relay_process(self.state, {}, directory):
                    self.fail('v3 process accepted a missing runtime binding')
            proc.assert_not_called()
        with (self.mock_relay_process(image_id, [snapshot]) as (compose, _, _, proc, _),
              patch.object(runtime, 'read_relay_recovery_floor', return_value={
                  'minimumProtocol': 3, 'authority': {'generation': 'f' * 64, 'relayId': binding['relayId']}}),
              patch.object(runtime, 'require_compatible_relay_server', return_value=True)):
            with self.assertRaisesRegex(ValueError, 'differs from the current Host authority'):
                with compose.relay_process(self.state, {}, directory, runtime_binding=binding):
                    self.fail('v3 process accepted a stale generation')
            proc.assert_not_called()

    @requires_linux_root
    def test_relay_start_denies_unqualified_floor_binding_directory_and_unowned_resources(self):
        with self.relay_launch_fixture() as (compose, directory, binding, _secret):
            alias = directory.parent / ('authority-' + 'a' * 32)
            alias.symlink_to(directory, target_is_directory=True)
            with (patch.object(runtime, 'run') as docker, patch.object(runtime.subprocess, 'run') as compose_run):
                for invalid in (dict(binding, project='pawtalk-' + 'f' * 12), dict(binding, generation='e' * 64),
                                dict(binding, runtimeId='3' * 64), dict(binding, relayId='A' * 64), dict(binding, secret='fixture')):
                    with self.assertRaises(ValueError):
                        compose.start_relay(self.state, {}, directory, invalid)
                for invalid in ('relative', alias, directory.parent / ('authority-' + 'b' * 32)):
                    with self.assertRaises((ValueError, OSError)):
                        compose.start_relay(self.state, {}, invalid, binding)
                directory.chmod(0o770)
                with self.assertRaisesRegex(ValueError, 'ownership or permissions'):
                    compose.start_relay(self.state, {}, directory, binding)
                directory.chmod(0o750)
                with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
                    with self.assertRaisesRegex(ValueError, 'protocol floor'):
                        compose.start_relay(self.state, {}, directory, binding)
                docker.assert_not_called()
                compose_run.assert_not_called()
            with (patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, b'[{"Labels":{}}]']), patch.object(compose, 'compose') as launch):
                with self.assertRaisesRegex(ValueError, 'Volume ownership mismatch'):
                    compose.start_relay(self.state, {}, directory, binding)
                launch.assert_not_called()
            owned_volume = json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()
            with (patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, owned_volume, b'[{"Config":{"Labels":{}}}]']),
                  patch.object(compose, 'compose', return_value=b'aaaaaaaaaaaa\n') as launch):
                with self.assertRaisesRegex(ValueError, 'Container ownership mismatch'):
                    compose.start_relay(self.state, {}, directory, binding)
                self.assertTrue(all(call.args[-4:] == ('ps', '-a', '-q', 'server') for call in launch.call_args_list))

    @requires_linux_root
    def test_prelaunch_refuses_legacy_compose_overlay_before_docker(self):
        with self.relay_launch_fixture() as (compose, directory, binding, _secret):
            floor = recovery.read_relay_recovery_floor(self.control)
            marker = self.control / recovery.RELAY_DENY_POLICY_FILE
            with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 3}, 'windows': {}}),
                  patch.object(runtime, 'run', side_effect=AssertionError('Legacy launch reached Docker')) as docker,
                  patch.object(compose, 'compose') as launch):
                for protocol in (3, 2):
                    with self.subTest(protocol=protocol):
                        self.write_floor(protocol=protocol, schema=2, authority=floor['authority'])
                        if protocol == 2:
                            marker.write_bytes(b'preserved policy evidence')
                        with self.assertRaises(ValueError):
                            compose.start_relay(self.state, {}, directory, binding)
                        self.assertTrue(recovery.require_compatible_relay_server(self.control, self.state, windows=False))
                docker.assert_not_called()
                launch.assert_not_called()

    @requires_linux_root
    def test_v3_compose_launch_requires_exact_protected_policy_before_docker(self):
        with self.relay_launch_fixture() as (compose, directory, binding, _secret):
            config.save(self.control / 'installed.json', self.state)
            floor = recovery.read_relay_recovery_floor(self.control)
            floor['authority']['relayId'] = binding['relayId']
            config.save(self.floor, floor)
            head = floor['authority']['committed']
            rows = [['7' * 64, True, 1, 1000]]
            projection = {'rows': rows, 'policyDigest': relay_deny_policy.deny_policy_digest(rows)}
            with patch.object(controller, 'admin', return_value=True):
                relay_deny_policy_bootstrap.establish_verified(
                    self.control, self.project, binding['relayId'], binding['generation'], head, projection)
            floor['minimumProtocol'] = 3
            config.save(self.floor, floor)
            with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 3}, 'windows': {}}),
                  patch.object(compose, 'pinned_image'), patch.object(compose, '_check_managed_start'),
                  patch.object(compose, 'relay_reset_daemon', side_effect=nullcontext),
                  patch.object(compose, 'compose', side_effect=RuntimeError('qualified launch reached Compose')) as launch,
                  patch.object(controller, 'admin', return_value=True)):
                operation = self.control / 'operation.lock'
                supervisor = self.control / 'relay-supervisor.lock'
                with self.assertRaisesRegex(ValueError, 'requires the supervisor lock'):
                    compose.start_relay(self.state, {}, directory, binding)
                with config.lock(operation):
                    with self.assertRaisesRegex(ValueError, 'requires the supervisor lock'):
                        compose.start_relay(self.state, {}, directory, binding)
                with config.lock(supervisor):
                    with self.assertRaisesRegex(ValueError, 'requires the Host operation lock'):
                        compose.start_relay(self.state, {}, directory, binding)
                with config.lock(self.root / 'other-manager' / 'relay-supervisor.lock'), config.lock(operation):
                    with self.assertRaisesRegex(ValueError, 'requires the supervisor lock'):
                        compose.start_relay(self.state, {}, directory, binding)
                with config.lock(supervisor), config.lock(self.root / 'other-manager' / 'operation.lock'):
                    with self.assertRaisesRegex(ValueError, 'requires the Host operation lock'):
                        compose.start_relay(self.state, {}, directory, binding)
                with config.lock(supervisor), config.lock(operation):
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        future = pool.submit(compose.start_relay, self.state, {}, directory, binding)
                        with self.assertRaisesRegex(ValueError, 'requires the supervisor lock'):
                            future.result(timeout=3)
                    with self.assertRaisesRegex(RuntimeError, 'qualified launch reached Compose'):
                        compose.start_relay(self.state, {}, directory, binding)
                    self.assertEqual(launch.call_count, 1)
                    for missing in (recovery.RELAY_DENY_POLICY_MARKER, recovery.RELAY_DENY_POLICY_FILE,
                                    recovery.RELAY_DENY_POLICY_KEY):
                        with self.subTest(missing=missing):
                            path = self.control / missing
                            original = path.read_bytes()
                            path.unlink()
                            try:
                                with self.assertRaises(ValueError):
                                    compose.start_relay(self.state, {}, directory, binding)
                            finally:
                                path.write_bytes(original)
                with config.lock(supervisor), config.lock(operation) as release_lock:
                    release_lock()
                    with self.assertRaisesRegex(ValueError, 'requires the Host operation lock'):
                        compose.start_relay(self.state, {}, directory, binding)
                with config.lock(supervisor) as release_lock, config.lock(operation):
                    release_lock()
                    with self.assertRaisesRegex(ValueError, 'requires the supervisor lock'):
                        compose.start_relay(self.state, {}, directory, binding)
                self.assertEqual(launch.call_count, 1)
                higher = recovery.read_relay_recovery_floor(self.control)
                higher['minimumProtocol'] = 4
                config.save(self.floor, higher)
                with config.lock(supervisor), config.lock(operation), patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                                                        {'compose': {self.digest: 4}, 'windows': {}}):
                    with self.assertRaisesRegex(ValueError, 'Relay pre-accept Host migration is incomplete'):
                        compose.start_relay(self.state, {}, directory, binding)
                config.save(self.floor, floor)
                self.assertEqual(launch.call_count, 1)
            with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}),
                  patch.object(compose, 'pinned_image'), patch.object(compose, 'compose') as denied):
                with self.assertRaisesRegex(ValueError, 'protocol floor'):
                    compose.start_relay(self.state, {}, directory, binding)
                denied.assert_not_called()

    @requires_linux_root
    def test_relay_start_never_reports_raw_compose_output_on_failure_or_timeout(self):
        with self.relay_launch_fixture() as (compose, directory, binding, _secret):
            for timeout in (False, True):
                def respond(args, **_options):
                    if 'up' not in args:
                        return SimpleNamespace(returncode=0, stdout=b'')
                    if timeout:
                        raise subprocess.TimeoutExpired(args, 180, output=b'credential fixture', stderr=b'credential fixture')
                    return SimpleNamespace(returncode=1, stdout=b'credential fixture', stderr=b'credential fixture')

                with (self.subTest(timeout=timeout), patch.object(compose, 'check_volume'),
                      patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, b'']),
                      patch.object(runtime.subprocess, 'run', side_effect=respond), self.assertRaises(RuntimeError) as error):
                    compose.start_relay(self.state, {}, directory, binding)
                self.assertNotIn('credential fixture', str(error.exception))

    @requires_linux_root
    def test_relay_genesis_plan_uses_exact_active_owned_container_and_only_read_command(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        image_id = 'sha256:' + '6' * 64
        container_id = '5' * 64
        relay, generation, operation = 'a' * 64, 'b' * 64, 'c' * 64
        plan = json.dumps({'revision': 1, 'operation': operation, 'digest': 'd' * 64}).encode()
        owned_volume = json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()
        info = {
            'Id': container_id, 'Image': image_id,
            'Config': {'Labels': {'io.pawtalk.managed': 'compose-v1', 'com.docker.compose.project': self.project}},
            'State': {'Running': True, 'Paused': False, 'Restarting': False},
            'Mounts': [{'Destination': '/data', 'Type': 'volume', 'Name': self.state['volume']}],
        }
        with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 2}, 'windows': {}}),
              patch.object(compose, 'compose', return_value=(container_id + '\n').encode()) as lookup,
              patch.object(runtime, 'run', side_effect=[owned_volume, image_id.encode(), json.dumps([info]).encode(), plan]) as docker):
            self.assertEqual(compose.relay_genesis_plan(self.state, {}, relay, generation, operation), plan)
        lookup.assert_called_once_with(self.state, {}, 'ps', '-a', '-q', 'server')
        self.assertEqual([call.args[0] for call in docker.call_args_list], [
            ['docker', 'volume', 'inspect', self.state['volume']],
            ['docker', 'image', 'inspect', '--format', '{{.Id}}', self.state['image']],
            ['docker', 'inspect', container_id],
            ['docker', 'exec', container_id, '/pawtalk', 'serve', 'relay-genesis-plan', relay, generation, operation],
        ])

    @requires_linux_root
    def test_relay_genesis_plan_denies_unqualified_or_wrong_live_container_before_exec(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        image_id = 'sha256:' + '6' * 64
        container_id = '5' * 64
        info = {'Id': container_id, 'Image': image_id, 'State': {'Running': True, 'Paused': False, 'Restarting': False},
                'Mounts': [{'Destination': '/data', 'Type': 'volume', 'Name': self.state['volume']}]}
        scope = ('a' * 64, 'b' * 64, 'c' * 64)
        with patch.object(runtime, 'run') as docker:
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                compose.relay_genesis_plan(self.state, {}, *scope)
            docker.assert_not_called()
        for changed in (dict(info, Image='sha256:' + '7' * 64), dict(info, State=dict(info['State'], Running=False)),
                        dict(info, State=dict(info['State'], Restarting=True)), dict(info, Mounts=[]),
                        dict(info, Mounts=[dict(info['Mounts'][0], Name='another')])):
            with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 2}, 'windows': {}}),
                  patch.object(compose, 'check_volume'), patch.object(compose, 'container', return_value=changed),
                  patch.object(runtime, 'run', return_value=image_id.encode()) as docker):
                with self.assertRaisesRegex(ValueError, 'qualified managed image and volume'):
                    compose.relay_genesis_plan(self.state, {}, *scope)
                docker.assert_called_once_with(['docker', 'image', 'inspect', '--format', '{{.Id}}', self.state['image']])

    @requires_linux_root
    def test_relay_start_genesis_option_requires_unspent_exact_host_floor(self):
        with self.relay_launch_fixture() as (compose, directory, binding, _secret):
            floor = json.loads(self.floor.read_text())
            initial = floor['authority']['committed']
            operation = initial['operation']
            with (patch.object(compose, '_check_managed_start') as preflight,
                  patch.object(runtime, 'run', return_value=LOCAL_CONTEXT),
                  patch.object(compose, 'compose') as launch,
                  patch.object(compose, 'container', return_value={
                      'Config': {'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]},
                      'Mounts': [{'Type': 'bind', 'Source': str(directory),
                                  'Destination': runtime.RELAY_RUNTIME_MOUNT, 'RW': False}]})):
                for authority in (dict(floor['authority']), dict(floor['authority'], genesisAvailable=False),
                                  dict(floor['authority'], genesisAvailable=True, committed=dict(initial, revision=2)),
                                  dict(floor['authority'], genesisAvailable=True, pending=dict(initial, revision=2)),
                                  dict(floor['authority'], genesisAvailable=True, committed=dict(initial, operation='f' * 64))):
                    self.floor.write_text(json.dumps(dict(floor, authority=authority)), encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, 'genesis operation'):
                        compose.start_relay(self.state, {}, directory, binding, genesis_operation=operation)
                preflight.assert_not_called()
                launch.assert_not_called()
                available = dict(floor['authority'], genesisAvailable=True, relayId=binding['relayId'])
                self.floor.write_text(json.dumps(dict(floor, authority=available)), encoding='utf-8')
                other_id = 'f' * 64 if binding['relayId'] != 'f' * 64 else 'e' * 64
                with self.assertRaisesRegex(ValueError, 'registered authority'):
                    compose.start_relay(self.state, {}, directory, dict(binding, relayId=other_id), genesis_operation=operation)
                launch.assert_not_called()
                compose.start_relay(self.state, {}, directory, binding, genesis_operation=operation)
                override = json.loads(launch.call_args.kwargs['_override'])
                self.assertEqual(override['services']['server']['environment']['PAWTALK_RELAY_GENESIS_OPERATION'], operation)

    @contextmanager
    def reset_worker_fixture(self):
        self.previous = {'relayId': '1' * 64, 'generation': '2' * 64, 'pending': None, 'quarantined': True,
                         'committed': {'revision': 4, 'operation': '3' * 64, 'digest': '4' * 64}}
        self.write_floor(schema=2, authority=self.previous)
        (self.control / recovery.RELAY_PROVISIONED_FILE).write_text(
            json.dumps({'schema': 1, 'project': self.project}), encoding='utf-8')
        (self.control / 'installed.json').write_text(json.dumps(self.state), encoding='utf-8')
        bootstrap = {
            'key': 'ab01' * 16, 'nonce': 'b' * 64,
            'head': {'digest': 'c' * 64, 'operation': 'd' * 64, 'revision': 1},
            'previousGeneration': self.previous['generation'], 'previousRelayId': self.previous['relayId'],
            'binding': {'runtimeId': 'e' * 32, 'generation': 'f' * 64, 'relayId': '7' * 64, 'project': self.project},
        }
        self.worker_id = '5' * 64
        self.worker_image_id = 'sha256:' + '6' * 64
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 2}, 'windows': {}}):
            yield runtime.Runtime(self.root / 'compose.server.yaml', self.control), bootstrap

    def mock_reset_docker(self, args, **options):
        self.assertEqual(set(options['env']), {'PATH', 'HOME'})
        if args[1] == 'context':
            return LOCAL_CONTEXT
        self.assertEqual(args[:3], LOCAL_DOCKER)
        if args[3] == 'volume':
            return json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()
        if args[3] in ('ps', 'rm'):
            return b''
        if args[3] == 'create':
            return (self.worker_id + '\n').encode()
        self.fail(f'Unexpected synthetic Docker operation {args[3]!r}')

    @requires_linux_root
    def test_reset_worker_bounded_pipe_and_exact_offline_container(self):
        child_script = """
import json, sys
source = sys.stdin.buffer.readline()
value = json.loads(source)
assert list(value) == ['binding', 'previousRelayId', 'previousGeneration', 'head', 'nonce', 'key']
assert list(value['binding']) == ['project', 'relayId', 'generation', 'runtimeId']
assert list(value['head']) == ['revision', 'operation', 'digest']
assert source == json.dumps(value, separators=(',', ':')).encode() + b'\\n'
assert value['key'] == 'ab01' * 16
print('{"operation":"isolated","mac":"fixture"}', flush=True)
assert sys.stdin.buffer.readline() == b'{"ready":true}\\n'
print('{"operation":"complete","mac":"fixture"}', flush=True)
"""

        def drive(read, write):
            self.assertEqual(read(), {'operation': 'isolated', 'mac': 'fixture'})
            write({'ready': True})
            self.assertEqual(read(), {'operation': 'complete', 'mac': 'fixture'})
            self.assertIsNone(read())

        real_popen = subprocess.Popen

        def launch(args, **options):
            self.assertEqual(args, [*LOCAL_DOCKER, 'start', '-a', '-i', self.worker_id])
            self.assertEqual(set(options['env']), {'PATH', 'HOME'})
            return real_popen([sys.executable, '-B', '-c', child_script], **options)

        with (self.reset_worker_fixture() as (compose, bootstrap),
              patch.dict(os.environ, {'DOCKER_HOST': 'tcp://bad.example:1234', 'DOCKER_CONTEXT': 'foreign',
                                      'DOCKER_CONFIG': '/unsafe'}),
              patch.object(runtime, 'run', side_effect=self.mock_reset_docker) as docker,
              patch.object(runtime.subprocess, 'Popen', side_effect=launch) as spawn):
            compose.run_relay_reset_worker(self.state, bootstrap, drive)
            spawn.assert_called_once()
        calls = [call.args[0] for call in docker.call_args_list]
        self.assertEqual(calls[1], [*LOCAL_DOCKER, 'ps', '--all', '--quiet', '--no-trunc', '--filter',
                                   'name=^/' + self.project + '-relay-reset$'])
        self.assertEqual([row[3] for row in calls[2:]], ['volume', 'ps', 'create', 'volume', 'ps', 'rm'])
        self.assertEqual(calls[3][-2:], ['--filter', 'volume=' + self.state['volume']])
        self.assertEqual(calls[4][-5:], ['--mount', f'type=volume,source={self.state["volume"]},target=/data,volume-nocopy',
                                        self.state['image'], 'serve', 'relay-reset-worker'])
        self.assertIn('io.pawtalk.relay-reset-operation=' + bootstrap['head']['operation'], calls[4])
        for flag in ('--pull=never', '--network', '--read-only', '--cap-drop', '--security-opt', '--log-driver', '-i'):
            self.assertIn(flag, calls[4])
        self.assertNotIn(bootstrap['key'], repr(calls))
        self.assertEqual(calls[-1], [*LOCAL_DOCKER, 'rm', '-f', self.worker_id])

    @requires_linux_root
    def test_reset_worker_requires_exact_negotiated_policy_before_launch(self):
        with (self.reset_worker_fixture() as (compose, bootstrap),
              patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 3}, 'windows': {}}),
              patch.object(runtime, 'run', side_effect=self.mock_reset_docker) as docker,
              patch.object(compose, '_drive_relay_reset_worker') as drive):
            previous = self.previous['committed']
            binding = bootstrap['binding'] | {'relayId': self.previous['relayId']}
            target = {'relayId': binding['relayId'], 'generation': binding['generation'], 'head': bootstrap['head']}
            authority = self.previous | {'reset': target | {'phase': 'ready'}}
            policy = {'protocol': 3, 'previousHead': previous, 'policyDigest': '9' * 64}
            scoped = bootstrap | {'binding': binding, 'denyPolicy': policy}
            for protocol, record, request in (
                    (2, authority, scoped),
                    (3, authority, bootstrap),
                    (3, authority, scoped | {'denyPolicy': policy | {'protocol': True}}),
                    (3, authority, scoped | {'denyPolicy': policy | {'previousHead': previous | {'revision': 5}}}),
                    (3, authority | {'reset': target | {'phase': 'issued'}}, scoped)):
                self.write_floor(protocol=protocol, schema=2, authority=record)
                with self.subTest(protocol=protocol, policy=request.get('denyPolicy')), self.assertRaises(ValueError):
                    compose.run_relay_reset_worker(self.state, request, lambda *_: None)
                docker.assert_not_called()
                drive.assert_not_called()
            self.write_floor(protocol=3, schema=2, authority=authority)
            compose.run_relay_reset_worker(self.state, scoped, lambda *_: None)
            drive.assert_called_once()
            self.assertEqual(list(drive.call_args.args[1]),
                             ['binding', 'previousRelayId', 'previousGeneration', 'head', 'nonce', 'key', 'denyPolicy'])
            self.assertEqual(drive.call_args.args[1]['denyPolicy'], policy)

    @requires_linux_root
    def test_reset_pipe_rejects_duplicate_partial_oversized_and_nonzero_exit(self):
        real_popen = subprocess.Popen
        failures = [
            ('duplicate', "sys.stdout.buffer.write(b'{\"nested\":{\"a\":1,\"a\":2}}\\n')"),
            ('partial', "sys.stdout.buffer.write(b'{')"),
            ('oversize', "sys.stdout.buffer.write(b' ' * 4096 + b'\\n')"),
            ('exit', 'raise SystemExit(17)'),
            ('timeout', 'import time; time.sleep(4)'),
        ]
        with self.reset_worker_fixture() as (compose, bootstrap):
            for issue, action in failures:
                def launch(_args, **options):
                    return real_popen([sys.executable, '-B', '-c', 'import sys; sys.stdin.buffer.readline(); ' + action],
                                      **options)
                with (self.subTest(issue=issue),
                      patch.object(runtime, 'run', side_effect=self.mock_reset_docker) as docker,
                      patch.object(runtime.subprocess, 'Popen', side_effect=launch),
                      patch.object(runtime, '_RELAY_RESET_TIMEOUT', 0.3 if issue == 'timeout' else 5),
                      self.assertRaisesRegex(RuntimeError, '^Relay reset worker exchange failed$')):
                    compose.run_relay_reset_worker(self.state, bootstrap, lambda read, write: read())
                self.assertEqual(docker.call_args.args[0], [*LOCAL_DOCKER, 'rm', '-f', self.worker_id])

    @requires_linux_root
    def test_reset_worker_fails_closed_on_busy_volume_invalid_id_and_cleanup(self):
        with self.reset_worker_fixture() as (compose, bootstrap):
            actions = [(('ps', '--quiet'), b'busy\n', ValueError, 'volume is in use', False),
                       (('create', '--name'), b'invalid', RuntimeError, 'identify the created', False),
                       (('rm', '-f'), RuntimeError('private synthetic data'), RuntimeError, 'remove the exact', True)]
            for prefix, failure, kind, message, removed in actions:
                def docker(args, **options):
                    if tuple(args[3:5]) == prefix:
                        if isinstance(failure, Exception):
                            raise failure
                        return failure
                    return self.mock_reset_docker(args, **options)
                with (self.subTest(prefix=prefix), patch.object(runtime, 'run', side_effect=docker) as commands,
                      patch.object(compose, '_drive_relay_reset_worker') as drive,
                      self.assertRaisesRegex(kind, message) as error):
                    compose.run_relay_reset_worker(self.state, bootstrap, lambda *_: None)
                self.assertEqual(drive.called, removed)
                self.assertEqual(any(command.args[0][3:4] == ['rm'] for command in commands.call_args_list), removed)
                self.assertNotIn('private synthetic data', str(error.exception))
            with patch.object(runtime, 'run', return_value=b'tcp://remote.example:2375\n') as commands:
                with self.assertRaisesRegex(ValueError, 'local Docker daemon'):
                    compose.run_relay_reset_worker(self.state, bootstrap, lambda *_: None)
                self.assertEqual(commands.call_count, 1)

    @requires_linux_root
    def test_restore_import_checks_exact_creation_token_before_extracting_caller_archive(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        token = '1' * 64
        labels = {'io.pawtalk.project': self.project, 'io.pawtalk.restore-creation': token}
        verified = {'Name': self.state['volume'], 'Labels': labels}
        for name, existing, info, raises in (
            ('fresh', False, verified, None),
            ('existing', True, verified, 'fresh Docker volume'),
            ('raced', False, dict(verified, Labels=dict(labels, **{'io.pawtalk.restore-creation': '2' * 64})), 'creation could not'),
            ('wrong name', False, dict(verified, Name='wrong'), 'creation could not'),
            ('wrong owner', False, dict(verified, Labels=dict(labels, **{'io.pawtalk.project': 'wrong'})), 'creation could not'),
        ):
            archive = BytesIO(b'synthetic archive')
            ownership = json.dumps([info]).encode()
            with (self.subTest(name=name), patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, b'linux', b'', ownership,
                                                                                   ownership, b'', ownership, b'']) as docker,
                  patch.object(runtime.subprocess, 'run', side_effect=[SimpleNamespace(returncode=int(not existing)),
                                                                      SimpleNamespace(returncode=0)]) as cli):
                if raises is None:
                    compose.import_backup(self.state, archive, restore_operation=token)
                    self.assertIs(cli.call_args.kwargs['stdin'], archive)
                    command = cli.call_args.args[0]
                    self.assertEqual(command[:4], [*LOCAL_DOCKER, 'run'])
                    self.assertIn('--pull=never', command)
                    self.assertIn(self.state['image'], command)
                else:
                    with self.assertRaisesRegex(ValueError, raises):
                        compose.import_backup(self.state, archive, restore_operation=token)
                    self.assertEqual(cli.call_count, 1)
                self.assertFalse(archive.closed)
                self.assertEqual(cli.call_args_list[0].args[0], [*LOCAL_DOCKER, 'volume', 'inspect', self.state['volume']])
                if not existing:
                    self.assertEqual(docker.call_args_list[2].args[0][-3:],
                                     ['--label', 'io.pawtalk.restore-creation=' + token, self.state['volume']])
                    self.assertEqual(docker.call_args_list[3].args[0], [*LOCAL_DOCKER, 'volume', 'inspect', self.state['volume']])
        with patch.object(runtime, 'run') as docker:
            for invalid in ('', 'x' * 64, True):
                with self.assertRaisesRegex(ValueError, 'Invalid local Docker restore operation'):
                    compose.import_backup(self.state, BytesIO(), restore_operation=invalid)
            docker.assert_not_called()
        with patch.object(runtime, 'run', return_value=LOCAL_CONTEXT), compose.relay_reset_daemon():
            with self.assertRaisesRegex(ValueError, 'host-issued operation'):
                compose.import_backup(self.state, BytesIO())

    def test_restore_import_requires_detached_candidate_before_and_after_extraction(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        token = '1' * 64
        ownership = json.dumps([{'Name': self.state['volume'], 'Labels': {
            'io.pawtalk.project': self.project, 'io.pawtalk.restore-creation': token,
        }}]).encode()
        attached = ('7' * 64 + '\n').encode()
        for before, after, extracted in ((attached, b'', False), (b'', attached, True)):
            results = [LOCAL_CONTEXT, b'linux', b'', ownership, ownership, before, ownership, after]
            archive = BytesIO(b'synthetic archive')
            with (self.subTest(extracted=extracted), patch.object(runtime, 'run', side_effect=results) as docker,
                  patch.object(runtime.subprocess, 'run', side_effect=[SimpleNamespace(returncode=1),
                                                                      SimpleNamespace(returncode=0)]) as cli):
                with self.assertRaisesRegex(ValueError, 'volume is in use'):
                    compose.import_backup(self.state, archive, restore_operation=token)
                self.assertEqual(cli.call_count, 2 if extracted else 1)
                scans = [call.args[0] for call in docker.call_args_list if call.args[0][3:4] == ['ps']]
                expected = [*LOCAL_DOCKER, 'ps', '--all', '--quiet', '--no-trunc', '--filter', 'volume='+self.state['volume']]
                self.assertEqual(scans, [expected] * (2 if extracted else 1))
                self.assertFalse(archive.closed)

    def test_bounded_restore_targets_and_removes_its_exact_importer_after_timeout(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        token, identity = '8' * 64, '9' * 64
        spec = ['-i', '--network', 'none', self.state['image']]
        stream = BytesIO(b'normalized archive')
        lost = subprocess.TimeoutExpired('fixture Docker attach', 0.1)
        for failure in (None, lost):
            effects = [LOCAL_CONTEXT, identity.encode(), b'' if failure is None else failure, b'']
            with (self.subTest(failure=failure), patch.object(runtime, 'run', side_effect=effects) as docker,
                  compose.relay_reset_daemon()):
                deadline = time.monotonic()+2
                if failure is None:
                    compose._extract_relay_candidate(self.state, spec, stream, token, deadline)
                else:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        compose._extract_relay_candidate(self.state, spec, stream, token, deadline)
                _, create, attach, remove = docker.call_args_list
                self.assertIn('io.pawtalk.restore-creation='+token, create.args[0])
                self.assertEqual(attach.args[0], [*LOCAL_DOCKER, 'start', '--attach', '--interactive', identity])
                self.assertIs(attach.kwargs['stdin'], stream)
                self.assertGreater(attach.kwargs['timeout'], 0)
                self.assertLessEqual(attach.kwargs['timeout'], 2)
                flags = [] if failure is None else ['--force']
                self.assertEqual(remove.args[0], [*LOCAL_DOCKER, 'rm', *flags, identity])

    def test_recovered_membership_helper_runs_pinned_image_with_readonly_inputs(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        snapshot = str(self.root / 'membership.sqlite')
        request = SimpleNamespace(binding=(self.project, '1' * 64, '2' * 64, '3' * 32), head=(4, '5' * 64, '6' * 64))
        with (patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, b'']) as run,
              patch.object(compose, '_require_relay_reset_volume_offline') as offline):
            compose.verify_recovered_relay_membership(self.state, snapshot, restore_operation='7' * 64,
                                                     request=request, digest='8' * 64, attachments=[], deadline=time.monotonic()+5)
        self.assertEqual(offline.call_count, 2)
        args = run.call_args.args[0]
        self.assertEqual(args[:4], [*LOCAL_DOCKER, 'run'])
        self.assertIn('type=volume,source='+self.state['volume']+',target=/data,readonly,volume-nocopy', args)
        self.assertIn('type=bind,source='+snapshot+',target=/run/pawtalk/recovery/membership.sqlite,readonly', args)
        self.assertIn('--interactive', args)
        self.assertEqual(run.call_args.kwargs['input'], b'[]')
        self.assertEqual(args[-12:], ['--entrypoint', '/pawtalk', self.state['image'], 'serve',
                                     'relay-recovery-membership-check', '1' * 64, '2' * 64, '4',
                                     '5' * 64, '6' * 64, '8' * 64, 'attachments'])

    def test_stock_import_still_accepts_existing_owned_volume_without_restore_token(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        owned = json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()
        with (patch.object(runtime.subprocess, 'run', side_effect=[SimpleNamespace(returncode=0, stdout=owned),
                                                                  SimpleNamespace(returncode=0)]) as cli,
              patch.object(runtime, 'run') as docker):
            compose.import_backup(self.state, BytesIO(b'synthetic archive'))
        docker.assert_not_called()
        self.assertEqual(cli.call_args_list[0].args[0], ['docker', 'volume', 'inspect', self.state['volume']])
        self.assertEqual(cli.call_args.args[0][:2], ['docker', 'run'])
        self.assertNotIn('env', cli.call_args.kwargs)

    @requires_linux_root
    def test_restore_worker_rechecks_exact_creation_before_attach(self):
        with self.reset_worker_fixture() as (compose, bootstrap):
            token = '1' * 64
            bootstrap['restoreOperation'] = token
            for witnesses, creates, attaches in ((['2' * 64], False, False),
                                                  ([token, '2' * 64], True, False),
                                                  ([token, token], True, True)):
                labels = iter(witnesses)

                def docker(args, **options):
                    if args[3:4] == ['volume']:
                        self.assertEqual(args[:3], LOCAL_DOCKER)
                        return json.dumps([{'Name': self.state['volume'], 'Labels': {
                            'io.pawtalk.project': self.project, 'io.pawtalk.restore-creation': next(labels),
                        }}]).encode()
                    return self.mock_reset_docker(args, **options)

                with (self.subTest(creates=creates, attaches=attaches), patch.object(runtime, 'run', side_effect=docker) as commands,
                      patch.object(compose, '_drive_relay_reset_worker') as drive):
                    if attaches:
                        compose.run_relay_reset_worker(self.state, bootstrap, lambda *_: None)
                        self.assertEqual(list(drive.call_args.args[1])[-1], 'restoreOperation')
                    else:
                        with self.assertRaisesRegex(ValueError, 'creation could not be verified'):
                            compose.run_relay_reset_worker(self.state, bootstrap, lambda *_: None)
                executed = [call.args[0][3] for call in commands.call_args_list[1:]]
                self.assertEqual('create' in executed, creates)
                self.assertEqual('rm' in executed, creates)
                self.assertEqual(drive.called, attaches)

    @requires_linux_root
    def test_reset_plan_has_no_managed_mount_and_running_room_must_match(self):
        with self.reset_worker_fixture() as (compose, bootstrap):
            binding, head = bootstrap['binding'], bootstrap['head']
            plan = json.dumps(head).encode()
            with patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, plan]) as docker:
                self.assertEqual(compose.relay_reset_plan(self.state, binding['relayId'], binding['generation'],
                                                          head['operation']), plan)
            command = docker.call_args.args[0]
            self.assertEqual(command[:5], [*LOCAL_DOCKER, 'run', '--rm'])
            self.assertEqual(command[-6:], [self.state['image'], 'serve', 'relay-genesis-plan', binding['relayId'],
                                             binding['generation'], head['operation']])
            self.assertNotIn('--mount', command)
            self.assertNotIn('--publish', command)

            running = {'Running': True, 'Paused': False, 'Restarting': False, 'Status': 'running', 'Pid': 17}
            info = {'Id': self.worker_id, 'Image': self.worker_image_id, 'State': running,
                    'Mounts': [{'Destination': '/data', 'Type': 'volume', 'Name': self.state['volume']}]}
            cases = [(info, True), (dict(info, State=dict(running, Running=False, Status='exited', Pid=0), Mounts=[]), False),
                     (dict(info, Image='sha256:' + '3' * 64), None), (dict(info, Mounts=[]), None),
                     (dict(info, State=dict(running, Restarting=True)), None)]
            for inspected, expected in cases:
                with (self.subTest(expected=expected), patch.object(compose, 'compose', return_value=self.worker_id[:12].encode()),
                      patch.object(compose, 'container', return_value=inspected),
                      patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, self.worker_image_id.encode(),
                                                                 json.dumps([{'Labels': {'io.pawtalk.project': self.project}}]).encode()])):
                    if expected is None:
                        with self.assertRaises(ValueError):
                            compose.relay_reset_room(self.state, {})
                    else:
                        self.assertIs(compose.relay_reset_room(self.state, {}), expected)

    @requires_linux_root
    def test_reset_recovery_removes_only_exact_journaled_worker(self):
        with self.reset_worker_fixture() as (compose, bootstrap):
            head = bootstrap['head']
            cmd = ['serve', 'relay-reset-worker']
            labels = {'io.pawtalk.project': self.project, 'io.pawtalk.relay-reset-operation': head['operation']}
            config = {'Entrypoint': ['/pawtalk'], 'Cmd': cmd, 'Labels': labels, 'User': '65532:65532',
                      'Tty': False, 'OpenStdin': True, 'StdinOnce': True}
            mount = {'Type': 'volume', 'Source': self.state['volume'], 'Target': '/data',
                     'VolumeOptions': {'NoCopy': True}}
            host = {'NetworkMode': 'none', 'ReadonlyRootfs': True, 'Privileged': False, 'PidMode': '',
                    'UsernsMode': '', 'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true'],
                    'LogConfig': {'Type': 'none'}, 'RestartPolicy': {'Name': 'no'}, 'Mounts': [mount]}
            inspect = {'Id': self.worker_id, 'Name': '/' + self.project + '-relay-reset', 'Image': self.worker_image_id,
                       'Path': '/pawtalk', 'Args': cmd, 'Config': config, 'HostConfig': host,
                       'Mounts': [{'Type': 'volume', 'Name': self.state['volume'], 'Destination': '/data', 'RW': True}]}
            common = [LOCAL_CONTEXT, self.worker_id.encode(), self.worker_image_id.encode()]
            wrong = [dict(inspect, Image='sha256:' + '3' * 64), dict(inspect, Args=['serve']),
                     dict(inspect, Config=dict(config, Labels=dict(labels, **{'io.pawtalk.relay-reset-operation': '2' * 64}))),
                     dict(inspect, HostConfig=dict(host, Privileged=True)),
                     dict(inspect, HostConfig=dict(host, Mounts=[dict(mount, Source='different')]))]
            for found in wrong:
                with (patch.object(runtime, 'run', side_effect=[*common, json.dumps([found]).encode()]) as docker,
                      self.assertRaisesRegex(ValueError, 'verify the journaled')):
                    compose.recover_relay_reset_worker(self.state, head)
                self.assertEqual(docker.call_count, 4)
            with patch.object(runtime, 'run', side_effect=[*common, json.dumps([inspect]).encode(), b'']) as docker:
                self.assertTrue(compose.recover_relay_reset_worker(self.state, head))
            self.assertEqual(docker.call_args.args[0], [*LOCAL_DOCKER, 'rm', '-f', self.worker_id])
            with patch.object(runtime, 'run', side_effect=[LOCAL_CONTEXT, b'']):
                self.assertFalse(compose.recover_relay_reset_worker(self.state, head))

    @requires_linux_root
    def test_qualified_stock_launch_uses_one_daemon_and_stranded_worker_blocks_relaunch(self):
        with self.reset_worker_fixture() as (compose, _bootstrap):
            def direct(args, **options):
                if args[3:4] == ['inspect']:
                    self.assertEqual(args, [*LOCAL_DOCKER, 'inspect', self.worker_id])
                    self.assertEqual(set(options['env']), {'PATH', 'HOME'})
                    return json.dumps([{'Config': {'Labels': {'io.pawtalk.managed': 'compose-v1',
                                                               'com.docker.compose.project': self.project}}}]).encode()
                if args[3:4] == ['ps']:
                    return self.worker_id.encode()
                return self.mock_reset_docker(args, **options)

            with (patch.object(runtime, 'run', side_effect=direct) as docker,
                  patch.object(runtime.subprocess, 'run', return_value=SimpleNamespace(returncode=0,
                                                                                      stdout=self.worker_id.encode())) as cli,
                  self.assertRaisesRegex(ValueError, 'reset worker still exists')):
                compose.start(self.state, {'DOCKER_CONTEXT': 'foreign', 'DOCKER_HOST': 'tcp://foreign'})
            self.assertEqual([args.args[0][3] for args in docker.call_args_list[1:]], ['volume', 'inspect', 'ps'])
            for args in cli.call_args_list:
                self.assertEqual(args.args[0][:4], [*LOCAL_DOCKER, 'compose'])
                self.assertEqual(args.args[0][-4:], ['ps', '-a', '-q', 'server'])
                self.assertNotIn('DOCKER_CONTEXT', args.kwargs['env'])
                self.assertNotIn('DOCKER_HOST', args.kwargs['env'])

    def test_stock_start_keeps_owned_room_preflight_and_unmodified_compose_command(self):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        with (patch.object(compose, 'check_volume') as check, patch.object(compose, 'container') as inspect,
              patch.object(runtime.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'aaaaaaaaaaaa\n')) as launch):
            compose.start(self.state, {})
        check.assert_called_once_with(self.state)
        inspect.assert_called_once_with(self.state, {})
        self.assertEqual(launch.call_count, 2)
        command = launch.call_args.args[0]
        self.assertEqual(command, ['docker', 'compose', '--project-name', self.project, '--file', str(compose.template),
                                   '--env-file', '/dev/null', 'up', '-d', '--no-deps', 'server'])
        self.assertNotIn('input', launch.call_args.kwargs)

    @requires_linux_root
    def test_selected_community_start_and_restart_verify_exact_volume(self):
        self.write_floor()
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        state = dict(self.state, volume=self.project + '-restore-' + '2' * 12,
                     relayRoomRestoreOperation='3' * 64)
        labels = {'io.pawtalk.project': self.project, runtime._RELAY_RESTORE_CREATION_LABEL: '4' * 64}
        container = {'Image': self.digest, 'Mounts': [{'Destination': '/data', 'Type': 'volume',
                                                       'Name': self.state['volume'], 'RW': True}]}

        def docker(*args, **_options):
            if args[:2] == ('volume', 'inspect'):
                self.assertEqual(args[2], state['volume'])
                return json.dumps([{'Name': state['volume'], 'Labels': labels}]).encode()
            self.assertEqual(args[:2], ('image', 'inspect'))
            return self.digest.encode()

        with (patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.digest: 2}, 'windows': {}}),
              patch.object(runtime, 'run', return_value=LOCAL_CONTEXT),
              patch.object(runtime, '_docker_run', side_effect=docker),
              patch.object(compose, 'assert_no_reset_worker'),
              patch.object(compose, 'container', return_value=container),
              patch.object(runtime.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'')) as launch):
            with self.assertRaisesRegex(ValueError, 'volume creation could not be verified'):
                compose.compose(state, {}, 'up', '-d', '--no-deps', 'server')
            launch.assert_not_called()
            labels[runtime._RELAY_RESTORE_CREATION_LABEL] = state['relayRoomRestoreOperation']
            compose.compose(state, {}, 'up', '-d', '--no-deps', 'server')
            self.assertEqual(launch.call_count, 1)
            with self.assertRaisesRegex(ValueError, 'qualified image or data volume'):
                compose.compose(state, {}, 'restart', 'server')
            self.assertEqual(launch.call_count, 1)
            container['Mounts'][0]['Name'] = state['volume']
            compose.compose(state, {}, 'restart', 'server')
            self.assertEqual(launch.call_count, 2)

    def relay_process_fixture(self, *, preserve_floor=False):
        if not preserve_floor:
            self.write_floor()
        directory = self.root / 'relay-authority-run'
        directory.mkdir()
        image_id = 'sha256:' + '6' * 64
        snapshot = {
            'Id': '5' * 64, 'Image': image_id, 'Path': '/pawtalk', 'Args': ['serve'],
            'Config': {'User': '65532:65532'},
            'State': {'Running': True, 'Restarting': False, 'Paused': False,
                      'Pid': 4242, 'StartedAt': '2026-01-01T00:00:00.000000000Z'},
            'HostConfig': {'PidMode': '', 'UsernsMode': '', 'Init': False,
                           'Privileged': False, 'ReadonlyRootfs': True},
            'Mounts': [{'Type': 'bind', 'Source': str(directory),
                        'Destination': '/run/pawtalk/relay-authority', 'RW': False}],
        }
        return directory, image_id, snapshot

    @contextmanager
    def mock_relay_process(self, image_id, snapshots):
        compose = runtime.Runtime(self.root / 'compose.server.yaml', self.control)
        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS',
                                             {'compose': {self.digest: 2}, 'windows': {}}))
            container = stack.enter_context(patch.object(compose, 'container', side_effect=snapshots))
            inspect = stack.enter_context(patch.object(runtime, 'run', side_effect=lambda args, **_options:
                                                       LOCAL_CONTEXT if args[1] == 'context' else (image_id + '\n').encode()))
            proc = stack.enter_context(patch.object(runtime, 'RelayRuntimeProcess'))
            verify_proc = stack.enter_context(patch.object(runtime, '_require_relay_compose_process'))
            proc.return_value.peer = (4242, 65532, 65532)
            yield compose, container, inspect, proc, verify_proc

    @requires_linux_root
    def test_relay_process_requires_exact_capacity_mount_on_both_snapshots(self):
        from pawtalk_manager.relay_capacity_wire import neutral_capacity_listener
        directory, image_id, snapshot = self.relay_process_fixture()
        runtime_root = self.root / 'capacity-ipc'
        runtime_root.mkdir(mode=0o700)
        with neutral_capacity_listener(runtime_root) as (capacity, _listener, _key):
            snapshot['Mounts'].append({'Type': 'bind', 'Source': str(capacity),
                                       'Destination': runtime.RELAY_CAPACITY_MOUNT, 'RW': False})
            with self.mock_relay_process(image_id, [snapshot, deepcopy(snapshot)]) as (compose, _, _, proc, _):
                with compose.relay_process(self.state, {}, directory, capacity_directory=capacity) as process:
                    self.assertIs(process, proc.return_value)
            changed = deepcopy(snapshot)
            changed['Mounts'][-1]['RW'] = True
            with self.mock_relay_process(image_id, [snapshot, changed]) as (compose, _, _, proc, _):
                with self.assertRaisesRegex(ValueError, 'neutral capacity mount'):
                    with compose.relay_process(self.state, {}, directory, capacity_directory=capacity):
                        self.fail('Tampered capacity mount was accepted')
                proc.return_value.close.assert_called_once()
            with self.mock_relay_process(image_id, [snapshot]) as (compose, _, _, _, _):
                with self.assertRaisesRegex(ValueError, 'Unexpected Relay capacity mount'):
                    with compose.relay_process(self.state, {}, directory):
                        self.fail('Unqualified capacity mount was accepted')

    @requires_linux_root
    def test_relay_checkpoint_process_requires_opt_in_and_exact_staging_epoch(self):
        directory, image_id, snapshot = self.relay_process_fixture()
        binding = {'project': self.project, 'relayId': '1' * 64, 'generation': '2' * 64, 'runtimeId': '3' * 32}
        stage = self.checkpoint_stage_fixture(binding['runtimeId'])
        self.checkpoint_mount_fixture(snapshot, binding, stage)
        with self.mock_relay_process(image_id, [snapshot]) as (compose, _, _, proc, _):
            with self.assertRaisesRegex(ValueError, 'Unexpected Relay checkpoint staging mount'):
                with compose.relay_process(self.state, {}, directory):
                    self.fail('ordinary launch accepted checkpoint storage')
            proc.assert_not_called()
        with self.mock_relay_process(image_id, [snapshot, deepcopy(snapshot)]) as (compose, _, _, proc, _):
            with compose.relay_process(self.state, {}, directory, checkpoint_directory=stage,
                                       checkpoint_binding=binding) as pinned:
                self.assertIs(pinned, proc.return_value)
                descriptor, _ = pinned._bind_checkpoint_staging.call_args.args
                self.assertTrue(os.path.samestat(os.fstat(descriptor), stage.stat()))
            proc.return_value.close.assert_called_once()
            with self.assertRaises(OSError):
                os.fstat(descriptor)

        for field, value in [('RW', False), ('Source', str(stage.parent)), ('Type', 'volume')]:
            changed = deepcopy(snapshot)
            changed['Mounts'][1][field] = value
            with self.subTest(field=field), self.mock_relay_process(image_id, [snapshot, changed]) as (compose, _, _, proc, _):
                with self.assertRaisesRegex(ValueError, 'checkpoint staging mount'):
                    with compose.relay_process(self.state, {}, directory, checkpoint_directory=stage, checkpoint_binding=binding):
                        self.fail('changed staging mount was accepted')
                proc.return_value.close.assert_called_once()

        for field, replacement in (('project', 'pawtalk-' + 'f' * 12), ('relayId', 'f' * 64),
                                   ('generation', 'f' * 64), ('runtimeId', 'f' * 32)):
            changed = deepcopy(snapshot)
            changed['Config']['Env'] = ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(dict(binding, **{field: replacement}))]
            with self.subTest(field=field), self.mock_relay_process(image_id, [changed]) as (compose, _, _, proc, _):
                with self.assertRaisesRegex(ValueError, 'match this Compose launch'):
                    with compose.relay_process(self.state, {}, directory, checkpoint_directory=stage, checkpoint_binding=binding):
                        self.fail('other launch binding was accepted')
                proc.assert_not_called()

    @requires_linux_root
    @unittest.skipUnless(hasattr(os, 'pidfd_open'), 'Linux pidfd is required')
    def test_relay_checkpoint_stage_fd_is_borrowed_for_the_pinned_process(self):
        runtime_id = '3' * 32
        directory, _, _ = self.relay_process_fixture()
        stage = self.checkpoint_stage_fixture(runtime_id)
        child = subprocess.Popen([sys.executable, '-B', '-c', 'import sys; sys.stdin.read(1)'], stdin=subprocess.PIPE)
        try:
            process = runtime.RelayRuntimeProcess(child.pid)
            try:
                with self.assertRaisesRegex(ValueError, 'no pinned checkpoint staging'):
                    process.checkpoint_staging_fd()
                with runtime._pin_relay_checkpoint_directory(stage, directory, runtime_id=runtime_id) as (_, descriptor, check):
                    process._bind_checkpoint_staging(descriptor, check)
                    self.assertEqual(process.checkpoint_staging_fd(), descriptor)
                    process.close()
                    with self.assertRaisesRegex(ValueError, 'no pinned checkpoint staging'):
                        process.checkpoint_staging_fd()
                    self.assertTrue(os.path.samestat(os.fstat(descriptor), stage.stat()))
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
            finally:
                process.close()
        finally:
            child.stdin.close()
            child.wait(timeout=5)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux process identity is required')
    def test_relay_process_pins_exact_container_and_releases_on_exit(self):
        directory, image_id, snapshot = self.relay_process_fixture()
        for body_error in (None, RuntimeError('fixture handoff failed')):
            with self.subTest(body_error=body_error), self.mock_relay_process(
                    image_id, [snapshot, deepcopy(snapshot)]) as (compose, container, inspect, proc, verify_proc):
                def use_process():
                    with compose.relay_process(self.state, {}, directory) as pinned:
                        self.assertEqual(pinned.peer, (snapshot['State']['Pid'], 65532, 65532))
                        self.assertIs(pinned, proc.return_value)
                        self.assertEqual(container.call_count, 2)
                        proc.return_value.close.assert_not_called()
                        if body_error is not None:
                            raise body_error

                if body_error is None:
                    use_process()
                else:
                    with self.assertRaisesRegex(RuntimeError, 'fixture handoff failed'):
                        use_process()
                proc.assert_called_once_with(snapshot['State']['Pid'])
                verify_proc.assert_any_call(snapshot['State']['Pid'], snapshot['Id'])
                proc.return_value.require_live.assert_called()
                proc.return_value.close.assert_called_once()
                self.assertTrue(any(call.args[0][-1] == self.state['image'] for call in inspect.call_args_list))

    @unittest.skipUnless(sys.platform == 'linux', 'Linux process identity is required')
    def test_relay_process_closes_pin_if_container_changes_while_opening(self):
        directory, image_id, snapshot = self.relay_process_fixture()
        changes = ((('Id',), '7' * 64), (('State', 'Pid'), 4243),
                   (('State', 'StartedAt'), '2026-01-02T00:00:00.000000000Z'))
        for path, value in changes:
            changed = deepcopy(snapshot)
            target = changed[path[0]] if len(path) == 2 else changed
            target[path[-1]] = value
            with self.subTest(field=path), self.mock_relay_process(
                    image_id, [snapshot, changed]) as (compose, container, _, proc, _):
                with self.assertRaises((ValueError, RuntimeError)):
                    with compose.relay_process(self.state, {}, directory):
                        self.fail('a changed Docker process was pinned')
                self.assertEqual(container.call_count, 2)
                proc.return_value.close.assert_called_once()

    @unittest.skipUnless(sys.platform == 'linux', 'Linux process identity is required')
    def test_relay_process_rejects_wrong_image_process_mode_and_mount(self):
        directory, image_id, snapshot = self.relay_process_fixture()
        for name, path, value in (
            ('exact image', ('Image',), 'sha256:' + '7' * 64),
            ('stopped', ('State', 'Running'), False),
            ('restarting', ('State', 'Restarting'), True),
            ('paused', ('State', 'Paused'), True),
            ('root process', ('Config', 'User'), '0:0'),
            ('entrypoint', ('Path',), '/bin/sh'),
            ('command', ('Args',), ['serve', 'other']),
            ('host PID namespace', ('HostConfig', 'PidMode'), 'host'),
            ('host user namespace', ('HostConfig', 'UsernsMode'), 'host'),
            ('init wrapper', ('HostConfig', 'Init'), True),
            ('privileged', ('HostConfig', 'Privileged'), True),
            ('writable rootfs', ('HostConfig', 'ReadonlyRootfs'), False),
            ('missing mount', ('Mounts',), []),
            ('other source', ('Mounts', 0, 'Source'), str(self.root / 'another-run')),
            ('named volume', ('Mounts', 0, 'Type'), 'volume'),
            ('writable mount', ('Mounts', 0, 'RW'), True),
            ('duplicate destination', ('Mounts',), snapshot['Mounts'] * 2),
        ):
            changed = deepcopy(snapshot)
            target = changed
            for field in path[:-1]:
                target = target[field]
            target[path[-1]] = value
            with self.subTest(name=name), self.mock_relay_process(
                    image_id, [changed, deepcopy(changed)]) as (compose, _, _, proc, _):
                with self.assertRaises((ValueError, RuntimeError)):
                    with compose.relay_process(self.state, {}, directory):
                        self.fail('an unqualified Docker process was pinned')
                if proc.called:
                    proc.return_value.close.assert_called_once()

    @unittest.skipUnless(sys.platform == 'linux', 'Linux process identity is required')
    def test_relay_process_requires_floor_and_matching_proc_identity(self):
        directory, image_id, snapshot = self.relay_process_fixture()
        self.floor.unlink()
        with self.mock_relay_process(image_id, [snapshot, deepcopy(snapshot)]) as (compose, container, _, proc, _):
            with self.assertRaises((ValueError, RuntimeError)):
                with compose.relay_process(self.state, {}, directory):
                    self.fail('unpinned Community-only runtime unexpectedly exposed Relay host authority')
            container.assert_not_called()
            proc.assert_not_called()

        self.write_floor()
        with self.mock_relay_process(image_id, [snapshot, deepcopy(snapshot)]) as (compose, _, _, proc, verify_proc):
            verify_proc.side_effect = ValueError('fixture /proc does not match the owned process')
            with self.assertRaisesRegex(ValueError, 'fixture /proc'):
                with compose.relay_process(self.state, {}, directory):
                    self.fail('unmatched /proc process unexpectedly exposed Relay host authority')
            if proc.called:
                proc.return_value.close.assert_called_once()

    @unittest.skipUnless(sys.platform == 'linux' and hasattr(os, 'pidfd_open'), 'Linux pidfd is required')
    def test_real_relay_pidfd_detects_child_death_and_closes(self):
        child = subprocess.Popen([sys.executable, '-B', '-c', 'import sys; sys.stdin.read(1)'], stdin=subprocess.PIPE)
        try:
            process = runtime.RelayRuntimeProcess(child.pid)
            try:
                descriptor = process.fileno()
                os.fstat(descriptor)
                self.assertEqual(process.peer, (child.pid, 65532, 65532))
                process.require_live()
                child.stdin.close()
                self.assertEqual(child.wait(timeout=5), 0)
                with self.assertRaises((ValueError, RuntimeError)):
                    process.require_live()
            finally:
                process.close()
            with self.assertRaises(OSError):
                os.fstat(descriptor)
            process.close()
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdin.close()


if __name__ == '__main__':
    unittest.main()
