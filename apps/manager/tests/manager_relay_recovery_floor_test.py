"""Managed compatibility boundaries for the local Relay floor."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import native, release as recovery, runtime
from pawtalk_manager.release import IMAGE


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
        with patch.object(recovery, 'RELAY_RECOVERY_ARTIFACTS', qualified):
            with patch.object(compose, 'container', return_value={'Image': old_id}) as container:
                with patch.object(runtime, 'run', return_value=expected_id.encode() + b'\n') as inspect:
                    with patch.object(runtime.subprocess, 'run') as compose_run:
                        for action in ('restart', 'start'):
                            with self.assertRaisesRegex(ValueError, 'does not match the qualified image'):
                                compose.compose(self.state, {}, action, 'server')
                        compose_run.assert_not_called()
                        container.return_value = {'Image': expected_id}
                        compose_run.return_value.returncode = 0
                        compose_run.return_value.stdout = b''
                        compose.compose(self.state, {}, 'restart', 'server')
                        compose_run.assert_called_once()
                    self.assertEqual(inspect.call_args.args[0][-1], self.state['image'])

    def test_windows_service_child_does_not_ignore_known_activation_in_installed_state(self):
        (self.control / 'runtime.json').write_text(json.dumps(dict(state=self.state, config={})), encoding='utf-8')
        activated = dict(self.state, relayRecoveryActivated=True)
        (self.control / 'installed.json').write_text(json.dumps(activated), encoding='utf-8')
        with patch.object(native.NativeRuntime, 'verify_image') as verify:
            with patch.object(native.subprocess, 'Popen') as spawn:
                with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
                    native.serve(self.root)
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


if __name__ == '__main__':
    unittest.main()
