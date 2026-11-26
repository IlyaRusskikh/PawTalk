"""Managed compatibility boundaries for the local Relay floor."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import os
import subprocess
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

    def relay_process_fixture(self):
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
            inspect = stack.enter_context(patch.object(runtime, 'run', return_value=(image_id + '\n').encode()))
            proc = stack.enter_context(patch.object(runtime, 'RelayRuntimeProcess'))
            verify_proc = stack.enter_context(patch.object(runtime, '_require_relay_compose_process'))
            proc.return_value.peer = (4242, 65532, 65532)
            yield compose, container, inspect, proc, verify_proc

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
