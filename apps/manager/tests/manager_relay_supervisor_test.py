"""Explicit Relay supervisor command boundaries with fake host operations."""

from contextlib import ExitStack, redirect_stderr
import io
from pathlib import Path
import stat
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli


class RelaySupervisorCommandTests(unittest.TestCase):
    def setUp(self):
        self.relay_id = 'a' * 64
        self.generation = 'b' * 64
        self.controller = SimpleNamespace(
            root=Path('/'), directory=Path('/var/lib/pawtalk-manager'),
            provision_relay_authority=Mock(), registered_relay_id=Mock(return_value=self.relay_id),
            serve_relay_authority=Mock(),
        )
        self.unit = 'pawtalk-relay-authority.service'
        self.unit_path = Path('/etc/systemd/system') / self.unit

    def arguments(self, action, *options, no_systemd=False, root='/'):
        prefix = ['--root', root] + (['--no-systemd'] if no_systemd else [])
        return cli.arguments([*prefix, 'relay-authority', action, *options])

    def test_parser_requires_an_explicit_action_and_provisioning_arguments(self):
        provision = self.arguments('provision', '--relay-id', self.relay_id, '--generation', self.generation,
                                   no_systemd=True)
        self.assertEqual((provision.command, provision.action), ('relay-authority', 'provision'))
        self.assertEqual((provision.relay_id, provision.generation), (self.relay_id, self.generation))
        self.assertTrue(provision.no_systemd)
        for action in ('register', 'start', 'stop', 'supervise'):
            with self.subTest(action=action):
                self.assertEqual(self.arguments(action).action, action)
        for invalid in (
            ['relay-authority'], ['relay-authority', 'provision'],
            ['relay-authority', 'provision', '--relay-id', self.relay_id],
            ['relay-authority', 'register', '--unit', 'other.service'],
            ['relay-authority', 'supervise', '--runtime-root', '/tmp/fake'],
        ):
            with self.subTest(invalid=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.arguments(invalid)

    def host_operations(self, *, platform='linux', admin=True):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(cli.sys, 'platform', platform))
        stack.enter_context(patch.object(cli, 'WINDOWS', platform == 'win32'))
        stack.enter_context(patch.object(cli, 'admin', return_value=admin))
        stack.enter_context(patch.object(cli, 'lock'))
        stack.enter_context(patch.object(Path, 'is_dir', return_value=True))
        atomic = stack.enter_context(patch.object(cli, 'atomic'))
        run = stack.enter_context(patch.object(cli, 'run'))
        return stack, atomic, run

    @staticmethod
    def unit_stat(mode=stat.S_IFREG | 0o644, uid=0):
        return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=0, st_nlink=1, st_size=len(cli.RELAY_SUPERVISOR_UNIT))

    def test_provision_does_not_register_or_touch_systemd(self):
        stack, atomic, run = self.host_operations()
        with stack:
            cli.relay_authority_command(
                self.controller,
                self.arguments('provision', '--relay-id', self.relay_id, '--generation', self.generation,
                               no_systemd=True),
            )
        self.controller.provision_relay_authority.assert_called_once_with(self.relay_id, self.generation)
        self.controller.registered_relay_id.assert_not_called()
        self.controller.serve_relay_authority.assert_not_called()
        atomic.assert_not_called()
        run.assert_not_called()

    def test_register_writes_static_unit_and_only_reloads_systemd(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', side_effect=FileNotFoundError))
            cli.relay_authority_command(self.controller, self.arguments('register'))
        self.controller.registered_relay_id.assert_called_once_with()
        self.controller.provision_relay_authority.assert_not_called()
        self.controller.serve_relay_authority.assert_not_called()
        atomic.assert_called_once_with(self.unit_path, cli.RELAY_SUPERVISOR_UNIT, 0o644)
        run.assert_called_once_with(['systemctl', 'daemon-reload'])
        self.assertIn(b'ExecStart=/opt/pawtalk-manager/launcher relay-authority supervise\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'RuntimeDirectory=pawtalk-relay-authority\nRuntimeDirectoryMode=0700\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'RuntimeDirectoryPreserve=yes\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'Restart=no\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertNotIn(b'[Install]', cli.RELAY_SUPERVISOR_UNIT)

    def test_register_preserves_exact_existing_unit(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
            stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
            cli.relay_authority_command(self.controller, self.arguments('register'))
        atomic.assert_not_called()
        run.assert_called_once_with(['systemctl', 'daemon-reload'])

    def test_start_and_stop_target_only_the_registered_static_unit(self):
        for action in ('start', 'stop'):
            with self.subTest(action=action):
                self.controller.registered_relay_id.reset_mock()
                stack, atomic, run = self.host_operations()
                with stack:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
                    cli.relay_authority_command(self.controller, self.arguments(action))
                if action == 'start':
                    self.controller.registered_relay_id.assert_called_once_with()
                else:
                    self.controller.registered_relay_id.assert_not_called()
                run.assert_called_once_with(['systemctl', action, self.unit])
                atomic.assert_not_called()

    def test_start_and_supervise_require_qualified_registration(self):
        self.controller.registered_relay_id.side_effect = ValueError('fixture has no registered Relay identity')
        for action in ('start', 'supervise'):
            with self.subTest(action=action):
                stack, atomic, run = self.host_operations()
                with stack:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
                    with self.assertRaisesRegex(ValueError, 'fixture has no registered Relay identity'):
                        cli.relay_authority_command(self.controller, self.arguments(action))
                self.controller.serve_relay_authority.assert_not_called()
                atomic.assert_not_called()
                run.assert_not_called()

    def test_supervise_uses_fixed_runtime_root_and_restores_sigterm_handler(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
            stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
            previous = cli.signal.SIG_IGN
            signal = stack.enter_context(patch.object(cli.signal, 'signal', return_value=previous))

            def terminate_fixture(runtime_root, relay_id, *, preserve_mount):
                self.assertEqual((runtime_root, relay_id), (Path('/run/pawtalk-relay-authority'), self.relay_id))
                self.assertIs(preserve_mount, True)
                sig, handler = signal.call_args.args
                self.assertEqual(sig, cli.signal.SIGTERM)
                handler(sig, None)

            self.controller.serve_relay_authority.side_effect = terminate_fixture
            with self.assertRaises(SystemExit) as ex:
                cli.relay_authority_command(self.controller, self.arguments('supervise'))
        self.assertEqual(ex.exception.code, 0)
        self.controller.serve_relay_authority.assert_called_once_with(Path('/run/pawtalk-relay-authority'), self.relay_id,
                                                                    preserve_mount=True)
        self.assertEqual(signal.call_count, 2)
        self.assertEqual(signal.call_args.args, (cli.signal.SIGTERM, previous))
        atomic.assert_not_called()
        run.assert_not_called()

    def test_foreign_service_is_never_overwritten_or_started(self):
        for name, info, content in (
            ('foreign contents', self.unit_stat(), b'[Service]\nExecStart=/usr/bin/false\n'),
            ('foreign owner', self.unit_stat(uid=65532), None),
            ('symlink', self.unit_stat(mode=stat.S_IFLNK | 0o777), None),
            ('group writable', self.unit_stat(mode=stat.S_IFREG | 0o664), None),
        ):
            for action in ('register', 'start', 'stop'):
                with self.subTest(name=name, action=action):
                    stack, atomic, run = self.host_operations()
                    with stack:
                        stack.enter_context(patch.object(Path, 'lstat', return_value=info))
                        stack.enter_context(patch.object(Path, 'read_bytes', return_value=content or cli.RELAY_SUPERVISOR_UNIT))
                        with self.assertRaises((ValueError, PermissionError)):
                            cli.relay_authority_command(self.controller, self.arguments(action))
                    atomic.assert_not_called()
                    run.assert_not_called()

    def test_actions_deny_non_local_non_linux_unprivileged_and_no_systemd(self):
        options = ('--relay-id', self.relay_id, '--generation', self.generation)
        for platform, admin, controller_root, action, no_systemd in (
            ('win32', True, '/', 'provision', False),
            ('darwin', True, '/', 'provision', False),
            ('linux', False, '/', 'provision', False),
            ('linux', True, '/alternate-root', 'provision', False),
            ('linux', True, '/alternate-root', 'register', False),
            *(('linux', True, '/', action, True) for action in ('register', 'start', 'stop', 'supervise')),
        ):
            with self.subTest(platform=platform, admin=admin, root=controller_root, action=action):
                self.controller.root = Path(controller_root)
                args = self.arguments(action, *(options if action == 'provision' else ()),
                                      no_systemd=no_systemd, root=controller_root)
                stack, atomic, run = self.host_operations(platform=platform, admin=admin)
                with stack, self.assertRaises((ValueError, PermissionError)):
                    cli.relay_authority_command(self.controller, args)
                self.controller.provision_relay_authority.assert_not_called()
                self.controller.registered_relay_id.assert_not_called()
                self.controller.serve_relay_authority.assert_not_called()
                atomic.assert_not_called()
                run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
