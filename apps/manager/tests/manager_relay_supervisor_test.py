"""Explicit Relay supervisor command boundaries with fake host operations."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli, config, relay_checkpoint_operator, relay_operator_launch_plan
from pawtalk_manager.controller import Controller


class RelaySupervisorCommandTests(unittest.TestCase):
    def setUp(self):
        self.relay_id = 'a' * 64
        self.generation = 'b' * 64
        self.controller = SimpleNamespace(
            root=Path('/'), directory=Path('/var/lib/pawtalk-manager'),
            provision_relay_authority=Mock(), registered_relay_id=Mock(return_value=self.relay_id),
            serve_relay_authority=Mock(),
        )
        @contextmanager
        def qualified_relay_service(*, closed_launch=False):
            yield self.controller.registered_relay_id(closed_launch=closed_launch)
        self.controller.qualified_relay_service = qualified_relay_service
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
        deny = self.arguments('activate-deny-policy', '--yes')
        self.assertTrue(deny.yes)
        for action in ('register', 'start', 'stop', 'restart', 'status', 'supervise'):
            with self.subTest(action=action):
                self.assertEqual(self.arguments(action).action, action)
        for invalid in (
            ['relay-authority'], ['relay-authority', 'provision'],
            ['relay-authority', 'provision', '--relay-id', self.relay_id],
            ['relay-authority', 'activate-deny-policy'],
            ['relay-authority', 'register', '--unit', 'other.service'],
            ['relay-authority', 'supervise', '--runtime-root', '/tmp/fake'],
            ['relay-authority', 'checkpoint-room'],
            ['relay-authority', 'publish-room-checkpoint', '--checkpoint', 'a' * 32],
            ['relay-authority', 'checkpoint-room', '--yes', '--output', '/tmp/foreign'],
        ):
            with self.subTest(invalid=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.arguments(invalid)

    def test_capacity_identity_uses_one_pinned_active_supervisor_without_restarting_community(self):
        stack, atomic, run = self.host_operations()
        runtime = 'd' * 32
        output = io.StringIO()
        with (stack, redirect_stdout(output),
              patch.object(cli, '_registered_relay_unit'),
              patch.object(cli, '_relay_supervisor_state', return_value='active'),
              patch.object(cli, '_relay_supervisor_main_pid', return_value=1234),
              patch.object(relay_checkpoint_operator, 'observe_relay_checkpoint_operator', return_value=runtime) as observe,
              patch.object(relay_checkpoint_operator, 'request_relay_capacity_identity',
                           return_value={'status': 'created'}) as create):
            self.assertEqual(cli.relay_authority_command(self.controller,
                             self.arguments('capacity-identity', '--yes')), 0)
        self.assertEqual(json.loads(output.getvalue()), {'status': 'created'})
        observe.assert_called_once_with(cli._RELAY_SUPERVISOR_RUNTIME, 1234)
        create.assert_called_once_with(cli._RELAY_SUPERVISOR_RUNTIME, 1234, runtime)
        atomic.assert_not_called()
        run.assert_not_called()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.arguments('capacity-identity')

    def test_capacity_observation_is_read_only_for_exact_supervisor(self):
        stack, atomic, run = self.host_operations()
        runtime = 'd' * 32
        output = io.StringIO()
        with (stack, redirect_stdout(output),
              patch.object(cli, '_registered_relay_unit'),
              patch.object(cli, '_relay_supervisor_state', return_value='active'),
              patch.object(cli, '_relay_supervisor_main_pid', return_value=1234),
              patch.object(relay_checkpoint_operator, 'observe_relay_checkpoint_operator', return_value=runtime),
              patch.object(relay_checkpoint_operator, 'request_relay_capacity_observation',
                           return_value={'status': 'observed'}) as observe):
            self.assertEqual(cli.relay_authority_command(self.controller,
                             self.arguments('capacity-observation')), 0)
        self.assertEqual(json.loads(output.getvalue()), {'status': 'observed'})
        observe.assert_called_once_with(cli._RELAY_SUPERVISOR_RUNTIME, 1234, runtime)
        atomic.assert_not_called()
        run.assert_not_called()

    def test_empty_capacity_init_requires_confirmation_and_exact_supervisor(self):
        stack, atomic, run = self.host_operations()
        runtime = 'd' * 32
        output = io.StringIO()
        with (stack, redirect_stdout(output),
              patch.object(cli, '_registered_relay_unit'),
              patch.object(cli, '_relay_supervisor_state', return_value='active'),
              patch.object(cli, '_relay_supervisor_main_pid', return_value=1234),
              patch.object(relay_checkpoint_operator, 'observe_relay_checkpoint_operator', return_value=runtime),
              patch.object(relay_checkpoint_operator, 'request_relay_capacity_empty_init',
                           return_value={'status': 'ready'}) as initialize):
            self.assertEqual(cli.relay_authority_command(self.controller,
                             self.arguments('capacity-init', '--yes')), 0)
        self.assertEqual(json.loads(output.getvalue()), {'status': 'ready'})
        initialize.assert_called_once_with(cli._RELAY_SUPERVISOR_RUNTIME, 1234, runtime)
        atomic.assert_not_called()
        run.assert_not_called()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.arguments('capacity-init')

    def test_first_capacity_policy_uses_retained_exact_request(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import LIMITS, plan
        stack, atomic, run = self.host_operations()
        request = {'runtimeId': 'd' * 32, 'relayId': self.relay_id,
                   'generation': self.generation, 'operationId': 'c' * 64,
                   'openOperationId': 'e' * 64, 'expectedRevision': 0,
                   'commandRevision': 1, 'schemaVersion': '2',
                   'limits': LIMITS, 'operatorPlan': plan()}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'first-policy.json'
            path.write_text(json.dumps(request), encoding='ascii')
            retained_bytes = path.read_bytes()
            output = io.StringIO()
            with (stack, redirect_stdout(output), patch.object(cli, '_registered_relay_unit'),
                  patch.object(cli, '_relay_supervisor_state', return_value='active'),
                  patch.object(cli, '_relay_supervisor_main_pid', return_value=1234),
                  patch.object(relay_operator_launch_plan, '_read_regular', return_value=retained_bytes),
                  patch.object(relay_operator_launch_plan, 'require_first_policy_selection',
                               return_value={}) as selected,
                  patch.object(relay_checkpoint_operator, 'request_relay_capacity_first_policy',
                               return_value={'status': 'intent-published'}) as publish):
                self.assertEqual(cli.relay_authority_command(self.controller,
                    self.arguments('capacity-first-policy', '--request', str(path), '--yes')), 0)
            self.assertEqual(json.loads(output.getvalue()), {'status': 'intent-published'})
            selected.assert_called_once_with(self.controller.directory, request)
            publish.assert_called_once_with(cli._RELAY_SUPERVISOR_RUNTIME, 1234, request)
            path.write_text(json.dumps({**request, 'operationId': 'f' * 64}), encoding='ascii')
            stack, _, _ = self.host_operations()
            with (stack, patch.object(cli, '_registered_relay_unit'),
                  patch.object(cli, '_relay_supervisor_state', return_value='active'),
                  patch.object(relay_operator_launch_plan, '_read_regular', return_value=retained_bytes),
                  patch.object(relay_operator_launch_plan, 'require_first_policy_selection', return_value={})):
                with self.assertRaisesRegex(ValueError, 'must match the one retained Host request'):
                    cli.relay_authority_command(self.controller,
                        self.arguments('capacity-first-policy', '--request', str(path), '--yes'))
            path.write_bytes(retained_bytes)
            stack, _, _ = self.host_operations()
            with (stack, patch.object(cli, '_registered_relay_unit'),
                  patch.object(cli, '_relay_supervisor_state', return_value='active'),
                  patch.object(relay_operator_launch_plan, 'require_first_policy_selection', return_value={}),
                  patch.object(relay_operator_launch_plan, '_read_regular', side_effect=FileNotFoundError)):
                with self.assertRaises(FileNotFoundError):
                    cli.relay_authority_command(self.controller,
                        self.arguments('capacity-first-policy', '--request', str(path), '--yes'))
            atomic.assert_not_called()
            run.assert_not_called()
            stack, _, _ = self.host_operations()
            path.write_text('{"runtimeId":"a","runtimeId":"b"}', encoding='ascii')
            with (stack, patch.object(cli, '_registered_relay_unit'),
                  patch.object(cli, '_relay_supervisor_state', return_value='active')):
                with self.assertRaisesRegex(ValueError, 'Duplicate capacity policy field'):
                    cli.relay_authority_command(self.controller,
                        self.arguments('capacity-first-policy', '--request', str(path), '--yes'))
            stack, _, _ = self.host_operations()
            path.write_bytes(b' ' * 4097)
            with (stack, patch.object(cli, '_registered_relay_unit'),
                  patch.object(cli, '_relay_supervisor_state', return_value='active')):
                with self.assertRaisesRegex(ValueError, 'exceeds limit'):
                    cli.relay_authority_command(self.controller,
                        self.arguments('capacity-first-policy', '--request', str(path), '--yes'))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.arguments('capacity-first-policy', '--request', 'missing.json')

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
    def unit_stat(mode=stat.S_IFREG | 0o644, uid=0, content=cli.RELAY_SUPERVISOR_UNIT):
        return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=0, st_nlink=1, st_size=len(content))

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

    def test_archive_status_handles_unreadable_checkpoint_database(self):
        stack, _, _ = self.host_operations()
        output = io.StringIO()
        with (stack, redirect_stdout(output), patch.object(cli, '_registered_relay_unit'),
              patch.object(cli, '_relay_supervisor_state', return_value='inactive'),
              patch('pawtalk_manager.relay_checkpoint_archive.observe_retired_relay_room',
                    side_effect=sqlite3.DatabaseError('unreadable checkpoint'))):
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('archive-status')), 0)
        self.assertEqual(json.loads(output.getvalue()), {'captureRuntime': None, 'retryOperation': None})

    def test_archive_status_surfaces_existing_candidate_metadata(self):
        stack, _, _ = self.host_operations()
        operation = 'b' * 32
        candidate = {'phase': 'prepared', 'receipt': 'f' * 64}
        output = io.StringIO()
        with (stack, redirect_stdout(output), patch.object(cli, '_registered_relay_unit'),
              patch.object(cli, '_relay_supervisor_state', return_value='inactive'),
              patch('pawtalk_manager.relay_checkpoint_archive.observe_retired_relay_room',
                    return_value=(operation, candidate))):
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('archive-status')), 0)
        self.assertEqual(json.loads(output.getvalue()), {'captureRuntime': None, 'retryOperation': operation, 'candidate': candidate})

    def test_room_candidate_uses_local_host_and_never_starts_a_service(self):
        operation = 'a' * 32
        volume = 'pawtalk-012345abcdef-restore-012345abcdef'
        args = self.arguments('room-candidate', '--checkpoint', operation, '--verify-only', no_systemd=True)
        stack, atomic, run = self.host_operations()
        output = io.StringIO()
        with (stack, redirect_stdout(output), patch('pawtalk_manager.relay_checkpoint_archive.prepare_relay_recovery_room',
              return_value={'checkpointOperation': operation, 'volume': volume, 'restoreOperation': 'b' * 64}) as prepare):
            self.assertEqual(cli.relay_authority_command(self.controller, args), 0)
            self.assertEqual(prepare.call_args.args, (self.controller, operation))
            self.assertTrue(prepare.call_args.kwargs['verify_only'])
            with patch.object(cli, 'admin', return_value=False), self.assertRaisesRegex(ValueError, 'local Linux host Manager'):
                cli.relay_authority_command(self.controller, args)
            prepare.assert_called_once()
        self.assertEqual(json.loads(output.getvalue()), {'status': 'prepared', 'checkpointOperation': operation,
                                                       'candidateVolume': volume, 'selected': False})
        atomic.assert_not_called()
        run.assert_not_called()

    def test_room_candidate_selection_dispatches_exact_local_scope_without_starting_services(self):
        operation = 'a' * 32
        volume = 'pawtalk-012345abcdef-restore-012345abcdef'
        self.controller.select_relay_recovery_community = Mock(return_value={
            'phase': 'selected', 'checkpointOperation': operation, 'volume': volume, 'restoreOperation': 'b' * 64,
        })
        args = self.arguments('room-candidate', '--checkpoint', operation, '--select-community', '--yes',
                              '--timeout-seconds', '27', '--attachment-limit', '4', '--relay-byte-limit', '4096',
                              '--room-byte-limit', '8192', no_systemd=True)
        self.assertTrue(args.select_community)
        self.assertTrue(args.yes)
        self.assertFalse(args.verify_only)
        stack, atomic, run = self.host_operations()
        output = io.StringIO()
        with (stack, redirect_stdout(output), patch.object(cli.time, 'monotonic', return_value=100),
              patch.object(cli, '_require_relay_systemd') as require_systemd,
              patch('pawtalk_manager.relay_checkpoint_archive.prepare_relay_recovery_room') as prepare):
            self.assertEqual(cli.relay_authority_command(self.controller, args), 0)
            self.controller.select_relay_recovery_community.assert_called_once_with(
                operation, deadline=127, attachment_limit=4, byte_limit=4096, room_byte_limit=8192)
            require_systemd.assert_not_called()
            prepare.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), {
            'status': 'selected', 'checkpointOperation': operation, 'candidateVolume': volume, 'selected': True,
        })
        self.controller.provision_relay_authority.assert_not_called()
        self.controller.registered_relay_id.assert_not_called()
        self.controller.serve_relay_authority.assert_not_called()
        atomic.assert_not_called()
        run.assert_not_called()

    def test_room_candidate_selection_requires_explicit_confirmation_and_excludes_verify(self):
        operation = 'a' * 32
        self.controller.select_relay_recovery_community = Mock()
        for flags in (('--select-community',), ('--yes',), ('--select-community', '--verify-only', '--yes'),
                      ('--verify-only', '--candidate-receipt', 'f' * 64),
                      ('--select-community', '--yes', '--candidate-receipt', 'invalid')):
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.arguments('room-candidate', '--checkpoint', operation, *flags)

        selection = self.arguments('room-candidate', '--checkpoint', operation, '--select-community', '--yes')
        selection.yes = False
        preparation = self.arguments('room-candidate', '--checkpoint', operation)
        preparation.yes = True
        stack, atomic, run = self.host_operations()
        output = io.StringIO()
        with (stack, redirect_stdout(output),
              patch('pawtalk_manager.relay_checkpoint_archive.prepare_relay_recovery_room') as prepare):
            for args in (selection, preparation):
                with self.subTest(select_community=args.select_community), self.assertRaises(ValueError):
                    cli.relay_authority_command(self.controller, args)
            prepare.assert_not_called()
        self.assertEqual(output.getvalue(), '')
        self.controller.select_relay_recovery_community.assert_not_called()
        atomic.assert_not_called()
        run.assert_not_called()

    def test_room_candidate_selection_denies_unprivileged_and_other_hosts(self):
        self.controller.select_relay_recovery_community = Mock()
        for platform, is_admin, root in [('linux', False, '/'), ('linux', True, '/other'), ('win32', True, '/')]:
            with self.subTest(platform=platform, admin=is_admin, root=root):
                self.controller.root = Path(root)
                args = self.arguments('room-candidate', '--checkpoint', 'a' * 32, '--select-community', '--yes', root=root)
                stack, atomic, run = self.host_operations(platform=platform, admin=is_admin)
                with stack, self.assertRaisesRegex(ValueError, 'local Linux host Manager'):
                    cli.relay_authority_command(self.controller, args)
                self.controller.select_relay_recovery_community.assert_not_called()
                atomic.assert_not_called()
                run.assert_not_called()

    def test_windows_operator_can_provision_without_starting_a_service(self):
        args = self.arguments('provision', '--relay-id', self.relay_id, '--generation', self.generation)
        with (patch.object(cli, 'WINDOWS', True), patch.object(cli, 'admin', return_value=True),
              patch.object(cli, '_require_relay_host_manager') as linux_host, patch.object(cli, 'run') as launch):
            self.assertEqual(cli.relay_authority_command(self.controller, args), 0)
            with patch.object(cli, 'admin', return_value=False), self.assertRaisesRegex(ValueError, 'Windows host Manager'):
                cli.relay_authority_command(self.controller, args)
            self.controller.provision_relay_authority.assert_called_once_with(self.relay_id, self.generation)
            linux_host.assert_not_called()
            launch.assert_not_called()

    def test_register_writes_static_unit_and_only_reloads_systemd(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', side_effect=FileNotFoundError))
            cli.relay_authority_command(self.controller, self.arguments('register'))
        self.controller.registered_relay_id.assert_called_once_with(closed_launch=False)
        self.controller.provision_relay_authority.assert_not_called()
        self.controller.serve_relay_authority.assert_not_called()
        atomic.assert_called_once_with(self.unit_path, cli.RELAY_SUPERVISOR_UNIT, 0o644)
        run.assert_called_once_with(['systemctl', 'daemon-reload'])
        self.assertIn(b'ExecStart=/opt/pawtalk-manager/launcher relay-authority supervise\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'RuntimeDirectory=pawtalk-relay-authority\nRuntimeDirectoryMode=0700\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'RuntimeDirectoryPreserve=yes\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'Restart=no\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertIn(b'Type=notify\nNotifyAccess=main\nTimeoutStartSec=90s\n', cli.RELAY_SUPERVISOR_UNIT)
        self.assertNotIn(b'[Install]', cli.RELAY_SUPERVISOR_UNIT)

    def test_register_preserves_exact_existing_unit(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
            stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
            cli.relay_authority_command(self.controller, self.arguments('register'))
        atomic.assert_not_called()
        run.assert_called_once_with(['systemctl', 'daemon-reload'])

    def test_register_holds_recovery_lock_through_publication_only(self):
        with tempfile.TemporaryDirectory() as temporary, ThreadPoolExecutor(max_workers=1) as recovery:
            controller = Controller(temporary, runtime=Mock())
            controller.relay_recovery._require_admin = Mock()
            unit = cli._relay_supervisor_unit_path(controller)
            unit.parent.mkdir(parents=True)
            operation_lock = controller.relay_recovery.lock_file

            def try_recovery_lock():
                try:
                    with config.lock(operation_lock):
                        return True
                except ValueError as error:
                    self.assertEqual(str(error), 'Another PawTalk operation is running')
                    return False

            def qualify(*, legacy_launch, closed_launch):
                self.assertFalse(legacy_launch)
                self.assertFalse(closed_launch)
                self.assertFalse(recovery.submit(try_recovery_lock).result(timeout=3))
                return {}, {'relayId': self.relay_id}

            def publish(path, content, mode):
                self.assertEqual(path, unit)
                self.assertFalse(recovery.submit(try_recovery_lock).result(timeout=3))
                config.atomic(path, content, mode)

            def reload(command):
                self.assertEqual(command, ['systemctl', 'daemon-reload'])
                self.assertTrue(recovery.submit(try_recovery_lock).result(timeout=3))

            with patch.object(controller, '_qualified_relay_authority_locked', side_effect=qualify) as qualified, \
                 patch.object(cli.sys, 'platform', 'linux'), patch.object(config, 'secure'), \
                 patch.object(cli, '_require_relay_host_manager'), patch.object(cli, '_require_relay_systemd'), \
                 patch.object(cli, 'atomic', side_effect=publish) as atomic, patch.object(cli, 'run', side_effect=reload) as run:
                self.assertEqual(cli.relay_authority_command(controller, self.arguments('register')), 0)

            qualified.assert_called_once_with(legacy_launch=False, closed_launch=False)
            atomic.assert_called_once()
            run.assert_called_once()
            self.assertEqual(unit.read_bytes(), cli.RELAY_SUPERVISOR_UNIT)

    def test_start_stop_and_restart_target_only_the_registered_static_unit(self):
        for action in ('start', 'stop', 'restart'):
            with self.subTest(action=action):
                self.controller.registered_relay_id.reset_mock()
                stack, atomic, run = self.host_operations()
                with stack:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
                    cli.relay_authority_command(self.controller, self.arguments(action))
                if action in ('start', 'restart'):
                    self.controller.registered_relay_id.assert_called_once_with(closed_launch=True)
                    self.assertEqual(run.call_args_list, [call(['systemctl', 'daemon-reload']),
                                                        call(['systemctl', action, self.unit])])
                else:
                    self.controller.registered_relay_id.assert_not_called()
                    run.assert_called_once_with(['systemctl', 'stop', self.unit])
                atomic.assert_not_called()

    def test_start_upgrades_only_the_exact_inactive_previous_unit(self):
        previous = cli._RELAY_SUPERVISOR_LEGACY_UNIT
        for state in (b'inactive\n', b'active\n'):
            with self.subTest(state=state):
                stack, atomic, run = self.host_operations()
                with stack:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat(content=previous)))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=previous))
                    run.return_value = state
                    if state == b'active\n':
                        with self.assertRaisesRegex(ValueError, 'Stop the running Relay supervisor'):
                            cli.relay_authority_command(self.controller, self.arguments('start'))
                        atomic.assert_not_called()
                        run.assert_called_once()
                    else:
                        self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('start')), 0)
                        atomic.assert_called_once_with(self.unit_path, cli.RELAY_SUPERVISOR_UNIT, 0o644)
                        self.assertEqual(run.call_args_list[1:], [call(['systemctl', 'daemon-reload']),
                                                                 call(['systemctl', 'start', self.unit])])

    def test_status_reports_supervisor_and_host_evidence_without_claiming_mailbox_readiness(self):
        for registered, qualified in ((True, True), (True, False), (False, True), (False, False)):
            with self.subTest(registered=registered, qualified=qualified):
                self.controller.registered_relay_id.reset_mock()
                self.controller.registered_relay_id.side_effect = None if qualified else ValueError('unqualified fixture')
                stack, atomic, run = self.host_operations()
                with stack, redirect_stdout(io.StringIO()) as output:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat())
                                        if registered else patch.object(Path, 'lstat', side_effect=FileNotFoundError))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
                    stack.enter_context(patch.object(cli, 'read_relay_overview', return_value={'hostState': 'unavailable'}))
                    run.return_value = b'active\n'
                    self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('status')), 0)
                self.assertEqual(json.loads(output.getvalue()), {'hostState': 'unavailable',
                                                                'supervisorState': 'active' if registered else 'unregistered',
                                                                'startAllowed': registered and qualified,
                                                                'registerAllowed': not registered and qualified,
                                                                'mailboxReadiness': 'unverified'})
                self.controller.registered_relay_id.assert_called_once_with(closed_launch=registered)
                if registered:
                    run.assert_called_once_with(['systemctl', 'show', '--property=ActiveState', '--value', self.unit], timeout=5)
                else:
                    run.assert_not_called()
                atomic.assert_not_called()

    def test_register_start_and_supervise_require_qualified_registration(self):
        self.controller.registered_relay_id.side_effect = ValueError('fixture has no registered Relay identity')
        for action in ('register', 'start', 'restart', 'supervise'):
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

    def test_f7_supervisor_failure_starts_only_qualified_closed_community(self):
        class ClosedController(SimpleNamespace):
            def start_f7_community_only(self):
                self.closed_calls += 1
                return self.closed_result

        original = self.controller
        self.controller = ClosedController(**vars(original), closed_calls=0, closed_result=True)
        self.controller.registered_relay_id.side_effect = ValueError('F7 broker checkpoint changed')
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(cli, '_registered_relay_unit',
                                             return_value=(self.unit_path, cli.RELAY_SUPERVISOR_UNIT)))
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('supervise')), 0)
            self.controller.closed_result = False
            with self.assertRaisesRegex(ValueError, 'F7 broker checkpoint changed'):
                cli.relay_authority_command(self.controller, self.arguments('supervise'))
            self.controller.closed_result = True
            self.controller.registered_relay_id.side_effect = RuntimeError('F7 worker failed')
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('supervise')), 0)
        self.assertEqual(self.controller.closed_calls, 3)
        self.controller.serve_relay_authority.assert_not_called()
        atomic.assert_not_called()
        run.assert_not_called()

    def test_f7_closed_community_requires_retained_evidence_and_exact_bridge(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Mock()
            manager = Controller(temporary, runtime=runtime)
            manager.directory.mkdir(parents=True)
            state = {'project': 'pawtalk-' + '1' * 12, 'volume': 'pawtalk-' + '1' * 12,
                     'image': 'ghcr.io/ilyarusskikh/pawtalk-server@sha256:' + 'a' * 64}
            manager.state_file.write_text(json.dumps(state), encoding='utf-8')
            with patch.object(manager.relay_recovery, '_require_admin'), \
                    patch.object(manager, 'config', return_value={}), \
                    patch('pawtalk_manager.release.community_start_mode', return_value='community-only') as mode:
                self.assertFalse(manager.start_f7_community_only())
                mode.assert_not_called()
                (manager.directory / 'relay-v2-broker-checkpoint-v1.json').write_bytes(b'damaged')
                stop_intent = manager.directory / 'community-stop-intent.json'
                stop_intent.write_bytes(b'pending stop')
                self.assertFalse(manager.start_f7_community_only())
                runtime.start.assert_not_called()
                stop_intent.unlink()
                self.assertTrue(manager.start_f7_community_only())
                runtime.start.assert_called_once_with(state, {})
                mode.assert_called_once_with(manager.directory, state, windows=False)

    def test_f7_late_supervisor_fault_closes_operator_before_community(self):
        class ClosedController(SimpleNamespace):
            def start_f7_community_only(self):
                self.operator.close.assert_called_once()
                self.closed_calls += 1
                return True

        self.controller = ClosedController(**vars(self.controller), closed_calls=0)
        self.controller.serve_relay_authority.side_effect = RuntimeError('F7 stopped broker worker failed')
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(cli, '_registered_relay_unit',
                                             return_value=(self.unit_path, cli.RELAY_SUPERVISOR_UNIT)))
            stack.enter_context(patch.object(cli, '_relay_supervisor_notify_address', return_value='\0/relay-testing'))
            operator = stack.enter_context(patch.object(relay_checkpoint_operator,
                                                        'RelayCheckpointOperator')).return_value
            self.controller.operator = operator
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('supervise')), 0)
        self.assertEqual(self.controller.closed_calls, 1)
        operator.close.assert_called_once()
        atomic.assert_not_called()
        run.assert_not_called()

    def test_registered_authority_with_unavailable_policy_can_register_or_stop_but_cannot_launch(self):
        def check_authority(*, closed_launch):
            if closed_launch:
                raise ValueError('Relay deny policy startup evidence unavailable')
            return self.relay_id

        self.controller.registered_relay_id.side_effect = check_authority
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
            stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
            stack.enter_context(patch.object(cli, 'read_relay_overview', return_value={'hostState': 'checkpoint'}))
            stack.enter_context(patch.object(relay_checkpoint_operator, 'observe_relay_runtime_status', return_value=None))
            run.side_effect = lambda command, **_: b'1234\n' if '--property=MainPID' in command else b'active\n'
            overview = cli._relay_authority_status(self.controller)
            self.assertFalse(overview['startAllowed'])
            self.assertEqual(cli.tui_relay_supervisor_actions(('checkpoint', 'active', False, False)), ('stop',))
            self.assertEqual(cli.tui_relay_supervisor_actions(('checkpoint', 'inactive', False, False)), ())
            run.reset_mock()
            for action in ('start', 'restart', 'supervise'):
                with self.subTest(action=action), self.assertRaisesRegex(ValueError, 'deny policy startup evidence unavailable'):
                    cli.relay_authority_command(self.controller, self.arguments(action))
            run.assert_not_called()
            atomic.assert_not_called()
            self.controller.serve_relay_authority.assert_not_called()
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('register')), 0)
            self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('stop')), 0)
            self.assertEqual(run.call_args_list, [call(['systemctl', 'daemon-reload']), call(['systemctl', 'stop', self.unit])])

    def test_supervise_uses_fixed_runtime_root_and_restores_sigterm_handler(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
            stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
            previous = cli.signal.SIG_IGN
            signal = stack.enter_context(patch.object(cli.signal, 'signal', return_value=previous))
            stack.enter_context(patch.dict(os.environ, {'NOTIFY_SOCKET': '@/relay-testing'}))
            notify = stack.enter_context(patch.object(cli, '_notify_relay_supervisor_ready'))
            operator = stack.enter_context(patch.object(relay_checkpoint_operator, 'RelayCheckpointOperator')).return_value

            def terminate_fixture(runtime_root, relay_id, *, preserve_mount, on_ready, checkpoint_stage, checkpoint_job,
                                  operator_checkpoint, launch_guard, capacity_wire_factory, capacity_observation_only):
                self.assertEqual((runtime_root, relay_id), (Path('/run/pawtalk-relay-authority'), self.relay_id))
                self.assertIs(preserve_mount, True)
                self.assertIs(operator_checkpoint, True)
                self.assertEqual((checkpoint_stage, checkpoint_job), (operator.prepare_stage, operator.serve))
                self.assertTrue(callable(launch_guard))
                self.assertIsNone(capacity_wire_factory)
                self.assertIs(capacity_observation_only, False)
                on_ready()
                sig, handler = signal.call_args.args
                self.assertEqual(sig, cli.signal.SIGTERM)
                handler(sig, None)

            self.controller.serve_relay_authority.side_effect = terminate_fixture
            with self.assertRaises(SystemExit) as ex:
                cli.relay_authority_command(self.controller, self.arguments('supervise'))
        self.assertEqual(ex.exception.code, 0)
        self.controller.serve_relay_authority.assert_called_once()
        notify.assert_called_once_with('\0/relay-testing')
        operator.require_ready.assert_called_once()
        operator.close.assert_called_once()
        self.assertEqual(signal.call_count, 2)
        self.assertEqual(signal.call_args.args, (cli.signal.SIGTERM, previous))
        atomic.assert_not_called()
        run.assert_not_called()

    def test_supervisor_launch_rechecks_stop_intent_after_command_preflight(self):
        stack, atomic, run = self.host_operations()
        with tempfile.TemporaryDirectory() as temporary, stack:
            self.controller.directory = Path(temporary)
            stack.enter_context(patch.object(cli, '_registered_relay_unit', return_value=(self.unit_path, cli.RELAY_SUPERVISOR_UNIT)))
            stack.enter_context(patch.object(cli, '_relay_supervisor_notify_address', return_value='\0/relay-testing'))
            stack.enter_context(patch.object(cli.signal, 'signal', return_value=None))
            operator = stack.enter_context(patch.object(relay_checkpoint_operator, 'RelayCheckpointOperator')).return_value

            def intent_before_locked_launch(_runtime_root, _relay_id, **options):
                # The command preflight ran before stop persisted its intent.
                cli.save(cli._linux_stop_intent_path(self.controller), {
                    'schema': 1, 'operation': 'a' * 32, 'state': 'b' * 64, 'config': 'c' * 64,
                })
                options['launch_guard']()  # Called by Controller while operation.lock is held.

            self.controller.serve_relay_authority.side_effect = intent_before_locked_launch
            with self.assertRaisesRegex(ValueError, 'pending Community stop'):
                cli.relay_authority_command(self.controller, self.arguments('supervise'))
            self.controller.serve_relay_authority.assert_called_once()
            operator.close.assert_called_once()
            atomic.assert_not_called()
            run.assert_not_called()

    def test_checkpoint_targets_active_supervisor_and_reports_partial_outcome(self):
        for active, result, expected in (
            (True, {'status': 'published', 'checkpointOperation': 'a' * 32}, 0),
            (True, {'status': 'retired', 'checkpointOperation': 'a' * 32}, 1),
            (False, None, None),
        ):
            with self.subTest(active=active, result=result):
                stack, atomic, run = self.host_operations()
                with stack, redirect_stdout(io.StringIO()) as output:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
                    request = stack.enter_context(patch.object(relay_checkpoint_operator, 'request_relay_checkpoint', return_value=result))
                    run.side_effect = [b'active\n', b'1234\n'] if active else [b'inactive\n']
                    if active:
                        self.assertEqual(cli.relay_authority_command(self.controller, self.arguments('checkpoint-room', '--yes')), expected)
                        self.assertEqual(json.loads(output.getvalue()), result)
                        request.assert_called_once_with(Path('/run/pawtalk-relay-authority'), 1234)
                    else:
                        with self.assertRaisesRegex(ValueError, 'active supervisor'):
                            cli.relay_authority_command(self.controller, self.arguments('checkpoint-room', '--yes'))
                        request.assert_not_called()
                atomic.assert_not_called()

    def test_publish_room_checkpoint_requires_stopped_registered_supervisor(self):
        checkpoint = 'c' * 32
        for state in ('active', 'inactive'):
            with self.subTest(state=state):
                stack, atomic, run = self.host_operations()
                with stack, redirect_stdout(io.StringIO()) as output:
                    stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
                    stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
                    publish = stack.enter_context(patch('pawtalk_manager.relay_checkpoint_archive.publish_retired_relay_room'))
                    args = self.arguments('publish-room-checkpoint', '--checkpoint', checkpoint, '--yes')
                    run.return_value = (state + '\n').encode()
                    if state == 'active':
                        with self.assertRaisesRegex(ValueError, 'must be stopped'):
                            cli.relay_authority_command(self.controller, args)
                        publish.assert_not_called()
                    else:
                        self.assertEqual(cli.relay_authority_command(self.controller, args), 0)
                        self.assertEqual(publish.call_args.args, (self.controller, checkpoint))
                        self.assertEqual(json.loads(output.getvalue()), {'status': 'published', 'checkpointOperation': checkpoint})
                atomic.assert_not_called()

    def test_supervise_requires_a_notification_address_before_starting(self):
        stack, atomic, run = self.host_operations()
        with stack:
            stack.enter_context(patch.object(Path, 'lstat', return_value=self.unit_stat()))
            stack.enter_context(patch.object(Path, 'read_bytes', return_value=cli.RELAY_SUPERVISOR_UNIT))
            stack.enter_context(patch.dict(os.environ, {'NOTIFY_SOCKET': ''}))
            with self.assertRaisesRegex(ValueError, 'systemd notification socket'):
                cli.relay_authority_command(self.controller, self.arguments('supervise'))
        self.controller.serve_relay_authority.assert_not_called()
        atomic.assert_not_called()
        run.assert_not_called()

    def test_foreign_service_is_never_overwritten_or_started(self):
        for name, info, content in (
            ('foreign contents', self.unit_stat(), b'[Service]\nExecStart=/usr/bin/false\n'),
            ('foreign owner', self.unit_stat(uid=65532), None),
            ('symlink', self.unit_stat(mode=stat.S_IFLNK | 0o777), None),
            ('group writable', self.unit_stat(mode=stat.S_IFREG | 0o664), None),
        ):
            for action in ('register', 'start', 'stop', 'restart', 'status'):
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
            ('win32', False, '/', 'provision', False),
            *(('win32', True, '/', action, False) for action in ('register', 'start', 'stop', 'restart', 'status', 'supervise')),
            ('darwin', True, '/', 'provision', False),
            ('linux', False, '/', 'provision', False),
            ('linux', True, '/alternate-root', 'provision', False),
            ('linux', True, '/alternate-root', 'register', False),
            *(('linux', True, '/', action, True) for action in ('register', 'start', 'stop', 'restart', 'status', 'supervise')),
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
