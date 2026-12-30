import contextlib
import hashlib
import io
import json
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'linux'))
from pawtalk_manager import cli


class TerminalMenuTests(unittest.TestCase):
    @unittest.skipIf(os.name == 'nt', 'Linux operator plan uses fcntl')
    def test_guided_plan_collects_explicit_values_and_server_stream_vector(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import LIMITS, plan
        from pawtalk_manager.relay_operator_launch_plan import _decode
        selected = plan()
        def answer(label, *_):
            if label.startswith('Relay '):
                return LIMITS[label.split(' ')[1]]
            if label.startswith('broker.'):
                values = {'maxRecords': '1000', 'maxBytes': '123846400',
                          'payloadOverheadBytes': '512', 'markerBytes': '512'}
                return values[label.split(' ')[0][7:]]
            section = label.split('[')[1].split(']')[0]
            field = label.split(' · ')[1].split(' ')[0]
            return selected[section][field]
        ui = SimpleNamespace(prompt=answer)
        raw = cli._tui_relay_collect_plan(ui, '4' * 64, '5' * 64)
        self.assertEqual(_decode(raw)['limits'], LIMITS)
        self.assertEqual(_decode(raw)['brokerBudgets']['device']['maxBytes'], '123846400')
        self.assertEqual(cli._tui_relay_stream_id('4' * 64, '5' * 64),
            'PAWTALK_MAILBOX_' + '0ea952f931ece0b9f5d9fdb275d1160f4c0d5289539ba8ca85ef90c0a3745a08')
        self.assertIsNone(cli._tui_relay_collect_plan(SimpleNamespace(prompt=lambda *_: None), '4' * 64, '5' * 64))

    @unittest.skipIf(os.name == 'nt', 'Linux operator plan uses fcntl')
    def test_first_request_builder_uses_exact_selected_plan_and_runtime(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import BUDGETS, LIMITS, plan
        selection = {'schemaVersion': '2', 'relayID': '4' * 64,
            'relayGeneration': '5' * 64, 'limits': LIMITS,
            'operatorPlan': plan(), 'brokerBudgets': BUDGETS}
        raw = cli._tui_relay_first_request(selection, '1' * 32, '6' * 64, '7' * 64)
        request = json.loads(raw)
        self.assertEqual(request['runtimeId'], '1' * 32)
        self.assertEqual(request['operatorPlan'], selection['operatorPlan'])
        self.assertEqual(request['expectedRevision'], 0)
        with self.assertRaises(ValueError):
            cli._tui_relay_first_request(selection, '1' * 32, '6' * 64, '6' * 64)

    @unittest.skipIf(os.name == 'nt', 'Linux Host journals use fcntl')
    def test_retained_first_request_never_regenerates_or_auto_retries_after_host_effect(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import BUDGETS, LIMITS, plan
        from pawtalk_manager import relay_capacity_anchor, relay_capacity_command_journal
        from pawtalk_manager import relay_capacity_installed_identity, relay_capacity_store
        from pawtalk_manager import relay_capacity_identity
        from pawtalk_manager import relay_operator_launch_plan
        selection = {'schemaVersion': '2', 'relayID': '4' * 64,
            'relayGeneration': '5' * 64, 'limits': LIMITS,
            'operatorPlan': plan(), 'brokerBudgets': BUDGETS}
        scope = {'relayID': selection['relayID'], 'relayGeneration': selection['relayGeneration']}
        identity = SimpleNamespace(record={'project': 'test'}, current_scope=lambda: scope)
        store = SimpleNamespace(key=b'key', _state_locked=lambda: {'status': 'empty', 'revision': 0})
        commands = SimpleNamespace(_records_locked=lambda: ())
        anchors = SimpleNamespace(_read_locked=lambda: ())
        with tempfile.TemporaryDirectory() as temp:
            controller = SimpleNamespace(directory=Path(temp), qualified_relay_scope=lambda: {
                'relayId': scope['relayID'], 'generation': scope['relayGeneration']})
            with (patch.object(relay_capacity_installed_identity, 'InstalledCapacityHostIdentity', return_value=identity),
                  patch.object(relay_operator_launch_plan, 'read_staged_plan', return_value=selection),
                  patch.object(relay_capacity_store.CapacityStore, 'open', return_value=store),
                  patch.object(relay_capacity_store, '_root', side_effect=lambda path: path),
                  patch.object(relay_capacity_store, '_read_file', return_value=b'w' * 32) as marker_read,
                  patch.object(relay_capacity_identity, 'canonical_schema_root', return_value=Path(temp)),
                  patch.object(relay_capacity_command_journal, 'CapacityCommandJournal', return_value=commands),
                  patch.object(relay_capacity_anchor, 'CapacityAnchorJournal', return_value=anchors),
                  patch.object(relay_operator_launch_plan, '_read_regular', side_effect=lambda path: path.read_bytes())):
                path, raw, safe = cli._prepare_relay_first_request(controller, '1' * 32)
                self.assertTrue(safe)
                self.assertEqual(path.read_bytes(), raw)
                path2, raw2, safe2 = cli._prepare_relay_first_request(controller, '1' * 32)
                self.assertEqual((path2, raw2, safe2), (path, raw, True))
                with patch.object(relay_capacity_command_journal, 'CapacityCommandJournal',
                        return_value=SimpleNamespace(_records_locked=lambda: ({'effect': 'DRAIN_INTENT'},))):
                    self.assertEqual(cli._prepare_relay_first_request(controller, '1' * 32),
                        (path, raw, False))
                path.write_bytes(b'{}')
                with self.assertRaisesRegex(ValueError, 'Retained first request is invalid'):
                    cli._prepare_relay_first_request(controller, '1' * 32)
                marker_read.return_value = b''
                with self.assertRaisesRegex(ValueError, 'command witness is unavailable'):
                    cli._prepare_relay_first_request(controller, '1' * 32)

    def test_guided_first_stops_when_host_state_is_ambiguous(self):
        shown = []
        ui = SimpleNamespace(lang='en', approve=lambda *_: True,
            show=lambda title, body: shown.append(body), run=lambda *_: self.fail('unexpected send'))
        prepared = {'status': 'prepared', 'request': '/retained/request.json',
            'sha256': 'a' * 64, 'safeRetry': False}
        def execute(*_):
            return 0, json.dumps(prepared)
        with patch.object(cli, '_tui_relay_plan_file', return_value=(b'bytes', {})):
            prepared['sha256'] = hashlib.sha256(b'bytes').hexdigest()
            cli._tui_relay_guided_first(execute, ui)
        self.assertIn('Automatic retry stopped', shown[0])

    @unittest.skipIf(os.name == 'nt', 'Linux operator plan uses fcntl')
    def test_guided_stage_rechecks_scope_and_passes_exact_bytes(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import LIMITS, plan
        from pawtalk_manager.relay_operator_launch_plan import _decode
        source = plan()
        scope = {'relayId': '4' * 64, 'generation': '5' * 64}
        calls, reviews = [], []
        def prompt(label, *_):
            if label.startswith('Relay '):
                return LIMITS[label.split(' ')[1]]
            if label.startswith('broker.'):
                return {'maxRecords': '1000', 'maxBytes': '123846400',
                    'payloadOverheadBytes': '512', 'markerBytes': '512'}[label.split(' ')[0][7:]]
            section = label.split('[')[1].split(']')[0]
            field = label.split(' · ')[1].split(' ')[0]
            return source[section][field]
        def run(_title, command):
            calls.append((command, Path(command[3]).read_bytes()))
        ui = SimpleNamespace(lang='en', prompt=prompt, approve=lambda title, body: reviews.append(body) or True,
            show=lambda *_: self.fail('valid guided plan was refused'), run=run)
        execute = lambda *_: (0, json.dumps(scope))
        with patch.object(cli, 'tui_relay_supervisor_snapshot', return_value=('checkpoint', 'inactive', False, False)):
            cli._tui_relay_guided_stage(execute, ui)
        self.assertEqual(len(calls), 1)
        command, raw = calls[0]
        self.assertEqual(_decode(raw)['relayID'], scope['relayId'])
        self.assertEqual(command[4], '--expected-sha256')
        self.assertEqual(command[5], hashlib.sha256(raw).hexdigest())
        self.assertIn('maxQueuedBytes', reviews[0])
        self.assertIn(hashlib.sha256(raw).hexdigest(), reviews[0])

    def test_relay_resources_offer_only_action_for_verified_service_state(self):
        for service, expected in (('active', 'first'), ('inactive', 'stage'),
                                  ('failed', None), ('unavailable', None)):
            with self.subTest(service=service):
                seen = []
                def choose(title, items, *, status, **_):
                    if title == cli.text('tui_relay_capacity_reference', 'en'):
                        seen.append((items, status))
                        return None
                    return items.index(cli.text('tui_relay_capacity_reference', 'en')) if not seen else None
                ui = SimpleNamespace(lang='en', choose=choose)
                with (patch.object(cli, 'WINDOWS', False),
                      patch.object(cli, '_tui_relay_supervisor_read', return_value=(
                          ('checkpoint', service, False, False), None, None)),
                      patch.object(cli, 'tui_relay_archive_actions', return_value={}),
                      patch.object(cli, 'tui_relay_reset_action', return_value=None),
                      patch.object(cli, '_tui_relay_intake_action', return_value=None),
                      patch.object(cli, 'tui_status', return_value='ready')):
                    cli.tui_relay_overview(lambda *_: (1, ''), ui, lambda: None)
                items, status = seen[0]
                for action in ('first', 'stage'):
                    self.assertEqual(cli.text('tui_relay_plan_' + action, 'en') in items, action == expected)
                self.assertEqual(cli.text('tui_relay_plan_unavailable', 'en') in status, expected is None)

    def test_relay_plan_result_does_not_claim_delivery(self):
        self.assertIn('still closed', cli.tui_result('en', 0, '{"status":"staged"}',
            ('relay-authority', 'capacity-stage-plan', '--request', 'plan.json', '--yes')))
        self.assertIn('not yet confirmed', cli.tui_result('en', 0, '{"status":"intent-published"}',
            ('relay-authority', 'capacity-first-policy', '--request', 'first.json', '--yes')))
        self.assertIn('unconfirmed', cli.tui_result('en', 1, '',
            ('relay-authority', 'capacity-first-policy', '--request', 'first.json', '--yes')))

    @unittest.skipIf(os.name == 'nt', 'Linux operator plan uses fcntl')
    def test_relay_plan_tui_uses_exact_retained_file_and_rechecks_it(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import BUDGETS, LIMITS, plan
        from pawtalk_manager.relay_capacity_records import canonical_bytes
        selection = {'schemaVersion': '2', 'relayID': '4' * 64,
                     'relayGeneration': '5' * 64, 'limits': LIMITS,
                     'operatorPlan': plan(), 'brokerBudgets': BUDGETS}
        commands = []
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'plan.json'
            path.write_bytes(canonical_bytes(selection))
            ui = SimpleNamespace(lang='en', prompt=lambda *_: str(path),
                approve=lambda *_: True, show=lambda *_: self.fail('valid plan was refused'),
                run=lambda title, command: commands.append(command))
            with patch.object(cli, 'tui_relay_supervisor_snapshot', return_value=('checkpoint', 'inactive', False, False)):
                cli._tui_relay_plan_action(lambda *_: (0, ''), ui, False)
            self.assertEqual(commands, [('relay-authority', 'capacity-stage-plan', '--request', str(path),
                '--expected-sha256', hashlib.sha256(canonical_bytes(selection)).hexdigest(), '--yes')])
            commands.clear()
            shown = []
            def mutate(*_):
                path.write_bytes(b'{}')
                return True
            ui.approve = mutate
            ui.show = lambda title, body: shown.append(body)
            with patch.object(cli, 'tui_relay_supervisor_snapshot', return_value=('checkpoint', 'inactive', False, False)):
                cli._tui_relay_plan_action(lambda *_: (0, ''), ui, False)
            self.assertEqual(commands, [])
            self.assertEqual(shown, [cli.text('tui_relay_plan_changed', 'en')])

    @unittest.skipIf(os.name == 'nt', 'Linux operator plan uses fcntl')
    def test_relay_first_policy_tui_requires_active_supervisor(self):
        from apps.manager.tests.manager_relay_capacity_operator_plan_test import LIMITS, plan
        request = {'schemaVersion': '2', 'runtimeId': '1' * 32,
                   'relayId': '4' * 64, 'generation': '5' * 64, 'limits': LIMITS,
                   'operatorPlan': plan(), 'operationId': '6' * 64,
                   'openOperationId': '7' * 64, 'expectedRevision': 0,
                   'commandRevision': 1}
        commands, shown = [], []
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'first.json'
            path.write_text(json.dumps(request, separators=(',', ':'), sort_keys=True))
            ui = SimpleNamespace(lang='en', prompt=lambda *_: str(path),
                approve=lambda *_: True, show=lambda title, body: shown.append(body),
                run=lambda title, command: commands.append(command))
            with patch.object(cli, 'tui_relay_supervisor_snapshot', return_value=('checkpoint', 'inactive', False, False)):
                cli._tui_relay_plan_action(lambda *_: (0, ''), ui, True)
            self.assertEqual(commands, [])
            self.assertEqual(shown, [cli.text('tui_relay_plan_changed', 'en')])
            shown.clear()
            with patch.object(cli, 'tui_relay_supervisor_snapshot', return_value=('checkpoint', 'active', False, False)):
                cli._tui_relay_plan_action(lambda *_: (0, ''), ui, True)
            self.assertEqual(commands, [('relay-authority', 'capacity-first-policy', '--request', str(path),
                '--expected-sha256', hashlib.sha256(path.read_bytes()).hexdigest(), '--yes')])

    def test_idle_relay_overview_rechecks_status_and_keeps_safe_focus(self):
        lang = 'en'
        age = time.time_ns() // 1_000_000
        valid = {'observedAtMs': age, 'metrics': {},
                 'state': {'desiredMode': 'running', 'appliedMode': 'running',
                           'health': 'unknown', 'pressure': 'unknown'}}
        snapshot = ('checkpoint', 'active', False, False)
        calls = []

        def choose(_, items, *, status, selected, interval):
            calls.append((items, status, selected, interval))
            if len(calls) == 1:
                return (items.index(cli.text('tui_relay_intake_pause', lang)),)
            if len(calls) == 2:
                return (len(items),)
            return None

        ui = SimpleNamespace(lang=lang, choose_timed=choose)
        with (patch.object(cli, '_tui_relay_supervisor_read',
                           side_effect=[(snapshot, valid, None), (snapshot, None, None), (snapshot, valid, None)]),
              patch.object(cli, 'tui_status', return_value='community'),
              patch.object(cli, 'tui_relay_archive_actions', return_value={}),
              patch.object(cli, 'tui_relay_reset_action', return_value=None),
              patch.object(cli, '_tui_relay_intake_action', return_value=('pause', 'a' * 32, 'b' * 64))):
            cli.tui_relay_overview(None, ui)

        self.assertEqual([frame[3] for frame in calls], [3, 10, 3])
        self.assertNotIn(cli.text('tui_relay_intake_pause', lang), calls[1][0])
        self.assertEqual(calls[1][2], calls[1][0].index(cli.text('tui_refresh', lang)))
        self.assertEqual(calls[2][2], len(calls[2][0]))

    def test_timed_menu_returns_navigation_focus_without_activating_it(self):
        inputs = iter([('down', -1, -1), ('timeout', -1, -1)])
        deadlines = []

        def read(deadline):
            deadlines.append(deadline)
            return next(inputs)

        screen = SimpleNamespace(dimensions=lambda: (15, 80), clear=lambda: None,
                                 draw=lambda *_: None, refresh=lambda: None, read=read)
        deadline = time.monotonic() + 3
        self.assertEqual(cli.tui_select(screen, 'en', 'Relay', '', ['Refresh', 'Pause'], '', deadline=deadline), (1,))
        self.assertEqual(deadlines, [deadline, deadline])

    def test_compact_menu_keeps_actions_visible_and_pages_long_status(self):
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                frames = []
                keys = iter([('right', -1, -1), ('digit', 2, -1), ('enter', -1, -1)])
                screen = SimpleNamespace(dimensions=lambda: (24, 80), clear=lambda: frames.append({}),
                    draw=lambda row, _column, line, _style: frames[-1].__setitem__(row, line),
                    refresh=lambda: None, read=lambda: next(keys))
                status = [f'fact {index}' for index in range(40)]
                self.assertEqual(cli.tui_select(screen, lang, 'Relay', status,
                    ['Refresh', 'Guide', 'Resources', 'Back'], ''), 2)
                self.assertTrue(any('Refresh' in line for line in frames[0].values()))
                self.assertTrue(any('Resources' in line for line in frames[0].values()))
                self.assertIn(cli.text('tui_status_pages', lang).format(page=1, pages=3),
                    frames[0].values())
                self.assertIn(cli.text('tui_status_pages', lang).format(page=2, pages=3),
                    frames[1].values())
                self.assertTrue(any('Resources' in line for line in frames[-1].values()))

    def test_home_and_end_select_without_activating(self):
        for key, expected in (('end', 2), ('home', 0)):
            with self.subTest(key=key):
                inputs = iter([(key, -1, -1), ('enter', -1, -1)])
                screen = SimpleNamespace(dimensions=lambda: (12, 80), clear=lambda: None,
                    draw=lambda *_: None, refresh=lambda: None, read=lambda: next(inputs))
                self.assertEqual(cli.tui_select(screen, 'en', 'Relay', '', ['A', 'B', 'C'], '', selected=1), expected)

    def test_curses_key_mapping_selects_number_without_running_it(self):
        codes = [ord('3'), 1001, 1002, 1003, 1004]
        curses = SimpleNamespace(error=Exception, BUTTON1_PRESSED=1, curs_set=lambda *_: None,
            mousemask=lambda *_: (0, 0), KEY_MOUSE=1000, KEY_HOME=1001, KEY_END=1002,
            KEY_LEFT=1003, KEY_RIGHT=1004, KEY_ENTER=1005, KEY_UP=1006,
            KEY_DOWN=1007, KEY_PPAGE=1008, KEY_NPAGE=1009)
        screen = SimpleNamespace(getch=lambda: codes.pop(0), getmaxyx=lambda: (24, 80),
            erase=lambda: None, refresh=lambda: None)
        console = cli.CursesConsole(screen, curses)
        self.assertEqual([console.read() for _ in range(5)], [
            ('digit', 2, -1), ('home', -1, -1), ('end', -1, -1),
            ('left', -1, -1), ('right', -1, -1)])

    def test_relay_intake_accepts_only_a_confirmed_current_runtime(self):
        runtime = 'a' * 32
        head = 'b' * 64
        for mode, action in (('running', 'pause'), ('paused-ingress', 'resume')):
            valid = {'runtimeId': runtime, 'mode': mode, 'changed': False, 'headToken': head}
            self.assertEqual(cli._tui_relay_intake_action(lambda *args: (0, json.dumps(valid))), (action, runtime, head))
            for invalid in (valid | {'changed': True}, valid | {'runtimeId': '0' * 32}, valid | {'mode': 'stopped'},
                            valid | {'headToken': 'b' * 32}, {key: value for key, value in valid.items() if key != 'headToken'}):
                self.assertIsNone(cli._tui_relay_intake_action(lambda *args: (0, json.dumps(invalid))))
        self.assertIsNone(cli._tui_relay_intake_action(lambda *args: (1, 'unsupported')))

    def test_relay_intake_menu_confirms_the_observed_runtime_and_localizes_result(self):
        runtime = 'd' * 32
        head = 'b' * 64
        for lang in ('ru', 'en'):
            calls, messages = [], []

            def execute(*args):
                calls.append(args)
                if args == ('relay-intake', 'status', '--head', 'current'):
                    return 0, json.dumps({'mode': 'running', 'runtimeId': runtime, 'changed': False, 'headToken': head})
                self.assertEqual(args, ('relay-intake', 'pause', '--runtime', runtime, '--head', head))
                return 0, json.dumps({'mode': 'paused-ingress', 'runtimeId': runtime, 'changed': True})

            label = cli.text('tui_relay_intake_pause', lang)
            def choose(_, items, **kwargs):
                return items.index(label) if len(calls) == 1 else None

            observation = {'observedAtMs': time.time_ns() // 1_000_000, 'metrics': {},
                           'state': {'desiredMode': 'running', 'appliedMode': 'running', 'health': 'unknown', 'pressure': 'unknown'}}
            ui = SimpleNamespace(lang=lang, choose=choose, approve=lambda *_: True,
                                 show=lambda title, body: messages.append((title, body)))
            with (patch.object(cli, '_tui_relay_supervisor_read', return_value=(('checkpoint', 'active', False, False), observation, None)),
                  patch.object(cli, 'tui_status', return_value='community'),
                  patch.object(cli, 'tui_relay_archive_actions', return_value={}),
                  patch.object(cli, 'tui_relay_reset_action', return_value=None)):
                cli.tui_relay_overview(execute, ui)
            self.assertIn(('relay-intake', 'pause', '--runtime', runtime, '--head', head), calls)
            self.assertEqual(messages, [(label, cli.text('tui_relay_intake_pause_applied', lang))])

    def test_relay_intake_rechecks_runtime_and_head_after_confirmation(self):
        runtime, head = 'd' * 32, 'b' * 64
        observation = {'observedAtMs': time.time_ns() // 1_000_000, 'metrics': {},
                       'state': {'desiredMode': 'running', 'appliedMode': 'running',
                                 'health': 'unknown', 'pressure': 'unknown'}}
        snapshot = ('checkpoint', 'active', False, False)
        for lang in ('ru', 'en'):
            for change in ('host', 'observation', 'head'):
                with self.subTest(lang=lang, change=change):
                    selected, messages, commands = [], [], []
                    reads = 0
                    def read(_execute):
                        nonlocal reads
                        reads += 1
                        if reads == 2 and change == 'host':
                            return ('quarantined', 'inactive', False, False), None, None
                        if reads == 2 and change == 'observation':
                            return snapshot, None, None
                        return snapshot, observation, None
                    def intake(_execute):
                        return ('pause', runtime, ('c' if change == 'head' and reads == 2 else 'b') * 64)
                    label = cli.text('tui_relay_intake_pause', lang)
                    def choose(_title, items, **_options):
                        if selected:
                            return None
                        selected.append(True)
                        return items.index(label)
                    ui = SimpleNamespace(lang=lang, choose=choose, approve=lambda *_: True,
                                         show=lambda title, body: messages.append((title, body)))
                    with (patch.object(cli, '_tui_relay_supervisor_read', side_effect=read),
                          patch.object(cli, '_tui_relay_intake_action', side_effect=intake),
                          patch.object(cli, 'tui_status', return_value='community'),
                          patch.object(cli, 'tui_relay_archive_actions', return_value={}),
                          patch.object(cli, 'tui_relay_reset_action', return_value=None)):
                        cli.tui_relay_overview(lambda *args: commands.append(args) or (0, ''), ui)
                    self.assertEqual(commands, [])
                    self.assertEqual(messages, [(label, cli.text('tui_relay_action_changed', lang))])

    def test_restore_confirmation_shows_the_rollback_detection_limit(self):
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                prompts = []
                backup = 'backup-0123456789ab'

                def execute(*command):
                    self.assertEqual(command, ('backup', 'list', '--json'))
                    return 0, json.dumps([{'name': backup, 'created': 1000000000}])

                ui = SimpleNamespace(choose=lambda heading, choices: 0,
                                     approve=lambda heading, message: prompts.append(message))
                cli.tui_extra('tui_restore', lang, execute, ui)
                self.assertEqual(len(prompts), 1)
                self.assertIn(backup, prompts[0])
                self.assertIn(cli.text('restore_freshness', lang), prompts[0])

    def test_update_applies_the_exact_manifest_presented_for_confirmation(self):
        original = '{"signed":"candidate-a"}'
        executed = []

        def execute(*command):
            executed.append(command)
            return 0,json.dumps(dict(available=True,version='1.2.3',manifest=original,digest='sha256:example'))

        def run(heading,command):
            self.assertEqual(command[:3],('update','now','--manifest'))
            self.assertEqual(Path(command[3]).read_text(),original)
            return 0

        ui = SimpleNamespace(approve=lambda heading,message:'1.2.3' in message,run=run)
        cli.tui_install_update('en',execute,ui,'Server update','update','/tmp/source.json')
        self.assertEqual(executed,[('update','check','--details','--manifest','/tmp/source.json')])

    def test_first_setup_wizard_accepts_independent_update_preferences(self):
        answers = ['203.0.113.10','','','yes','no']
        with patch('builtins.input',side_effect=answers), patch.object(cli.preflight,'public_candidates',return_value=[]), \
             contextlib.redirect_stdout(io.StringIO()):
            values = cli.wizard('en',independent_updates=True)
        self.assertEqual(values['PAWTALK_SERVER_AUTO_UPDATE'],'true')
        self.assertEqual(values['PAWTALK_MANAGER_AUTO_UPDATE'],'false')

    @unittest.skipUnless(sys.platform == 'linux','Requires a Linux PTY')
    def test_fullscreen_arrows_and_mouse_in_xterm(self):
        import curses
        import fcntl
        import pty
        import struct
        import termios

        try:
            curses.setupterm('xterm-256color')
        except curses.error:
            self.skipTest('xterm-256color terminfo unavailable')

        script = '''
import json
import time
from pawtalk_manager.cli import fullscreen_tui
relay_reads = 0
def execute(*command):
    global relay_reads
    if command == ('settings',):
        return 0, '{"values":{"PAWTALK_PUBLIC_IP":"203.0.113.10","PAWTALK_PORT":"18443"}}'
    if command == ('backup','list','--json'):
        return 0, '[{"name":"backup-111111111111","created":2000000000},{"name":"backup-222222222222","created":1000000000}]'
    if command[0] == 'backup':
        assert command == ('backup','restore','backup-222222222222','--yes'), command
        return 0, 'RESTORE_ACTION_RESULT'
    if command == ('tui-relay-reset-progress',):
        return 0, json.dumps({'available':True,
            'current':{'id':bytes(range(32)).hex(),'generation':bytes(range(32,64)).hex()},
            'lastConfirmed':{'id':bytes(range(64,96)).hex(),'generation':bytes(range(96,128)).hex(),
                             'recordedAtMs':1700000000000}})
    if command == ('relay-authority','status'):
        relay_reads += 1
        if relay_reads == 1:
            return 0, json.dumps({'hostState':'checkpoint','supervisorState':'active','startAllowed':True,
                'mailboxReadiness':'unverified','runtimeObservation':{'observedAtMs':time.time_ns()//1000000,
                    'state':{'desiredMode':'running','appliedMode':'paused-ingress','health':'unknown','pressure':'over-limit'},
                    'metrics':{'profiles':{'value':2,'limit':2},'externalProfiles':{'value':1,'limit':0},
                        'queueBytes':{'value':60,'limit':64},'attachmentBytes':{'value':0,'limit':128}}}})
        return 0, '{"hostState":"quarantined","supervisorState":"active","startAllowed":false,"mailboxReadiness":"unverified"}'
    if command == ('relay-authority','archive-status'):
        return 0, '{"captureRuntime":null,"retryOperation":null}'
    if command == ('relay-intake','status','--head','current'):
        return 1, 'This older fixture has no intake control'
    return 0, {'status':'{"installed":false}', 'doctor':'KEYBOARD_ACTION_RESULT',
               'logs':'MOUSE_ACTION_RESULT', 'tui-relay-overview':'{"hostState":"quarantined"}'}[command[0]]
raise SystemExit(fullscreen_tui('en',execute))
'''
        master,slave = pty.openpty()
        self.addCleanup(os.close,master)
        env = {**os.environ,'TERM':'xterm-256color','PYTHONPATH':str(Path(__file__).resolve().parents[1]/'linux')}
        try:
            fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
            process = subprocess.Popen([sys.executable,'-B','-c',script],stdin=slave,stdout=slave,stderr=slave,env=env)
        finally:
            os.close(slave)

        def wait_for(marker):
            output = bytearray()
            deadline = time.monotonic()+5
            while marker not in output and time.monotonic()<deadline:
                if select.select([master],[],[],0.1)[0]:
                    output.extend(os.read(master,65536))
            self.assertIn(marker,output)
            return output

        try:
            wait_for(b'Mouse click')
            os.write(master,b'\x1bOA'*3+b'\r')
            wait_for(b'Recent logs')
            os.write(master,b'\r')
            wait_for(b'KEYBOARD_ACTION_RESULT')
            os.write(master,b'\r')
            wait_for(b'Mouse click')
            os.write(master,b'\x1b[<0;5;6M')
            wait_for(b'MOUSE_ACTION_RESULT')
            os.write(master,b'\x1b[<0;5;6m\r\x1b')
            wait_for(b'PawTalk Manager')
            os.write(master,b'\x1bOA\r')
            wait_for(b'Delete backup')
            os.write(master,b'\x1bOB\r')
            wait_for(b'backup-222222222222')
            os.write(master,b'\x1bOB\r')
            wait_for(b'Later changes')
            os.write(master,b'\r')
            wait_for(b'Mouse click')
            os.write(master,b'\r')
            wait_for(b'backup-222222222222')
            os.write(master,b'\x1bOB\r')
            wait_for(b'Later changes')
            os.write(master,b'\x1bOB\r')
            wait_for(b'RESTORE_ACTION_RESULT')
            os.write(master,b'\r\x1b')
            wait_for(b'PawTalk Manager')
            os.write(master,b'\x1bOA'*3+b'\r')
            wait_for(b'Edit IP and port')
            os.write(master,b'\x1bOB\r')
            wait_for(b'Confirm public IPv4 [203.0.113.10]: ')
            os.write(master,b'203.0.113.10\r')
            port_prompt = wait_for(b'Base port [18443]: ')
            self.assertIn(b'\r\nBase port [18443]: ',port_prompt)
            os.write(master,b'\r')
            wait_for(b'Edit IP and port')
            os.write(master,b'\x1b')
            wait_for(b'PawTalk Manager')
            os.write(master,b'\x1bOA'*3+b'\r')
            relay = wait_for(b'What to do')
            self.assertIn(b'Community: Server is not installed.',relay)
            self.assertIn(b'Host service: active',relay)
            self.assertIn('UTC · Goal: running · Applied: intake paused'.encode(),relay)
            self.assertIn(b'Relay delivery is unconfirmed.',relay)
            self.assertIn(b'admitted profiles 2 / 2',relay)
            self.assertIn(b'external profiles 1 / 0',relay)
            self.assertIn(b'At limit',relay)
            self.assertIn(b'Over limit',relay)
            refreshed = wait_for(b'Quarantine is in effect')
            self.assertNotIn(b'admitted profiles 2 / 2', refreshed)
            os.write(master,b'\x1bOB\r')
            wait_for(b'Technical diagnostics')
            os.write(master,b'\r')
            wait_for(b'State code: quarantined')
            os.write(master,b'\x1b')
            wait_for(b'Technical diagnostics')
            os.write(master,b'\x1b')
            wait_for(b'What to do')
            os.write(master,b'\x1bOB\r')
            progress = wait_for(b'The outcome of this operation is unconfirmed.')
            self.assertIn(b'Selected operation',progress)
            for start in range(0,64,32):
                self.assertIn(bytes(range(start,start+32)).hex().encode(),progress)
            self.assertNotIn(bytes(range(64,96)).hex().encode(),progress)
            os.write(master,b'\x1b')
            wait_for(b'What to do')
            os.write(master,b'\x1bOB'*2+b'\r')
            resources = wait_for(b'Free disk space and its threshold are unavailable.')
            self.assertIn(b'Only fresh measurements and limits from the running Relay appear below.', resources)
            self.assertIn(b'Current Relay counters are unavailable', resources)
            self.assertIn(b'Current Relay session count is unavailable.', resources)
            self.assertNotIn(b'Profiles 1000', resources)
            self.assertNotIn(b'Queue 2048 MB', resources)
            os.write(master,b'\x1b')
            wait_for(b'What to do')
            os.write(master,b'\x1b')
            wait_for(b'PawTalk Manager')
            os.write(master,b'\x1b')
            self.assertEqual(process.wait(timeout=5),0)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def test_menu_confirms_interruptions_and_renders_safe_output(self):
        commands = []

        def execute(*command):
            commands.append(command)
            if command == ('status',):
                return 0,json.dumps(dict(installed=True,serverVersion='1.2.3',managerVersion='4.5.6',
                                         running=True,health='Healthy'))
            if command == ('logs',):
                return 0,'log\x1b[31m\r\nnext line\x9b0m'
            if command == ('update','check','--details'):
                return 1,'Update check failed'
            return 0,'Done'

        output = io.StringIO()
        choices = ['unknown','1','3','','3','yes','','0','5','1','no','1','yes','','0',
                   '6','2','','0','4','1','','0','0']
        with patch('builtins.input',side_effect=choices), patch.object(sys.stdin,'isatty',return_value=True), contextlib.redirect_stdout(output):
            self.assertEqual(cli.tui('en',execute),0)

        self.assertEqual([command for command in commands if command != ('status',)],
                         [('stop','--yes'),('backup','create'),('logs',),('update','check','--details')])
        rendered = output.getvalue()
        self.assertIn('Server 1.2.3 · Manager 4.5.6 · Healthy',rendered)
        self.assertIn('Choose a number from the menu.',rendered)
        self.assertIn('Update check failed',rendered)
        self.assertEqual(rendered.count('Cancelled.'),2)
        self.assertNotIn('\x1b',rendered)
        self.assertNotIn('\x9b',rendered)

    def test_relay_journal_preserves_offline_history_and_localizes_coverage(self):
        observations = {'currentObservation': 'unavailable', 'windows': [
            {'startMs': 1_800_000_000_000, 'partial': True, 'gapBefore': True,
             'counts': {'started': 1, 'quotaDenied': 3}},
        ]}
        for language in ('ru', 'en'):
            with self.subTest(language=language):
                def execute(*command):
                    self.assertEqual(command, ('relay-operations',))
                    return 0, json.dumps(observations)

                report = cli._tui_relay_operations(execute, language)
                self.assertIn(cli.text('tui_relay_journal_unavailable', language), report)
                self.assertIn(cli.text('tui_relay_journal_partial', language), report)
                self.assertIn(cli.text('tui_relay_journal_gap', language), report)
                self.assertIn(cli.text('tui_relay_op_started', language) + ' 1', report)
                self.assertIn(cli.text('tui_relay_op_quotaDenied', language) + ' 3', report)

    def test_relay_inventory_pages_remain_read_only_and_refuse_changed_observation(self):
        now = time.time_ns() // 1_000_000
        rows = [{'profileId': f'profile{i}', 'grantId': f'grant{i}', 'source': 2,
                 'issuedAtMs': now - 100, 'expiresAtMs': now + 60_000} for i in range(9)]
        first = {'version': 1, 'observedAtMs': now, 'entries': rows[:8], 'next': 'cursor_1'}
        last = {'version': 1, 'observedAtMs': now, 'entries': rows[8:]}
        for language in ('ru', 'en'):
            for changed in (False, True):
                with self.subTest(language=language, changed=changed):
                    rendered, commands = [], []
                    def execute(*command):
                        commands.append(command)
                        if len(commands) == 1:
                            return 0, json.dumps(first)
                        return 0, json.dumps(last | {'observedAtMs': now - 1} if changed else last)

                    ui = SimpleNamespace(lang=language, choose=lambda title, items: 0,
                                         show=lambda title, body: rendered.append(body))
                    cli._tui_relay_grant_inventory(execute, ui)
                    self.assertEqual(commands, [('relay-grant-inventory',), ('relay-grant-inventory', '--cursor=cursor_1')])
                    self.assertIn('profile7', rendered[0])
                    self.assertNotIn('cursor_1', ''.join(rendered))
                    if changed:
                        self.assertEqual(rendered[1], cli.text('tui_relay_inventory_changed', language))
                    else:
                        self.assertIn('profile8', rendered[1])

    def test_relay_overview_refresh_and_guidance_are_read_only_in_both_languages(self):
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                commands = []
                states = iter(({'hostState': 'checkpoint'}, {'hostState': 'quarantined'},
                               {'hostState': 'quarantined'}))

                def execute(*command):
                    commands.append(command)
                    if command == ('relay-authority','status'):
                        return 1,'internal systemd details'
                    if command == ('tui-relay-overview',):
                        return 0,json.dumps(next(states))
                    self.assertEqual(command,('status',))
                    return 0,json.dumps(dict(installed=True,serverVersion='1.2.3',managerVersion='4.5.6',
                                             running=False,health='ignored'))

                output = io.StringIO()
                with patch.object(cli.sys,'platform','linux'), patch.object(cli,'WINDOWS',False), \
                     patch('builtins.input',side_effect=['7','1','2','1','','0','0','0']), \
                     contextlib.redirect_stdout(output):
                    self.assertEqual(cli.tui(lang,execute),0)

                rendered = output.getvalue()
                checkpoint = cli.text('tui_relay_checkpoint',lang)
                quarantine = cli.text('tui_relay_quarantined',lang)
                self.assertLess(rendered.index(checkpoint),rendered.index(quarantine))
                room = cli.text('tui_status',lang).format(server='1.2.3',manager='4.5.6',status=cli.text('tui_stopped',lang))
                self.assertIn(f'Community: {room}',rendered)
                self.assertIn(cli.text('tui_relay_live',lang),rendered)
                self.assertIn(cli.text('tui_relay_diagnostic_code',lang).format(state='quarantined'),rendered)
                self.assertNotIn('internal systemd details',rendered)
                self.assertEqual(commands.count(('tui-relay-overview',)),3)

    def test_relay_guide_uses_only_current_confirmed_faults(self):
        now = 1796000000000
        states = (
            ({'health': 'degraded', 'reason': 'broker'}, 'broker'),
            ({'health': 'degraded', 'reason': 'disk-pressure'}, 'disk'),
            ({'health': 'quarantined', 'reason': 'storage-integrity'}, 'storage'),
            ({'health': 'quarantined', 'reason': 'unsupported-schema'}, 'compatibility'),
            ({'health': 'degraded', 'reason': 'recovering'}, 'wait'),
            ({'pressure': 'over-limit'}, 'pressure'),
            ({'health': 'healthy', 'desiredMode': 'paused-ingress', 'appliedMode': 'paused-ingress'}, 'paused'),
        )
        for windows, service, fallback, quarantine in (
            (False, 'active', 'tui_relay_guide_checkpoint', 'tui_relay_guide_quarantined'),
            (True, 'unsupported', 'tui_relay_guide_windows', 'tui_relay_reset_windows'),
        ):
            with patch.object(cli, 'WINDOWS', windows):
                for lang in ('ru', 'en'):
                    for runtime, reason in states:
                        with (self.subTest(windows=windows, lang=lang, reason=reason),
                              patch.object(cli.time, 'time_ns', return_value=now * 1000000)):
                            observation = {'observedAtMs': now, 'state': runtime}
                            self.assertEqual(cli._tui_relay_guide('checkpoint', service, (), observation, lang),
                                             cli.text('tui_relay_guide_' + reason, lang))
                            expired = {**observation, 'observedAtMs': now - 5000}
                            self.assertEqual(cli._tui_relay_guide('checkpoint', service, (), expired, lang),
                                             cli.text(fallback, lang))
                            self.assertEqual(cli._tui_relay_guide('quarantined', service, (), observation, lang),
                                             cli.text(quarantine, lang))

    def test_relay_guide_rechecks_freshness_when_returning_from_diagnostics(self):
        now = 1796000000000
        choices = iter((1, 0, None, None))
        guidance = []
        clock = [now]

        def choose(heading, _items, *, status, selected=0):
            if heading == cli.text('tui_relay_guide', 'en'):
                guidance.extend(status)
            return next(choices)

        def show(heading, _body):
            self.assertEqual(heading, cli.text('tui_relay_diagnostics', 'en'))
            clock[0] += 5000

        snapshot = ('checkpoint', 'active', False, False)
        observed = {'observedAtMs': now, 'metrics': {}, 'state': {
            'health': 'degraded', 'reason': 'broker', 'pressure': 'unknown', 'desiredMode': 'running', 'appliedMode': None,
        }}
        ui = SimpleNamespace(lang='en', choose=choose, show=show)
        with (patch.object(cli, 'WINDOWS', False),
              patch.object(cli, '_tui_relay_supervisor_read', return_value=(snapshot, observed, None)),
              patch.object(cli.time, 'time_ns', side_effect=lambda: clock[0] * 1000000)):
            cli.tui_relay_overview(lambda *_: (1, ''), ui)
        self.assertEqual(guidance[::4], [cli.text('tui_relay_guide_broker', 'en'),
                                          cli.text('tui_relay_guide_checkpoint', 'en')])
        self.assertEqual(guidance[1::4], [cli.text('tui_relay_participation_recommended', 'en')] * 2)
        self.assertEqual(guidance[2::4], [cli.text('tui_relay_system_unknown', 'en')] * 2)
        self.assertEqual(guidance[3::4], [cli.text('tui_relay_guide_expected', 'en')] * 2)

    def test_relay_operator_guidance_never_treats_stale_or_unknown_runtime_as_healthy(self):
        now = 1796000000000
        healthy = {'observedAtMs': now, 'state': {'health': 'healthy', 'desiredMode': 'running',
                   'appliedMode': 'running'}}
        quarantined = {'observedAtMs': now, 'state': {'health': 'quarantined', 'desiredMode': 'running',
                       'appliedMode': None}}
        with patch.object(cli.time, 'time_ns', return_value=now * 1000000):
            for lang in ('ru', 'en'):
                with self.subTest(lang=lang):
                    involvement = lambda state, service, observation: cli._tui_relay_participation(
                        state, service, observation, lang)
                    self.assertEqual(involvement('checkpoint', 'active', healthy),
                                     cli.text('tui_relay_participation_none', lang))
                    self.assertEqual(involvement('checkpoint', 'active', quarantined),
                                     cli.text('tui_relay_participation_required', lang))
                    self.assertEqual(involvement('quarantined', 'inactive', healthy),
                                     cli.text('tui_relay_participation_required', lang))
                    self.assertEqual(involvement('checkpoint', 'inactive', healthy),
                                     cli.text('tui_relay_participation_recommended', lang))
                    self.assertEqual(involvement('checkpoint', 'active', {**healthy, 'state': {
                        **healthy['state'], 'pressure': 'constrained'}}),
                                     cli.text('tui_relay_participation_recommended', lang))
                    self.assertEqual(involvement('disabled', 'inactive', None),
                                     cli.text('tui_relay_participation_recommended', lang))
                    self.assertEqual(involvement('checkpoint', 'active', {**healthy, 'observedAtMs': now - 5000}),
                                     cli.text('tui_relay_participation_recommended', lang))
                    self.assertEqual(involvement('unavailable', 'unavailable', None),
                                     cli.text('tui_relay_participation_recommended', lang))

    def test_relay_diagnostics_separates_verified_server_fact_from_stale_or_missing_data(self):
        now = 1796000000000
        observed = {'observedAtMs': now, 'state': {'health': 'degraded', 'reason': 'broker',
                    'desiredMode': 'running', 'appliedMode': None, 'pressure': 'unknown'}}
        with patch.object(cli.time, 'time_ns', return_value=now * 1000000):
            for lang in ('ru', 'en'):
                with self.subTest(lang=lang):
                    args = ('checkpoint', 'host', 'service')
                    fresh = cli._tui_relay_diagnostic_details(*args, observed, lang)
                    self.assertIn(cli.text('tui_relay_diagnostic_reason', lang).format(reason='broker'), fresh)
                    self.assertIn('2026-', fresh)
                    self.assertNotIn(cli.text('tui_relay_diagnostic_missing', lang), fresh)
                    stale = cli._tui_relay_diagnostic_details(*args,
                        {**observed, 'observedAtMs': now - 5000}, lang)
                    self.assertIn(cli.text('tui_relay_diagnostic_expired', lang), stale)
                    self.assertNotIn(cli.text('tui_relay_diagnostic_reason', lang).format(reason='broker'), stale)
                    missing = cli._tui_relay_diagnostic_details(*args, None, lang)
                    self.assertIn(cli.text('tui_relay_diagnostic_missing', lang), missing)
                    self.assertNotIn(cli.text('tui_relay_diagnostic_observed', lang).split(':')[0], missing)

    def test_relay_guide_explains_only_confirmed_system_state_and_expected_result(self):
        now = 1796000000000
        healthy = {'observedAtMs': now, 'state': {'health': 'healthy', 'desiredMode': 'running',
                   'appliedMode': 'running'}}
        quarantined = {'observedAtMs': now, 'state': {'health': 'quarantined', 'reason': 'storage-integrity'}}
        with patch.object(cli.time, 'time_ns', return_value=now * 1000000):
            for lang in ('ru', 'en'):
                with self.subTest(lang=lang):
                    confirmed = cli._tui_relay_guide_system('checkpoint', 'active', healthy, lang)
                    self.assertIn(cli.text('tui_relay_mode_running', lang), confirmed)
                    self.assertEqual(cli._tui_relay_guide_expected('checkpoint', 'active', healthy, lang),
                                     cli.text('tui_relay_expected_running', lang))
                    self.assertEqual(cli._tui_relay_guide_system('checkpoint', 'active', quarantined, lang),
                                     cli.text('tui_relay_system_quarantined', lang))
                    self.assertEqual(cli._tui_relay_guide_expected('checkpoint', 'active', quarantined, lang),
                                     cli.text('tui_relay_expected_quarantined', lang))
                    self.assertEqual(cli._tui_relay_guide_system('quarantined', 'inactive', healthy, lang),
                                     cli.text('tui_relay_system_quarantined', lang))
                    self.assertEqual(cli._tui_relay_guide_system('wiping', 'inactive', healthy, lang),
                                     cli.text('tui_relay_system_wiping', lang))
                    self.assertEqual(cli._tui_relay_guide_system('disabled', 'inactive', healthy, lang),
                                     cli.text('tui_relay_system_disabled', lang))
                    stale = {**healthy, 'observedAtMs': now - 5000}
                    self.assertEqual(cli._tui_relay_guide_system('checkpoint', 'active', stale, lang),
                                     cli.text('tui_relay_system_unknown', lang))
                    self.assertEqual(cli._tui_relay_guide_expected('checkpoint', 'active', stale, lang),
                                     cli.text('tui_relay_guide_expected', lang))
                    self.assertEqual(cli._tui_relay_guide_system('checkpoint', 'inactive', healthy, lang),
                                     cli.text('tui_relay_system_unknown', lang))

    def test_windows_quarantine_guide_opens_verified_recovery_progress_without_reset(self):
        choices = iter((1, 2, None, None))
        menus = []

        def choose(heading, items, *, status, selected=0):
            menus.append((heading, tuple(items), tuple(status)))
            return next(choices)

        ui = SimpleNamespace(lang='en', choose=choose)
        snapshot = ('quarantined', 'unsupported', False, False)
        with (patch.object(cli, 'WINDOWS', True),
              patch.object(cli, '_tui_relay_supervisor_read', return_value=(snapshot, None, None)),
              patch.object(cli, 'tui_relay_progress_screen') as progress):
            cli.tui_relay_overview(lambda *_: (1, ''), ui)
        progress.assert_called_once_with(unittest.mock.ANY, ui)
        guide = next(menu for menu in menus if menu[0] == cli.text('tui_relay_guide', 'en'))
        self.assertEqual(guide[1], (cli.text('tui_relay_diagnostics', 'en'),
                                    cli.text('tui_relay_journal', 'en'), cli.text('tui_relay_progress', 'en')))
        self.assertEqual(guide[2][0], cli.text('tui_relay_reset_windows', 'en'))
        self.assertNotIn(cli.text('tui_relay_reset-generation', 'en'), menus[0][1])

    def test_idle_relay_guide_expires_the_fault_and_keeps_focus(self):
        now = 1796000000000
        clock = [now]
        observation = {'observedAtMs': now, 'metrics': {}, 'state': {
            'health': 'degraded', 'reason': 'broker', 'pressure': 'unknown', 'desiredMode': 'running', 'appliedMode': None,
        }}
        guide = cli.text('tui_relay_guide', 'en')
        shown = []

        def timed(heading, _items, *, status, selected, interval):
            if heading != guide:
                return 1 if not shown else None
            shown.append((status[0], selected))
            self.assertEqual(interval, 5 if len(shown) == 1 else 10)
            if len(shown) == 1:
                clock[0] += 5000
                return (1,)
            return None

        ui = SimpleNamespace(lang='en', choose_timed=timed)
        for windows, service, fallback in (
            (False, 'active', 'tui_relay_guide_checkpoint'),
            (True, 'unsupported', 'tui_relay_guide_windows'),
        ):
            snapshot = ('checkpoint', service, False, False)
            shown.clear()
            clock[0] = now
            with (self.subTest(windows=windows), patch.object(cli, 'WINDOWS', windows),
                  patch.object(cli, '_tui_relay_supervisor_read', return_value=(snapshot, observation, None)),
                  patch.object(cli.time, 'time_ns', side_effect=lambda: clock[0] * 1000000)):
                cli.tui_relay_overview(lambda *_: (1, ''), ui)
                self.assertEqual(shown, [(cli.text('tui_relay_guide_broker', 'en'), 0), (cli.text(fallback, 'en'), 1)])

    def test_idle_relay_guide_rechecks_host_and_withdraws_stale_inventory(self):
        guide = cli.text('tui_relay_guide', 'en')
        choices = iter((1, (2,), 0, None, None))
        observed = []
        diagnostics = []
        overviews = []

        def choose(heading, items, *, status, selected, interval):
            if heading == guide:
                observed.append((tuple(items), status[0], selected, interval))
            else:
                overviews.append(tuple(status))
            return next(choices)

        initial = ('checkpoint', 'active', False, False)
        changed = ('quarantined', 'inactive', False, False)
        snapshots = [(initial, None, None), (changed, None, None), (changed, None, None)]
        ui = SimpleNamespace(lang='en', choose_timed=choose, show=lambda heading, body: diagnostics.append((heading, body)))
        with (patch.object(cli, 'WINDOWS', False),
              patch.object(cli, '_tui_relay_supervisor_read', side_effect=snapshots) as read):
            cli.tui_relay_overview(lambda *_: (1, ''), ui)

        self.assertEqual(read.call_count, 3)
        self.assertEqual(observed[0][0], (cli.text('tui_relay_diagnostics', 'en'),
                                          cli.text('tui_relay_journal', 'en'), cli.text('tui_relay_inventory', 'en'),
                                          cli.text('tui_relay_progress', 'en')))
        self.assertEqual(observed[0][3], 10)
        self.assertEqual(observed[1][0], (*observed[0][0][:2], cli.text('tui_relay_progress', 'en')))
        self.assertEqual(observed[1][2], 0)
        self.assertIn(cli.text('tui_relay_quarantined', 'en'), diagnostics[0][1])
        self.assertIn(cli.text('tui_relay_service_inactive', 'en'), diagnostics[0][1])
        self.assertIn(cli.text('tui_relay_quarantined', 'en'), ' '.join(overviews[1]))

    def test_idle_relay_guide_preserves_back_focus_after_host_change(self):
        guide = cli.text('tui_relay_guide', 'en')
        choices = iter((1, (4,), None, None))
        guide_focus = []

        def choose(heading, items, *, status, selected, interval):
            if heading == guide:
                guide_focus.append((tuple(items), selected))
            return next(choices)

        snapshots = [(('checkpoint', 'active', False, False), None, None),
                     (('quarantined', 'inactive', False, False), None, None),
                     (('quarantined', 'inactive', False, False), None, None)]
        ui = SimpleNamespace(lang='en', choose_timed=choose)
        with (patch.object(cli, 'WINDOWS', False),
              patch.object(cli, '_tui_relay_supervisor_read', side_effect=snapshots)):
            cli.tui_relay_overview(lambda *_: (1, ''), ui)

        self.assertEqual(len(guide_focus[0][0]), 4)
        self.assertEqual(len(guide_focus[1][0]), 3)
        self.assertEqual(guide_focus[1][1], 3)

    def test_relay_overview_malformed_data_does_not_replace_status_with_output(self):
        for code, output in ((1,'private error'), (0,'not JSON'), (0,'{"hostState":"working"}'),
                             (0,'{"hostState":[]}'), (0,'{"hostState":"checkpoint","mode":"running"}')):
            with self.subTest(code=code,output=output):
                self.assertEqual(cli.tui_relay_host_state(lambda *_: (code,output)),'unavailable')

    def test_relay_capacity_warnings_require_fresh_measured_limits(self):
        now = 1796000000000
        for windows in (False, True):
            for lang in ('ru', 'en'):
                with self.subTest(windows=windows,lang=lang):
                    metrics = {'profiles': {'value': 2, 'limit': 2}, 'externalProfiles': {'value': 1, 'limit': 0},
                               'queueBytes': {'value': 64, 'limit': 63}, 'attachmentBytes': {'value': 12},
                               'grantRecords': {'value': 4}, 'connections': {'value': 9, 'limit': 8}}
                    states = iter((('checkpoint', now-4999, metrics),
                                   ('checkpoint', now, {**metrics, 'attachmentBytes': {'value': 12, 'limit': 12}}),
                                   ('checkpoint', now-5000, metrics),
                                   ('quarantined', now, metrics),
                                   ('checkpoint', None, {})))
                    rendered = []

                    def execute(*command):
                        if command in (('tui-relay-overview',),('relay-authority','status')):
                            host, observed, values = next(states)
                            data = {'hostState': host}
                            if not windows:
                                data.update(supervisorState='active',startAllowed=host == 'checkpoint',mailboxReadiness='unverified')
                            if observed is not None:
                                data['runtimeObservation'] = {'observedAtMs': observed, 'metrics': values}
                                data['runtimeObservation']['disk'] = {
                                    'observedAtMs': now - 5100, 'expiresAtMs': now if observed == now else now + 50,
                                    'freeBytes': 0, 'minimum': 128, 'recovery': 256,
                                }
                            return 0,json.dumps(data)
                        if command == ('status',):
                            return 0,'{"installed":false}'
                        return 1,''

                    def choose(_heading,_items,*,status,selected):
                        rendered.append(status)
                        return 0 if len(rendered) < 5 else None

                    ui = SimpleNamespace(lang=lang,choose=choose)
                    with patch.object(cli,'WINDOWS',windows), patch.object(cli.sys,'platform','win32' if windows else 'linux'), \
                         patch.object(cli.time,'time_ns',return_value=now*1000000):
                        cli.tui_relay_overview(execute,ui)
                    at_limit, over_limit = (cli.text('tui_relay_'+state,lang) for state in ('at_limit','over_limit'))
                    def metric(name):
                        return cli.text('tui_relay_metric_'+name,lang)

                    self.assertIn(f'{metric("profiles")} 2 / 2 · {at_limit}',rendered[0])
                    self.assertIn(f'{metric("externalProfiles")} 1 / 0 · {over_limit}',rendered[0])
                    self.assertIn(f'{metric("queueBytes")} 64 / 63 · {over_limit}',rendered[0])
                    self.assertIn(f'{metric("connections")} 9 / 8 · {over_limit}',rendered[0])
                    self.assertTrue(any(cli.text('tui_relay_disk_low', lang) in line and '128' in line and '256' in line
                                        for line in rendered[0]))
                    self.assertIn(f'{metric("attachmentBytes")} 12',rendered[0])
                    self.assertIn(f'{metric("grantRecords")} 4',rendered[0])
                    self.assertIn(f'{metric("attachmentBytes")} 12 / 12 · {at_limit}',rendered[1])
                    self.assertFalse(any(cli.text('tui_relay_disk_low', lang) in line for line in rendered[1]))
                    for status in rendered[2:]:
                        self.assertNotIn(at_limit,'\n'.join(status))
                        self.assertNotIn(over_limit,'\n'.join(status))
                        self.assertIn(cli.text('tui_relay_live',lang),status)

    def test_relay_warning_thresholds_coalesce_only_current_measured_conditions(self):
        now = 1796000000000
        observation = {
            'observedAtMs': now,
            'state': {'health': 'degraded', 'reason': 'broker', 'pressure': 'constrained'},
            'metrics': {'profiles': {'value': 8, 'limit': 10}, 'externalProfiles': {'value': 4, 'limit': 5},
                        'connections': {'value': 8, 'limit': 10}, 'queueBytes': {'value': 84, 'limit': 100},
                        'attachmentBytes': {'value': 99}, 'grantRecords': {'value': 99, 'limit': 100}},
            'disk': {'observedAtMs': now, 'expiresAtMs': now + 100, 'freeBytes': 1000000, 'minimum': 128, 'recovery': 256},
        }
        settings = {'profilePercent': 80, 'loadPercent': 80, 'diskFreeMiB': 1}
        with patch.object(cli.time, 'time_ns', return_value=now * 1000000) as clock:
            for lang in ('ru', 'en'):
                with self.subTest(lang=lang):
                    conditions = tuple(cli.text('tui_relay_warning_' + label, lang)
                                       for label in ('broker', 'pressure', 'profiles', 'load', 'disk'))
                    warning = (cli.text('tui_relay_warnings', lang).format(conditions=' · '.join(conditions)),)
                    self.assertEqual(cli._tui_relay_warnings(observation, settings, lang), warning)
                    self.assertEqual(cli._tui_relay_warnings(observation, settings, lang), warning)
                    fixed = cli.text('tui_relay_warnings', lang).format(conditions=' · '.join(conditions[:2]))
                    self.assertEqual(cli._tui_relay_warnings(observation, cli._RELAY_WARNINGS_DEFAULTS, lang), (fixed,))
                    self.assertEqual(cli._tui_relay_warnings(observation | {'state': {}, 'metrics': {}, 'disk': None}, settings, lang), ())
            clock.return_value = (now + 100) * 1000000
            warning = cli._tui_relay_warnings(observation, settings, 'en')
            self.assertNotIn(cli.text('tui_relay_warning_disk', 'en'), warning[0])
            clock.return_value = (now + 5000) * 1000000
            self.assertEqual(cli._tui_relay_warnings(observation, settings, 'en'), ())

    def test_relay_warning_settings_require_confirmation_and_compare_saved_preferences(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'relay-warning-settings.json'
            preferences = lambda values=None, expected=None: cli._relay_warning_preferences(root, values, expected)
            initial = preferences()
            candidate = {'profilePercent': 80, 'loadPercent': 90, 'diskFreeMiB': 256}
            messages = []
            ui = SimpleNamespace(lang='en', show=lambda *args: messages.append(args))
            for values, approved in ((('80', None), True), (('101',), True), (('80', '90', '256'), False)):
                answers = iter(values)
                ui.prompt = lambda *_: next(answers)
                ui.approve = lambda *_: approved
                cli._tui_relay_edit_warnings(ui, preferences, initial)
                self.assertFalse(path.exists())
            answers = iter(('80', '90', '256'))
            ui.prompt = lambda *_: next(answers)
            ui.approve = lambda *_: True
            cli._tui_relay_edit_warnings(ui, preferences, initial)
            self.assertEqual(preferences(), candidate)
            self.assertIn(cli.text('tui_relay_warning_settings_saved', 'en'), messages[-1])
            answers = iter(('70', '70', '128'))
            cli._tui_relay_edit_warnings(ui, preferences, initial)
            self.assertEqual(preferences(), candidate)
            self.assertIn(cli.text('tui_relay_warning_settings_unavailable', 'en'), messages[-1])
            path.write_text('{"profilePercent":true,"loadPercent":90,"diskFreeMiB":0}', encoding='utf-8')
            with self.assertRaises(ValueError):
                preferences()

    def test_relay_warning_preferences_flow_from_resources_to_the_current_overview(self):
        now = 1796000000000
        lang = 'en'
        snapshot = ('checkpoint', 'active', False, False)
        observation = {'observedAtMs': now, 'metrics': {'profiles': {'value': 8, 'limit': 10}}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            choices = iter(('overview', 'preferences', 'back', 'exit'))
            answers = iter(('80', '0', '0'))

            def choose(title, items, *, status, **_):
                action = next(choices)
                if action == 'preferences':
                    self.assertEqual(title, cli.text('tui_relay_capacity_reference', lang))
                    return items.index(cli.text('tui_relay_warning_settings', lang))
                if action == 'back':
                    self.assertEqual(title, cli.text('tui_relay_capacity_reference', lang))
                    return None
                self.assertEqual(title, cli.text('tui_relay', lang))
                warning = cli.text('tui_relay_warnings', lang).format(conditions=cli.text('tui_relay_warning_profiles', lang))
                if action == 'overview':
                    self.assertNotIn(warning, status)
                    return items.index(cli.text('tui_relay_capacity_reference', lang))
                self.assertIn(warning, status)

            ui = SimpleNamespace(lang=lang, choose=choose, prompt=lambda *_: next(answers), approve=lambda *_: True, show=lambda *_: None)
            preferences = lambda values=None, expected=None: cli._relay_warning_preferences(root, values, expected)
            with (patch.object(cli, '_tui_relay_supervisor_read', return_value=(snapshot, observation, None)),
                  patch.object(cli.time, 'time_ns', return_value=now * 1000000)):
                cli.tui_relay_overview(lambda *_: (1, ''), ui, preferences)
            self.assertEqual(preferences()['profilePercent'], 80)

    def test_resource_menu_withdraws_stale_plan_when_relay_state_changes(self):
        lang = 'en'
        active = ('checkpoint', 'active', False, False)
        changed = ('quarantined', 'failed', False, False)
        reads = iter([(active, None, None), (changed, None, None), (changed, None, None)])
        menus = []

        def choose(title, items, *, status, selected, interval):
            menus.append((title, tuple(items), selected, tuple(status)))
            if len(menus) == 1:
                return items.index(cli.text('tui_relay_capacity_reference', lang))
            if len(menus) == 2:
                self.assertIn(cli.text('tui_relay_first_guided', lang), items)
                return (items.index(cli.text('tui_relay_first_guided', lang)),)
            if len(menus) == 3:
                self.assertNotIn(cli.text('tui_relay_first_guided', lang), items)
                self.assertEqual(selected, 0)
            return None

        ui = SimpleNamespace(lang=lang, choose_timed=choose, run=lambda *_: self.fail('stale action ran'),
                             show=lambda *_: self.fail('stale action offered'))
        with (patch.object(cli, 'WINDOWS', False),
              patch.object(cli, '_tui_relay_supervisor_read', side_effect=lambda *_: next(reads)),
              patch.object(cli, 'tui_status', return_value='Community working'),
              patch.object(cli, 'tui_relay_archive_actions', return_value={}),
              patch.object(cli, 'tui_relay_reset_action', return_value=None)):
            cli.tui_relay_overview(lambda *_: (1, ''), ui, lambda: {})
        self.assertIn(cli.text('tui_relay_quarantined', lang), menus[2][3][1])

    def test_resource_plan_rechecks_host_before_opening_guided_action(self):
        lang = 'en'
        active = ('checkpoint', 'active', False, False)
        changed = ('quarantined', 'failed', False, False)
        reads = iter([(active, None, None), (changed, None, None), (changed, None, None)])
        chosen = []
        displayed = []

        def choose(title, items, *, status, selected, interval):
            chosen.append(title)
            if len(chosen) == 1:
                return items.index(cli.text('tui_relay_capacity_reference', lang))
            if len(chosen) == 2:
                return items.index(cli.text('tui_relay_first_guided', lang))
            return None

        ui = SimpleNamespace(lang=lang, choose_timed=choose, run=lambda *_: self.fail('stale action ran'),
                             show=lambda title, message: displayed.append((title, message)))
        with (patch.object(cli, 'WINDOWS', False),
              patch.object(cli, '_tui_relay_supervisor_read', side_effect=lambda *_: next(reads)),
              patch.object(cli, 'tui_status', return_value='Community working'),
              patch.object(cli, 'tui_relay_archive_actions', return_value={}),
              patch.object(cli, 'tui_relay_reset_action', return_value=None),
              patch.object(cli, '_tui_relay_guided_first', side_effect=AssertionError('stale first plan opened'))):
            cli.tui_relay_overview(lambda *_: (1, ''), ui, lambda: {})
        self.assertEqual(displayed, [(cli.text('tui_relay_first_guided', lang),
                                      cli.text('tui_relay_action_changed', lang))])

    def test_relay_modes_expire_and_do_not_grant_supervisor_actions(self):
        now = 1796000000000
        for windows in (False, True):
            for lang in ('ru', 'en'):
                with self.subTest(windows=windows, lang=lang):
                    panels = []
                    states = iter((('checkpoint', now, None), ('checkpoint', now, 'paused-ingress'),
                                   ('checkpoint', now - 5000, 'paused-ingress'), ('quarantined', now, 'paused-ingress')))

                    def execute(*command):
                        if command in (('tui-relay-overview',), ('relay-authority', 'status')):
                            host, time_ms, mode = next(states)
                            result = {'hostState': host, 'runtimeObservation': dict(
                                observedAtMs=time_ms, metrics={}, state=dict(desiredMode='running',
                                    appliedMode=mode, health='unknown', pressure='unknown'))}
                            if not windows:
                                result |= {'supervisorState': 'active', 'startAllowed': host == 'checkpoint',
                                           'mailboxReadiness': 'unverified'}
                            return 0, json.dumps(result)
                        if command == ('status',):
                            return 0, '{"installed":false}'
                        return 1, ''

                    def choose(_heading, items, *, status, selected):
                        panels.append((items, status))
                        return 0 if len(panels) < 4 else None

                    with (patch.object(cli, 'WINDOWS', windows),
                          patch.object(cli.sys, 'platform', 'win32' if windows else 'linux'),
                          patch.object(cli.time, 'time_ns', return_value=now * 1000000)):
                        cli.tui_relay_overview(execute, SimpleNamespace(lang=lang, choose=choose))
                    for index, value in enumerate(('unknown', 'paused-ingress')):
                        items, status = panels[index]
                        self.assertIn(cli.text('tui_relay_modes', lang).format(
                            time=time.strftime('%H:%M:%S', time.gmtime(now // 1000)),
                            desired=cli.text('tui_relay_mode_running', lang),
                            applied=cli.text('tui_relay_mode_' + value, lang)), status)
                        self.assertIn(cli.text('tui_relay_delivery_unconfirmed', lang), status)
                        self.assertIn(cli.text('tui_relay_metrics_unavailable', lang), status)
                        self.assertEqual(cli.text('tui_relay_stop', lang) in items, not windows)
                    for _, status in panels[2:]:
                        self.assertIn(cli.text('tui_relay_live', lang), status)
                        self.assertFalse(any(cli.text('tui_relay_mode_paused-ingress', lang) in line for line in status))
                    self.assertNotIn(cli.text('tui_relay_restart', lang), panels[-1][0])

    def test_relay_capacity_reference_preserves_action_positions_and_only_reads(self):
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                calls, displayed, focus = [], [], []
                now = 1796000000000
                observed = now

                def execute(*command):
                    calls.append(command)
                    if command == ('status',):
                        return 0, '{"installed":false}'
                    if command == ('relay-authority', 'status'):
                        return 0, json.dumps(dict(hostState='checkpoint', supervisorState='active', startAllowed=True,
                                                  mailboxReadiness='unverified',
                                                  runtimeObservation={'observedAtMs': observed, 'metrics': {'connections': {'value': 9, 'limit': 8}}}))
                    if command == ('relay-authority', 'archive-status'):
                        return 0, '{"captureRuntime":null,"retryOperation":null}'
                    self.fail(f'unexpected Manager command: {command}')

                resources = cli.text('tui_relay_capacity_reference', lang)

                def choose(_title, items, *, status, selected):
                    nonlocal now
                    focus.append(selected)
                    self.assertEqual(items[3:], [cli.text('tui_relay_stop', lang), cli.text('tui_relay_restart', lang), resources])
                    if len(focus) == 1:
                        self.assertTrue(any('9 / 8' in line for line in status))
                        now += 5000
                        return items.index(resources)
                    self.assertFalse(any('9 / 8' in line for line in status))
                    return None

                ui = SimpleNamespace(lang=lang, choose=choose, show=lambda title, body: displayed.append((title, body)))
                with (patch.object(cli, 'WINDOWS', False), patch.object(cli.sys, 'platform', 'linux'),
                      patch.object(cli.time, 'time_ns', side_effect=lambda: now * 1_000_000)):
                    cli.tui_relay_overview(execute, ui)

                self.assertEqual(focus, [0, 5])
                self.assertGreaterEqual(calls.count(('relay-authority', 'status')), 2)
                self.assertTrue(all(call in (('relay-authority', 'status'), ('status',),
                    ('relay-authority', 'archive-status')) for call in calls))
                self.assertEqual(len(displayed), 1)
                self.assertEqual(displayed[0][0], resources)
                body = displayed[0][1]
                for key in ('tui_relay_capacity_planning', 'tui_relay_metrics_unavailable',
                            'tui_relay_connections_unavailable', 'tui_relay_disk_unavailable'):
                    self.assertIn(cli.text(key, lang), body)

    def test_relay_capacity_panel_uses_only_fresh_reported_metrics(self):
        now = 1796000000000
        observation = {'observedAtMs': now, 'metrics': {
            'profiles': {'value': 8, 'limit': 10}, 'queueBytes': {'value': 512},
        }}
        with patch.object(cli.time, 'time_ns', return_value=now * 1000000):
            for lang in ('ru', 'en'):
                with self.subTest(lang=lang):
                    body = cli._tui_relay_capacity_reference(observation, lang)
                    self.assertIn(f"{cli.text('tui_relay_metric_profiles', lang)} 8 / 10", body)
                    self.assertIn(f"{cli.text('tui_relay_metric_queueBytes', lang)} 512", body)
                    self.assertNotIn(f"{cli.text('tui_relay_metric_queueBytes', lang)} 512 /", body)
        with patch.object(cli.time, 'time_ns', return_value=(now + 5000) * 1000000):
            self.assertIn(cli.text('tui_relay_metrics_unavailable', 'en'),
                          cli._tui_relay_capacity_reference(observation, 'en'))

    def test_windows_tui_reads_relay_and_recovery_without_service_control(self):
        output = io.StringIO()
        commands = []
        operation = 'a' * 64

        def execute(*command):
            commands.append(command)
            if command == ('tui-relay-overview',):
                return 0, '{"hostState":"quarantined"}'
            if command == ('tui-relay-reset-progress',):
                return 0, json.dumps({'available': True, 'current': {'id': operation, 'generation': 'b' * 64},
                                      'lastConfirmed': None})
            self.assertEqual(command,('status',))
            return 0,'{"installed":false}'

        with patch.object(cli,'WINDOWS',True), patch('builtins.input',side_effect=['7','3','0','0','0']), contextlib.redirect_stdout(output):
            self.assertEqual(cli.tui('en',execute),0)
        self.assertIn('DM Relay',output.getvalue())
        self.assertIn(cli.text('tui_relay_service_unsupported','en'),output.getvalue())
        self.assertNotIn(cli.text('tui_relay_start','en'),output.getvalue())
        self.assertIn(cli.text('tui_relay_quarantined','en'),output.getvalue())
        self.assertIn(cli.text('tui_relay_progress_unknown','en'),output.getvalue())
        self.assertIn(operation,output.getvalue())
        self.assertEqual([command for command in commands if command != ('status',)],
                         [('tui-relay-overview',), ('tui-relay-reset-progress',), ('tui-relay-overview',)])

    def test_relay_overview_confirms_refreshes_and_rechecks_scoped_service_actions(self):
        def snapshot(host,service,allowed):
            return dict(hostState=host,supervisorState=service,startAllowed=allowed,mailboxReadiness='unverified')

        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                genesis = snapshot('transition','inactive',True)
                active = snapshot('checkpoint','active',True)
                quarantined = snapshot('quarantined','active',False)
                stopped = snapshot('quarantined','inactive',False)
                snapshots = iter((genesis,genesis,active,active,active,quarantined,quarantined,quarantined,stopped))
                commands, shown, prompts = [], [], []
                selections = iter((('start',),('stop','restart'),('stop','restart'),('stop',),()))
                choices = iter((3,4,4,3,None))

                def execute(*command):
                    if command == ('relay-authority','status'):
                        return 0,json.dumps(next(snapshots))
                    if command == ('relay-authority','archive-status'):
                        return 0,'{"captureRuntime":null,"retryOperation":null}'
                    if command == ('relay-authority','reset-proposal'):
                        return 1,''
                    self.assertEqual(command,('status',))
                    return 0,'{"installed":false}'

                def choose(_heading,items,*,status,selected):
                    self.assertEqual(items[3:-1],[cli.text('tui_relay_'+action,lang) for action in next(selections)])
                    self.assertEqual(items[-1], cli.text('tui_relay_capacity_reference', lang))
                    self.assertIn(cli.text('tui_relay_live',lang),status)
                    return next(choices)

                ui = SimpleNamespace(lang=lang,choose=choose,approve=lambda _label, prompt: prompts.append(prompt) or True,
                                     run=lambda heading,command: commands.append(command),
                                     show=lambda heading,message: shown.append(message))
                with patch.object(cli.sys,'platform','linux'), patch.object(cli,'WINDOWS',False):
                    cli.tui_relay_overview(execute,ui)
                self.assertEqual(commands,[('relay-authority','start'),('relay-authority','restart'),('relay-authority','stop')])
                self.assertEqual(shown,[cli.text('tui_relay_action_changed',lang)])
                self.assertIn(cli.text('tui_relay_start_confirm', lang), prompts)
                self.assertIn(cli.text('tui_relay_stop_confirm', lang), prompts)
                self.assertIn(cli.text('tui_relay_restart_confirm', lang), prompts)
                self.assertNotEqual(cli.text('tui_relay_restart_confirm', lang), cli.text('tui_relay_start_confirm', lang))

    def test_relay_registration_is_separate_from_start_and_rechecks_authority(self):
        ready = dict(hostState='checkpoint',supervisorState='unregistered',startAllowed=False,
                     registerAllowed=True,mailboxReadiness='unverified')
        denied = dict(ready,hostState='quarantined',registerAllowed=False)
        registered = dict(ready,supervisorState='inactive',registerAllowed=False,startAllowed=True)
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                snapshots = iter((ready,denied,denied,ready,ready,registered))
                commands = []

                def execute(*command):
                    commands.append(command)
                    if command == ('relay-authority','status'):
                        return 0,json.dumps(next(snapshots))
                    if command == ('relay-authority','register'):
                        return 0,''
                    if command == ('relay-authority','archive-status'):
                        return 0,'{"captureRuntime":null,"retryOperation":null}'
                    if command == ('relay-authority','reset-proposal'):
                        return 1,''
                    self.assertEqual(command,('status',))
                    return 0,'{"installed":false}'

                # First cancel. The next confirmation loses authority; no command runs.
                # A later read shows qualified registration again. Register once and exit.
                choices = ['7','4','no','4','yes','','1','4','yes','','0','0']
                with patch.object(cli.sys,'platform','linux'), patch.object(cli,'WINDOWS',False), \
                     patch.object(sys.stdin,'isatty',return_value=True), patch('builtins.input',side_effect=choices), \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(cli.tui(lang,execute),0)

                self.assertEqual([c for c in commands if c not in (('status',),('relay-authority','status'),
                                                                   ('relay-authority','archive-status'),('relay-authority','reset-proposal'))],
                                 [('relay-authority','register')])
                screen = output.getvalue()
                for key in ('tui_relay_register_confirm','tui_relay_action_changed','tui_relay_registration_finished',
                            'tui_relay_start','tui_relay_live'):
                    self.assertIn(cli.text(key,lang),screen)

    def test_relay_legacy_or_contradictory_status_cannot_authorize_registration(self):
        legacy = dict(hostState='checkpoint',supervisorState='unregistered',startAllowed=False,
                      mailboxReadiness='unverified')
        for result in (legacy,dict(legacy,registerAllowed='true'),
                       dict(legacy,registerAllowed=True,startAllowed=True),
                       dict(legacy,registerAllowed=True,supervisorState='active'),
                       dict(legacy,registerAllowed=True,hostState='quarantined')):
            with self.subTest(result=result), patch.object(cli.sys,'platform','linux'), patch.object(cli,'WINDOWS',False):
                def execute(*command):
                    if command == ('relay-authority','status'):
                        return 0,json.dumps(result)
                    self.assertEqual(command,('tui-relay-overview',))
                    return 0,'{"hostState":"checkpoint"}'

                self.assertNotIn('register',cli.tui_relay_supervisor_actions(cli.tui_relay_supervisor_snapshot(execute)))

    def test_relay_archive_menu_confirms_and_rechecks_exact_runtime_or_operation(self):
        initial = 'a' * 32
        for lang in ('ru', 'en'):
            for service, action, flag, field in (
                ('active', 'checkpoint-room', '--runtime-id', 'captureRuntime'),
                ('inactive', 'publish-room-checkpoint', '--checkpoint', 'retryOperation'),
            ):
                for confirm, latest, run_expected in (
                    (False, initial, False), (True, 'b' * 32, False), (True, initial, True),
                ):
                    with (self.subTest(lang=lang, service=service, confirm=confirm, latest=latest),
                          patch.object(cli.sys,'platform','linux'), patch.object(cli,'WINDOWS',False)):
                        values = iter((initial, latest, latest))
                        chosen = []
                        mutations = []
                        displayed = []
                        status = dict(hostState='checkpoint', supervisorState=service, startAllowed=True,
                                      registerAllowed=False, mailboxReadiness='unverified')

                        def execute(*command):
                            if command == ('relay-authority','status'):
                                return 0,json.dumps(status)
                            if command == ('relay-authority','archive-status'):
                                snapshot = {'captureRuntime': None, 'retryOperation': None}
                                snapshot[field] = next(values)
                                return 0,json.dumps(snapshot)
                            if command == ('relay-authority','reset-proposal'):
                                return 1,''
                            self.assertEqual(command,('status',))
                            return 0,'{"installed":false}'

                        def choose(_heading, items, **_options):
                            if chosen:
                                return None
                            selected = items.index(cli.text('tui_relay_'+action,lang))
                            chosen.append(selected)
                            return selected

                        def approve(_label, message):
                            expected = cli.text('tui_relay_'+action+'_confirm',lang)
                            self.assertEqual(message, expected.format(operation=initial))
                            return confirm

                        ui = SimpleNamespace(lang=lang, choose=choose, approve=approve,
                                             show=lambda _label, message: displayed.append(message),
                                             run=lambda _label, command: mutations.append(command))
                        cli.tui_relay_overview(execute, ui)
                        expected = [('relay-authority',action,flag,initial,'--yes')] if run_expected else []
                        self.assertEqual(mutations, expected)
                        self.assertEqual(displayed, [cli.text('tui_relay_action_changed',lang)] if confirm and not run_expected else [])

    def test_relay_reset_review_requires_confirmation_and_rechecks_exact_proposal(self):
        proposal, generation = 'a' * 64, 'b' * 64
        for lang in ('ru', 'en'):
            for decision in ('approve', 'cancel', 'changed', 'unavailable'):
                with (self.subTest(lang=lang, decision=decision), patch.object(cli.sys, 'platform', 'linux'),
                      patch.object(cli, 'WINDOWS', False)):
                    reads, actions, messages = [], [], []
                    status = dict(hostState='quarantined', supervisorState='inactive', startAllowed=False,
                                  registerAllowed=False, mailboxReadiness='unverified')

                    def execute(*command):
                        if command == ('relay-authority', 'status'):
                            return 0, json.dumps(status)
                        if command == ('relay-authority', 'reset-proposal'):
                            reads.append(command)
                            if len(reads) > 1 and decision == 'unavailable':
                                return 1, 'private platform evidence'
                            latest = 'c' * 64 if len(reads) > 1 and decision == 'changed' else proposal
                            return 0, json.dumps(dict(proposal=latest, mode='new', previousGeneration=generation))
                        self.assertEqual(command, ('status',))
                        return 0, '{"installed":false}'

                    picked = []
                    def choose(_title, items, **_options):
                        if picked:
                            return None
                        picked.append(items)
                        return items.index(cli.text('tui_relay_reset-generation', lang))

                    def approve(_label, message):
                        self.assertEqual(message, cli.text('tui_relay_reset-generation_confirm', lang).format(generation=generation))
                        return decision != 'cancel'

                    ui = SimpleNamespace(lang=lang, choose=choose, approve=approve, run=lambda _, command: actions.append(command),
                                         show=lambda _, message: messages.append(message))
                    cli.tui_relay_overview(execute, ui)
                    expected = [('relay-authority','reset-confirmed','--proposal',proposal,'--yes')] if decision == 'approve' else []
                    self.assertEqual(actions, expected)
                    self.assertEqual(messages, [cli.text('tui_relay_action_changed', lang)] if decision in ('changed', 'unavailable') else [])
                    if decision == 'cancel':
                        self.assertEqual(len(reads), 1)

    def test_relay_reset_hidden_on_unsupported_host_or_stale_response(self):
        valid = dict(proposal='a' * 64, mode='new', previousGeneration='b' * 64)
        never = lambda *_: self.fail('unexpected reset proposal read')
        with patch.object(cli.sys, 'platform', 'linux'), patch.object(cli, 'WINDOWS', False):
            for example in (('quarantined', 'active'), ('quarantined', 'unsupported'), ('unavailable', 'inactive')):
                self.assertIsNone(cli.tui_relay_reset_action(never, (*example, False, False)))
            for result in (valid | {'proposal': 'old'}, valid | {'mode': 'active'}, valid | {'unexpected': 'extra'}):
                self.assertIsNone(cli.tui_relay_reset_action(lambda *_: (0, json.dumps(result)), ('quarantined', 'inactive', False, False)))
            self.assertIsNone(cli.tui_relay_reset_action(lambda *_: (0, json.dumps(valid)), ('checkpoint', 'failed', False, False)))
            self.assertEqual(cli.tui_relay_reset_action(lambda *_: (0, json.dumps(valid | {'mode': 'resume'})),
                                                       ('checkpoint', 'inactive', False, False))[0], 'resume-generation')
        with patch.object(cli, 'WINDOWS', True):
            self.assertIsNone(cli.tui_relay_reset_action(never, ('quarantined', 'inactive', False, False)))
        command = ('relay-authority','reset-confirmed','--proposal','a' * 64,'--yes')
        self.assertEqual(cli.tui_result('en', 1, '{"status":"conditions-changed"}', command), cli.text('tui_relay_action_changed', 'en'))

    def test_relay_archive_result_keeps_operation_and_never_echoes_host_errors(self):
        command = ('relay-authority','checkpoint-room','--runtime-id','a'*32,'--yes')
        operation = 'b' * 32
        for outcome, code in (('published',0), ('retired',1), ('retirement-unconfirmed',1)):
            result = json.dumps({'status':outcome,'checkpointOperation':operation})
            self.assertIn(operation, cli.tui_result('en',code,result,command))
        self.assertEqual(cli.tui_result('en',1,'internal host detail',command),
                         cli.text('tui_relay_archive_unconfirmed','en'))

    def test_terminal_community_recovery_confirms_same_prepared_candidate(self):
        operation = 'a' * 32
        receipt = 'b' * 64
        status = dict(hostState='checkpoint', supervisorState='inactive', startAllowed=True,
                      registerAllowed=False, mailboxReadiness='unverified')
        for lang in ('ru', 'en'):
            for phase, action, flags in (
                ('unprepared', 'prepare-room-candidate', ()),
                ('importing', 'prepare-room-candidate', ()),
                ('prepared', 'verify-room-candidate', ('--verify-only',)),
                ('prepared', 'select-room-candidate', ('--select-community','--yes','--candidate-receipt',receipt)),
            ):
                for decision in ('cancel','approve','changed'):
                    with (self.subTest(lang=lang, action=action, decision=decision, phase=phase),
                          patch.object(cli,'WINDOWS',False), patch.object(cli.sys,'platform','linux')):
                        picked = []
                        archives = []
                        shown = []
                        ran = []

                        def execute(*command):
                            if command == ('relay-authority','status'):
                                return 0,json.dumps(status)
                            if command == ('relay-authority','archive-status'):
                                archives.append(command)
                                changed = decision == 'changed' and len(archives) > 1
                                current = {'phase':phase,'receipt':None if phase == 'unprepared' else receipt}
                                if changed and action == 'select-room-candidate':
                                    current['receipt'] = 'c' * 64
                                return 0,json.dumps(dict(captureRuntime=None, retryOperation='d' * 32 if changed and
                                                         action != 'select-room-candidate' else operation, candidate=current))
                            if command == ('relay-authority','reset-proposal'):
                                return 1,''
                            self.assertEqual(command,('status',))
                            return 0,'{"installed":false}'

                        def choose(_title, items, **_options):
                            if picked:
                                return None
                            picked.append(True)
                            return items.index(cli.text('tui_relay_'+action,lang))

                        def approve(_label, prompt):
                            self.assertEqual(prompt, cli.text('tui_relay_'+action+'_confirm',lang).format(operation=operation))
                            return decision != 'cancel'

                        ui = SimpleNamespace(lang=lang, choose=choose, approve=approve,
                                             show=lambda _label, message: shown.append(message),
                                             run=lambda _label, command: ran.append(command))
                        cli.tui_relay_overview(execute, ui)
                        expected = [('relay-authority','room-candidate','--checkpoint',operation,*flags)] if decision == 'approve' else []
                        self.assertEqual(ran, expected)
                        self.assertEqual(shown, [cli.text('tui_relay_action_changed',lang)] if decision == 'changed' else [])

    def test_candidate_result_uses_the_requested_operation_and_action(self):
        operation = 'a' * 32
        for flags, status, label in (((), 'prepared', 'prepared'), (('--verify-only',), 'prepared', 'verified'),
                                     (('--select-community','--yes'), 'selected', 'selected')):
            command = ('relay-authority','room-candidate','--checkpoint',operation,*flags)
            result = {'status':status,'checkpointOperation':operation,'selected':status == 'selected'}
            self.assertEqual(cli.tui_result('en',0,json.dumps(result),command),
                             cli.text('tui_relay_candidate_'+label,'en').format(operation=operation))
            result['checkpointOperation'] = 'b' * 32
            self.assertEqual(cli.tui_result('en',0,json.dumps(result),command), cli.text('tui_relay_candidate_unconfirmed','en'))

    def test_relay_reset_progress_matches_current_and_historical_result_in_both_languages(self):
        current = {'id':'a'*64,'generation':'b'*64}
        snapshot = {'available':True,'current':current,'lastConfirmed':{**current,'recordedAtMs':1700000000000}}
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                def execute(*command):
                    self.assertEqual(command,('tui-relay-reset-progress',))
                    return 0,json.dumps(snapshot)

                body = cli.tui_relay_reset_progress(lang,execute)
                self.assertLess(body.index(cli.text('tui_relay_progress_current',lang)),
                                body.index(cli.text('tui_relay_progress_last',lang)))
                self.assertIn(cli.text('tui_relay_progress_matching',lang),body)
                self.assertNotIn(cli.text('tui_relay_progress_unknown',lang),body)
                self.assertEqual(body.splitlines().count(current['id']),2)
                self.assertIn('2023-11-14 22:13 UTC',body)
                self.assertIn(cli.text('tui_relay_live',lang),body)

                drawn = {}
                screen = SimpleNamespace(dimensions=lambda: (24,80),clear=drawn.clear,refresh=lambda: None,
                                         draw=lambda row,_column,line,_style: drawn.update({row:line}),
                                         read=lambda: ('back',-1,-1))
                cli.tui_panel(screen,lang,cli.text('tui_relay_progress',lang),body,(cli.text('tui_back',lang),))
                self.assertEqual(list(drawn.values()).count(current['id']),2)
                self.assertEqual(list(drawn.values()).count(current['generation']),2)
                self.assertEqual(drawn[23],cli.text('tui_back',lang))

    def test_relay_progress_distinguishes_retained_result_from_unavailable_lookup(self):
        selected = {'id': 'a' * 64, 'generation': 'c' * 64, 'recordedAtMs': 1700000000000}
        newer = {'available': True, 'current': {'id': 'b' * 64, 'generation': 'd' * 64},
                 'lastConfirmed': None}
        for lang in ('ru', 'en'):
            with self.subTest(lang=lang):
                confirmed = cli._tui_relay_progress_body(lang, (newer['current'], None), selected['id'], selected)
                unavailable = cli._tui_relay_progress_body(lang, (newer['current'], None), selected['id'],
                                                            lookup_unavailable=True)
                self.assertIn(cli.text('tui_relay_progress_historical', lang), confirmed)
                self.assertIn(cli.text('tui_relay_progress_unavailable', lang), unavailable)
                self.assertNotIn(cli.text('tui_relay_progress_not_retained', lang), unavailable)

    def test_relay_progress_keeps_selected_id_across_new_operations_and_missing_evidence(self):
        selected = {'id':'a'*64,'generation':'c'*64}
        later = {'id':'b'*64,'generation':'d'*64}
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                # Each language gets the same sequence of verified snapshots.
                sequence = iter((
                    {'available':True,'current':selected,'lastConfirmed':None},
                    {'available':True,'current':later,'lastConfirmed':{**selected,'recordedAtMs':1700000000000}},
                    {'available':True,'current':later,'lastConfirmed':{**later,'recordedAtMs':1700000001000}},
                    {'available':False,'current':None,'lastConfirmed':None},
                ))
                bodies = []
                def execute(*command):
                    if command == ('tui-relay-reset-result', selected['id']):
                        return 0, 'null'
                    self.assertEqual(command,('tui-relay-reset-progress',))
                    return 0,json.dumps(next(sequence))
                def choose(_heading,_items,**kwargs):
                    bodies.append('\n'.join(kwargs['status']))
                    return (0,) if len(bodies) < 4 else None
                ui = SimpleNamespace(lang=lang,choose_timed=choose)
                cli.tui_relay_progress_screen(execute,ui)
                self.assertEqual(len(bodies),4)
                self.assertTrue(all(selected['id'] in body and later['id'] not in body for body in bodies))
                self.assertIn(cli.text('tui_relay_progress_unknown',lang),bodies[0])
                self.assertIn(cli.text('tui_relay_progress_historical',lang),bodies[1])
                self.assertIn(cli.text('tui_relay_progress_not_retained',lang),bodies[2])
                self.assertIn(cli.text('tui_relay_progress_unavailable',lang),bodies[3])

    def test_invalid_or_unavailable_recovery_snapshot_does_not_make_claims(self):
        current = {'id':'a'*64,'generation':'b'*64}
        cases = [(1,'private error'), (0,'not JSON'),
                 (0,json.dumps({'available':False,'current':current,'lastConfirmed':None})),
                 (0,json.dumps({'available':True,'current':current,
                               'lastConfirmed':{**current,'generation':'c'*64,'recordedAtMs':1700000000000}}))]
        for code,output in cases:
            with self.subTest(code=code,output=output):
                body = cli.tui_relay_reset_progress('en',lambda *_: (code,output))
                self.assertIn(cli.text('tui_relay_progress_unavailable','en'),body)
                self.assertNotIn(current['id'],body)

    @unittest.skipUnless(sys.platform == 'linux','Requires the Linux Manager entry point')
    def test_linux_tui_entry_reads_uninstalled_host_state(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(output), \
             patch.object(sys.stdin,'isatty',return_value=True), patch.object(output,'isatty',return_value=True), \
             patch.object(cli,'admin',return_value=True), patch.object(cli,'fullscreen_tui',cli.tui), \
             patch('builtins.input',side_effect=['7','3','0','0','0']):
            args = ['--root',root,'--lang','en','--no-systemd']
            self.assertEqual(cli.main([*args,'tui']),0)
            directory = Path(root)/'var/lib/pawtalk-manager'
            self.assertEqual({entry.name for entry in directory.iterdir()},{'operation.lock'})
        self.assertIn('Host record: Server is not installed',output.getvalue())
        self.assertIn('Relay mode, intake and delivery are unconfirmed.',output.getvalue())
        self.assertIn('No current operation found in the journal.',output.getvalue())
        self.assertIn('No confirmed recovery record found.',output.getvalue())

    def test_requires_interactive_terminal_and_admin(self):
        with tempfile.TemporaryDirectory() as root, patch.object(cli,'WINDOWS',False):
            for admin,message in [(True,'Use an interactive terminal'),(False,'Run with sudo/root')]:
                with self.subTest(admin=admin), patch.object(cli,'admin',return_value=admin), \
                     patch.object(sys.stdin,'isatty',return_value=False), contextlib.redirect_stderr(io.StringIO()) as error:
                    self.assertEqual(cli.main(['--root',root,'--lang','en','tui']),1)
                    self.assertIn(message,error.getvalue())
                    self.assertFalse((Path(root)/'var/lib/pawtalk-manager/operation.lock').exists())


if __name__ == '__main__':
    unittest.main()
