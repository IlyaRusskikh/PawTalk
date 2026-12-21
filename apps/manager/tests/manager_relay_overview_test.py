import hashlib
from contextlib import ExitStack
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import cli, release
from pawtalk_manager.config import lock
from pawtalk_manager.controller import read_relay_overview, read_windows_relay_overview, read_windows_relay_control_scope
from pawtalk_manager.relay_operations import read_relay_operations


class RelayOverviewTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name) / 'manager'
        self.project = 'pawtalk-' + '1' * 12
        self.digest = 'sha256:' + '2' * 64
        self.installed = {
            'project': self.project, 'volume': self.project, 'image': release.IMAGE + '@' + self.digest,
        }
        self.head = {'revision': 1, 'operation': '3' * 64, 'digest': '4' * 64}
        self.successor = {'revision': 2, 'operation': '5' * 64, 'digest': '6' * 64}
        self.authority = {'relayId': '7' * 64, 'generation': '8' * 64, 'committed': self.head, 'pending': None}
        allowlist = patch.dict(release.RELAY_RECOVERY_ARTIFACTS['compose'], {self.digest: 2})
        allowlist.start()
        self.addCleanup(allowlist.stop)

    def write(self, name, record):
        self.directory.mkdir(exist_ok=True)
        (self.directory / name).write_text(json.dumps(record), encoding='utf-8')

    def floor(self, **overrides):
        self.write(release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': self.project})
        self.write(release.FLOOR_FILE, {'schema': 2, 'project': self.project, 'minimumProtocol': 2,
                                       'authority': self.authority | overrides})

    def check(self, state):
        self.assertEqual(read_relay_overview(self.directory), {'hostState': state})

    def test_absence_and_unprovisioned_installation(self):
        self.check('not-installed')
        self.assertFalse(self.directory.exists())
        self.write('installed.json', self.installed)
        self.check('not-configured')
        self.write('installed.json', self.installed | {'relayRecoveryActivated': True})
        self.check('unavailable')

    def test_checkpoint_transition_and_quarantine_are_independent_host_facts(self):
        self.write('installed.json', self.installed)
        self.floor()
        self.check('checkpoint')
        self.floor(genesisAvailable=True)
        self.check('transition')
        self.floor(pending=self.successor)
        self.check('transition')
        self.floor(pending=self.successor, quarantined=True)
        self.check('quarantined')
        self.floor(quarantined=True, reset={'relayId': '7' * 64, 'generation': '9' * 64,
                                            'head': self.head, 'phase': 'issued'})
        self.check('quarantined')

    def test_malformed_or_mismatched_authority_is_unavailable(self):
        self.write('installed.json', self.installed)
        cases = [
            {'quarantined': False}, {'committed': None}, {'pending': self.head},
            {'genesisAvailable': True, 'pending': self.successor}, {'reset': {}},
            {'quarantined': True, 'reset': {}}, {'relayId': 'invalid'},
        ]
        for invalid in cases:
            with self.subTest(invalid=invalid):
                self.floor(**invalid)
                self.check('unavailable')
        self.floor()
        self.write('installed.json', self.installed | {'image': release.IMAGE + '@sha256:' + 'a' * 64})
        self.check('unavailable')
        self.write('installed.json', self.installed)
        (self.directory / release.RELAY_PROVISIONED_FILE).unlink()
        self.check('unavailable')

    def test_orphaned_floor_marker_and_locked_snapshot_are_unavailable(self):
        self.floor()
        self.check('unavailable')
        (self.directory / release.FLOOR_FILE).unlink()
        self.check('unavailable')
        self.write('installed.json', self.installed)
        self.floor()
        with lock(self.directory / 'operation.lock', timeout=0):
            self.check('unavailable')
        self.check('checkpoint')

    def test_legacy_floor_is_unavailable(self):
        self.write('installed.json', self.installed)
        self.write(release.FLOOR_FILE, {'schema': 1, 'project': self.project, 'minimumProtocol': 2})
        self.check('unavailable')

    def test_conflicting_lock_path_is_unavailable(self):
        self.write('installed.json', self.installed)
        unrelated = self.directory / 'unrelated'
        unrelated.write_bytes(b'private fixture')
        os.link(unrelated, self.directory / 'operation.lock')
        self.check('unavailable')
        self.assertEqual(unrelated.read_bytes(), b'private fixture')

    def test_windows_overview_qualifies_only_windows_artifact_and_projects_history(self):
        checksum = 'b' * 64
        windows_installed = self.installed | {'windows': {'sha256': checksum}}
        empty = {'available': True, 'current': None, 'lastConfirmed': None}
        unavailable = {'hostState': 'unavailable', 'recovery': empty | {'available': False}}
        self.assertEqual(read_windows_relay_overview(self.directory), {'hostState': 'not-installed', 'recovery': empty})
        self.write('installed.json', windows_installed)
        self.assertEqual(read_windows_relay_overview(self.directory), {'hostState': 'not-configured', 'recovery': empty})
        self.floor(quarantined=True)
        # The same installation qualifies as Compose but requires its own Windows package approval.
        self.assertEqual(read_windows_relay_overview(self.directory), unavailable)
        outcome = {'schema': 1, 'project': self.project, 'relayId': self.authority['relayId'],
                   'generation': self.authority['generation'], 'operationId': self.head['operation'],
                   'recordedAtMs': 1700000000000}
        self.write('relay-reset-result.json', outcome)
        controller = SimpleNamespace(directory=self.directory)
        with patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {checksum: 2}):
            expected = empty | {'lastConfirmed': {'id': outcome['operationId'], 'generation': outcome['generation'],
                                                   'recordedAtMs': outcome['recordedAtMs']}}
            self.assertEqual(cli.desktop_execute(controller, 'relay-overview', {}),
                             {'hostState': 'quarantined', 'recovery': expected,
                              'warningSettings': {'profilePercent': 0, 'loadPercent': 0, 'diskFreeMiB': 0}})
            def check_terminal(lang, execute, warning_preferences):
                self.assertEqual(lang, 'en')
                self.assertEqual(cli.tui_relay_supervisor_snapshot(execute), ('quarantined', 'unsupported', False, False))
                self.assertIn(outcome['operationId'], cli.tui_relay_reset_progress(lang, execute))
                initial = warning_preferences()
                self.assertEqual(initial, {'profilePercent': 0, 'loadPercent': 0, 'diskFreeMiB': 0})
                current = warning_preferences(initial | {'profilePercent': 75}, initial)
                self.assertEqual(warning_preferences(), current)
                return 0

            controller.root = self.directory.parent
            args = SimpleNamespace(lang='en', no_systemd=False)
            with (patch.object(cli,'WINDOWS',True), patch.object(cli.sys.stdin,'isatty',return_value=True),
                  patch.object(cli.sys.stdout,'isatty',return_value=True),
                  patch.object(cli,'fullscreen_tui',side_effect=check_terminal)):
                self.assertEqual(cli.tui_main(args,'en',controller),0)
            with self.assertRaisesRegex(ValueError, 'Invalid Relay overview request'):
                cli.desktop_execute(controller, 'relay-overview', {'path': 'ignored'})
            with lock(self.directory / 'operation.lock', timeout=0):
                self.assertEqual(read_windows_relay_overview(self.directory), unavailable)
            (self.directory / 'relay-reset-operation.json').write_text('{', encoding='utf-8')
            self.assertEqual(read_windows_relay_overview(self.directory),
                             {'hostState': 'quarantined', 'recovery': empty | {'available': False}})
            self.write('installed.json', windows_installed | {'localPackage': checksum})
            self.assertEqual(read_windows_relay_overview(self.directory), unavailable)

    def test_native_windows_control_scope_requires_clean_floor_and_native_evidence(self):
        checksum = 'b' * 64
        self.write('installed.json', self.installed | {'windows': {'sha256': checksum}})
        self.floor()
        self.assertIsNone(read_windows_relay_control_scope(self.directory))
        (self.directory / 'relay-host-authority').mkdir()
        scope = read_windows_relay_control_scope(self.directory)
        self.assertEqual(read_windows_relay_overview(self.directory)['hostState'], 'checkpoint')
        self.assertEqual(scope['project'], self.project)
        self.assertEqual(scope['relayId'], self.authority['relayId'])
        self.assertEqual(scope['generation'], self.authority['generation'])
        self.assertEqual(scope['head'], self.head)
        self.assertEqual(scope['stateBinding'], hashlib.sha256((self.directory / 'installed.json').read_bytes()).hexdigest())
        self.floor(pending=self.successor)
        self.assertIsNone(read_windows_relay_control_scope(self.directory))
        self.assertEqual(read_windows_relay_overview(self.directory)['hostState'], 'transition')
        self.floor(quarantined=True)
        self.assertIsNone(read_windows_relay_control_scope(self.directory))
        self.assertEqual(read_windows_relay_overview(self.directory)['hostState'], 'quarantined')
        self.floor()
        self.write('transaction.json', {'schema': 1})
        self.assertIsNone(read_windows_relay_control_scope(self.directory))
        (self.directory / 'transaction.json').unlink()
        with lock(self.directory / 'operation.lock', timeout=0):
            self.assertIsNone(read_windows_relay_control_scope(self.directory))
        entered = threading.Event()
        def hold_briefly():
            with lock(self.directory / 'operation.lock', timeout=1):
                entered.set()
                time.sleep(0.15)
        holder = threading.Thread(target=hold_briefly)
        holder.start()
        try:
            self.assertTrue(entered.wait(1))
            self.assertEqual(read_windows_relay_control_scope(self.directory, timeout=1), scope)
        finally:
            holder.join(timeout=2)
        self.assertFalse(holder.is_alive())

    def test_desktop_relay_warning_preferences_share_tui_state_and_refuse_changed_values(self):
        controller = SimpleNamespace(directory=self.directory, state_file=self.directory / 'installed.json')
        initial = {'profilePercent': 0, 'loadPercent': 0, 'diskFreeMiB': 0}
        desktop = {'profilePercent': 80, 'loadPercent': 90, 'diskFreeMiB': 512}
        terminal = desktop | {'diskFreeMiB': 256}
        request = json.dumps({'values': desktop, 'expected': initial}).encode()

        def action(name, raw, *, authorized=True):
            output = io.StringIO()
            with (patch.object(cli, 'WINDOWS', True), patch.object(cli, 'admin', return_value=authorized),
                  patch.object(cli, 'protect') as protect, patch.object(cli, 'Controller', return_value=controller),
                  patch.object(cli.sys, 'stdin', SimpleNamespace(buffer=io.BytesIO(raw))), patch.object(cli.sys, 'stdout', output)):
                code = cli.desktop_main(self.directory.parent, name)
                if not authorized:
                    protect.assert_not_called()
                return code, json.loads(output.getvalue())

        self.assertEqual(action('relay-warning-settings', request, authorized=False), (1, {'error': 'permission'}))
        self.assertFalse((self.directory / 'relay-warning-settings.json').exists())
        self.assertEqual(action('relay-warning-settings', request), (0, {'value': {'warningSettings': desktop}}))
        self.assertEqual(cli._relay_warning_preferences(self.directory), desktop)
        cli._relay_warning_preferences(self.directory, terminal, desktop)
        self.assertEqual(action('relay-warning-settings', request), (1, {'error': 'conflict'}))
        for invalid in (
                b'{"values":{},"values":{},"expected":{}}',
                json.dumps({'values': desktop | {'profilePercent': True}, 'expected': terminal}).encode(),
                json.dumps({'values': desktop, 'expected': terminal, 'path': 'foreign'}).encode()):
            self.assertEqual(action('relay-warning-settings', invalid), (1, {'error': 'failed'}))
            self.assertEqual(cli._relay_warning_preferences(self.directory), terminal)
        self.assertEqual(action('relay-overview', b'{}')[1]['value']['warningSettings'], terminal)
        (self.directory / 'relay-warning-settings.json').write_text('{}', encoding='utf-8')
        self.assertIsNone(action('relay-overview', b'{}')[1]['value']['warningSettings'])
        self.assertEqual(action('relay-warning-settings', request), (1, {'error': 'failed'}))

    def test_windows_runtime_observation_checks_installed_scope_and_redacts_attestation(self):
        checksum = 'b' * 64
        self.write('installed.json', self.installed | {'windows': {'sha256': checksum}})
        self.floor()
        installed = (self.directory / 'installed.json').read_bytes()
        sample = {
            'version': 1, 'serverId': 'c' * 32, 'observedAtMs': time.time_ns() // 1_000_000,
            'desiredMode': 'running', 'appliedMode': None, 'health': 'unknown', 'pressure': 'unknown',
            'metrics': {'profiles': {'value': 2}},
        }
        signed = {'binding': {'project': self.project, 'relayId': self.authority['relayId'],
                              'generation': self.authority['generation'], 'runtimeId': 'a' * 32},
                  'stateBinding': hashlib.sha256(installed).hexdigest(), 'head': self.head, 'sample': sample}
        with patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {checksum: 2}):
            baseline = read_windows_relay_overview(self.directory)
            self.assertEqual(read_windows_relay_overview(self.directory, lambda: None), baseline)
            result = read_windows_relay_overview(self.directory, lambda: signed)
            self.assertEqual(result, baseline | {'runtimeObservation': {
                'observedAtMs': sample['observedAtMs'], 'metrics': sample['metrics'],
                'state': {'desiredMode': 'running', 'appliedMode': None, 'health': 'unknown', 'pressure': 'unknown'},
            }})
            active = signed | {'sample': sample | {'appliedMode': 'running'}}
            tui = read_windows_relay_overview(self.directory, lambda: active)
            self.assertNotIn('intakeControl', tui)
            desktop = read_windows_relay_overview(self.directory, lambda: active, include_intake=True)
            capability = desktop.pop('intakeControl')
            self.assertEqual(desktop, tui)
            self.assertEqual(capability['action'], 'pause')
            self.assertEqual(capability['runtimeId'], active['binding']['runtimeId'])
            self.assertEqual(len(capability['headToken']), 64)
            self.assertEqual(read_windows_relay_overview(self.directory, lambda: active | {'head': self.successor},
                                                         include_intake=True), baseline)
            self.assertEqual(read_windows_relay_overview(self.directory, lambda: signed | {'head': self.successor}), baseline)
            self.write('transaction.json', {'state': 'validation'})
            deferred = lambda: self.fail('transaction or quarantine contacted the owner')
            self.assertEqual(read_windows_relay_overview(self.directory, deferred), baseline)
            (self.directory / 'transaction.json').unlink()

            def quarantine():
                self.floor(quarantined=True)
                return signed

            after = read_windows_relay_overview(self.directory, quarantine)
            self.assertEqual(after['hostState'], 'quarantined')
            self.assertNotIn('runtimeObservation', after)
            self.assertEqual(read_windows_relay_overview(self.directory, deferred), after)

    def test_windows_operations_skips_busy_locks_and_rechecks_head_at_commit(self):
        checksum = 'b' * 64
        self.write('installed.json', self.installed | {'windows': {'sha256': checksum}})
        self.floor()
        observed = time.time_ns() // 1_000_000
        sample = {'version': 1, 'observedAtMs': observed, 'coverageStartedAtMs': observed,
                  'earlierWindowsUnavailable': False,
                  'windows': [{'startMs': observed - observed % 60_000, 'partial': True, 'counts': {'started': 1}}],
                  'metrics': {}}
        signed = {'binding': {'project': self.project, 'relayId': self.authority['relayId'],
                              'generation': self.authority['generation'], 'runtimeId': 'a' * 32},
                  'stateBinding': hashlib.sha256((self.directory / 'installed.json').read_bytes()).hexdigest(),
                  'head': self.head, 'sample': sample}

        with patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {checksum: 2}):
            for name in ('operation.lock', 'relay-operations.lock'):
                with self.subTest(lock=name), ExitStack() as stack:
                    def busy():
                        stack.enter_context(lock(self.directory / name, timeout=0))
                        return signed
                    result = read_windows_relay_overview(self.directory, busy, operations=True)
                    self.assertNotIn('operationsCollected', result)

            def changed():
                self.floor(committed=self.successor)
                return signed

            self.assertNotIn('operationsCollected', read_windows_relay_overview(self.directory, changed, operations=True))
            self.assertEqual(read_relay_operations(self.directory, now_ms=observed), [])
            self.floor()

            def require_commit_locks():
                for name in ('operation.lock', 'relay-operations.lock'):
                    with self.assertRaises(ValueError), lock(self.directory / name, timeout=0):
                        self.fail('Commit did not hold the required lock')

            with patch('pawtalk_manager.controller.time.time_ns', return_value=observed * 1_000_000):
                result = read_windows_relay_overview(self.directory, lambda: signed, operations=True,
                                                     require_live=require_commit_locks)
            self.assertTrue(result['operationsCollected'])
            self.assertEqual(read_relay_operations(self.directory, now_ms=observed)[0]['counts'], {'started': 1})
            controller = SimpleNamespace(directory=self.directory, root=self.directory.parent)
            with (patch.object(cli, 'WINDOWS', True),
                  patch.object(cli, 'host', return_value=SimpleNamespace(returncode=0, stdout=json.dumps(signed).encode())) as native):
                observed_report = cli.desktop_execute(controller, 'relay-operations', {})
                self.assertEqual(observed_report['currentObservation'], 'collected')
                self.assertEqual(observed_report['windows'], read_relay_operations(self.directory, now_ms=observed))
                self.assertEqual(set(observed_report['windows'][0]), {'startMs', 'partial', 'gapBefore', 'counts'})
                native.assert_called_once_with('relay-operations-status', controller.root, timeout=4)
                native.reset_mock()
                with self.assertRaises(ValueError):
                    cli.desktop_execute(controller, 'relay-operations', {'directory': 'arbitrary'})
                native.assert_not_called()
                native.return_value = SimpleNamespace(returncode=5, stdout=b'')
                previous = cli.desktop_execute(controller, 'relay-operations', {})
                self.assertEqual(previous, observed_report | {'currentObservation': 'unavailable'})

    def test_windows_current_reset_requires_exact_authority(self):
        checksum = 'b' * 64
        operation = {'schema': 1, **self.installed, 'resume': True,
                     'previousRelayId': self.authority['relayId'], 'previousGeneration': self.authority['generation'],
                     'relayId': 'c' * 64, 'generation': 'd' * 64, 'head': self.head}
        result = {'schema': 1, 'project': self.project, 'relayId': operation['relayId'], 'generation': operation['generation'],
                  'operationId': self.head['operation'], 'recordedAtMs': 1700000000000}
        self.write('installed.json', self.installed | {'windows': {'sha256': checksum}})
        self.write('relay-reset-operation.json', operation)
        self.write('relay-reset-result.json', result)
        current = {'id': result['operationId'], 'generation': result['generation']}
        last = current | {'recordedAtMs': result['recordedAtMs']}
        with patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {checksum: 2}):
            intent = {'relayId': operation['relayId'], 'generation': operation['generation'],
                      'head': self.head, 'phase': 'issued'}
            cases = [
                ({'quarantined': True}, 'quarantined', current),
                ({'quarantined': True, 'reset': intent}, 'quarantined', current),
                ({'quarantined': True, 'reset': intent | {'head': self.head | {'digest': 'e' * 64}}}, 'quarantined', None),
                ({'quarantined': True, 'generation': 'f' * 64}, 'quarantined', None),
                ({'relayId': operation['relayId'], 'generation': operation['generation']}, 'checkpoint', current),
                ({'relayId': operation['relayId'], 'generation': operation['generation'],
                  'committed': self.successor}, 'checkpoint', None),
            ]
            for authority, state, pending in cases:
                with self.subTest(authority=authority):
                    self.floor(**authority)
                    self.assertEqual(read_windows_relay_overview(self.directory),
                                     {'hostState': state, 'recovery': {'available': True, 'current': pending, 'lastConfirmed': last}})


if __name__ == '__main__':
    unittest.main()
