"""The managed Community stop must let Relay seal its Host-backed state."""

import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli
from pawtalk_manager.config import lock


class StopIntentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.directory = self.root / 'var/lib/pawtalk-manager'
        self.directory.mkdir(parents=True)
        self.state_file = self.directory / 'state.json'
        self.state_file.write_text('{}')
        self.state_value = {'project': 'pawtalk-test', 'volume': 'pawtalk-data', 'image': 'server:exact'}
        self.config_value = {'PAWTALK_LANGUAGE': 'en'}
        self.calls = []
        self.recover_calls = []

        class FakeRuntime:
            def __init__(runtime, owner):
                runtime.owner = owner

            def stop(runtime, state, config):
                self.calls.append((state, config))
                if self.fail:
                    raise RuntimeError('injected stop interruption')
                acquired = []

                def host_transition():
                    with lock(self.directory / 'operation.lock', timeout=1):
                        acquired.append(True)

                worker = threading.Thread(target=host_transition)
                worker.start()
                worker.join(timeout=2)
                self.assertFalse(worker.is_alive(), 'Host transition was blocked by Manager stop')
                self.assertEqual(acquired, [True])
                self.assertTrue((self.directory / 'community-stop-intent.json').is_file())
                if self.check_concurrent:
                    result = []

                    def second_stop():
                        result.append(cli.main(['--root', str(self.root), '--lang', 'en', 'stop', '--yes']))

                    second = threading.Thread(target=second_stop)
                    second.start()
                    second.join(timeout=2)
                    self.assertFalse(second.is_alive())
                    self.assertEqual(result, [1])
                    self.assertEqual(cli.main(['--root', str(self.root), '--lang', 'en', 'start']), 1)

        self.fail = False
        self.check_concurrent = False
        self.runtime = FakeRuntime(self)
        self.controller = type('FakeController', (), {})()
        self.controller.root = self.root
        self.controller.directory = self.directory
        self.controller.state_file = self.state_file
        self.controller.runtime = self.runtime
        self.controller.state = lambda: dict(self.state_value)
        self.controller.config = lambda: dict(self.config_value)
        self.controller.recover = lambda: self.recover_calls.append(True) or False
        self.controller.cancel_relay_reset_community_resume = lambda: None
        self.controller.require_no_stranded_relay_reset = lambda: None

    def command(self, *action):
        with (patch.object(cli, 'Controller', return_value=self.controller),
              patch.object(cli, 'admin', return_value=True),
              patch.object(cli, 'WINDOWS', False),
              patch.object(cli.bundles, 'linux_relay_state_present', return_value=False),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            return cli.main(['--root', str(self.root), '--lang', 'en', *action])

    def test_stop_releases_manager_lock_for_host_close_and_clears_exact_intent(self):
        self.assertEqual(self.command('stop', '--yes'), 0)
        self.assertEqual(len(self.calls), 1)
        self.assertFalse((self.directory / 'community-stop-intent.json').exists())

    def test_second_stop_and_start_cannot_race_first_stop(self):
        self.check_concurrent = True
        self.assertEqual(self.command('stop', '--yes'), 0)
        self.assertEqual(len(self.calls), 1)

    def test_interrupted_stop_blocks_start_and_retries_only_exact_installation(self):
        self.fail = True
        self.assertEqual(self.command('stop', '--yes'), 1)
        intent = self.directory / 'community-stop-intent.json'
        original = json.loads(intent.read_text())
        self.assertEqual(self.command('start'), 1)
        self.assertEqual(json.loads(intent.read_text()), original)
        before = len(self.recover_calls)
        self.assertEqual(self.command('status'), 1)
        self.assertEqual(self.command('doctor'), 1)
        self.assertEqual(len(self.recover_calls), before)
        self.state_value['volume'] = 'another-volume'
        self.fail = False
        self.assertEqual(self.command('stop', '--yes'), 1)
        self.assertEqual(len(self.calls), 1)
        self.state_value['volume'] = 'pawtalk-data'
        self.assertEqual(self.command('stop', '--yes'), 0)
        self.assertEqual(len(self.calls), 2)
        self.assertFalse(intent.exists())

    def test_stop_keeps_intent_if_installation_changes_before_finalization(self):
        original_stop = self.runtime.stop

        def changed_stop(state, config):
            original_stop(state, config)
            self.state_value['volume'] = 'another-volume'

        self.runtime.stop = changed_stop
        self.assertEqual(self.command('stop', '--yes'), 1)
        self.assertTrue((self.directory / 'community-stop-intent.json').is_file())


if __name__ == '__main__':
    unittest.main()
