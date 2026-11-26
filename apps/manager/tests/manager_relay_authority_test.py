"""Host authority transition tests with synthetic verified Server observations."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import subprocess
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import controller, release
from pawtalk_manager.config import save


class RelayRecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manager = controller.Controller(self.root)
        self.authority = self.manager.relay_recovery
        self.manager.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.generation = '2' * 64
        digest = 'sha256:' + 'a' * 64
        windows = 'b' * 64
        self.installed = dict(project=self.project, image=release.IMAGE + '@' + digest,
                              windows={'sha256': windows})
        save(self.manager.state_file, self.installed)
        self.first = dict(revision=1, operation='3' * 64, digest='4' * 64)
        self.next = dict(revision=2, operation='5' * 64, digest='6' * 64)
        self.other = dict(revision=2, operation='7' * 64, digest='8' * 64)
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                                       {'compose': {digest: 2}, 'windows': {windows: 2}}))

    def provision(self):
        return self.authority.provision(self.generation, 2, self.first)

    def snapshot(self):
        return self.authority.snapshot(self.project, self.generation)

    def test_provision_keeps_compatibility_and_authority_in_one_host_record(self):
        initial = self.provision()
        reopened = controller.Controller(self.root)
        self.assertEqual(reopened.relay_recovery.snapshot(self.project, self.generation), initial)
        self.assertEqual(initial, {'generation': self.generation, 'committed': self.first, 'pending': None})
        self.assertEqual(self.authority.path.parent, self.manager.directory)
        self.assertTrue(release.require_compatible_relay_server(
            self.manager.directory, self.installed, windows=controller.WINDOWS))
        original = self.authority.path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.provision()
        self.assertEqual(self.authority.path.read_bytes(), original)

    def test_provision_denies_unknown_artifact_or_missing_anchor_after_activation(self):
        with patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {}, 'windows': {}}):
            with self.assertRaisesRegex(ValueError, 'protocol floor'):
                self.provision()
        self.assertFalse(self.authority.path.exists())
        save(self.manager.state_file, dict(self.installed, relayRecoveryActivated=True))
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.provision()
        self.assertFalse(self.authority.path.exists())


    def test_losing_floor_after_provision_stays_fenced_without_any_backup_flag(self):
        self.provision()
        self.authority.path.unlink()
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            release.require_compatible_relay_server(self.manager.directory, self.installed,
                                                    windows=controller.WINDOWS)
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.provision()

    def test_fault_between_provisioning_marker_and_floor_does_not_enable_recreation(self):
        def fail_floor_write(file, value):
            if file == self.authority.path:
                raise OSError('floor write interrupted')
            save(file, value)

        with patch.object(controller, 'save', side_effect=fail_floor_write):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                self.provision()
        self.assertFalse(self.authority.path.exists())
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            release.require_compatible_relay_server(self.manager.directory, self.installed,
                                                    windows=controller.WINDOWS)
        with self.assertRaisesRegex(ValueError, 'Missing Relay recovery floor'):
            self.provision()

    def test_installed_project_change_does_not_finalize_previous_project(self):
        self.provision()
        self.authority.prepare(self.project, self.generation, self.first, self.next)
        before = self.authority.path.read_bytes()
        save(self.manager.state_file, dict(self.installed, project='pawtalk-' + 'f' * 12))
        with self.assertRaisesRegex(ValueError, 'does not match the installed project'):
            self.authority.finalize(self.project, self.generation, self.next)
        self.assertEqual(self.authority.path.read_bytes(), before)

    def test_non_administrator_cannot_write_the_authority(self):
        self.provision()
        before = self.authority.path.read_bytes()
        with patch.object(controller, 'admin', return_value=False):
            self.assertEqual(self.snapshot()['committed'], self.first)
            for method, args in ((self.authority.provision, (self.generation, 2, self.first)),
                                 (self.authority.prepare, (self.project, self.generation, self.first, self.next)),
                                 (self.authority.finalize, (self.project, self.generation, self.next))):
                with self.assertRaises(PermissionError):
                    method(*args)
        self.assertEqual(self.authority.path.read_bytes(), before)

    def test_reopen_pending_only_finalizes_an_exact_observed_successor(self):
        self.provision()
        pending = self.authority.prepare(self.project, self.generation, self.first, self.next)
        reopened = controller.Controller(self.root).relay_recovery
        self.assertEqual(reopened.snapshot(self.project, self.generation), pending)
        before = reopened.path.read_bytes()
        for head in (self.first, self.other, dict(self.next, digest='9' * 64)):
            with self.assertRaisesRegex(ValueError, 'does not match the pending transition'):
                reopened.finalize(self.project, self.generation, head)
        with self.assertRaisesRegex(ValueError, 'different installation or generation'):
            reopened.finalize(self.project, 'a' * 64, self.next)
        self.assertEqual(reopened.path.read_bytes(), before)
        # Retry preparation after a lost reply without changing the target.
        self.assertEqual(reopened.prepare(self.project, self.generation, self.first, self.next), pending)
        self.assertEqual(reopened.path.read_bytes(), before)
        completed = reopened.finalize(self.project, self.generation, self.next)
        self.assertIsNone(completed['pending'])
        self.assertEqual(completed['committed'], self.next)
        self.assertEqual(reopened.finalize(self.project, self.generation, self.next), completed)
        self.assertEqual(self.snapshot(), completed)

    def test_conflicting_preparations_only_one_can_claim_the_successor(self):
        self.provision()
        def prepare(head):
            try:
                result = self.authority.prepare(self.project, self.generation, self.first, head)
            except ValueError as error:
                if str(error) != 'Another Relay authority transition is pending':
                    raise
                return None
            return result['pending']

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(prepare, (self.next, self.other)))
        self.assertEqual(results.count(None), 1)
        self.assertIn(self.snapshot()['pending'], results)
        self.assertEqual(self.snapshot()['committed'], self.first)

    def test_failed_prepare_and_ambiguous_finalization_recover_without_advancing_twice(self):
        self.provision()
        with patch.object(controller, 'save', side_effect=OSError('before replace')):
            with self.assertRaisesRegex(OSError, 'before replace'):
                self.authority.prepare(self.project, self.generation, self.first, self.next)
        self.assertIsNone(self.snapshot()['pending'])
        with self.assertRaisesRegex(ValueError, 'does not match the pending transition'):
            self.authority.finalize(self.project, self.generation, self.next)
        self.authority.prepare(self.project, self.generation, self.first, self.next)

        def save_then_fail(file, record):
            save(file, record)
            raise OSError('after replace')

        with patch.object(controller, 'save', side_effect=save_then_fail):
            with self.assertRaisesRegex(OSError, 'after replace'):
                self.authority.finalize(self.project, self.generation, self.next)
        self.assertEqual(self.authority.finalize(self.project, self.generation, self.next)['committed'], self.next)
        with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
            self.authority.prepare(self.project, self.generation, self.first, self.other)

    def test_process_termination_after_prepare_leaves_pending_on_disk(self):
        self.provision()
        ready = self.root / 'after-prepare'
        command = r"""
import json
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from pawtalk_manager import controller

root, project, generation, current, proposed, marker = sys.argv[2:]
with patch.object(controller, 'admin', return_value=True):
    authority = controller.Controller(root).relay_recovery
    authority.prepare(project, generation, json.loads(current), json.loads(proposed))
Path(marker).write_text('durable prepare completed', encoding='utf-8')
sys.stdin.read(1)
"""
        module_path = str(Path(__file__).resolve().parents[3] / 'apps/manager/linux')
        args = [sys.executable, '-B', '-c', command, module_path, str(self.root), self.project,
                self.generation, json.dumps(self.first), json.dumps(self.next), str(ready)]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                deadline = time.monotonic() + 10
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), 'child did not persist the pending transition')
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=5)
        reopened = controller.Controller(self.root).relay_recovery
        authority = reopened.snapshot(self.project, self.generation)
        self.assertEqual(authority['committed'], self.first)
        self.assertEqual(authority['pending'], self.next)
        with self.assertRaisesRegex(ValueError, 'does not match the pending transition'):
            reopened.finalize(self.project, self.generation, self.first)


    def test_malformed_authority_cannot_be_reinitialized_or_updated(self):
        self.provision()
        record = json.loads(self.authority.path.read_text())
        record['authority']['pending'] = dict(self.next, revision=3)
        save(self.authority.path, record)
        before = self.authority.path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'Invalid successor'):
            self.snapshot()
        with self.assertRaisesRegex(ValueError, 'Invalid successor'):
            self.authority.finalize(self.project, self.generation, self.next)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.provision()
        self.assertEqual(self.authority.path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
