import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import release
from pawtalk_manager.config import lock
from pawtalk_manager.controller import read_relay_reset_progress


class RelayResetProgressTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name) / 'manager'
        self.project = 'pawtalk-' + '1' * 12
        self.installed = {'project': self.project, 'volume': self.project,
                          'image': release.IMAGE + '@sha256:' + '2' * 64}
        self.journal = {'schema': 1, **self.installed, 'resume': True, 'relayId': '3' * 64,
                        'generation': '4' * 64, 'previousRelayId': '5' * 64, 'previousGeneration': '6' * 64,
                        'head': {'revision': 1, 'operation': '7' * 64, 'digest': '8' * 64}}
        self.last = {'schema': 1, 'project': self.project, 'relayId': '5' * 64, 'generation': '6' * 64,
                     'operationId': '9' * 64, 'recordedAtMs': 1_800_000_000_000}

    def write(self, name, value):
        self.directory.mkdir(exist_ok=True)
        (self.directory / name).write_text(json.dumps(value), encoding='utf-8')

    def check(self, available, current=None, last_confirmed=None):
        self.assertEqual(read_relay_reset_progress(self.directory), {
            'available': available, 'current': current, 'lastConfirmed': last_confirmed,
        })

    def test_absence_does_not_imply_completion_or_create_a_directory(self):
        self.check(True)
        self.assertFalse(self.directory.exists())
        self.write('installed.json', self.installed)
        self.write(release.FLOOR_FILE, {'authority': {'committed': self.journal['head']}})
        self.check(True)

    def test_projects_pending_and_confirmed_records_without_private_fields(self):
        self.write('installed.json', self.installed)
        self.write('relay-reset-operation.json', self.journal | {'restoreOperation': 'a' * 64})
        self.write('relay-reset-result.json', self.last)
        last = {'id': self.last['operationId'], 'generation': self.last['generation'], 'recordedAtMs': self.last['recordedAtMs']}
        current = {'id': self.journal['head']['operation'], 'generation': self.journal['generation']}
        self.check(True, current, last)
        self.write('relay-reset-result.json', self.last | {'operationId': current['id'],
                                                          'generation': current['generation'],
                                                          'relayId': self.journal['relayId']})
        last = current | {'recordedAtMs': self.last['recordedAtMs']}
        self.check(True, current, last)
        (self.directory / 'relay-reset-operation.json').unlink()
        self.check(True, last_confirmed=last)

    def test_exact_scope_and_initial_head_are_required(self):
        self.write('installed.json', self.installed)
        self.write('relay-reset-result.json', self.last)
        for invalid in ({'project': 'foreign'}, {'image': 'foreign'}, {'volume': 'foreign'}, {'resume': 0},
                        {'schema': True}, {'head': self.journal['head'] | {'revision': 2}},
                        {'generation': self.journal['previousGeneration']}, {'restoreOperation': None},
                        {'unexpected': 1}):
            with self.subTest(invalid=invalid):
                self.write('relay-reset-operation.json', self.journal | invalid)
                self.check(False)

    def test_conflicting_completion_and_contended_snapshot_are_unavailable(self):
        self.write('installed.json', self.installed)
        self.write('relay-reset-operation.json', self.journal)
        self.write('relay-reset-result.json', self.last | {'operationId': self.journal['head']['operation']})
        self.check(False)
        (self.directory / 'relay-reset-result.json').unlink()
        with lock(self.directory / 'operation.lock', timeout=0):
            self.check(False)

    def test_unreadable_or_foreign_result_hides_both_records(self):
        self.write('installed.json', self.installed)
        self.write('relay-reset-operation.json', self.journal)
        self.write('relay-reset-result.json', self.last | {'project': 'pawtalk-' + 'b' * 12})
        self.check(False)
        self.write('relay-reset-result.json', self.last | {'recordedAtMs': True})
        self.check(False)


if __name__ == '__main__':
    unittest.main()
