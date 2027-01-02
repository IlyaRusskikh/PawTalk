"""QA route retries require a newer exact Host OPEN, never an old journal entry."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[3] / 'tests/integration/b38-host-successor.py'
spec = importlib.util.spec_from_file_location('b38_host_successor_qa', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class B38HostSuccessorTests(unittest.TestCase):
    def test_exact_disposable_repository_and_digest_required_for_host_scope(self):
        request = {'hostDirectory': str(path.parent), 'hostCommandRevision': 7, 'hostProtocol': 3,
                   'hostContainerID': 'c' * 64, 'project': 'qa',
                   'relayId': 'a' * 64, 'generationId': 'b' * 64,
                   'hostImage': '127.0.0.1:47301/pawtalk-server@sha256:' + 'd' * 64}
        installed = {'image': '127.0.0.1:47301/pawtalk-server@sha256:' + 'e' * 64, 'project': 'qa'}
        with patch.object(module.release, 'read_relay_installation', return_value=installed), \
                patch.object(module, 'lock'), patch.object(module, 'CapacityCommandJournal') as journal, \
                patch.object(module.release, 'read_relay_recovery_floor') as floor, \
                patch.object(module, 'InstalledCapacityHostIdentity') as identity:
            identity.return_value.record = {'project': 'qa'}
            self.assertEqual(module.observe(request), {'status': 'invalid'})
            identity.return_value.current_scope.assert_not_called()
            installed['image'] = request['hostImage']
            floor.return_value = {'minimumProtocol': 3,
                                  'authority': {'pending': None, 'committed': {'digest': 'd' * 64}}}
            journal.return_value._records_locked.return_value = [{
                'phase': 'OPEN_CONFIRMED', 'containerID': request['hostContainerID'],
                'command': {'commandRevision': '8', 'hostAuthorityHead': 'd' * 64}}]

            def qualified_scope():
                self.assertEqual(module.release.IMAGE, '127.0.0.1:47301/pawtalk-server')
                self.assertEqual(module.release.RELAY_RECOVERY_ARTIFACTS['compose'],
                                 {'sha256:' + 'd' * 64: floor.return_value['minimumProtocol']})
                return {'relayID': request['relayId'], 'relayGeneration': request['generationId']}

            identity.return_value.current_scope.side_effect = qualified_scope
            self.assertEqual(module.observe(request), {'status': 'ready', 'revision': 8})
            self.assertEqual(module.observe({**request, 'hostProtocol': 8}), {'status': 'invalid'})
            floor.return_value['minimumProtocol'] = 8
            self.assertEqual(module.observe(request), {'status': 'invalid'})
            self.assertEqual(module.observe({**request, 'hostProtocol': 8}), {'status': 'ready', 'revision': 8})
            for bad_protocol in (True, '8', 7, 9):
                self.assertEqual(module.observe({**request, 'hostProtocol': bad_protocol}), {'status': 'invalid'})
            self.assertNotEqual(module.release.IMAGE, '127.0.0.1:47301/pawtalk-server')
            self.assertEqual(module.observe({**request, 'hostImage': 'example.org/pawtalk-server@sha256:' +
                                             'd' * 64}), {'status': 'invalid'})

    def test_exact_newer_open_requires_same_process_and_current_f(self):
        request = {'hostCommandRevision': 7, 'relayId': 'a' * 64,
                   'generationId': 'b' * 64, 'hostContainerID': 'c' * 64}
        record = {'phase': 'OPEN_CONFIRMED', 'containerID': request['hostContainerID'],
                  'command': {'commandRevision': '8', 'hostAuthorityHead': 'd' * 64}}
        floor = {'authority': {'pending': None, 'committed': {'digest': 'd' * 64}}}
        scope = {'relayID': request['relayId'], 'relayGeneration': request['generationId']}
        self.assertEqual(module.classify_successor(record, floor, scope, request),
                         {'status': 'ready', 'revision': 8})
        self.assertEqual(module.classify_successor({**record,
            'command': {**record['command'], 'commandRevision': '7'}}, floor, scope, request),
            {'status': 'pending'})
        self.assertEqual(module.classify_successor({**record, 'phase': 'DRAINED'}, floor, scope, request),
                         {'status': 'pending'})
        self.assertEqual(module.classify_successor(record,
            {'authority': {'pending': {}, 'committed': {'digest': 'd' * 64}}}, scope, request),
            {'status': 'pending'})
        wrong = {**record, 'containerID': 'e' * 64}
        self.assertEqual(module.classify_successor(wrong, floor, scope, request), {'status': 'invalid'})
        stale = {**record, 'command': {**record['command'], 'hostAuthorityHead': 'e' * 64}}
        self.assertEqual(module.classify_successor(stale, floor, scope, request), {'status': 'pending'})
        self.assertEqual(module.classify_successor(record, floor,
            {**scope, 'relayGeneration': 'e' * 64}, request), {'status': 'invalid'})


if __name__ == '__main__':
    unittest.main()
