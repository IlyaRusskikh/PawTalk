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
    def test_rejects_replaced_image_before_reading_host_identity(self):
        request = {'hostDirectory': str(path.parent), 'hostCommandRevision': 7,
                   'hostContainerID': 'c' * 64, 'project': 'qa',
                   'relayId': 'a' * 64, 'generationId': 'b' * 64,
                   'hostImageDigest': 'sha256:' + 'd' * 64}
        installed = {'image': module.release.IMAGE + '@sha256:' + 'e' * 64, 'project': 'qa'}
        with patch.object(module.release, 'read_relay_installation', return_value=installed), \
                patch.object(module, 'lock'), patch.object(module, 'CapacityCommandJournal'), \
                patch.object(module, 'InstalledCapacityHostIdentity') as identity:
            identity.return_value.record = {'project': 'qa'}
            self.assertEqual(module.observe(request), {'status': 'invalid'})
            identity.return_value.current_scope.assert_not_called()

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
