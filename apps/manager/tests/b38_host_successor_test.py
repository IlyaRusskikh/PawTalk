"""QA route retries require a newer exact Host OPEN, never an old journal entry."""

import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[3] / 'tests/integration/b38-host-successor.py'
spec = importlib.util.spec_from_file_location('b38_host_successor_qa', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class B38HostSuccessorTests(unittest.TestCase):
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
        for wrong in ({**record, 'containerID': 'e' * 64},
                      {**record, 'command': {**record['command'], 'hostAuthorityHead': 'e' * 64}}):
            self.assertEqual(module.classify_successor(wrong, floor, scope, request), {'status': 'invalid'})
        self.assertEqual(module.classify_successor(record, floor,
            {**scope, 'relayGeneration': 'e' * 64}, request), {'status': 'invalid'})


if __name__ == '__main__':
    unittest.main()
