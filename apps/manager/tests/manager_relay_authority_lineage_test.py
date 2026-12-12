"""EAR-23 isolated Host F witness and crash-boundary tests (Linux only)."""

import copy
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pawtalk_manager.config import lock
from pawtalk_manager.relay_authority_lineage import AuthorityLineage
from pawtalk_manager.relay_capacity_store import CapacityQuarantined


@unittest.skipUnless(os.name == 'posix', 'Linux Host witness is not qualified on Windows')
class AuthorityLineageTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.floor_directory = self.root / 'var/lib/pawtalk-manager'
        self.floor_directory.mkdir(mode=0o700, parents=True)
        self.lineage = AuthorityLineage(self.floor_directory)
        self.first = {'revision': 1, 'operation': '1' * 64, 'digest': '2' * 64}
        self.second = {'revision': 2, 'operation': '3' * 64, 'digest': '4' * 64}
        self.other = {'revision': 2, 'operation': '5' * 64, 'digest': '6' * 64}
        self.floor = {'schema': 2, 'project': 'pawtalk-' + 'a' * 12, 'minimumProtocol': 2,
                      'authority': {'relayId': 'c' * 64, 'generation': 'b' * 64,
                                    'committed': self.first, 'pending': None}}
        with lock(self.floor_directory / 'operation.lock', timeout=5):
            self.lineage.initialize_new(self.floor)

    def test_registered_relay_identity_cannot_change_without_a_transition(self):
        changed = copy.deepcopy(self.floor)
        changed['authority']['relayId'] = 'd' * 64
        with self.assertRaises(CapacityQuarantined):
            self.lineage.check_floor(changed)

    def test_exact_ancestry_and_fork_after_same_revision(self):
        after = copy.deepcopy(self.floor)
        after['authority'].update(committed=self.second, pending=None)
        with lock(self.floor_directory / 'operation.lock', timeout=5):
            self.assertEqual(self.lineage.check_floor(self.floor), 'current')
            self.assertEqual(self.lineage.append_transition(self.floor, after, 'ADVANCE'), 'appended')
            self.assertTrue(self.lineage.prove_ancestor(self.first, self.second,
                project=self.floor['project'], relay_id='c' * 64, generation='b' * 64))
            with self.assertRaises(CapacityQuarantined):
                self.lineage.prove_ancestor(self.first, self.second,
                    project=self.floor['project'], relay_id='d' * 64, generation='b' * 64)
            with self.assertRaises(CapacityQuarantined):
                self.lineage.prove_ancestor(self.first, self.second,
                    project=self.floor['project'], relay_id='0' * 64, generation='b' * 64)
            with self.assertRaises(CapacityQuarantined):
                self.lineage.prove_ancestor(self.other, self.second,
                    project=self.floor['project'], relay_id='c' * 64, generation='b' * 64)
            with self.assertRaises(CapacityQuarantined):
                self.lineage.check_floor(self.floor)
            fork = copy.deepcopy(after)
            fork['authority']['committed'] = self.other
            with self.assertRaises(CapacityQuarantined):
                self.lineage.check_floor(fork)

    def test_edge_ahead_allows_only_exact_pending_forward_completion(self):
        pending = copy.deepcopy(self.floor)
        pending['authority']['pending'] = self.second
        after = copy.deepcopy(self.floor)
        after['authority']['committed'] = self.second
        self.lineage.append_transition(pending, after, 'ADVANCE')
        with self.assertRaises(CapacityQuarantined):
            self.lineage.check_floor(pending)
        self.assertEqual(self.lineage.check_floor(pending, allow_edge_ahead=True), 'edge-ahead')
        self.assertEqual(self.lineage.append_transition(pending, after, 'ADVANCE'), 'already-appended')
        altered_scope = copy.deepcopy(after)
        altered_scope['authority']['relayId'] = 'd' * 64
        with self.assertRaises(CapacityQuarantined):
            self.lineage.append_transition(pending, altered_scope, 'ADVANCE')
        stale = copy.deepcopy(pending)
        stale['authority']['pending'] = self.other
        with self.assertRaises(CapacityQuarantined):
            self.lineage.check_floor(stale, allow_edge_ahead=True)
        self.assertEqual(self.lineage.check_floor(after), 'current')

    def test_reset_edge_requires_issued_intent_and_new_generation(self):
        before = copy.deepcopy(self.floor)
        new = copy.deepcopy(self.floor)
        new['authority'] = {'relayId': 'c' * 64, 'generation': 'd' * 64,
                            'committed': {'revision': 1, 'operation': 'e' * 64, 'digest': 'f' * 64},
                            'pending': None}
        before['authority']['reset'] = {'relayId': 'c' * 64, 'generation': 'd' * 64,
                                        'head': new['authority']['committed'], 'phase': 'issued'}
        self.lineage.append_transition(before, new, 'RESET')
        self.assertEqual(self.lineage.check_floor(before, allow_edge_ahead=True), 'edge-ahead')
        before['authority']['reset']['phase'] = 'ready'
        with self.assertRaises(CapacityQuarantined):
            self.lineage.check_floor(before, allow_edge_ahead=True)
        self.assertEqual(self.lineage.check_floor(new), 'current')
        reused = copy.deepcopy(new)
        reused['authority']['reset'] = {'relayId': 'c' * 64, 'generation': 'b' * 64,
                                        'head': self.first, 'phase': 'issued'}
        original = copy.deepcopy(self.floor)
        with self.assertRaises(CapacityQuarantined):
            self.lineage.append_transition(reused, original, 'RESET')

    def test_partial_or_missing_witness_stays_closed(self):
        self.assertTrue(self.lineage.required())
        with self.lineage.path.open('ab') as stream:
            stream.write(b'partial')
        with self.assertRaises(CapacityQuarantined):
            self.lineage.check_floor(self.floor)
        self.lineage.path.unlink()
        with self.assertRaises(CapacityQuarantined):
            self.lineage.required()


if __name__ == '__main__':
    unittest.main()
