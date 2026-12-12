"""EAR-23 isolated Host-only full-F-head anchor journal checks."""

import os
from pathlib import Path
import tempfile
import unittest

from pawtalk_manager.relay_capacity_anchor import (CapacityAnchorJournal, anchor_digest,
    check_current_f_floor, make_anchor, verify_anchor)
from pawtalk_manager.relay_capacity_records import (CapacityRecordError, ZERO_DIGEST,
    make_policy)
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityStore, CapacityUnavailable


CONTEXT = {'hostAuthorityID': '1' * 64, 'authorityEpoch': '2' * 64,
           'authorityAnchor': '3' * 64, 'relayID': '4' * 64,
           'relayGeneration': '5' * 64, 'minimumRelayCapacityProtocol': '1'}
LIMITS = {'maxProfiles': '50', 'maxConnections': '25', 'maxAttachmentBytes': '2000000000',
          'maxQueuedBytes': '128000000', 'messageTTLMs': '1209600000'}
F = {'revision': 7, 'operation': '6' * 64, 'digest': '3' * 64}


@unittest.skipUnless(os.name == 'posix', 'Linux Host journal only')
class CapacityAnchorJournalTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name) / 'manager'
        self.witness = Path(temporary.name) / 'witness'
        self.control.mkdir(mode=0o700)
        self.witness.mkdir(mode=0o700)
        self.capacity = CapacityStore.initialize(self.control, self.witness)
        self.anchor = CapacityAnchorJournal.initialize(self.control, self.capacity.key)

    def policy(self, revision='1', operation='8' * 64, context=CONTEXT, previous=ZERO_DIGEST):
        return make_policy(context, LIMITS, revision, previous, operation, self.capacity.key)

    def test_exact_anchor_before_policy_and_reopen(self):
        policy = self.policy()
        record = self.anchor.append_before_policy(policy, F, lambda head: head == F)
        self.assertIs(verify_anchor(record, self.capacity.key, policy), record)
        self.assertEqual(self.anchor.append_before_policy(policy, F, lambda _: True), record)
        with self.assertRaises(CapacityUnavailable):
            self.anchor.append_before_policy(policy, F, lambda _: False)
        self.assertEqual(CapacityAnchorJournal(self.control, self.capacity.key).read(), [record])
        self.assertEqual(self.capacity.read()['status'], 'empty')  # A was durable before P.
        self.capacity.commit_after_drain(CONTEXT, LIMITS, 0, '8' * 64, lambda: True)
        self.assertEqual(self.capacity.read()['policy']['policyDigest'], record['policyDigest'])
        with self.assertRaises(CapacityQuarantined):
            self.anchor.append_before_policy(self.policy(operation='9' * 64), F, lambda _: True)

    def test_full_head_floor_and_higher_fork_limit(self):
        record = make_anchor(self.policy(), F, ZERO_DIGEST, self.capacity.key)
        self.assertEqual(record['anchorDigest'], anchor_digest(record))
        self.assertTrue(check_current_f_floor(record, F))
        with self.assertRaises(CapacityQuarantined):
            check_current_f_floor(record, dict(F, revision=6))
        with self.assertRaises(CapacityQuarantined):
            check_current_f_floor(record, dict(F, digest='a' * 64))
        # A higher revision is only a non-regression check; the current core F
        # format does not prove that it descends from this historical anchor.
        self.assertFalse(check_current_f_floor(record, dict(F, revision=8, digest='a' * 64)))
        with self.assertRaises(CapacityRecordError):
            make_anchor(self.policy(), dict(F, digest='a' * 64), ZERO_DIGEST, self.capacity.key)

    def test_adjacent_journal_and_partial_rollback(self):
        first_policy = self.policy()
        first = self.anchor.append_before_policy(first_policy, F, lambda _: True)
        first_bytes = self.anchor.path.read_bytes()
        self.capacity.commit_after_drain(CONTEXT, LIMITS, 0, '8' * 64, lambda: True)
        # Capacity P predecessor must be the actual H digest. Use the record
        # codec's derived head digest rather than a Host MAC value.
        from pawtalk_manager.relay_capacity_records import head_digest
        second_policy = self.policy('2', '9' * 64, previous=head_digest(self.capacity.read()['head']))
        second = self.anchor.append_before_policy(second_policy, F, lambda _: True)
        self.assertEqual(second['previousAnchorDigest'], first['anchorDigest'])
        self.assertEqual(len(self.anchor.read()), 2)
        self.anchor.path.write_bytes(first_bytes)
        self.assertEqual(len(self.anchor.read()), 1)  # Cross-check with P/M/H remains an integration gate.
        self.anchor.path.write_bytes(first_bytes + b'PTCAPJ1\0\x01\x00')
        with self.assertRaises(CapacityQuarantined):
            self.anchor.read()

    def test_rejects_missing_changed_or_unverified_intent(self):
        with self.assertRaises(CapacityRecordError):
            self.anchor.append_before_policy(self.policy(), F, None)
        with self.assertRaises(CapacityUnavailable):
            self.anchor.append_before_policy(self.policy(), F, lambda _: False)
        self.assertEqual(self.anchor.read(), [])
        self.anchor.append_before_policy(self.policy(), F, lambda _: True)
        with self.assertRaises(CapacityUnavailable):
            CapacityAnchorJournal.initialize(self.control, self.capacity.key)
        self.anchor.path.unlink()
        with self.assertRaises(CapacityUnavailable):
            CapacityAnchorJournal(self.control, self.capacity.key)


if __name__ == '__main__':
    unittest.main()
