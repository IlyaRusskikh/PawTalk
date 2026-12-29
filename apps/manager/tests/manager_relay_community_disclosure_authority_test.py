"""Crash and rollback boundaries for the separate Community disclosure anchor."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.config import save
from pawtalk_manager.relay_community_disclosure_authority import CommunityDisclosureAuthority, FILE


class CommunityDisclosureAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.scope = ('pawtalk-' + '1' * 12, '2' * 32, '3' * 64, '4' * 64, '5' * 64)
        self.anchor = CommunityDisclosureAuthority(self.root, *self.scope)
        self.runtime = '6' * 32
        self.prior = {'sequence': 7, 'operationId': '7' * 64, 'authorityDigest': '8' * 64}
        self.next = {'sequence': 8, 'operationId': '9' * 64, 'authorityDigest': 'a' * 64}

    def seed(self, *, schema=2, phase='clean', pending=None, runtime=None):
        save(self.root / FILE, {'schema': schema,
             'scope': dict(zip(('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'), self.scope)),
             'phase': phase, 'committed': self.prior, 'pending': pending, 'runtimeId': runtime})

    def test_prepare_commit_finalize_and_crash_are_distinct(self):
        with self.assertRaisesRegex(ValueError, 'missing'):
            self.anchor.begin_runtime(self.runtime, self.prior)
        self.seed()
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.begin_runtime(self.runtime, self.next)
        self.assertEqual(self.anchor.begin_runtime(self.runtime, self.prior), self.prior)
        self.anchor.prepare(self.runtime, self.prior, 8, self.next['operationId'])
        self.anchor.prepare(self.runtime, self.prior, 8, self.next['operationId'])
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.anchor.current(self.runtime)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.anchor.finalize(self.runtime, self.prior, self.next, lambda _: False)
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.anchor.current(self.runtime)
        with self.assertRaisesRegex(ValueError, 'durable proof'):
            self.anchor.finalize(self.runtime, self.prior,
                                 {**self.next, 'operationId': 'b' * 64}, lambda _: True)
        self.anchor.finalize(self.runtime, self.prior, self.next, lambda head: head == self.next)
        self.assertEqual(self.anchor.current(self.runtime), self.next)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            CommunityDisclosureAuthority(self.root, *self.scope).begin_runtime('c' * 32, self.next)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.anchor.end_runtime(self.runtime, self.next, lambda _: False)
        self.anchor.end_runtime(self.runtime, self.next, lambda head: head == self.next)
        self.assertEqual(self.anchor.begin_runtime('c' * 32, self.next), self.next)

    def test_old_policy_floor_cannot_become_authority(self):
        self.seed(schema=1)
        with self.assertRaisesRegex(ValueError, 'Invalid'):
            self.anchor.begin_runtime(self.runtime, self.prior)
        self.seed()
        old = CommunityDisclosureAuthority(self.root, self.scope[0], self.scope[1], self.scope[2],
                                           'f' * 64, self.scope[4])
        with self.assertRaisesRegex(ValueError, 'Invalid'):
            old.begin_runtime(self.runtime, self.prior)

    def test_prepared_predecessor_cannot_be_silently_reopened_after_crash(self):
        self.seed(phase='prepared', pending={'nextSequence': 8, 'operationId': self.next['operationId']},
                  runtime=self.runtime)
        restarted = CommunityDisclosureAuthority(self.root, *self.scope)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            restarted.begin_runtime('c' * 32, self.prior)
        with self.assertRaisesRegex(ValueError, 'not current'):
            restarted.current(self.runtime)
        with self.assertRaisesRegex(ValueError, 'cannot close cleanly'):
            restarted.end_runtime(self.runtime, self.prior, lambda _: True)
        restarted.close()
        with self.assertRaisesRegex(ValueError, 'not current'):
            restarted.current(self.runtime)


if __name__ == '__main__':
    unittest.main()
