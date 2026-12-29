"""The independent floor never interprets a restored Server head as fresh."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.config import save
from pawtalk_manager.relay_community_disclosure_floor import CommunityDisclosureFloor, FILE


class CommunityDisclosureFloorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.project = 'pawtalk-' + '1' * 12
        self.scope = (self.project, '2' * 64, '3' * 64, '4' * 32, '5' * 64)
        self.floor = CommunityDisclosureFloor(self.root, *self.scope)
        self.prior = {'revision': 7, 'digest': 'a' * 64}
        self.next = {'revision': 8, 'digest': 'b' * 64}

    def seed(self):
        save(self.root / FILE, {'schema': 1, 'project': self.scope[0], 'relayId': self.scope[1],
             'generation': self.scope[2], 'serverId': self.scope[3], 'cutoverDigest': self.scope[4],
             'phase': 'clean', 'committed': self.prior, 'pending': None})

    def test_exact_prepare_closes_disclosure_and_requires_verified_finalize(self):
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.floor.current()
        self.seed()
        self.assertEqual(self.floor.current(), self.prior)
        self.floor.prepare(self.prior, self.next, 'c' * 64)
        self.floor.prepare(self.prior, self.next, 'c' * 64)
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.floor.current()
        with self.assertRaisesRegex(ValueError, 'Another'):
            self.floor.prepare(self.prior, self.next, 'd' * 64)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.floor.finalize(self.prior, self.next, 'c' * 64, lambda head: False)
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.floor.current()
        with self.assertRaisesRegex(ValueError, 'exact durable'):
            self.floor.finalize(self.prior, self.next, 'd' * 64, lambda head: True)
        self.floor.finalize(self.prior, self.next, 'c' * 64, lambda head: head == self.next)
        self.assertEqual(self.floor.current(), self.next)
        self.assertNotEqual(self.floor.current(), self.prior, 'restored Server policy matched the newer Host floor')
        self.floor.close()
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.floor.current()

    def test_wrong_scope_or_corrupt_record_fails_closed(self):
        self.seed()
        other = CommunityDisclosureFloor(self.root, self.project, 'f' * 64, *self.scope[2:])
        with self.assertRaisesRegex(ValueError, 'scope changed'):
            other.current()
        record = {'schema': 1, 'project': self.scope[0], 'relayId': self.scope[1],
                  'generation': self.scope[2], 'serverId': self.scope[3], 'cutoverDigest': self.scope[4],
                  'phase': 'prepared', 'committed': self.prior, 'pending': None}
        save(self.root / FILE, record)
        with self.assertRaisesRegex(ValueError, 'pending'):
            self.floor.current()


if __name__ == '__main__':
    unittest.main()
