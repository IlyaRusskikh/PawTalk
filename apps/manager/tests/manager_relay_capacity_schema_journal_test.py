"""First schema intent is durable, one-use and never an OPEN command."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pawtalk_manager.config import lock
from pawtalk_manager.relay_capacity_identity import CapacityHostIdentity
from pawtalk_manager.relay_capacity_schema_journal import (CapacitySchemaJournal,
                                                           SCHEMA_DDL_DIGEST)
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityUnavailable


PROJECT = 'pawtalk-' + 'a' * 12
F = {'revision': '1', 'operation': 'a' * 64, 'digest': 'b' * 64}


@unittest.skipUnless(os.name == 'posix', 'Linux Host schema journal only')
class CapacitySchemaJournalTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name) / 'pawtalk-manager'
        self.control.mkdir(mode=0o700)
        self.identity = CapacityHostIdentity.initialize(self.control, PROJECT)
        self.journal = CapacitySchemaJournal(self.control, PROJECT, self.identity)
        self.args = ('c' * 64, 'd' * 64, 'e' * 64, 'f' * 64, '1' * 64, F)

    def prepare(self, **checks):
        with lock(self.control / 'operation.lock', timeout=5):
            return self.journal.prepare_locked(*self.args,
                verified_current_f=checks.get('f', lambda _: True),
                verified_schema_absent=checks.get('schema', lambda _: True))

    def confirm(self, prepared, **checks):
        with lock(self.control / 'operation.lock', timeout=5):
            return self.journal.confirm_locked(prepared,
                verified_current_f=checks.get('f', lambda _: True),
                verified_schema_empty=checks.get('schema', lambda _: True))

    def test_exact_intent_confirmation_survives_reopen(self):
        prepared = self.prepare()
        self.assertEqual(prepared['phase'], 'SCHEMA_PREPARED')
        self.assertFalse(self.journal.virgin.exists())
        self.assertEqual(CapacitySchemaJournal(self.control, PROJECT, self.identity).read(), [prepared])
        with self.assertRaises(CapacityQuarantined):
            self.prepare()
        with self.assertRaises(CapacityQuarantined):
            self.confirm(dict(prepared, operationID='2' * 64))
        with self.assertRaises(CapacityQuarantined):
            self.confirm(prepared, schema=lambda _: False)
        confirmed = self.confirm(prepared)
        self.assertEqual(confirmed['phase'], 'SCHEMA_CONFIRMED')
        self.assertEqual(len(CapacitySchemaJournal(self.control, PROJECT, self.identity).read()), 2)
        with self.assertRaises(CapacityQuarantined):
            self.confirm(prepared)

    def test_denial_and_ambiguous_intent_remain_closed(self):
        with self.assertRaises(CapacityUnavailable):
            self.prepare(f=lambda _: False)
        self.assertTrue(self.journal.virgin.exists())
        self.assertEqual(self.journal.read(), [])
        with self.assertRaises(CapacityUnavailable):
            self.prepare(schema=lambda _: False)
        command = self.control.parent / 'pawtalk-relay-capacity-command'
        command.mkdir(mode=0o700)
        with self.assertRaises(CapacityQuarantined):
            self.prepare()
        command.rmdir()
        self.journal.virgin.unlink()
        with self.assertRaises(CapacityUnavailable):
            self.identity.current()
        with self.assertRaises(CapacityUnavailable):
            CapacitySchemaJournal(self.control, PROJECT, self.identity)

    def test_corrupt_or_lost_intent_cannot_be_reissued(self):
        prepared = self.prepare()
        self.journal.path.write_bytes(self.journal.path.read_bytes()[:-1])
        with self.assertRaises(CapacityQuarantined):
            self.journal.read()
        with self.assertRaises(CapacityQuarantined):
            self.prepare()
        self.journal.path.write_bytes(b'')
        with self.assertRaises(CapacityUnavailable):
            self.identity.current()
        with self.assertRaises(CapacityUnavailable):
            self.prepare()
        self.assertEqual(prepared['ddlDigest'], SCHEMA_DDL_DIGEST)

    def test_schema_digest_matches_server_ddl(self):
        source = (Path(__file__).resolve().parents[3] / 'apps/server' /
                  'membership_relay_capacity_projection_store.go').read_text(encoding='utf-8')
        start = source.index('const relayCapacityProjectionSchema = `') + len('const relayCapacityProjectionSchema = `')
        end = source.index('`', start)
        self.assertEqual(hashlib.sha256(source[start:end].encode('utf-8')).hexdigest(), SCHEMA_DDL_DIGEST)


if __name__ == '__main__':
    unittest.main()
