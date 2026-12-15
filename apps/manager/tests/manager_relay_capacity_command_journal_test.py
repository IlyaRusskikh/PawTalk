"""Independent Host identity and exact C high-water recovery tests."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pawtalk_manager.config import lock
from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal
from pawtalk_manager.relay_capacity_identity import CapacityHostIdentity, COMMAND_VIRGIN, canonical_schema_root
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityUnavailable
from pawtalk_manager.relay_capacity_wire import command_digest


PROJECT = 'pawtalk-' + 'a' * 12


@unittest.skipUnless(os.name == 'posix', 'Linux Host journals only')
class CapacityCommandJournalTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name) / 'pawtalk-manager'
        self.control.mkdir(mode=0o700)
        self.identity = CapacityHostIdentity.initialize(self.control, PROJECT)
        self.journal = CapacityCommandJournal.initialize(self.control, PROJECT, self.identity)
        host = self.identity.current()
        self.drain = {'wireVersion': '1', 'commandRevision': '1', 'operationID': '3' * 64,
            'desiredState': 'DRAIN', **host, 'hostAuthorityHead': '4' * 64,
            'relayID': '5' * 64, 'relayGeneration': '6' * 64,
            'capacityRevision': '1', 'policyDigest': '7' * 64,
            'runtimeInstanceID': '8' * 64, 'sessionNonce': '9' * 64}
        self.opened = dict(self.drain, commandRevision='2', operationID='a' * 64,
                           desiredState='OPEN')

    def append(self, phase, command=None, revision='0', digest=ZERO_DIGEST, verified=None):
        with lock(self.control / 'operation.lock', timeout=5):
            return self.journal.append_locked(phase, self.drain if command is None else command,
                revision, digest, verified_server_c=verified)

    def test_explicit_identity_and_exact_command_recovery(self):
        self.assertEqual(self.identity.root.parent, self.control.parent)
        self.assertNotEqual(self.identity.root, self.control)
        self.assertEqual(CapacityHostIdentity(self.control, PROJECT).current(), self.identity.current())
        with self.assertRaises(CapacityUnavailable):
            CapacityHostIdentity.initialize(self.control, PROJECT)
        with self.assertRaises(CapacityUnavailable):
            CapacityCommandJournal.initialize(self.control, PROJECT, self.identity)
        self.append('DRAIN_INTENT', verified=lambda c, r, d: (r, d) == ('0', ZERO_DIGEST))
        for phase in ('DRAIN_INTENT', 'DRAINED', 'POLICY_COMMITTED', 'OPEN_INTENT', 'OPEN_CONFIRMED'):
            if phase != 'DRAIN_INTENT':
                command = self.opened if phase.startswith('OPEN') else self.drain
                revision, digest = ('2', command_digest(self.opened)) if phase == 'OPEN_CONFIRMED' else ('0', ZERO_DIGEST)
                self.append(phase, command, revision, digest,
                    verified=(lambda c, r, d: (r, d) == ('2', command_digest(self.opened)))
                    if phase == 'OPEN_CONFIRMED' else None)
            reopened = CapacityCommandJournal(self.control, PROJECT, self.identity)
            self.assertEqual(reopened.read()[-1]['phase'], phase)
        with self.assertRaises(CapacityQuarantined):
            self.append('DRAIN_INTENT', dict(self.drain, commandRevision='2'), '2', command_digest(self.opened),
                        verified=lambda c, r, d: True)

    def test_unverified_server_c_and_corrupt_or_missing_identity_fail_closed(self):
        marker = canonical_schema_root(self.control) / COMMAND_VIRGIN
        self.assertEqual(len(marker.read_bytes()), 32)
        with self.assertRaises(CapacityUnavailable):
            self.append('DRAIN_INTENT', verified=lambda c, r, d: False)
        self.assertEqual(self.journal.read(), [])
        self.assertTrue(marker.exists())
        self.append('DRAIN_INTENT', verified=lambda c, r, d: True)
        self.assertFalse(marker.exists())
        original = self.journal.path.read_bytes()
        self.journal.path.write_bytes(original[:-1])
        with self.assertRaises(CapacityQuarantined):
            self.journal.read()
        self.journal.path.write_bytes(b'')
        with self.assertRaises(CapacityQuarantined):
            self.identity.current()
        self.journal.path.write_bytes(original)
        marker.write_bytes(b'v' * 32)
        marker.chmod(0o600)
        with self.assertRaises(CapacityQuarantined):
            self.identity.current()
        marker.unlink()
        self.identity.path.unlink()
        with self.assertRaises(CapacityUnavailable):
            self.journal.read()
        with self.assertRaises(CapacityUnavailable):
            CapacityHostIdentity(self.control, PROJECT)

    def test_removed_command_root_after_first_intent_cannot_be_reinitialized(self):
        self.append('DRAIN_INTENT', verified=lambda c, r, d: True)
        self.journal.root.rename(self.journal.root.with_name(self.journal.root.name + '-removed'))
        with self.assertRaises(CapacityUnavailable):
            self.identity.current()
        with self.assertRaises(CapacityUnavailable):
            CapacityCommandJournal.initialize(self.control, PROJECT, self.identity)

    def test_preexisting_capacity_or_partial_identity_never_generates_new_id(self):
        with TemporaryDirectory() as temporary:
            control = Path(temporary) / 'pawtalk-manager'
            control.mkdir(mode=0o700)
            (control / 'relay-capacity-policy.journal').write_bytes(b'')
            with self.assertRaises(CapacityUnavailable):
                CapacityHostIdentity.initialize(control, PROJECT)
            (control / 'relay-capacity-policy.journal').unlink()
            root = control.parent / 'pawtalk-host-identity'
            root.mkdir(mode=0o700)
            with self.assertRaises(CapacityUnavailable):
                CapacityHostIdentity.initialize(control, PROJECT)
            with self.assertRaises(CapacityUnavailable):
                CapacityHostIdentity(control, PROJECT)

    def test_missing_schema_witness_never_recreates_identity(self):
        schema_root = self.control.parent / 'pawtalk-relay-capacity-schema'
        self.assertTrue((schema_root / 'relay-capacity-schema.journal').exists())
        (schema_root / 'relay-capacity-schema.virgin').unlink()
        with self.assertRaises(CapacityUnavailable):
            self.identity.current()
        (schema_root / 'relay-capacity-schema.virgin').write_bytes(b'v' * 32)
        (schema_root / 'relay-capacity-schema.virgin').chmod(0o600)
        (schema_root / 'relay-capacity-schema.journal').unlink()
        with self.assertRaises(CapacityUnavailable):
            self.identity.current()
        with self.assertRaises(CapacityUnavailable):
            CapacityHostIdentity.initialize(self.control, PROJECT)

    def test_independent_capacity_root_requires_verified_identity_migration(self):
        for name in ('pawtalk-relay-capacity-witness', 'pawtalk-relay-capacity-command',
                     'pawtalk-relay-capacity-schema'):
            with self.subTest(root=name), TemporaryDirectory() as temporary:
                control = Path(temporary) / 'pawtalk-manager'
                control.mkdir(mode=0o700)
                root = control.parent / name
                root.mkdir(mode=0o700)
                with self.assertRaises(CapacityUnavailable):
                    CapacityHostIdentity.initialize(control, PROJECT)
                self.assertFalse((control.parent / 'pawtalk-host-identity').exists())
                root.rmdir()
                root.symlink_to(control.parent / 'missing-target', target_is_directory=True)
                with self.assertRaises(CapacityUnavailable):
                    CapacityHostIdentity.initialize(control, PROJECT)
                self.assertFalse((control.parent / 'pawtalk-host-identity').exists())


if __name__ == '__main__':
    unittest.main()
