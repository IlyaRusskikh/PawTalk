"""Exercise the stopped archive handoff through the native NTFS importer."""

from dataclasses import replace
import hashlib
import io
import json
import sys
import tarfile
import time
import unittest
from unittest.mock import patch

import manager_windows_relay_candidate_test as volume_fixture
from pawtalk_manager import controller as host_manager, release, windows_relay_archive_handles, windows_relay_recovery
from pawtalk_manager.config import save
from pawtalk_manager.relay_checkpoint import RelayCheckpointComponent
from pawtalk_manager.relay_checkpoint_archive import _archive_component_name, _archive_entry, _archive_metadata, _encode_recovery_pair
from pawtalk_manager.relay_final_checkpoint import (
    _CheckpointRecord, _CheckpointRequest, _STATE_FILE, _checkpoint_transaction, _manifest_bytes, _write_record,
)


@unittest.skipUnless(sys.platform == 'win32', 'Native Windows recovery evidence required')
class WindowsRelayRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.files = volume_fixture.WindowsRelayCandidateTests('test_existing_community_restore_still_accepts_ordinary_archive')
        self.files.setUp()
        self.addCleanup(self.files.doCleanups)
        self.manager = host_manager.Controller(self.files.root, self.files.runtime)
        self.state = {'project': self.files.project, 'volume': self.files.project, 'version': '0.1.0',
                      'image': release.IMAGE + '@sha256:' + '1' * 64, 'windows': {'sha256': '2' * 64}}
        self.control = self.manager.directory
        self.operation = 'a' * 32
        self.head = {'revision': 3, 'operation': '3' * 64, 'digest': '4' * 64}
        self.scope = (self.files.project, '5' * 64, '6' * 64, '7' * 32)
        self.deadline = time.monotonic() + 30
        self.options = {'deadline': self.deadline, 'attachment_limit': 8, 'byte_limit': 1024 * 1024,
                        'room_byte_limit': 1024 * 1024}
        self.enterContext(patch('pawtalk_manager.controller.admin', return_value=True))
        self.enterContext(patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {self.state['windows']['sha256']: 2}))
        self.enterContext(patch.object(windows_relay_archive_handles, '_protected_manager_acl', return_value=True))
        save(self.manager.state_file, self.state)
        self.original = self.manager.state_file.read_bytes()
        save(self.control / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': self.scope[0]})
        save(self.control / release.FLOOR_FILE, {'schema': 2, 'project': self.scope[0], 'minimumProtocol': 2,
             'authority': {'relayId': self.scope[1], 'generation': self.scope[2], 'committed': self.head, 'pending': None}})
        self.initialize_pair()

    def initialize_pair(self):
        exports = self.control / 'relay-exports'
        self.pair = exports / ('relay-room-' + self.operation)
        self.pair.mkdir(parents=True)
        self.candidate_record = self.control / ('relay-windows-room-candidate-' + self.operation + '.json')
        name = 'checkpoint-' + self.operation
        head = self.head['revision'], self.head['operation'], self.head['digest']
        request = _CheckpointRequest(self.scope, head, self.operation, hashlib.sha256(self.original).hexdigest())
        payload = {(name, 'broker.snapshot'): b'disposable ciphertext', (name, self.operation, 'membership.sqlite'): b'archive snapshot'}
        components = [RelayCheckpointComponent(path, len(data), hashlib.sha256(data).hexdigest()) for path, data in payload.items()]
        manifest = _manifest_bytes(components)
        final = _CheckpointRecord(1, 'final', request, '0' * 64, hashlib.sha256(manifest).hexdigest())
        self.relay_tar = exports / ('relay-checkpoint-' + self.operation + '.tar')
        with tarfile.open(self.relay_tar, 'w', format=tarfile.USTAR_FORMAT) as archive:
            metadata = _archive_metadata(final)
            _archive_entry(archive, 'checkpoint.json', len(metadata), io.BytesIO(metadata))
            _archive_entry(archive, 'manifest.json', len(manifest), io.BytesIO(manifest))
            for component in components:
                _archive_entry(archive, _archive_component_name(component.path), component.size, io.BytesIO(payload[component.path]))

        with _checkpoint_transaction(self.control / _STATE_FILE, self.deadline, create=True) as (database, _):
            _write_record(database, None, replace(final, phase='retired', revision=2))
        self.room_tar = self.pair / 'room.tar'
        with self.files.archive() as room:
            self.room_tar.write_bytes(room.read())
        self.manifest = self.pair / 'pair.json'
        self.manifest.write_bytes(_encode_recovery_pair({'format': 'pawtalk-relay-room-recovery-pair-v1', 'checkpointOperation': self.operation,
             'checkpointRevision': 2, 'roomBytes': self.room_tar.stat().st_size,
             'roomSHA256': hashlib.sha256(self.room_tar.read_bytes()).hexdigest(),
             'relaySHA256': hashlib.sha256(self.relay_tar.read_bytes()).hexdigest()}))

    def prepare(self):
        return windows_relay_recovery.import_windows_relay_recovery_candidate(self.manager, self.operation, **self.options)

    def assert_selection_unchanged(self):
        self.assertEqual(self.manager.state_file.read_bytes(), self.original)
        self.assertFalse(self.manager.journal.exists())
        self.assertFalse(self.manager.relay_restore_receipt.exists())
        self.files.assert_room_unchanged()

    def test_retired_pair_stages_and_resumes_exact_volume_without_selecting(self):
        receipt = self.prepare()
        self.assertEqual(receipt['phase'], 'imported')
        candidate = self.files.runtime.data({**self.state, 'volume': receipt['volume']})
        for name, body in self.files.room_files.items():
            self.assertEqual((candidate / name).read_bytes(), body)
        save(self.candidate_record, {**receipt, 'phase': 'importing'})
        with patch.object(self.files.runtime, 'import_backup', side_effect=AssertionError('must reuse the completed import')):
            self.assertEqual(self.prepare(), receipt)
            self.assertEqual(self.prepare(), receipt)
        self.assert_selection_unchanged()

    def test_corrupt_pair_or_changed_host_never_reserves_a_candidate(self):
        original = self.room_tar.read_bytes()
        self.room_tar.write_bytes(b'!' + original[1:])
        with self.assertRaisesRegex(ValueError, 'does not match its recovery pair'):
            self.prepare()
        self.room_tar.write_bytes(original)
        floor = release.read_relay_recovery_floor(self.control)
        floor['authority']['committed'] = {**self.head, 'digest': '8' * 64}
        save(self.control / release.FLOOR_FILE, floor)
        with self.assertRaisesRegex(ValueError, 'does not match current Host Anchor'):
            self.prepare()
        self.assertFalse(self.candidate_record.exists())
        self.assert_selection_unchanged()

    def test_partial_candidate_keeps_exact_reservation_and_cannot_be_adopted(self):
        def interrupt(state, _room, **kwargs):
            self.files.runtime.data(state).mkdir()
            raise OSError('fixture interrupted')

        with patch.object(self.files.runtime, 'import_backup', side_effect=interrupt), self.assertRaisesRegex(OSError, 'fixture interrupted'):
            self.prepare()
        reserved = self.candidate_record.read_bytes()
        self.assertEqual(json.loads(reserved)['phase'], 'importing')
        with self.assertRaisesRegex(ValueError, 'ownership mismatch'):
            self.prepare()
        self.assertEqual(self.candidate_record.read_bytes(), reserved)
        self.assert_selection_unchanged()
