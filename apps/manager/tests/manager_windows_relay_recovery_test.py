"""Exercise the stopped archive handoff through the native NTFS importer."""

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import time
import unittest
from unittest.mock import patch

import manager_windows_relay_candidate_test as volume_fixture
from pawtalk_manager import controller as host_manager, release, relay_host_worker, windows_relay_archive_handles, windows_relay_recovery
from pawtalk_manager import windows_relay_pair_export
from pawtalk_manager.config import save, write_config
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
        self.retained = {**payload, (name, 'manifest.json'): manifest}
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

    def initialize_export(self):
        self.manifest.unlink()
        self.room_tar.unlink()
        self.pair.rmdir()
        for components, content in self.retained.items():
            path = self.control.joinpath('relay-checkpoints', *components)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.payload = self.files.current / ('relay-payload-' + self.scope[1] + '-' + self.scope[2])
        self.payload.mkdir()
        self.files.current.with_suffix('.owner').write_bytes(self.state['project'].encode('ascii'))
        (self.files.current/'membership-v2.sqlite').write_bytes(b'community database')
        self.enterContext(patch.object(windows_relay_pair_export, 'secure'))

    def publish_pair(self):
        from _winapi import CreateFile
        fence_path = self.control / 'relay-windows-launch.lock'
        fence_path.touch(exist_ok=True)
        fence = CreateFile(str(fence_path), 0x80000000, 0, 0, 3, 0, 0)
        os.set_handle_inheritable(fence, True)
        with patch.object(relay_host_worker, 'Controller', return_value=self.manager):
            relay_host_worker._publish_retired_room(str(self.files.root), self.operation, str(fence))

    def test_stopped_worker_publishes_after_relay_archive_only_and_imports_exact_pair(self):
        self.initialize_export()
        relay = self.relay_tar.read_bytes()
        attachment = Path('\\\\?\\' + str(self.payload / ('f' * 64)))
        attachment.write_bytes(b'encrypted attachment fixture')
        self.publish_pair()
        self.assertEqual(self.relay_tar.read_bytes(), relay)
        pair = self.manifest.read_bytes(), self.room_tar.read_bytes()
        self.publish_pair()
        self.assertEqual((self.manifest.read_bytes(), self.room_tar.read_bytes()), pair)
        receipt = self.prepare()
        candidate = self.files.runtime.data({**self.state, 'volume': receipt['volume']})
        self.assertEqual((Path('\\\\?\\' + str(candidate))/self.payload.name/attachment.name).read_bytes(), attachment.read_bytes())
        self.assertEqual((candidate/'membership-v2.sqlite').read_bytes(), b'community database')
        self.assert_selection_unchanged()

    def test_publisher_rejects_room_hardlinks_and_keeps_previous_relay_archive(self):
        self.initialize_export()
        relay = self.relay_tar.read_bytes()
        os.link(self.files.current/'state.json', self.files.current/'hardlink.json')
        # A hard link is rejected by the pinned handle's link count before
        # location validation, so assert the actual fail-closed object gate.
        with self.assertRaisesRegex(ValueError, 'Unqualified Windows Relay evidence object'):
            self.publish_pair()
        self.assertFalse(self.pair.exists())
        self.assertEqual(self.relay_tar.read_bytes(), relay)
        self.assert_selection_unchanged()

    def test_publisher_rejects_changed_orphan_and_unresolved_sqlite_journal(self):
        self.initialize_export()
        journal = self.files.current/'membership-v2.sqlite-wal'
        journal.touch()
        with self.assertRaisesRegex(ValueError, 'unresolved journal'):
            self.publish_pair()
        journal.unlink()
        self.relay_tar.write_bytes(b'foreign checkpoint')
        with self.assertRaisesRegex(ValueError, 'different checkpoint bytes'):
            self.publish_pair()
        self.assertFalse(self.pair.exists())
        self.assertEqual(self.relay_tar.read_bytes(), b'foreign checkpoint')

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

    def select(self, verify):
        @contextmanager
        def stopped():
            self.assertFalse(self.stopped)
            self.stopped = True
            try:
                yield
            finally:
                self.stopped = False

        return windows_relay_recovery.select_windows_relay_recovery_community(
            self.manager, self.operation, stopped_window=stopped, verify_candidate=verify, **self.options)

    def initialize_selection(self, *, import_room=True):
        self.stopped = False
        self.runtime_path = self.control / 'runtime.json'
        self.manager.etc.mkdir(parents=True, exist_ok=True)
        write_config(self.manager.etc / 'config.env', {'PAWTALK_PUBLIC_IP': '127.0.0.1'})
        save(self.runtime_path, {'state': self.state, 'config': self.manager.config()})
        self.files.original_selection = self.runtime_path.read_bytes()
        self.enterContext(patch.object(self.files.runtime, 'relay_launch_files'))
        if import_room:
            return self.prepare()

    def test_selection_requires_verifier_and_exact_runtime(self):
        self.initialize_selection()

        def reject(*_args):
            self.assertTrue(self.stopped)
            raise ValueError('Native detached verification failed')

        with self.assertRaisesRegex(ValueError, 'Native detached verification failed'):
            self.select(reject)
        self.assert_selection_unchanged()
        save(self.runtime_path, {'state': {**self.state, 'volume': 'foreign'}, 'config': self.manager.config()})
        self.files.original_selection = self.runtime_path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'runtime does not match'):
            self.select(lambda *_args: self.fail('must reject before using verifier'))
        self.assert_selection_unchanged()

    def test_selection_rechecks_evidence_after_interruption_and_matches_installed_runtime(self):
        receipt = self.initialize_selection()
        verified = []

        def accept(relay, selected, token, _deadline):
            self.assertTrue(self.stopped)
            self.assertEqual(relay.checkpoint.request.operation_id, self.operation)
            self.assertEqual((selected['volume'], token), (receipt['volume'], receipt['restoreOperation']))
            verified.append(token)

        def interrupt(path, value):
            save(path, value)
            if path == self.runtime_path:
                raise OSError('fixture interrupted')

        with (patch.object(windows_relay_recovery, 'save', side_effect=interrupt),
              self.assertRaisesRegex(OSError, 'fixture interrupted')):
            self.select(accept)
        self.assertEqual(self.manager.state_file.read_bytes(), self.original)
        self.assertTrue(release.read_relay_recovery_floor(self.control)['authority']['quarantined'])
        self.assertTrue(self.manager.journal.exists())
        with self.assertRaisesRegex(RuntimeError, 'stopped-service recovery owner'):
            self.manager.recover()
        self.assertEqual(self.select(accept), receipt)
        self.assertFalse(self.manager.journal.exists())
        selected = self.manager.state()
        self.assertEqual(selected['relayRoomRestoreOperation'], receipt['restoreOperation'])
        self.assertEqual(json.loads(self.runtime_path.read_text())['state'], selected)
        self.assertEqual(self.select(accept), receipt)
        self.assertEqual(verified, [receipt['restoreOperation']] * 3)
        self.assertEqual((self.files.current / 'state.json').read_bytes(), b'current room data')
        self.files.host.assert_not_called()

    def test_native_worker_holds_real_fence_and_waits_for_verifier_before_switch(self):
        from _winapi import CreateFile

        self.initialize_selection(import_room=False)
        trust = self.manager.etc / 'trust.json'
        save(trust, {})
        self.files.runtime.relay_launch_files.return_value = {'pawtalk-server.exe': 'c' * 64, 'livekit-server.exe': 'd' * 64}
        request = {'schema': relay_host_worker._PLAN_SCHEMA, 'root': str(self.files.root), 'nonce': 'b' * 32,
                   'runtimeId': 'c' * 32}
        fence_path = self.control / 'relay-windows-launch.lock'
        fence_path.write_bytes(b'fixture fence')
        stage = self.control / ('relay-select-' + request['nonce'] + '.sqlite')
        outcomes = []

        class Output(io.BytesIO):
            def flush(inner):
                inner.seek(0)
                proof = json.loads(relay_host_worker._read_frame(inner))
                receipt = json.loads(self.candidate_record.read_bytes())
                self.assertEqual(proof['volume'], receipt['volume'])
                self.assertEqual(proof['token'], receipt['restoreOperation'])
                self.assertEqual(proof['sqliteDigest'], hashlib.sha256(stage.read_bytes()).hexdigest())
                self.assertEqual(self.manager.state_file.read_bytes(), self.original)
                with self.assertRaises(OSError):
                    CreateFile(str(fence_path), 0x80000000, 1, 0, 3, 0, 0)
                outcomes.append(proof['plan']['installedSHA256'])
                inner.seek(0, io.SEEK_END)

        with (patch.object(relay_host_worker, 'Controller', return_value=self.manager),
              patch.object(relay_host_worker, 'verify_snapshot') as verify_signature,
              patch.object(relay_host_worker, 'secure')):
            for ack in (b'denied', b'verified'):
                fence = CreateFile(str(fence_path), 0x80000000, 0, 0, 3, 0, 0)
                os.set_handle_inheritable(fence, True)
                incoming = io.BytesIO()
                relay_host_worker._write_frame(incoming, json.dumps(request).encode())
                relay_host_worker._write_frame(incoming, ack)
                incoming.seek(0)
                if ack == b'denied':
                    with self.assertRaisesRegex(ValueError, 'candidate verification failed'):
                        relay_host_worker._select_recovered_room(str(self.files.root), self.operation, str(fence), incoming, Output())
                    self.assert_selection_unchanged()
                else:
                    relay_host_worker._select_recovered_room(str(self.files.root), self.operation, str(fence), incoming, Output())
                self.assertFalse(stage.exists())
            self.assertEqual(verify_signature.call_count, 2)
        self.assertEqual(outcomes, [hashlib.sha256(self.original).hexdigest()] * 4)
        receipt = json.loads(self.candidate_record.read_bytes())
        self.assertEqual(self.manager.state()['volume'], receipt['volume'])
