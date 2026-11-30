"""Linux Relay export from an exact persisted final checkpoint."""

from dataclasses import replace
import json
import os
import sys
import tarfile
import time
import unittest
from unittest.mock import patch

import manager_relay_checkpoint_receiver_test as fixture
from manager_relay_checkpoint_storage_test import stage_checkpoint
from pawtalk_manager.relay_checkpoint_archive import export_relay_checkpoint
from pawtalk_manager.relay_checkpoint_storage import retain_relay_checkpoint
from pawtalk_manager.relay_final_checkpoint import (
    _CheckpointRecord, _STATE_FILE, _checkpoint_transaction, _manifest_digest, _request_record, _write_record,
)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux host root required')
class RelayCheckpointArchiveTests(unittest.TestCase):
    def setUp(self):
        self.scope = fixture.RelayCheckpointReceiverTests('test_scoped_exact_streams_return_immutable_evidence')
        self.addCleanup(self.scope.doCleanups)
        self.scope.setUp()
        attachment_size = getattr(self, '_fixture_attachment_size', None)
        if attachment_size is not None:
            self.scope.files[self.scope.media] = b'c' * attachment_size
        self.manager = self.scope.manager
        self.target = self.manager.directory / 'relay-exports'
        self.record = self.persist()

    def persist(self):
        with stage_checkpoint(self.scope.files) as (_source, fd), retain_relay_checkpoint(self.manager, fd) as copy:
            proof = self.scope.verify(open_component=copy.open_component,
                                      total_limit=max(1024, sum(map(len, self.scope.files.values()))))
            wire = self.scope.receipt()
            request = _request_record({key: wire[key] for key in ('Binding', 'Head', 'OperationID', 'StateBinding')})
            deadline = time.monotonic()+5
            copy.require_durable_components(request, proof.files, deadline)
            record = _CheckpointRecord(1, 'final', request, proof.receipt_mac, _manifest_digest(proof.files))
            with _checkpoint_transaction(self.manager.directory / _STATE_FILE, deadline, create=True) as (database, _):
                copy.protect_publication(request)
                _write_record(database, None, record)
            return record

    def export(self, **overrides):
        options = dict(deadline=time.monotonic()+5, attachment_limit=2, byte_limit=1024)
        options.update(overrides)
        return export_relay_checkpoint(self.manager, self.record, self.scope.require_live, **options)

    def test_archive_contains_only_manifest_and_verified_recovery_evidence(self):
        path = self.export()
        archived = {'/'.join(('data', *path[1:])): data for path, data in self.scope.files.items()}
        with tarfile.open(path) as stream:
            self.assertEqual(set(stream.getnames()), {'manifest.json', 'checkpoint.json', *archived.keys()})
            self.assertTrue(all(entry.isfile() and entry.mode == 0o600 for entry in stream.getmembers()))
            for name, data in archived.items():
                self.assertEqual(stream.extractfile(name).read(), data)
            metadata = json.load(stream.extractfile('checkpoint.json'))
            self.assertEqual(metadata['format'], 'pawtalk-relay-recovery-evidence-v2')
            self.assertEqual(metadata['checkpoint'], json.loads(self.record.encode()))
        initial = path.read_bytes()
        with self.assertRaises(FileExistsError):
            self.export()
        self.assertEqual(path.read_bytes(), initial)
        self.assertEqual(list(self.target.iterdir()), [path])
        self.assertFalse(self.manager.backups.exists())

    def test_same_size_change_during_retention_denies_archive_publication(self):
        retained = (self.manager.directory / 'relay-checkpoints').joinpath(*self.scope.broker)
        retained.write_bytes(b'x' * retained.stat().st_size)
        with self.assertRaisesRegex(ValueError, 'changed bytes'):
            self.export()
        self.assertEqual(list(self.target.iterdir()), [])

    def test_stale_final_or_byte_limit_preserves_existing_backup_namespace(self):
        with self.assertRaisesRegex(ValueError, 'byte limit'):
            self.export(byte_limit=32)
        with _checkpoint_transaction(self.manager.directory / _STATE_FILE, time.monotonic()+5) as (database, _):
            _write_record(database, self.record, replace(self.record, revision=2, phase='writable'))
        with self.assertRaisesRegex(ValueError, 'exact durable final record'):
            self.export()
        self.assertFalse(self.target.exists())
        self.assertFalse(self.manager.backups.exists())

    def test_directory_flush_error_after_link_removes_new_archive(self):
        real_sync = os.fsync
        final = self.target / f'relay-{self.scope.stage}.tar'

        def fail_after_link(fd):
            if final.exists():
                raise OSError('fixture export directory sync failed')
            return real_sync(fd)

        with patch('pawtalk_manager.relay_checkpoint_archive.os.fsync', side_effect=fail_after_link):
            with self.assertRaisesRegex(OSError, 'export directory sync failed'):
                self.export()
        self.assertEqual(list(self.target.iterdir()), [])
