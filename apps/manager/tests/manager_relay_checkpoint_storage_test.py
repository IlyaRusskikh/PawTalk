"""Linux host retention through a real Server-owned staging tree."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import manager_relay_checkpoint_receiver_test as fixture
from pawtalk_manager.relay_checkpoint_storage import _mount_identity, retain_relay_checkpoint
from pawtalk_manager.relay_final_checkpoint import _manifest_digest


@contextmanager
def stage_checkpoint(files):
    with TemporaryDirectory() as path:
        root = Path(path)
        os.chown(root, 65532, 65532)
        for relative, data in files.items():
            path = root.joinpath(*relative)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            ancestor = path.parent
            while ancestor != root:
                os.chown(ancestor, 65532, 65532)
                ancestor.chmod(0o700)
                ancestor = ancestor.parent
            path.write_bytes(data)
            os.chown(path, 65532, 65532)
            path.chmod(0o600)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield root, fd
        finally:
            os.close(fd)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux host root required')
class RelayCheckpointStorageTests(unittest.TestCase):
    def setUp(self):
        self.scope = fixture.RelayCheckpointReceiverTests('test_scoped_exact_streams_return_immutable_evidence')
        self.addCleanup(self.scope.doCleanups)
        self.scope.setUp()
        self.target = self.scope.manager.directory / 'relay-checkpoints'
        self.request = SimpleNamespace(operation_id=self.scope.operation)

    def test_verified_bytes_survive_source_replacement_and_match_durable_manifest(self):
        with stage_checkpoint(self.scope.files) as (source, fd):
            with retain_relay_checkpoint(self.scope.manager, fd) as copy:
                proof = self.scope.verify(open_component=copy.open_component)
                for relative in self.scope.files:
                    source.joinpath(*relative).write_bytes(b'changed after verification')
                copy.require_durable_components(self.request, proof.files, time.monotonic()+3)
                copy.protect_publication(self.request)
            final = self.target / self.scope.stage
            manifest = final / 'manifest.json'
            self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(), _manifest_digest(proof.files))
            for relative, contents in self.scope.files.items():
                path = self.target.joinpath(*relative)
                self.assertEqual(path.read_bytes(), contents)
                info = path.stat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, 0o600))
            self.assertFalse(self.scope.manager.backups.exists())

    def test_link_fifo_and_hash_mismatch_leave_no_retained_operation(self):
        for invalid in ('symlink', 'hard link', 'fifo', 'wrong bytes'):
            with self.subTest(invalid=invalid), stage_checkpoint(self.scope.files) as (source, fd):
                path = source.joinpath(*self.scope.broker)
                original = path.with_name('original')
                path.rename(original)
                if invalid == 'symlink':
                    path.symlink_to(original)
                elif invalid == 'hard link':
                    path.hardlink_to(original)
                elif invalid == 'fifo':
                    os.mkfifo(path, 0o600)
                    os.chown(path, 65532, 65532)
                else:
                    path.write_bytes(b'wrong')
                    os.chown(path, 65532, 65532)
                with retain_relay_checkpoint(self.scope.manager, fd) as copy, self.assertRaises((OSError, ValueError)):
                    self.scope.verify(open_component=copy.open_component)
                self.assertEqual(list(self.target.iterdir()), [])

    def test_parent_sync_error_after_atomic_rename_leaves_no_published_copy(self):
        with stage_checkpoint(self.scope.files) as (_source, fd):
            with retain_relay_checkpoint(self.scope.manager, fd) as copy:
                proof = self.scope.verify(open_component=copy.open_component)
                sync = os.fsync

                def fail_final_parent(descriptor):
                    if (self.target / self.scope.stage).exists():
                        raise OSError('fixture final directory sync failed')
                    return sync(descriptor)

                with patch('pawtalk_manager.relay_checkpoint_storage.os.fsync', side_effect=fail_final_parent):
                    with self.assertRaisesRegex(OSError, 'final directory sync failed'):
                        copy.require_durable_components(self.request, proof.files, time.monotonic()+3)
            self.assertEqual(list(self.target.iterdir()), [])

    def test_same_device_mount_substitution_is_denied(self):
        with stage_checkpoint(self.scope.files) as (source, fd):
            broker = source.joinpath(*self.scope.broker)

            def substituted_mount(descriptor):
                device, mount = _mount_identity(descriptor)
                if os.readlink(f'/proc/self/fd/{descriptor}') == str(broker):
                    return device, mount + 1
                return device, mount

            with retain_relay_checkpoint(self.scope.manager, fd) as copy, patch(
                    'pawtalk_manager.relay_checkpoint_storage._mount_identity', side_effect=substituted_mount):
                with self.assertRaisesRegex(ValueError, 'Unqualified Relay checkpoint source file'):
                    self.scope.verify(open_component=copy.open_component)
            self.assertEqual(list(self.target.iterdir()), [])

    def test_durable_copy_without_publication_attempt_is_discarded(self):
        with stage_checkpoint(self.scope.files) as (_source, fd):
            with retain_relay_checkpoint(self.scope.manager, fd) as copy:
                proof = self.scope.verify(open_component=copy.open_component)
                copy.require_durable_components(self.request, proof.files, time.monotonic()+3)
                self.assertTrue((self.target / self.scope.stage).is_dir())
            self.assertEqual(list(self.target.iterdir()), [])
