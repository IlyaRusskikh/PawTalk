"""Private Linux archive reader checks using real Manager exports."""

from copy import copy
from dataclasses import replace
import hashlib
from io import UnsupportedOperation
import os
import sys
import tarfile
import time
import unittest
from unittest.mock import patch

import manager_relay_checkpoint_archive_test as exporter
from pawtalk_manager.config import lock, save
from pawtalk_manager.relay_checkpoint_archive import _with_current_relay_checkpoint_archive, verify_relay_checkpoint_archive
from pawtalk_manager.relay_final_checkpoint import (
    _LOCK_FILE, _STATE_FILE, _checkpoint_transaction, _read_durable_checkpoint_record, _write_record,
)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux host root required')
class RelayCheckpointArchiveReaderTests(unittest.TestCase):
    def setUp(self):
        self.exporter = exporter.RelayCheckpointArchiveTests('test_archive_contains_only_manifest_and_verified_recovery_evidence')
        self.addCleanup(self.exporter.doCleanups)
        self.exporter.setUp()
        self.manager = self.exporter.manager
        self.scope = self.exporter.scope
        self.archive = self.exporter.export()
        self.data = self.archive.read_bytes()

    def verify(self, **overrides):
        options = dict(deadline=time.monotonic()+5, attachment_limit=2, byte_limit=1024)
        options.update(overrides)
        return verify_relay_checkpoint_archive(self.manager, self.archive, **options)

    def current(self):
        return _with_current_relay_checkpoint_archive(self.manager, self.archive, deadline=time.monotonic()+5,
                                                      attachment_limit=2, byte_limit=1024)

    def expect_rejected(self, **overrides):
        with self.assertRaises((OSError, ValueError, tarfile.TarError)):
            with self.verify(**overrides):
                self.fail('Unqualified archive entered the verified reader scope')

    def rewrite_ustar(self, *, change=None, extra=None):
        replacement = self.archive.with_name('rewritten.tar')
        with tarfile.open(self.archive, 'r:') as source, tarfile.open(replacement, 'w', format=tarfile.USTAR_FORMAT) as output:
            for item in source.getmembers():
                original = source.extractfile(item)
                entry = copy(item)
                if change is not None:
                    change(entry)
                with original:
                    output.addfile(entry, original if entry.isfile() else None)
            if extra is not None:
                output.addfile(tarfile.TarInfo(extra))
        replacement.chmod(0o600)
        os.replace(replacement, self.archive)

    def test_verified_components_survive_archive_replacement_and_original_inode_change(self):
        attachment = '/'.join(('data', *self.scope.media[1:]))
        self.assertGreater(len(attachment.encode('ascii')), 100)
        with tarfile.open(self.archive, 'r:') as source:
            member = source.getmember(attachment)
            self.assertGreater(member.offset_data, 0)
            header = self.data[member.offset:member.offset_data]
            self.assertEqual(len(header), tarfile.BLOCKSIZE)
            self.assertEqual(header[257:263], b'ustar\0')
            self.assertTrue(header[345:500].rstrip(b'\0'))  # Path uses the USTAR prefix field.

        with self.verify() as verified:
            self.assertEqual(verified.checkpoint, self.exporter.record)
            self.assertEqual(verified.archive_sha256, hashlib.sha256(self.data).hexdigest())
            self.assertEqual({component.path for component in verified.components}, set(self.scope.files))

            previous = self.archive.with_name('previous.tar')
            self.archive.rename(previous)
            self.archive.write_bytes(b'replacement at the original archive path')
            self.archive.chmod(0o600)
            previous.write_bytes(b'changed original inode')

            for component in verified.components:
                with self.subTest(path=component.path), verified.open_component(component.path) as stream:
                    payload = self.scope.files[component.path]
                    self.assertEqual(component.size, len(payload))
                    self.assertEqual(component.digest, hashlib.sha256(payload).hexdigest())
                    self.assertEqual(stream.read(), payload)
                    with self.assertRaises((AttributeError, UnsupportedOperation, OSError)):
                        stream.write(b'not writable')
        self.assertFalse(self.manager.backups.exists())

    def test_rejects_payload_tamper_even_at_the_original_size(self):
        with tarfile.open(self.archive, 'r:') as source:
            offset = source.getmember('data/broker.snapshot').offset_data
        altered = bytearray(self.data)
        altered[offset] ^= 1
        self.archive.write_bytes(altered)
        self.expect_rejected()

    def test_rejects_nonfinite_deadline_before_opening_archive(self):
        for deadline in (float('nan'), float('inf'), float('-inf')):
            with self.subTest(deadline=deadline), self.assertRaisesRegex(ValueError, 'archive limits'):
                with self.verify(deadline=deadline):
                    self.fail('Nonfinite deadline entered the verified scope')

    def test_large_component_stream_has_normal_read_semantics_and_independent_offsets(self):
        large = exporter.RelayCheckpointArchiveTests('test_archive_contains_only_manifest_and_verified_recovery_evidence')
        large._fixture_attachment_size = 160 * 1024
        self.addCleanup(large.doCleanups)
        large.setUp()
        path = large.export(byte_limit=200 * 1024)
        payload = large.scope.files[large.scope.media]
        with verify_relay_checkpoint_archive(large.manager, path, deadline=time.monotonic()+5,
                                             attachment_limit=2, byte_limit=200*1024) as verified:
            with verified.open_component(large.scope.media) as one, verified.open_component(large.scope.media) as two:
                first = one.read(100 * 1024)
                self.assertEqual(first, payload[:100 * 1024])
                self.assertEqual(two.read(), payload)
                self.assertEqual(one.read(), payload[100 * 1024:])

    def test_rejects_extra_padding_nonzero_tail_and_unlisted_member(self):
        for extension in (b'\0' * tarfile.BLOCKSIZE, b'!' + b'\0' * (tarfile.BLOCKSIZE - 1)):
            with self.subTest(extension=extension[:1]):
                self.archive.write_bytes(self.data + extension)
                self.expect_rejected()
        self.archive.write_bytes(self.data)
        self.rewrite_ustar(extra='data/unlisted')
        self.expect_rejected()

    def test_rejects_checksum_valid_but_noncanonical_metadata_and_linked_members(self):
        def invalid_mode(entry):
            if entry.name == 'data/broker.snapshot':
                entry.mode = 0o644

        self.rewrite_ustar(change=invalid_mode)
        self.expect_rejected()

        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            def linked_member(entry):
                if entry.name == 'data/broker.snapshot':
                    entry.type = kind
                    entry.linkname = '/'.join(('data', *self.scope.sqlite[1:]))
                    entry.size = 0

            with self.subTest(kind=kind):
                self.archive.write_bytes(self.data)
                self.rewrite_ustar(change=linked_member)
                self.expect_rejected()

    def test_rejects_symlink_and_hardlink_archive_paths(self):
        alias = self.archive.with_name('other-name.tar')
        os.link(self.archive, alias)
        self.expect_rejected()
        alias.unlink()
        self.archive.rename(alias)
        self.archive.symlink_to(alias.name)
        self.expect_rejected()

    def test_component_byte_limit_rejects_one_byte_over_the_budget(self):
        bytes_required = sum(map(len, self.scope.files.values()))
        self.expect_rejected(byte_limit=bytes_required - 1)
        with self.verify(byte_limit=bytes_required, attachment_limit=1) as verified:
            self.assertEqual(sum(component.size for component in verified.components), bytes_required)

    def test_fresh_scope_holds_both_manager_locks_while_staged_bytes_are_in_use(self):
        original = self.manager.relay_recovery.path.read_bytes()
        locks = (self.manager.directory / _LOCK_FILE, self.manager.relay_recovery.lock_file)
        with self.current() as verified:
            for path in locks:
                with self.assertRaisesRegex(ValueError, 'Another PawTalk operation'), lock(path):
                    self.fail('Competing writer acquired a restore preparation lock')
            with verified.open_component(self.scope.broker) as stream:
                self.assertEqual(stream.read(), self.scope.files[self.scope.broker])
        with lock(locks[0]), lock(locks[1]):
            self.assertEqual(self.manager.relay_recovery.path.read_bytes(), original)

    def test_advanced_authority_pending_authority_and_quarantine_deny_freshness(self):
        changed = replace(self.exporter.record.request, head=(3, '8' * 64, '9' * 64))
        following = changed.wire()['Head']
        for updates in ({'committed': following}, {'pending': following}, {'quarantined': True}):
            with self.subTest(updates=updates):
                self.scope.write_host({**self.scope.authority, **updates})
                with self.assertRaises(ValueError), self.current():
                    self.fail('Unqualified Host Anchor admitted an archive')
                with self.verify() as historical:
                    self.assertEqual(historical.checkpoint, self.exporter.record)

    def test_installed_state_and_exact_durable_checkpoint_are_independent_requirements(self):
        initial = self.manager.state_file.read_bytes()
        self.manager.state_file.write_bytes(initial + b'\n')
        with self.assertRaisesRegex(ValueError, 'installed Server state'), self.current():
            self.fail('Changed installed bytes admitted an archive')
        self.manager.state_file.write_bytes(initial)
        save(self.manager.journal, {'schema': 1})
        with self.assertRaisesRegex(ValueError, 'Manager transaction'), self.current():
            self.fail('Pending Manager operation admitted an archive')
        self.manager.journal.unlink()
        record = self.exporter.record
        with _checkpoint_transaction(self.manager.directory / _STATE_FILE, time.monotonic()+5) as (database, _):
            _write_record(database, record, replace(record, manifest_digest='a' * 64))
        with self.assertRaisesRegex(ValueError, 'exact durable final checkpoint'), self.current():
            self.fail('Different durable manifest admitted an archive')

    def test_managed_launch_without_checkpoint_job_invalidates_archive_even_if_start_fails(self):
        runtime_root = self.manager.directory / 'run'
        runtime_root.mkdir(mode=0o700)
        relay_id = self.scope.binding['relayId']
        initial = self.exporter.record

        def fail_start(*_args, **_kwargs):
            self.assertEqual(_read_durable_checkpoint_record(self.manager, time.monotonic()+5),
                             replace(initial, revision=initial.revision+1, phase='writable'))
            raise OSError('fixture Server launch failed')

        with self.current():
            pass
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay', side_effect=fail_start) as start):
            for _ in range(2):
                with self.assertRaisesRegex(OSError, 'fixture Server launch failed'):
                    self.manager.serve_relay_authority(runtime_root, relay_id)
            self.assertEqual(start.call_count, 2)
        with self.assertRaisesRegex(ValueError, 'exact durable final checkpoint'), self.current():
            self.fail('A launch failure restored archive eligibility')
        with self.verify() as historical:
            self.assertEqual(historical.checkpoint, initial)

    def test_managed_launch_denied_by_missing_checkpoint_with_leftover_journal(self):
        runtime_root = self.manager.directory / 'run'
        runtime_root.mkdir(mode=0o700)
        state = self.manager.directory / _STATE_FILE
        state.unlink()
        state.with_name(state.name+'-journal').write_bytes(b'interrupted state')
        with (patch.object(self.manager, 'config', return_value={}),
              patch.object(self.manager.runtime, 'start_relay') as start):
            with self.assertRaisesRegex(ValueError, 'checkpoint state with journal files'):
                self.manager.serve_relay_authority(runtime_root, self.scope.binding['relayId'])
            start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
