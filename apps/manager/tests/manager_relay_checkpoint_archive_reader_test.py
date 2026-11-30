"""Private Linux archive reader checks using real Manager exports."""

from copy import copy
import hashlib
from io import UnsupportedOperation
import os
import sys
import tarfile
import time
import unittest

import manager_relay_checkpoint_archive_test as exporter
from pawtalk_manager.relay_checkpoint_archive import verify_relay_checkpoint_archive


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


if __name__ == '__main__':
    unittest.main()
