"""Native NTFS tests for Manager recovery evidence handles."""

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import windows_relay_archive_handles as evidence


class ProtectedRelayAclShapeTests(unittest.TestCase):
    def test_exact_ntfs_split_read_ace_and_rejections(self):
        regular = [(22, 3, 0x1F01FF), (26, 3, 0x1F01FF), (23, 3, 0xA0000000)]
        split = [(22, 3, 0x1F01FF), (26, 3, 0x1F01FF),
                 (23, 0, 0x1200A9), (23, 0x0B, 0xA0000000)]
        self.assertTrue(evidence._valid_protected_manager_aces(regular, directory=True))
        self.assertTrue(evidence._valid_protected_manager_aces(split, directory=True))
        self.assertTrue(evidence._valid_protected_manager_aces(
            [(22, 3, 0x1F01FF), (26, 3, 0x1F01FF), (23, 3, 0x1301BF)], data_owner=True))
        self.assertFalse(evidence._valid_protected_manager_aces(split, data_owner=True, directory=True))
        for invalid in (split[:-1], split[:-1]+[(23, 3, 0xA0000000)],
                        split[:-1]+[(23, 0x0B, 0x10000000)],
                        split[:-1]+[(23, 0x0B, 0xA0000000), (32, 0, 0xA0000000)],
                        split[:2]+[(23, 0, 0x1301BF), split[-1]]):
            with self.subTest(invalid=invalid):
                self.assertFalse(evidence._valid_protected_manager_aces(invalid, directory=True))


@unittest.skipUnless(sys.platform == 'win32', 'requires native NTFS handles')
class WindowsRelayArchiveHandlesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.control = self.root / 'control'
        self.folder = self.control / 'evidence'
        self.folder.mkdir(parents=True)
        self.archive = self.folder / 'room.tar'
        self.archive.write_bytes(b'paired checkpoint fixture')
        self.components = ('evidence', 'room.tar')

    def test_native_file_and_directory_are_read_pinned_until_context_exit(self):
        with patch.object(evidence, '_protected_manager_acl', return_value=True) as authorized:
            with evidence.open_windows_relay_evidence(self.control, self.components) as stream:
                self.assertEqual(stream.read(), b'paired checkpoint fixture')
                with self.assertRaises(OSError):
                    self.archive.write_bytes(b'cannot replace while pinned')
                with self.assertRaises(OSError):
                    self.archive.rename(self.archive.with_suffix('.moved'))
                with self.assertRaises(OSError):
                    self.folder.rename(self.folder.with_suffix('.moved'))
            self.assertTrue(stream.closed)
            self.assertEqual(authorized.call_count, 3)
        self.archive.write_bytes(b'available once closed')
        self.folder.rename(self.folder.with_suffix('.moved'))

    def test_traversal_and_canonical_aliases_are_rejected(self):
        with patch.object(evidence, '_protected_manager_acl', return_value=True):
            for parts in (('..', 'room.tar'), ('evidence/room.tar',), ('evidence\\room.tar',),
                          ('evidence', 'room.tar:stream'), ('evidence', 'room.tar.'), ('NUL',)):
                with self.subTest(parts=parts), self.assertRaisesRegex(ValueError, 'Invalid'):
                    with evidence.open_windows_relay_evidence(self.control, parts):
                        pass

    def test_links_and_ordinary_user_acls_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Unqualified'):
            with evidence.open_windows_relay_evidence(self.control, self.components):
                pass
        os.link(self.archive, self.archive.with_suffix('.link'))
        with patch.object(evidence, '_protected_manager_acl', return_value=True):
            with self.assertRaisesRegex(ValueError, 'Unqualified'):
                with evidence.open_windows_relay_evidence(self.control, self.components):
                    pass


if __name__ == '__main__':
    unittest.main()
