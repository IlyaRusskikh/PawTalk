import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import relay_operations as journal


class RelayOperationsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.binding = ('pawtalk-' + '1' * 12, '2' * 64, '3' * 64, '4' * 32)
        self.start = 1_800_000_000_000

    def test_inventory_preserves_an_ordered_read_only_sample_until_expiration(self):
        entry = {'profileId': 'profile', 'grantId': 'grant', 'source': 3,
                 'issuedAtMs': self.start - 10, 'expiresAtMs': self.start + 60_000}
        page = {'version': 1, 'observedAtMs': self.start, 'entries': [entry]}
        raw = json.dumps(page).encode()
        self.assertEqual(journal.decode_relay_grant_inventory(raw, now_ms=self.start), page)
        with self.assertRaises(ValueError):
            journal.decode_relay_grant_inventory(raw, now_ms=self.start + 5000)
        self.assertEqual(journal.decode_relay_grant_inventory(raw, now_ms=self.start + 5000, continuation=True), page)
        with self.assertRaises(ValueError):
            journal.decode_relay_grant_inventory(raw, now_ms=entry['expiresAtMs'], continuation=True)
        for invalid in (
            page | {'entries': [entry, entry]},
            page | {'entries': [entry, entry | {'profileId': 'earlier'}]},
            page | {'entries': [entry | {'source': True}]},
            page | {'entries': [entry | {'profileId': 'control\ncharacter'}]},
            page | {'entries': [entry | {'address': 'private'}]},
            page | {'next': 'validCursor'},
            page | {'version': True},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                journal.decode_relay_grant_inventory(json.dumps(invalid).encode(), now_ms=self.start)

    def observe(self, at, *windows):
        return {'version': 1, 'observedAtMs': at, 'coverageStartedAtMs': self.start,
                'earlierWindowsUnavailable': windows[0]['startMs'] > self.start, 'windows': list(windows),
                'metrics': {'profiles': {'value': 2, 'limit': 5}}}

    def record(self, value, binding=None):
        journal.record_relay_operations(self.directory, binding or self.binding, json.dumps(value).encode(),
                                        now_ms=value['observedAtMs'])

    def window(self, offset, counts, partial=True):
        return {'startMs': self.start + offset * 60_000, 'counts': counts, 'partial': partial}

    def test_persistence_merges_absolute_counts_and_keeps_runtime_identifiers_private(self):
        initial = self.window(0, {'started': 1, 'authDenied': 1})
        self.record(self.observe(self.start + 1, initial))
        last = self.window(0, {'started': 1, 'authDenied': 2}, partial=False)
        second = self.window(1, {'grantIssued': 1})
        next_time = self.start + 60_002
        sample = self.observe(next_time, last, second)
        self.record(sample)
        self.record(sample)
        path = self.directory / 'relay-operations.json'
        encoded = path.read_text()
        for field in self.binding:
            self.assertNotIn(field, encoded)
        self.assertEqual(journal.read_relay_operations(self.directory, now_ms=next_time),
                         [{**last, 'gapBefore': False}, {**second, 'gapBefore': False}])
        self.record(self.observe(next_time + 1, second), (*self.binding[:3], '5' * 32))
        recent = journal.read_relay_operations(self.directory, now_ms=next_time + 1)
        self.assertEqual(len(recent), 3)
        self.assertTrue(any(row['gapBefore'] for row in recent))

    def test_missing_windows_remain_visible_and_rotation_uses_timestamp(self):
        first = self.window(0, {'started': 1})
        late = self.window(3, {'maintenanceFailure': 1})
        self.record(self.observe(self.start + 1, first))
        self.record(self.observe(self.start + 180_001, late))
        self.assertEqual(journal.read_relay_operations(self.directory, now_ms=self.start + 180_001),
                         [{**first, 'gapBefore': False}, {**late, 'gapBefore': True}])
        week = self.start + 7 * 24 * 60 * 60_000
        self.assertEqual(journal.read_relay_operations(self.directory, now_ms=week), [{**late, 'gapBefore': True}])
        self.assertEqual(journal.read_relay_operations(self.directory, now_ms=week + 180_000), [])
        self.assertEqual((self.directory / 'relay-operations.json').read_text(), '[]')

    def test_declines_unknown_data_stale_samples_regression_and_false_completeness(self):
        first = self.window(0, {'authDenied': 2})
        valid = self.observe(self.start + 5, first)
        self.record(valid)
        durable = (self.directory / 'relay-operations.json').read_bytes()
        for sample in (
            {**valid, 'windows': [self.window(0, {'authDenied': 1})]},
            {**valid, 'windows': [self.window(0, {'ipAddress': 1})]},
            {**valid, 'windows': [self.window(0, {'started': True})]},
            {**valid, 'windows': [self.window(0, {'started': 1}, partial=False)]},
            {**valid, 'metrics': {'deviceId': {'value': 1}}},
        ):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                self.record(sample)
            self.assertEqual((self.directory / 'relay-operations.json').read_bytes(), durable)
        with self.assertRaises(ValueError):
            journal.decode_relay_operations(json.dumps(valid).encode(), now_ms=self.start + 6000)
        with self.assertRaises(ValueError):
            journal.read_relay_operations(self.directory, now_ms=self.start - 1)
