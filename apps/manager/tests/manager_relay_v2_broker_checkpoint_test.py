"""The Linux Host retains one authenticated physical F7 broker scope."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.relay_v2_budget_broker_checkpoint import (
    FILE, make_checkpoint, physical_digest, read_checkpoint, require_checkpoint,
    retain_checkpoint)


class V2BrokerCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.key = b'K' * 32
        self.marker = {
            'project': 'pawtalk-' + '1' * 12, 'relayId': 'a' * 64,
            'generation': 'b' * 64, 'image': 'pawtalk/server@sha256:' + 'c' * 64,
            'predecessor': {'revision': 6, 'operation': 'd' * 64, 'digest': 'e' * 64},
            'successor': {'revision': 7, 'operation': 'f' * 64, 'digest': '1' * 64},
            'splitDigest': '2' * 64, 'approvalDigest': '3' * 64}

    def test_exact_physical_digest_matches_server_vector(self):
        self.assertEqual(physical_digest('4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38', '1024'),
                         'f02886b834219712638e457bbaad3abf82460a0592336939e962097fd4dedb52')

    def test_retained_scope_survives_retry_and_rejects_tamper(self):
        first = make_checkpoint(self.marker, '900', {'nonce': '4' * 64}, self.key)
        self.assertEqual(retain_checkpoint(self.directory, self.key, first), first)
        self.assertEqual(require_checkpoint(self.directory, self.key, self.marker, '900'), first)
        retry = make_checkpoint(self.marker, '900', {'nonce': '5' * 64}, self.key)
        self.assertNotEqual(retry['receiptSha256'], first['receiptSha256'])
        self.assertEqual(retain_checkpoint(self.directory, self.key, retry), first)
        self.assertEqual(read_checkpoint(self.directory, self.key), first)
        with self.assertRaises(ValueError):
            require_checkpoint(self.directory, self.key, dict(self.marker, approvalDigest='6' * 64), '900')
        with self.assertRaises(ValueError):
            require_checkpoint(self.directory, self.key, self.marker, '901')
        with self.assertRaises(ValueError):
            read_checkpoint(self.directory, b'Z' * 32)
        raw = (self.directory / FILE).read_bytes()
        record = json.loads(raw)
        record['physicalDigest'] = '7' * 64
        (self.directory / FILE).write_bytes(json.dumps(record, sort_keys=True, separators=(',', ':')).encode() + b'\n')
        with self.assertRaises(ValueError):
            read_checkpoint(self.directory, self.key)

    def test_missing_partial_and_changed_scope_refuse(self):
        with self.assertRaises(ValueError):
            require_checkpoint(self.directory, self.key, self.marker, '900')
        (self.directory / FILE).write_bytes(b'{"schema":1')
        with self.assertRaises(ValueError):
            retain_checkpoint(self.directory, self.key,
                              make_checkpoint(self.marker, '900', {'nonce': '4' * 64}, self.key))
        (self.directory / FILE).unlink()
        first = make_checkpoint(self.marker, '900', {'nonce': '4' * 64}, self.key)
        retain_checkpoint(self.directory, self.key, first)
        changed = dict(self.marker, image='pawtalk/server@sha256:' + '9' * 64)
        with self.assertRaises(ValueError):
            retain_checkpoint(self.directory, self.key,
                              make_checkpoint(changed, '900', {'nonce': '5' * 64}, self.key))


if __name__ == '__main__':
    unittest.main()
