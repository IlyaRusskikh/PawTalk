"""Private Manager verification against a disposable persisted Host Anchor."""

from copy import deepcopy
import hashlib
import hmac
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import controller, release
from pawtalk_manager.config import lock, save
from pawtalk_manager.relay_checkpoint import verify_staged_relay_checkpoint


def frame(*fields):
    encoded = [value.encode('utf-8') for value in fields]
    return b''.join(struct.pack('>I', len(value)) + value for value in encoded)


class RelayCheckpointReceiverTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.manager = controller.Controller(Path(temporary.name))
        self.manager.directory.mkdir(parents=True)
        self.enterContext(patch('pawtalk_manager.controller.admin', return_value=True))
        self.enterContext(patch('pawtalk_manager.config.secure'))
        image_digest = 'sha256:' + 'a' * 64
        executable_digest = 'b' * 64
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                                       {'compose': {image_digest: 2}, 'windows': {executable_digest: 2}}))
        self.binding = {'project': 'pawtalk-012345abcdef', 'relayId': '1' * 64,
                        'generation': '2' * 64, 'runtimeId': '3' * 32}
        self.head = {'revision': 2, 'operation': '4' * 64, 'digest': '5' * 64}
        self.operation = '6' * 32
        self.authority = {'relayId': self.binding['relayId'], 'generation': self.binding['generation'],
                          'committed': self.head, 'pending': None}
        save(self.manager.directory / release.RELAY_PROVISIONED_FILE,
             {'schema': 1, 'project': self.binding['project']})
        self.write_host(self.authority)
        save(self.manager.state_file, {'project': self.binding['project'], 'image': release.IMAGE + '@' + image_digest,
                                       'volume': self.binding['project'],
                                       'windows': {'sha256': executable_digest}})
        self.state_binding = hashlib.sha256(self.manager.state_file.read_bytes()).hexdigest()
        self.secret = bytes(range(32))
        self.stage = 'checkpoint-' + self.operation
        self.sqlite = (self.stage, self.operation, 'membership.sqlite')
        self.broker = (self.stage, 'broker.snapshot')
        self.media = (self.stage, 'attachments-' + self.operation, '7' * 64)
        self.files = {self.sqlite: b'synthetic SQLite bytes', self.broker: b'synthetic broker snapshot',
                      self.media: b'synthetic ciphertext attachment'}
        self.opened = []
        self.owner_alive = True

    def write_host(self, authority):
        save(self.manager.relay_recovery.path, {'schema': 2, 'project': self.binding['project'],
                                               'minimumProtocol': 2, 'authority': authority})

    def require_live(self):
        if not self.owner_alive:
            raise ValueError('fixture owner exited')

    def open_component(self, path, deadline):
        self.assertLess(monotonic(), deadline)
        self.opened.append(path)
        return BytesIO(self.files[path])

    def receipt(self, *, attachments=True):
        request = dict(Binding=self.binding, Head=self.head, OperationID=self.operation, StateBinding=self.state_binding)
        prefix = (self.binding['project'], self.binding['relayId'], self.binding['generation'], self.binding['runtimeId'],
                  str(self.head['revision']), self.head['operation'], self.head['digest'], self.operation, self.state_binding)

        def mac(domain, *fields):
            return hmac.new(self.secret, frame('pawtalk-relay-' + domain + '-checkpoint-v1', *prefix, *fields),
                            hashlib.sha256).hexdigest()

        sqlite = dict(request, Size=len(self.files[self.sqlite]), SHA256=hashlib.sha256(self.files[self.sqlite]).hexdigest())
        sqlite['MAC'] = mac('sqlite', str(sqlite['Size']), sqlite['SHA256'])
        entries = None
        manifest = b''
        if attachments:
            media = {'ID': self.media[-1], 'Size': len(self.files[self.media]), 'SHA256': hashlib.sha256(self.files[self.media]).hexdigest()}
            entries = [media]
            manifest = frame(media['ID'], str(media['Size']), media['SHA256'])
        files = dict(request, Files=entries, MAC=mac('attachment', str(len(entries or [])), hashlib.sha256(manifest).hexdigest()))
        size, sha = len(self.files[self.broker]), hashlib.sha256(self.files[self.broker]).hexdigest()
        return dict(request, SQLite=sqlite, Attachments=files, BrokerSize=size, BrokerSHA=sha,
                    MAC=mac('aggregate', sqlite['MAC'], files['MAC'], str(size), sha))

    def verify(self, raw=None, **overrides):
        options = dict(binding=self.binding, head=self.head, operation_id=self.operation, state_binding=self.state_binding,
                       secret=self.secret, attachment_limit=2, total_limit=1024, broker_limit=512, deadline=monotonic()+5,
                       require_live=self.require_live, open_component=self.open_component)
        options.update(overrides)
        return verify_staged_relay_checkpoint(self.manager, raw or json.dumps(self.receipt()).encode(), **options)

    def test_scoped_exact_streams_return_immutable_evidence(self):
        before = self.manager.relay_recovery.path.read_bytes()
        proof = self.verify()
        self.assertEqual(self.opened, [self.sqlite, self.broker, self.media])
        self.assertEqual([component.path for component in proof.files], self.opened)
        self.assertEqual(proof.operation_id, self.operation)
        self.assertEqual(proof.receipt_mac, self.receipt()['MAC'])
        self.assertEqual(self.manager.relay_recovery.path.read_bytes(), before)
        self.assertFalse(self.manager.backups.exists())
        self.opened.clear()
        self.verify(json.dumps(self.receipt(attachments=False)).encode())
        self.assertEqual(self.opened, [self.sqlite, self.broker])

    def test_rejects_mixed_unexpected_user_input_before_opening_streams(self):
        receipt = self.receipt()
        bad = deepcopy(receipt)
        bad['SQLite']['OperationID'] = 'a' * 32
        tampered = deepcopy(receipt)
        tampered['Attachments']['Files'][0]['ID'] = '../broker.snapshot'
        unknown = dict(receipt, outputPath='unauthorized')
        raw_receipt = json.dumps(receipt).encode()
        duplicate = b'{"OperationID":"' + self.operation.encode() + b'",' + raw_receipt[1:]
        for data in (json.dumps(bad).encode(), json.dumps(tampered).encode(), json.dumps(unknown).encode(), duplicate):
            with self.subTest(data=data[:80]), self.assertRaises(ValueError):
                self.verify(data)
        with self.assertRaises(ValueError):
            self.verify(total_limit=40, broker_limit=30)
        with self.assertRaises(ValueError):
            self.verify(binding=dict(self.binding, runtimeId='e' * 32))
        with self.assertRaises(ValueError):
            self.verify(secret=bytes(reversed(self.secret)))
        self.assertEqual(self.opened, [])

    def test_rejects_mutated_missing_or_extra_bytes(self):
        raw = json.dumps(self.receipt()).encode()
        original = self.files[self.broker]
        for changed in (original[:-1], original + b'?', b'x' * len(original)):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.files[self.broker] = changed
                self.verify(raw)

    def test_rechecks_host_and_owner_after_io_without_holding_writer_lock(self):
        def changed_host(path, deadline):
            with lock(self.manager.relay_recovery.lock_file, timeout=0):
                self.write_host(dict(self.authority, committed=dict(self.head, revision=3, operation='8' * 64)))
            return self.open_component(path, deadline)

        with self.assertRaisesRegex(ValueError, 'current Host Anchor'):
            self.verify(open_component=changed_host)
        self.write_host(self.authority)

        def owner_exits(path, deadline):
            self.owner_alive = False
            return self.open_component(path, deadline)

        with self.assertRaisesRegex(ValueError, 'owner exited'):
            self.verify(open_component=owner_exits)
        self.owner_alive = True
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.verify(deadline=monotonic()-1)

    def test_rejects_pending_host_transaction_and_installed_bytes_changed(self):
        self.write_host(dict(self.authority, pending=dict(self.head, revision=3, operation='8' * 64)))
        with self.assertRaisesRegex(ValueError, 'pending'):
            self.verify()
        self.write_host(self.authority)
        save(self.manager.journal, {'kind': 'restore'})
        with self.assertRaisesRegex(ValueError, 'transaction'):
            self.verify()
        self.manager.journal.unlink()
        with self.manager.state_file.open('ab') as state:
            state.write(b' ')
        with self.assertRaisesRegex(ValueError, 'installed Server state'):
            self.verify()
        self.assertEqual(self.opened, [])


if __name__ == '__main__':
    unittest.main()
