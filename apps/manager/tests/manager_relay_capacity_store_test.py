"""EAR-23 isolated H/P/M persistence and recovery checks (Linux only)."""

import os
from pathlib import Path
import tempfile
import unittest

from pawtalk_manager.relay_capacity_records import (CapacityRecordError, DOMAINS, ZERO_DIGEST,
    canonical_bytes, decode_canonical, digest, framed, head_digest, make_head, make_policy,
    make_witness, mac, validate_limits, verify_head, verify_policy, verify_witness, witness_digest)
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityStore, CapacityUnavailable


KEY = bytes(range(1, 33))
CONTEXT = {
    'hostAuthorityID': '1' * 64,
    'authorityEpoch': '2' * 64,
    'authorityAnchor': '3' * 64,
    'relayID': '4' * 64,
    'relayGeneration': '5' * 64,
    'minimumRelayCapacityProtocol': '1',
}
LIMITS = {
    'maxProfiles': '50',
    'maxConnections': '25',
    'maxAttachmentBytes': '2000000000',
    'maxQueuedBytes': '128000000',
    'messageTTLMs': '1209600000',
}
OPERATION = '6' * 64


class CapacityCodecTest(unittest.TestCase):
    def test_exact_records_and_cross_links(self):
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, OPERATION, KEY)
        head = make_head(CONTEXT, policy, KEY)
        witness = make_witness(policy, head, ZERO_DIGEST, KEY)
        self.assertIs(verify_policy(policy, KEY), policy)
        self.assertIs(verify_head(head, policy, KEY), head)
        self.assertIs(verify_witness(witness, policy, head, KEY), witness)
        self.assertEqual(witness['capacityHeadDigest'], head_digest(head))
        self.assertEqual(decode_canonical(canonical_bytes(policy)), policy)
        self.assertEqual(len(framed(DOMAINS['policy'], canonical_bytes(policy))),
                         8 + len(DOMAINS['policy']) + len(canonical_bytes(policy)))
        self.assertEqual(len(digest(DOMAINS['head'], canonical_bytes(head))), 64)
        self.assertEqual(len(mac(KEY, DOMAINS['policy'], canonical_bytes(policy))), 64)
        # Cross-language fixed vector; the Go qualifier must reproduce all six.
        self.assertEqual((policy['policyDigest'], policy['policyMAC']), (
            'f2861f1f4938fa7cfa06e27aa8cd30559788fc31fdd0c2c8a87daadb0b3de6f8',
            'a75e08714e56a54ed3ec51d84bf6f67cd147ca8594680d667cf890762c833bf0'))
        self.assertEqual((head_digest(head), head['headMAC']), (
            '6cf4e06e1e9926f1435536c3f28c23f60d35df264e3d8fafd4405ba61cc0c8bc',
            'f50f8acc769993ed4fef678c453ab7de71fb488d36f02cdce20cdf7823375510'))
        self.assertEqual((witness_digest(witness), witness['witnessMAC']), (
            'd2b0c7f4f6df2e435f69e724c5d45364984f8e4e88c570d454f17a0d770d4a6d',
            'e062848f7bfc3ce552f10b35edd650eb08e9cbe568e852e8ab21a55c5b16fb7b'))
        altered = dict(policy, limits=dict(LIMITS, maxProfiles='51'))
        with self.assertRaises(CapacityRecordError):
            verify_policy(altered, KEY)
        with self.assertRaises(CapacityRecordError):
            verify_witness(dict(witness, capacityHeadDigest='7' * 64), policy, head, KEY)

    def test_no_missing_unknown_or_noncanonical_limits(self):
        for invalid in (dict(LIMITS, maxProfiles='01'), dict(LIMITS, maxProfiles=50),
                        dict(LIMITS, maxProfiles='0'), dict(LIMITS, extra='1'),
                        {key: value for key, value in LIMITS.items() if key != 'maxQueuedBytes'}):
            with self.subTest(invalid=invalid), self.assertRaises(CapacityRecordError):
                validate_limits(invalid)
        for raw in (b'{"a":"1","a":"2"}', b'{"a":1}', b'{ "a":"1"}', b'{"b":"1","a":"2"}'):
            with self.subTest(raw=raw), self.assertRaises(CapacityRecordError):
                decode_canonical(raw)


@unittest.skipUnless(os.name == 'posix', 'Linux durable writer only')
class CapacityStoreTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.control = Path(self.temporary.name) / 'manager'
        self.witness = Path(self.temporary.name) / 'host-witness'
        for directory in (self.control, self.witness):
            directory.mkdir(mode=0o700)
        self.store = CapacityStore.initialize(self.control, self.witness)

    def commit(self, operation=OPERATION, limits=LIMITS, expected=0, context=CONTEXT):
        return self.store.commit_after_drain(context, limits, expected, operation, lambda: True)

    def test_explicit_create_reopen_and_idempotent_updates(self):
        self.assertEqual(self.store.read()['status'], 'empty')
        first = self.commit()
        self.assertEqual((first['status'], first['revision']), ('ready', 1))
        self.assertEqual(self.commit()['policy'], first['policy'])
        second = self.commit('7' * 64, dict(LIMITS, maxProfiles='70'), expected=1)
        self.assertEqual((second['status'], second['revision']), ('ready', 2))
        self.assertEqual(CapacityStore.open(self.control, self.witness).read()['head'], second['head'])
        with self.assertRaises(CapacityQuarantined):
            self.commit('8' * 64, expected=0)
        with self.assertRaises(CapacityQuarantined):
            self.commit(OPERATION, dict(LIMITS, maxProfiles='51'))
        with self.assertRaises(CapacityUnavailable):
            CapacityStore.initialize(self.control, self.witness)

    def test_no_write_without_verified_drain(self):
        with self.assertRaises(CapacityUnavailable):
            self.store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION, lambda: False)
        self.assertEqual(self.store.read()['status'], 'empty')

    def test_relay_generation_change_requires_new_authority_qualification(self):
        self.commit()
        changed = dict(CONTEXT, relayGeneration='9' * 64)
        with self.assertRaises(CapacityQuarantined):
            self.store.read(changed)
        with self.assertRaises(CapacityQuarantined):
            self.store.commit_after_drain(changed, LIMITS, 1, '8' * 64, lambda: True)

    def test_resume_exact_intent_after_each_durable_stage(self):
        for failed_kind, pending in (('policy', 'pending-policy'), ('witness', 'pending-head'),
                                     ('head', 'ready')):
            with self.subTest(stage=failed_kind):
                with tempfile.TemporaryDirectory() as root:
                    control, witness = Path(root) / 'manager', Path(root) / 'witness'
                    control.mkdir(mode=0o700)
                    witness.mkdir(mode=0o700)
                    store = CapacityStore.initialize(control, witness)
                    original = store._append

                    def interrupt(kind, record):
                        original(kind, record)
                        if kind == failed_kind:
                            raise OSError('simulated crash after durable write')

                    store._append = interrupt
                    with self.assertRaises(OSError):
                        store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION, lambda: True)
                    store = CapacityStore.open(control, witness)
                    self.assertEqual(store.read(CONTEXT)['status'], pending)
                    self.assertEqual(store.read()['status'], pending)
                    with self.assertRaises(CapacityQuarantined):
                        store.commit_after_drain(CONTEXT, dict(LIMITS, maxProfiles='55'), 0,
                                                 OPERATION, lambda: True)
                    with self.assertRaises(CapacityQuarantined):
                        store.commit_after_drain(dict(CONTEXT, authorityAnchor='9' * 64),
                                                 LIMITS, 0, OPERATION, lambda: True)
                    self.assertEqual(store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION,
                                                               lambda: True)['status'], 'ready')

    def test_torn_or_corrupt_tail_and_witness_rollback_quarantine(self):
        self.commit()
        path = self.store.paths['policy']
        with path.open('ab') as stream:
            stream.write(b'PTCAPJ1\0\x01\x00')
            stream.flush()
            os.fsync(stream.fileno())
        with self.assertRaises(CapacityQuarantined):
            self.store.read()
        path.write_bytes(path.read_bytes()[:-3])
        with self.assertRaises(CapacityQuarantined):
            self.store.read()

    def test_missing_key_and_partial_initialization_fail_closed(self):
        (self.control / 'relay-capacity.key').unlink()
        with self.assertRaises(CapacityUnavailable):
            CapacityStore.open(self.control, self.witness)
        with self.assertRaises(CapacityUnavailable):
            CapacityStore.initialize(self.control, self.witness)

    def test_partial_rollback_and_complete_mac_corruption_quarantine(self):
        self.commit()
        prior_witness = self.store.paths['witness'].read_bytes()
        self.commit('7' * 64, dict(LIMITS, maxProfiles='70'), expected=1)
        current_witness = self.store.paths['witness'].read_bytes()
        self.store.paths['witness'].write_bytes(prior_witness)
        with self.assertRaises(CapacityQuarantined):
            self.store.read()
        self.store.paths['witness'].write_bytes(current_witness)
        head_path = self.store.paths['head']
        head_data = bytearray(head_path.read_bytes())
        head_data[-5] ^= 0x01
        head_path.write_bytes(head_data)
        with self.assertRaises(CapacityQuarantined):
            self.store.read()

    def test_untrusted_file_and_directory_rejected(self):
        key = self.control / 'relay-capacity.key'
        bytes_saved = key.read_bytes()
        key.unlink()
        key.symlink_to(self.store.paths['policy'])
        with self.assertRaises(CapacityUnavailable):
            CapacityStore.open(self.control, self.witness)
        key.unlink()
        key.write_bytes(bytes_saved)
        key.chmod(0o644)
        with self.assertRaises(CapacityUnavailable):
            CapacityStore.open(self.control, self.witness)


if __name__ == '__main__':
    unittest.main()
