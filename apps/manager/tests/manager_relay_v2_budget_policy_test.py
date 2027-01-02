"""The F7 Host choice must identify both physical streams and every charge."""

from copy import deepcopy
from pathlib import Path
import hashlib
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.relay_v2_budget_policy import split_digest
from pawtalk_manager.relay_v2_budget_approval import make_approval, verify_approval
from pawtalk_manager.relay_capacity_records import canonical_bytes
from pawtalk_manager.relay_v2_budget_wire import (make_request, verify_response, _fields,
                                                  make_verify_head_request, verify_head_response,
                                                  make_broker_request, verify_broker_response,
                                                  make_broker_verify_request, verify_broker_verify_response,
                                                  _broker_verify_fields)
from pawtalk_manager.controller import _relay_host_mac


class V2BudgetPolicyTests(unittest.TestCase):
    def setUp(self):
        self.scope = {'relayId': 'a' * 64, 'generation': 'b' * 64}
        def stream(v2):
            domain = 'pawtalk-mailbox-v2-stream' if v2 else 'pawtalk-mailbox-stream'
            prefix = 'PAWTALK_MAILBOX_V2_' if v2 else 'PAWTALK_MAILBOX_'
            return prefix + hashlib.sha256(('\x00'.join((domain, *self.scope.values()))).encode()).hexdigest()
        v1 = stream(False)
        self.policy = {
            'previousV1': {'streamID': v1, 'maxRecords': '12', 'maxBytes': '1200',
                           'payloadOverheadBytes': '10', 'markerBytes': '8'},
            'nextV1': {'streamID': v1, 'maxRecords': '12', 'maxBytes': '1200',
                       'payloadOverheadBytes': '10', 'markerBytes': '8'},
            'v2': {'streamID': stream(True), 'maxRecords': '4', 'maxBytes': '400',
                   'payloadOverheadBytes': '10', 'markerBytes': '8'},
            'mailboxBytes': '1600', 'queueMaxReservations': '10',
            'queueMaxRetainedReservations': '16', 'queueMaxReservedBytes': '600',
            'firstContactBytes': '200', 'totalStoreBytes': '1800',
            'authorityEvidenceBytes': '0',
        }

    def test_exact_digest_and_scope(self):
        result = split_digest(self.scope, self.policy)
        self.assertEqual(result, '4482e7b304968e61d41abe896b7d1669392d0b903a5938df907abfa486d38f38')
        changed = deepcopy(self.policy)
        changed['v2']['maxBytes'] = '401'
        with self.assertRaises(ValueError):
            split_digest(self.scope, changed)
        foreign = dict(self.scope, generation='c' * 64)
        with self.assertRaises(ValueError):
            split_digest(foreign, self.policy)

    def test_no_aliases_noncanonical_numbers_or_uncovered_fields(self):
        for field, value in [('queueMaxReservations', '010'), ('queueMaxRetainedReservations', '15'),
                             ('mailboxBytes', '1700'), ('totalStoreBytes', '1900')]:
            with self.subTest(field=field):
                changed = deepcopy(self.policy)
                changed[field] = value
                with self.assertRaises(ValueError):
                    split_digest(self.scope, changed)
        changed = deepcopy(self.policy)
        changed['v2']['streamID'] = changed['previousV1']['streamID']
        with self.assertRaises(ValueError):
            split_digest(self.scope, changed)
        changed = deepcopy(self.policy)
        changed['nextV1']['maxBytes'] = '800'
        with self.assertRaises(ValueError):
            split_digest(self.scope, changed)
        changed = deepcopy(self.policy)
        changed['unapproved'] = '1'
        with self.assertRaises(ValueError):
            split_digest(self.scope, changed)
        for invalid in ('00', '01', '-1', '+1', str(2**53)):
            with self.subTest(evidence=invalid), self.assertRaises(ValueError):
                split_digest(self.scope, {**self.policy, 'authorityEvidenceBytes': invalid})
        enabled = {**self.policy, 'authorityEvidenceBytes': '1024'}
        self.assertNotEqual(split_digest(self.scope, enabled), split_digest(self.scope, self.policy))

    def test_stopped_broker_verify_matches_server_mac_and_refuses_changed_receipt(self):
        binding = {'project': 'pawtalk-000000000001', 'relayId': self.scope['relayId'],
                   'generation': self.scope['generation'], 'runtimeId': 'c' * 32}
        head = {'revision': 7, 'operation': 'f' * 64, 'digest': '2' * 64}
        key = bytes([9]) + bytes(31)
        request = make_broker_verify_request(binding, head, self.policy, '1024',
            'f02886b834219712638e457bbaad3abf82460a0592336939e962097fd4dedb52',
            key, nonce='1' * 64)
        self.assertEqual(request['mac'], 'd78fe2d5c2a9882c4de394d86974ce160a364316f1424bc4ff23f6b2dfb92423')
        response = {name: request[name] for name in
                    ('version', 'binding', 'head', 'nonce', 'policyDigest', 'maxEnvelopeBytes')}
        response.update(physicalDigest=request['expectedPhysicalDigest'], manifestDigest='3' * 64,
                        brokerReady=True)
        response['mac'] = _relay_host_mac(key, 'pawtalk-relay-v2-broker-verify-response-v1',
                                          (*_broker_verify_fields(request), '3' * 64, '1'))
        self.assertEqual(response['mac'], '572586ce3510577e8ed802eaf2257ae4e34a63c8345542a9f83addf70bb9272b')
        self.assertEqual(verify_broker_verify_response(request, response, key), '3' * 64)
        for changed in (dict(response, brokerReady=False), dict(response, physicalDigest='4' * 64),
                        dict(response, manifestDigest='4' * 64)):
            with self.assertRaises(ValueError):
                verify_broker_verify_response(request, changed, key)

    def test_host_approval_rejects_rollback_and_tampering(self):
        head = {'revision': 6, 'operation': 'c' * 64, 'digest': 'd' * 64}
        key = b'K' * 32
        approved = make_approval(self.scope['relayId'], self.scope['generation'], head,
                                 'e' * 64, self.policy, key)
        self.assertEqual(approved['approvalDigest'],
                         '3d63e9b81668f59f88fd1085a11a127d7c146baac89f46942982af966a5f3d2f')
        self.assertEqual(approved['approvalMAC'],
                         '89069d99fe07c671bd4864c329dbaf38ed8543deca94b43e06f8360fc3b46afc')
        self.assertEqual(verify_approval(canonical_bytes(approved), self.scope['relayId'],
                                         self.scope['generation'], head, key), approved)
        for changed_head in ({**head, 'revision': 7}, {**head, 'digest': 'f' * 64}):
            with self.assertRaises(ValueError):
                verify_approval(canonical_bytes(approved), self.scope['relayId'],
                                self.scope['generation'], changed_head, key)
        forged = deepcopy(approved)
        forged['policy']['queueMaxReservedBytes'] = '601'
        with self.assertRaises(ValueError):
            verify_approval(canonical_bytes(forged), self.scope['relayId'],
                            self.scope['generation'], head, key)
        forged = deepcopy(approved)
        forged['policy']['authorityEvidenceBytes'] = '1024'
        with self.assertRaises(ValueError):
            verify_approval(canonical_bytes(forged), self.scope['relayId'],
                            self.scope['generation'], head, key)
        legacy = deepcopy(approved)
        del legacy['policy']['authorityEvidenceBytes']
        with self.assertRaises(ValueError):
            verify_approval(canonical_bytes(legacy), self.scope['relayId'],
                            self.scope['generation'], head, key)
        with self.assertRaises(ValueError):
            verify_approval(canonical_bytes(approved), self.scope['relayId'],
                            self.scope['generation'], head, b'X' * 32)

    def test_ephemeral_worker_receipt_binds_split_and_successor(self):
        binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': self.scope['relayId'],
                   'generation': self.scope['generation'], 'runtimeId': '2' * 32}
        head = {'revision': 6, 'operation': 'c' * 64, 'digest': 'd' * 64}
        successor = {'revision': 7, 'operation': 'e' * 64, 'digest': 'f' * 64}
        key = b'K' * 32
        request = make_request(binding, head, successor['operation'], self.policy, key, nonce='3' * 64)
        reply = {name: request[name] for name in
                 ('version', 'binding', 'head', 'operation', 'nonce', 'policyDigest')}
        reply['successor'] = successor
        reply['mac'] = _relay_host_mac(key, 'pawtalk-relay-v2-budget-plan-response-v1',
                                       _fields(request, successor))
        self.assertEqual(verify_response(request, reply, key), successor)
        commit = make_request(binding, head, successor['operation'], self.policy, key,
                              nonce='4' * 64, successor=successor)
        committed = {name: commit[name] for name in
                     ('version', 'binding', 'head', 'operation', 'nonce', 'policyDigest', 'successor')}
        committed['mac'] = _relay_host_mac(key, 'pawtalk-relay-v2-budget-commit-response-v1',
                                           _fields(commit, successor))
        self.assertEqual(verify_response(commit, committed, key, commit=True), successor)
        changed = dict(committed, policyDigest='0' * 64)
        with self.assertRaises(ValueError):
            verify_response(commit, changed, key, commit=True)
        changed = dict(committed, successor={**successor, 'digest': 'a' * 64})
        with self.assertRaises(ValueError):
            verify_response(commit, changed, key, commit=True)
        checking = make_verify_head_request(binding, successor, key, nonce='5' * 64)
        receipt = {name: checking[name] for name in
                   ('version', 'binding', 'head', 'operation', 'nonce')}
        scope = tuple(binding[name] for name in ('project', 'relayId', 'generation', 'runtimeId'))
        fields = (*scope, checking['nonce'], '1', '7', successor['operation'],
                  successor['digest'], successor['operation'])
        receipt['mac'] = _relay_host_mac(key, 'pawtalk-relay-v2-budget-verify-head-response-v1', fields)
        self.assertEqual(verify_head_response(checking, receipt, key), successor)
        with self.assertRaises(ValueError):
            verify_head_response(checking, dict(receipt, head=head), key)
        broker = make_broker_request(binding, head, successor['operation'], self.policy,
                                     successor, '390', key, nonce='6' * 64)
        self.assertEqual(broker['mac'], 'de1aa2b5267f8e987a7bde67097fd8375ee553ac9bc7a71418dfcb62ed9699a8')
        broker_reply = {name: broker[name] for name in
                        ('version', 'binding', 'head', 'operation', 'nonce', 'policyDigest',
                         'successor', 'maxEnvelopeBytes')}
        broker_fields = (*_fields(broker, successor), '390')
        broker_reply['mac'] = _relay_host_mac(key, 'pawtalk-relay-v2-budget-broker-response-v1',
                                              broker_fields)
        self.assertEqual(verify_broker_response(broker, broker_reply, key), successor)
        with self.assertRaises(ValueError):
            verify_broker_response(broker, dict(broker_reply, maxEnvelopeBytes='391'), key)
        with self.assertRaises(ValueError):
            verify_broker_response(broker, dict(broker_reply, mac='0' * 64), key)


if __name__ == '__main__':
    unittest.main()
