"""Exact Host wire and fail-closed transition checks for Community proof."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.config import save
from pawtalk_manager.controller import RelayRecoveryAuthority, _decode_relay_host_request
from pawtalk_manager.relay_community_disclosure_authority import FILE, ACTIVATED
from pawtalk_manager.relay_community_disclosure_runtime import (
    _mac, _observe_response_mac, _request_fields, _attestation_digest, handle_disclosure_runtime,
)


class CommunityDisclosureRuntimeTests(unittest.TestCase):
    def test_prepare_mac_matches_server_vector(self):
        fields = ('pawtalk-012345abcdef', '1' * 32, '2' * 64, '3' * 64, '4' * 64,
                  '9' * 32, 'a' * 64, '7', '5' * 64, '6' * 64, '8', '7' * 64,
                  '1700000000000', '1700000005000')
        self.assertEqual(_mac(bytes([0x11] * 32), 'prepare', fields),
                         'fdec794e34961c6ee4d6136a24bdcfdbe336f786b967c4fd5994c02db64c33be')

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.scope = {'project': 'pawtalk-' + '1' * 12, 'serverId': '2' * 32,
                      'cutoverDigest': '3' * 64, 'relayId': '4' * 64, 'generationId': '5' * 64}
        self.binding = {'project': self.scope['project'], 'relayId': self.scope['relayId'],
                        'generation': self.scope['generationId'], 'runtimeId': '6' * 32}
        self.secret = bytes(range(1, 33))
        self.prior = {'sequence': 7, 'operationId': '7' * 64, 'authorityDigest': '8' * 64}
        self.next = {'sequence': 8, 'operationId': '9' * 64, 'authorityDigest': 'a' * 64}
        save(self.root / ACTIVATED, {'schema': 1, 'scope': self.scope})
        save(self.root / FILE, {'schema': 2, 'scope': self.scope, 'phase': 'clean',
             'committed': self.prior, 'pending': None, 'runtimeId': None})

    def request(self, action, **extra):
        now = time.time_ns() // 1_000_000
        request = {'schema': 2, 'action': action, 'scope': self.scope,
                   'runtimeId': self.binding['runtimeId'], 'nonce': 'b' * 64,
                   'issuedAtMs': now - 100, 'expiresAtMs': now + 4000, 'mac': '0' * 64, **extra}
        # Use the same length-framed fixture that the Server must reproduce.
        scope_fields = [self.scope[key] for key in ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')]
        fields = (*scope_fields, request['runtimeId'], request['nonce'])
        if action in ('activate', 'beginRuntime', 'beginMigration', 'observe'):
            fields += (str(extra['head']['sequence']), extra['head']['operationId'], extra['head']['authorityDigest'])
        if action == 'beginMigration':
            fields += (extra['operationId'],)
        if action == 'observe':
            fields += (extra['requestDigest'], extra['proofNonce'])
        if action in ('prepare', 'finalize'):
            prior = extra['predecessor']
            fields += (str(prior['sequence']), prior['operationId'], prior['authorityDigest'])
        if action == 'prepare':
            fields += (str(extra['nextSequence']), extra['operationId'])
        if action == 'finalize':
            next_head = extra['successor']
            fields += (str(next_head['sequence']), next_head['operationId'], next_head['authorityDigest'])
        if action == 'endRuntime':
            head = extra['committed']
            fields += (str(head['sequence']), head['operationId'], head['authorityDigest'])
        fields += (str(request['issuedAtMs']), str(request['expiresAtMs']))
        request['mac'] = _mac(self.secret, action, fields)
        self.assertEqual(_request_fields(request, self.binding, self.secret, now), (action, fields))
        return request

    def exchange(self, request, verified=lambda *_: True):
        return handle_disclosure_runtime(self.root, self.binding, request, self.secret,
                                         time.time_ns() // 1_000_000, verified, lambda: None)

    def test_exact_runtime_transition_and_ambiguous_gap(self):
        begin = self.request('beginRuntime', head=self.prior)
        with self.assertRaisesRegex(ValueError, 'projection'):
            self.exchange(begin, None)
        response = self.exchange(begin)
        self.assertEqual(set(response), {'schema', 'action', 'nonce', 'mac'})
        observe = self.request('observe', head=self.prior,
                               requestDigest='c' * 64, proofNonce='d' * 64)
        self.assertEqual(self.exchange(observe)['action'], 'observe')
        prepare = self.request('prepare', predecessor=self.prior,
                               nextSequence=8, operationId=self.next['operationId'])
        self.exchange(prepare)
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.exchange(observe)
        finalize = self.request('finalize', predecessor=self.prior, successor=self.next)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.exchange(finalize, lambda *_: False)
        self.exchange(finalize)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.exchange(observe)
        self.exchange(self.request('observe', head=self.next,
                                   requestDigest='c' * 64, proofNonce='d' * 64))
        self.exchange(self.request('endRuntime', committed=self.next))
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.exchange(self.request('observe', head=self.next,
                                       requestDigest='c' * 64, proofNonce='d' * 64))

    def test_migration_requires_armed_one_use_operation_and_legacy_verifier(self):
        from pawtalk_manager.relay_community_disclosure_authority import CommunityDisclosureAuthority
        authority = CommunityDisclosureAuthority(self.root, *self.scope.values())
        operation = self.next['operationId']
        begin = self.request('beginMigration', head=self.prior, operationId=operation)
        with self.assertRaisesRegex(ValueError, 'armed clean'):
            self.exchange(begin)
        authority.arm_migration(operation)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.exchange(begin, lambda *_: False)
        self.assertEqual(self.exchange(begin)['action'], 'beginMigration')
        with self.assertRaisesRegex(ValueError, 'armed clean'):
            self.exchange(begin)
        self.exchange(self.request('prepare', predecessor=self.prior, nextSequence=8,
                                   operationId=operation))
        self.exchange(self.request('finalize', predecessor=self.prior, successor=self.next))
        self.exchange(self.request('endRuntime', committed=self.next))
        with self.assertRaisesRegex(ValueError, 'armed clean'):
            self.exchange(self.request('beginMigration', head=self.next, operationId=operation))

    def test_operator_armed_activation_binds_exact_runtime_and_genesis(self):
        (self.root / FILE).unlink()
        (self.root / ACTIVATED).unlink()
        genesis = {'sequence': 1, 'operationId': 'c' * 64, 'authorityDigest': 'd' * 64}
        from pawtalk_manager.relay_community_disclosure_authority import CommunityDisclosureAuthority
        authority = CommunityDisclosureAuthority(self.root, *self.scope.values())
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.exchange(self.request('activate', head=genesis))
        authority.arm_initialization(genesis['operationId'])
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.exchange(self.request('activate', head=genesis), lambda *_: False)
        self.assertEqual(self.exchange(self.request('activate', head=genesis))['action'], 'activate')
        self.assertEqual(authority.current(self.binding['runtimeId']), genesis)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.exchange(self.request('activate', head=genesis))

    def test_mac_scope_and_action_cannot_be_replayed(self):
        request = self.request('beginRuntime', head=self.prior)
        changed = dict(request, nonce='e' * 64)
        with self.assertRaisesRegex(ValueError, 'MAC'):
            self.exchange(changed)
        changed = dict(request, scope={**self.scope, 'relayId': 'f' * 64})
        with self.assertRaisesRegex(ValueError, 'request'):
            self.exchange(changed)
        changed = dict(request, extra=True)
        with self.assertRaisesRegex(ValueError, 'request'):
            self.exchange(changed)
        changed = dict(request, action='close')
        with self.assertRaisesRegex(ValueError, 'action'):
            self.exchange(changed)
        changed = dict(request, action=[])
        with self.assertRaisesRegex(ValueError, 'action'):
            self.exchange(changed)

    def test_observe_signs_only_current_exact_host_head(self):
        self.exchange(self.request('beginRuntime', head=self.prior))
        observe = self.request('observe', head=self.prior,
                               requestDigest='c' * 64, proofNonce='d' * 64)
        signed = []
        def signer(scope, head, request_digest, proof_nonce, expires):
            signed.append((scope, head, request_digest, proof_nonce, expires))
            return {'schema': 1, 'scope': scope, 'head': head,
                    'requestDigest': request_digest, 'proofNonce': proof_nonce,
                    'expiresAtMs': expires, 'issuerKeyId': '9' * 64, 'signature': 'A' * 86}
        response = handle_disclosure_runtime(self.root, self.binding, observe, self.secret,
            time.time_ns() // 1_000_000, lambda *_: True, lambda: None, signer)
        self.assertEqual(response['schema'], 3)
        self.assertEqual(set(response), {'schema', 'action', 'nonce', 'mac', 'attestation'})
        digest = _attestation_digest(response['attestation'], observe)
        self.assertEqual(response['mac'], _observe_response_mac(self.secret,
                         _request_fields(observe, self.binding, self.secret,
                                         time.time_ns() // 1_000_000)[1], digest))
        self.assertEqual(signed, [(self.scope, self.prior, 'c' * 64, 'd' * 64,
                                   observe['expiresAtMs'])])
        tampered = {**observe, 'head': self.next}
        with self.assertRaises(ValueError):
            handle_disclosure_runtime(self.root, self.binding, tampered, self.secret,
                time.time_ns() // 1_000_000, lambda *_: True, lambda: None, signer)
        self.assertEqual(len(signed), 1)

    def test_observe_refuses_signature_when_guard_changes_during_signing(self):
        self.exchange(self.request('beginRuntime', head=self.prior))
        observe = self.request('observe', head=self.prior,
                               requestDigest='c' * 64, proofNonce='d' * 64)
        checks = []
        def verify(*_):
            checks.append(True)
            return len(checks) == 1
        def signer(scope, head, request_digest, proof_nonce, expires):
            return {'schema': 1, 'scope': scope, 'head': head,
                    'requestDigest': request_digest, 'proofNonce': proof_nonce,
                    'expiresAtMs': expires, 'issuerKeyId': '9' * 64, 'signature': 'A' * 86}
        with self.assertRaisesRegex(ValueError, 'guard changed'):
            handle_disclosure_runtime(self.root, self.binding, observe, self.secret,
                time.time_ns() // 1_000_000, verify, lambda: None, signer)
        self.assertEqual(len(checks), 2)

    def test_existing_runtime_socket_rejects_unqualified_disclosure(self):
        request = self.request('beginRuntime', head=self.prior)
        frame = json.dumps({'operation': 'community-disclosure', 'request': request},
                           separators=(',', ':')).encode('utf-8')
        self.assertEqual(_decode_relay_host_request(frame)[0], 'community-disclosure')
        with self.assertRaisesRegex(ValueError, 'runtime identity'):
            RelayRecoveryAuthority(self.root).handle_runtime_request(
                frame, self.binding, self.secret, time.monotonic() + 2)

    def test_runtime_dispatch_uses_fresh_guard_scope_for_each_request(self):
        request = self.request('observe', head=self.prior,
                               requestDigest='c' * 64, proofNonce='d' * 64)
        frame = json.dumps({'operation': 'community-disclosure', 'request': request},
                           separators=(',', ':')).encode('utf-8')
        observed = []

        class GuardFactory:
            def for_request(self):
                serial = len(observed)
                observed.append([])

                def verify(scope, head, action):
                    observed[serial].append((scope, head, action))
                    return True
                return verify

        def fake_handler(_directory, _binding, _request, _secret, _now, verify, *_):
            self.assertTrue(verify(self.prior, 'observe'))
            self.assertTrue(verify(self.prior, 'observe'))
            return {'accepted': True}

        authority = RelayRecoveryAuthority(self.root)
        authority._community_disclosure_verifier = GuardFactory()
        with patch('pawtalk_manager.relay_community_disclosure_runtime.handle_disclosure_runtime',
                   side_effect=fake_handler):
            for _ in range(2):
                authority.handle_runtime_request(frame, self.binding, self.secret,
                                                 time.monotonic() + 2)
        self.assertEqual(len(observed), 2)
        self.assertEqual(observed, [[(self.scope, self.prior, 'observe')] * 2] * 2)

    def test_expired_begin_and_prepare_never_return_host_success(self):
        begin = self.request('beginRuntime', head=self.prior)
        with patch('pawtalk_manager.relay_community_disclosure_runtime.time.time_ns',
                   return_value=begin['expiresAtMs'] * 1_000_000):
            with self.assertRaisesRegex(ValueError, 'expired'):
                handle_disclosure_runtime(self.root, self.binding, begin, self.secret,
                                          begin['issuedAtMs'] + 1, lambda *_: True, lambda: None)
        # A timed-out begin is deliberately ambiguous; it cannot start a
        # second runtime or silently return to the previous clean state.
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.exchange(self.request('beginRuntime', head=self.prior))

        save(self.root / FILE, {'schema': 2, 'scope': self.scope, 'phase': 'clean',
             'committed': self.prior, 'pending': None, 'runtimeId': None})
        self.exchange(self.request('beginRuntime', head=self.prior))
        prepare = self.request('prepare', predecessor=self.prior,
                               nextSequence=8, operationId=self.next['operationId'])
        with patch('pawtalk_manager.relay_community_disclosure_runtime.time.time_ns',
                   return_value=prepare['expiresAtMs'] * 1_000_000):
            with self.assertRaisesRegex(ValueError, 'expired'):
                handle_disclosure_runtime(self.root, self.binding, prepare, self.secret,
                                          prepare['issuedAtMs'] + 1, lambda *_: True, lambda: None)
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.exchange(self.request('observe', head=self.prior,
                                       requestDigest='c' * 64, proofNonce='d' * 64))


if __name__ == '__main__':
    unittest.main()
