"""Crash and rollback boundaries for the separate Community disclosure anchor."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.config import save
from pawtalk_manager.relay_community_disclosure_authority import (
    CommunityDisclosureAuthority, FILE, ACTIVATED, MIGRATION, read_community_disclosure_launch_plan,
)


class CommunityDisclosureAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.scope = ('pawtalk-' + '1' * 12, '2' * 32, '3' * 64, '4' * 64, '5' * 64)
        self.anchor = CommunityDisclosureAuthority(self.root, *self.scope)
        self.runtime = '6' * 32
        self.prior = {'sequence': 7, 'operationId': '7' * 64, 'authorityDigest': '8' * 64}
        self.next = {'sequence': 8, 'operationId': '9' * 64, 'authorityDigest': 'a' * 64}

    def seed(self, *, schema=2, phase='clean', pending=None, runtime=None):
        save(self.root / ACTIVATED, {'schema': 1,
             'scope': dict(zip(('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'), self.scope))})
        save(self.root / FILE, {'schema': schema,
             'scope': dict(zip(('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'), self.scope)),
             'phase': phase, 'committed': self.prior, 'pending': pending, 'runtimeId': runtime})

    def test_prepare_commit_finalize_and_crash_are_distinct(self):
        with self.assertRaisesRegex(ValueError, 'missing'):
            self.anchor.begin_runtime(self.runtime, self.prior)
        self.seed()
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.begin_runtime(self.runtime, self.next)
        self.assertEqual(self.anchor.begin_runtime(self.runtime, self.prior), self.prior)
        self.anchor.prepare(self.runtime, self.prior, 8, self.next['operationId'])
        self.anchor.prepare(self.runtime, self.prior, 8, self.next['operationId'])
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.anchor.current(self.runtime)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.anchor.finalize(self.runtime, self.prior, self.next, lambda _: False)
        with self.assertRaisesRegex(ValueError, 'not current'):
            self.anchor.current(self.runtime)
        with self.assertRaisesRegex(ValueError, 'durable proof'):
            self.anchor.finalize(self.runtime, self.prior,
                                 {**self.next, 'operationId': 'b' * 64}, lambda _: True)
        self.anchor.finalize(self.runtime, self.prior, self.next, lambda head: head == self.next)
        self.assertEqual(self.anchor.current(self.runtime), self.next)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            CommunityDisclosureAuthority(self.root, *self.scope).begin_runtime('c' * 32, self.next)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.anchor.end_runtime(self.runtime, self.next, lambda _: False)
        self.anchor.end_runtime(self.runtime, self.next, lambda head: head == self.next)
        self.assertEqual(self.anchor.begin_runtime('c' * 32, self.next), self.next)

    def test_genesis_requires_verified_projection_and_is_never_reinitialized(self):
        with self.assertRaisesRegex(ValueError, 'required'):
            self.anchor.initialize(self.prior, None)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.anchor.initialize(self.prior, lambda _: False)
        self.assertFalse((self.root / ACTIVATED).exists())
        observations = []
        self.anchor.initialize(self.prior, lambda head: observations.append(head) or head == self.prior)
        self.assertEqual(observations, [self.prior, self.prior])
        self.assertEqual(self.anchor.begin_runtime(self.runtime, self.prior), self.prior)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.initialize(self.prior, lambda _: True)
        (self.root / FILE).unlink()
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.initialize(self.prior, lambda _: True)
        with self.assertRaisesRegex(ValueError, 'missing'):
            self.anchor.begin_runtime('c' * 32, self.prior)

    def test_failed_second_genesis_verification_retains_barrier(self):
        checks = iter((True, False))
        with self.assertRaisesRegex(ValueError, 'changed during activation'):
            self.anchor.initialize(self.prior, lambda _: next(checks))
        self.assertTrue((self.root / ACTIVATED).exists())
        self.assertFalse((self.root / FILE).exists())
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.initialize(self.prior, lambda _: True)

    def test_explicit_intent_fences_genesis_and_cannot_be_rearmed(self):
        genesis = {'sequence': 1, 'operationId': 'a' * 64, 'authorityDigest': 'b' * 64}
        self.anchor.arm_initialization(genesis['operationId'])
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.arm_initialization(genesis['operationId'])
        with self.assertRaisesRegex(ValueError, 'missing or invalid'):
            self.anchor.begin_runtime(self.runtime, genesis)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.anchor.finish_initialization(self.runtime, genesis, lambda _: False)
        self.assertFalse((self.root / FILE).exists())
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.finish_initialization(self.runtime, {**genesis, 'operationId': 'c' * 64}, lambda _: True)
        checks = []
        self.anchor.finish_initialization(self.runtime, genesis, lambda head: checks.append(head) or head == genesis)
        self.assertEqual(checks, [genesis, genesis])
        self.assertEqual(self.anchor.current(self.runtime), genesis)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.begin_runtime('c' * 32, genesis)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.finish_initialization(self.runtime, genesis, lambda _: True)

    def test_crash_after_authority_before_marker_publish_stays_closed(self):
        genesis = {'sequence': 1, 'operationId': 'a' * 64, 'authorityDigest': 'b' * 64}
        self.anchor.arm_initialization(genesis['operationId'])
        save(self.root / FILE, {'schema': 2, 'scope': self.anchor.scope, 'phase': 'clean',
             'committed': genesis, 'pending': None, 'runtimeId': None})
        with self.assertRaisesRegex(ValueError, 'missing or invalid'):
            self.anchor.begin_runtime(self.runtime, genesis)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            self.anchor.finish_initialization(self.runtime, genesis, lambda _: True)

    def test_launch_plan_never_inherits_pending_or_unclosed_runtime(self):
        binding = {'project': self.scope[0], 'relayId': self.scope[3],
                   'generation': self.scope[4], 'runtimeId': self.runtime}
        plan = lambda: read_community_disclosure_launch_plan(self.root, binding)
        self.assertIsNone(plan())
        genesis = {'sequence': 1, 'operationId': 'a' * 64, 'authorityDigest': 'b' * 64}
        self.anchor.arm_initialization(genesis['operationId'])
        self.assertEqual(plan(), {'scope': self.anchor.scope, 'operationId': genesis['operationId']})
        with self.assertRaisesRegex(ValueError, 'scope changed'):
            read_community_disclosure_launch_plan(self.root, {**binding, 'generation': 'f' * 64})
        self.anchor.finish_initialization(self.runtime, genesis, lambda _: True)
        self.assertIsNone(plan())  # Runtime remains bound until a clean end.
        self.anchor.end_runtime(self.runtime, genesis, lambda _: True)
        self.assertEqual(plan(), {'scope': self.anchor.scope, 'operationId': None})
        save(self.root / FILE, {'schema': 2, 'scope': self.anchor.scope, 'phase': 'prepared',
             'committed': genesis, 'pending': {'nextSequence': 2, 'operationId': 'c' * 64},
             'runtimeId': self.runtime})
        self.assertIsNone(plan())
        (self.root / ACTIVATED).unlink()
        with self.assertRaisesRegex(ValueError, 'lacks activation'):
            plan()

    def test_old_policy_floor_cannot_become_authority(self):
        self.seed(schema=1)
        with self.assertRaisesRegex(ValueError, 'Invalid'):
            self.anchor.begin_runtime(self.runtime, self.prior)
        self.seed()
        old = CommunityDisclosureAuthority(self.root, self.scope[0], self.scope[1], self.scope[2],
                                           'f' * 64, self.scope[4])
        with self.assertRaisesRegex(ValueError, '[Ii]nvalid'):
            old.begin_runtime(self.runtime, self.prior)

    def test_prepared_predecessor_cannot_be_silently_reopened_after_crash(self):
        self.seed(phase='prepared', pending={'nextSequence': 8, 'operationId': self.next['operationId']},
                  runtime=self.runtime)
        restarted = CommunityDisclosureAuthority(self.root, *self.scope)
        with self.assertRaisesRegex(ValueError, 'verified recovery'):
            restarted.begin_runtime('c' * 32, self.prior)
        with self.assertRaisesRegex(ValueError, 'not current'):
            restarted.current(self.runtime)
        with self.assertRaisesRegex(ValueError, 'cannot close cleanly'):
            restarted.end_runtime(self.runtime, self.prior, lambda _: True)
        restarted.close()
        with self.assertRaisesRegex(ValueError, 'not current'):
            restarted.current(self.runtime)

    def test_explicit_migration_intent_binds_old_clean_head_once(self):
        self.seed()
        binding = {'project': self.scope[0], 'relayId': self.scope[3],
                   'generation': self.scope[4], 'runtimeId': self.runtime}
        operation = 'b' * 64
        self.anchor.arm_migration(operation)
        self.assertTrue((self.root / MIGRATION).is_file())
        self.assertEqual(read_community_disclosure_launch_plan(self.root, binding),
                         {'scope': self.anchor.scope, 'operationId': None})
        with patch('pawtalk_manager.relay_community_disclosure_attestation.read_host_key_identity',
                   return_value={'issuerKeyId': 'a' * 64, 'publicKey': 'A' * 43}):
            self.assertEqual(read_community_disclosure_launch_plan(self.root, binding),
                             {'scope': self.anchor.scope, 'operationId': None,
                              'migrationOperationId': operation, 'issuerPublicKey': 'A' * 43})
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.anchor.arm_migration('c' * 64)
        self.anchor.begin_runtime(self.runtime, self.prior)
        with self.assertRaisesRegex(ValueError, 'differs'):
            self.anchor.prepare(self.runtime, self.prior, 8, 'c' * 64)
        self.anchor.prepare(self.runtime, self.prior, 8, operation)
        self.assertIsNone(read_community_disclosure_launch_plan(self.root, binding))
        successor = {'sequence': 8, 'operationId': operation, 'authorityDigest': 'd' * 64}
        self.anchor.finalize(self.runtime, self.prior, successor, lambda _: True)
        self.anchor.end_runtime(self.runtime, successor, lambda _: True)
        self.assertEqual(read_community_disclosure_launch_plan(self.root, binding),
                         {'scope': self.anchor.scope, 'operationId': None})

    def test_clean_plan_exports_only_protected_issuer_identity(self):
        self.seed()
        binding = {'project': self.scope[0], 'relayId': self.scope[3],
                   'generation': self.scope[4], 'runtimeId': self.runtime}
        with patch('pawtalk_manager.relay_community_disclosure_attestation.read_host_key_identity',
                   return_value={'issuerKeyId': 'a' * 64, 'publicKey': 'A' * 43}):
            plan = read_community_disclosure_launch_plan(self.root, binding)
        self.assertEqual(plan['issuerPublicKey'], 'A' * 43)
        with patch('pawtalk_manager.relay_community_disclosure_attestation.read_host_key_identity',
                   side_effect=ValueError('corrupt protected key')):
            with self.assertRaisesRegex(ValueError, 'corrupt'):
                read_community_disclosure_launch_plan(self.root, binding)


if __name__ == '__main__':
    unittest.main()
