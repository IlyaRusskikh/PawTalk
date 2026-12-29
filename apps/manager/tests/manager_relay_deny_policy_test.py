"""Verify the dormant Host deny store against the actual Manager Anchor."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import config, controller, relay_deny_policy, release
from manager_relay_authority_test import reset_mac


class RelayDenyPolicyTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        manager = controller.Controller(Path(temporary.name))
        self.manager = manager
        self.directory = manager.directory
        self.directory.mkdir(parents=True)
        self.anchor = manager.relay_recovery
        self.project = 'pawtalk-' + '1' * 12
        self.relay_id = '2' * 64
        self.generation = '3' * 64
        self.profile = '4' * 64
        self.key = bytes(range(32))
        self.runtime_key = bytes(reversed(range(32)))
        self.first = self.head(1, '1', '2')
        self.second = self.head(2, '3', '4')
        self.third = self.head(3, '5', '6')
        self.new_generation = '8' * 64
        self.reset = self.head(1, '7', '8')
        self.enterContext(patch.object(config, 'secure'))
        self.enterContext(patch.object(controller, 'admin', return_value=True))
        # Model the future negotiated coordinator moving the real Anchor.
        # Legacy runtime entry points are tested without this seam separately.
        self.enterContext(patch.object(controller, 'require_legacy_relay_authority'))
        image, binary = 'sha256:' + 'a' * 64, 'b' * 64
        self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                                       {'compose': {image: 2}, 'windows': {binary: 2}}))
        installed = {'project': self.project, 'image': release.IMAGE + '@' + image, 'windows': {'sha256': binary}}
        config.save(manager.state_file, installed)
        with config.lock(self.anchor.lock_file, timeout=5):
            self.anchor._provision_locked(installed, self.generation, 2, self.first, relay_id=self.relay_id)
        self.store = self.open_store()
        self.policy_file = self.directory / 'relay-deny-policy-v1.json'
        self.marker_file = self.directory / 'relay-deny-policy-activated-v1.json'
        self.empty_digest = relay_deny_policy.deny_policy_digest([])
        self.ban = {'profileId': self.profile, 'expectedRevision': 0, 'banned': True, 'changedAtMs': 100}
        self.denied = [[self.profile, True, 1, 100]]
        self.denied_digest = relay_deny_policy.deny_policy_digest(self.denied)

    @staticmethod
    def head(revision, operation, digest):
        return {'revision': revision, 'operation': operation * 64, 'digest': digest * 64}

    def open_store(self, *, relay_id=None, key=None, max_rows=4):
        return relay_deny_policy.RelayDenyPolicy(self.directory, self.project, relay_id or self.relay_id,
                                               self.key if key is None else key, max_rows=max_rows)

    def establish(self, rows=None):
        if rows is None:
            rows = []
        self.store.establish_verified(self.generation, self.first, rows, relay_deny_policy.deny_policy_digest(rows))

    def ban_and_finalize(self):
        self.establish()
        self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban)
        self.anchor.prepare(self.project, self.generation, self.first, self.second)
        self.anchor.finalize(self.project, self.generation, self.second)
        self.store.reconcile_committed(self.generation, self.second)

    def quarantine(self):
        self.anchor._quarantine_restore_locked()

    def reset_runtime(self, action):
        binding = dict(project=self.project, relayId=self.relay_id, generation=self.new_generation,
                       runtimeId='9' * 32)
        request = dict(binding, nonce='c' * 64, action=action, previousRelayId=self.relay_id,
                       previousGeneration=self.generation, head=self.reset, issuedAtMs=1000, expiresAtMs=1200)
        request['mac'] = reset_mac(self.runtime_key, 'request', request)
        result = self.anchor.reset_runtime(binding, request, self.runtime_key, 1000)
        self.assertEqual(result, {'mac': reset_mac(self.runtime_key, 'response', request)})

    def test_requires_explicit_activation_and_independent_anchor(self):
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.store.current(self.generation, self.first)
        self.assertFalse(self.policy_file.exists())
        with self.assertRaisesRegex(ValueError, 'verified projection'):
            self.store.establish_verified(self.generation, self.first, self.denied, self.empty_digest)
        with self.assertRaisesRegex(ValueError, 'exact committed'):
            self.store.establish_verified(self.generation, self.second, [], self.empty_digest)
        self.assertFalse(self.marker_file.exists())
        self.establish()
        self.assertEqual(self.store.current(self.generation, self.first), {'policyDigest': self.empty_digest, 'rows': []})
        with self.assertRaisesRegex(ValueError, 'already activated'):
            self.establish()

    def test_closed_supervisor_preflight_checks_current_v3_policy_and_anchor(self):
        self.establish()
        installed = json.loads((self.directory / 'installed.json').read_bytes())
        release.RELAY_RECOVERY_ARTIFACTS['compose'][installed['image'].split('@', 1)[1]] = 3
        config.atomic(self.directory / 'relay-deny-policy-key-v1', self.key.hex().encode('ascii'))
        state = json.loads(self.anchor.path.read_bytes())
        state['minimumProtocol'] = 3
        config.save(self.anchor.path, state)

        self.assertEqual(self.manager.registered_relay_id(closed_launch=True), self.relay_id)
        with patch.object(controller, 'require_legacy_relay_authority', release.require_legacy_relay_authority):
            with self.assertRaisesRegex(ValueError, 'negotiated deny policy bridge'):
                self.manager.registered_relay_id(legacy_launch=True)

        protected = self.policy_file.read_bytes()
        for damaged in (b'corrupt', None):
            with self.subTest(damaged=damaged):
                if damaged is None:
                    self.policy_file.unlink(missing_ok=True)
                else:
                    config.atomic(self.policy_file, damaged)
                with self.assertRaises(ValueError):
                    self.manager.registered_relay_id(closed_launch=True)
                config.atomic(self.policy_file, protected)

    def test_exact_recovery_before_and_after_host_finalize(self):
        self.establish()
        wanted = {'policyDigest': self.denied_digest, 'rows': self.denied}
        self.assertEqual(self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban),
                         wanted)
        self.store = self.open_store()
        with self.assertRaisesRegex(ValueError, 'reconciliation'):
            self.store.current(self.generation, self.first)
        with self.assertRaisesRegex(ValueError, 'unverified'):
            self.store.reconcile_committed(self.generation, self.first)
        self.anchor.prepare(self.project, self.generation, self.first, self.second)
        self.assertEqual(self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban),
                         wanted)
        with self.assertRaisesRegex(ValueError, 'exact committed'):
            self.store.reconcile_committed(self.generation, self.second)
        self.anchor.finalize(self.project, self.generation, self.second)
        self.store = self.open_store()
        with self.assertRaisesRegex(ValueError, 'reconciliation'):
            self.store.current(self.generation, self.second)
        self.assertEqual(self.store.reconcile_committed(self.generation, self.second), wanted)
        self.assertEqual(self.store.reconcile_committed(self.generation, self.second), wanted)

    def test_rejects_replaced_mutation_and_wrong_policy_cas(self):
        self.establish()
        with self.assertRaisesRegex(ValueError, 'revision changed'):
            self.store.prepare(self.generation, self.first, self.second, self.denied_digest,
                               change=self.ban | {'expectedRevision': 1})
        with self.assertRaisesRegex(ValueError, 'projection changed'):
            self.store.prepare(self.generation, self.first, self.second, self.empty_digest, change=self.ban)
        self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban)
        with self.assertRaisesRegex(ValueError, 'Another'):
            self.store.prepare(self.generation, self.first, self.head(2, 'a', 'b'), self.empty_digest)

    def test_rejects_lost_corrupt_foreign_and_rolled_back_policy(self):
        self.establish()
        old = self.policy_file.read_bytes()
        self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban)
        self.anchor.prepare(self.project, self.generation, self.first, self.second)
        self.anchor.finalize(self.project, self.generation, self.second)
        self.store.reconcile_committed(self.generation, self.second)
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.open_store(relay_id='f' * 64).current(self.generation, self.second)
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.open_store(key=b'x' * 32).current(self.generation, self.second)
        envelope = json.loads(self.policy_file.read_bytes())
        envelope['state']['rows'] = []
        config.save(self.policy_file, envelope)
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.store.current(self.generation, self.second)
        config.atomic(self.policy_file, old)
        with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
            self.store.reconcile_committed(self.generation, self.second)
        self.policy_file.unlink()
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.store.current(self.generation, self.second)
        with self.assertRaisesRegex(ValueError, 'already activated'):
            self.store.establish_verified(self.generation, self.second, [], self.empty_digest)

    def test_pending_policy_and_unverified_legacy_head_cannot_reset(self):
        self.establish()
        self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban)
        self.anchor.prepare(self.project, self.generation, self.first, self.second)
        self.quarantine()
        with self.assertRaisesRegex(ValueError, 'Another'):
            self.store.prepare_reset(self.generation, self.first, self.new_generation, self.reset, self.empty_digest)
        self.policy_file.unlink()
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.store.prepare_reset(self.generation, self.first, self.new_generation, self.reset, self.empty_digest)

    def test_exact_reset_preserves_lift_revision_and_closes_old_scope(self):
        self.ban_and_finalize()
        lifted = [[self.profile, False, 2, 200]]
        lifted_digest = relay_deny_policy.deny_policy_digest(lifted)
        self.store.prepare(self.generation, self.second, self.third, lifted_digest,
                           change=self.ban | {'expectedRevision': 1, 'banned': False, 'changedAtMs': 200})
        self.anchor.prepare(self.project, self.generation, self.second, self.third)
        self.anchor.finalize(self.project, self.generation, self.third)
        self.store.reconcile_committed(self.generation, self.third)
        self.quarantine()
        wanted = {'policyDigest': lifted_digest, 'rows': lifted}
        self.assertEqual(self.store.prepare_reset(self.generation, self.third, self.new_generation, self.reset,
                                                 lifted_digest), wanted)
        self.anchor.stage_reset(self.project, self.relay_id, self.generation, self.relay_id, self.new_generation,
                                self.reset, lambda: None)
        self.reset_runtime('authorize')
        self.assertEqual(self.store.prepare_reset(self.generation, self.third, self.new_generation, self.reset,
                                                 lifted_digest), wanted)
        self.reset_runtime('finalize')
        self.store = self.open_store()
        self.assertEqual(self.store.reconcile_committed(self.new_generation, self.reset), wanted)
        with self.assertRaisesRegex(ValueError, 'different installation or generation'):
            self.store.current(self.generation, self.third)

    def test_completed_v3_reset_worker_head_requires_exact_retained_policy(self):
        self.ban_and_finalize()
        # This path must reject the real legacy guard; the class-wide seam
        # would otherwise let an unconditional legacy call pass unnoticed.
        def confirm(head):
            with patch.object(controller, 'require_legacy_relay_authority',
                              release.require_legacy_relay_authority):
                self.anchor._confirm_reset_worker_head(self.project, self.relay_id, self.generation, head)
        state = json.loads(self.anchor.path.read_bytes())
        state['minimumProtocol'] = 3
        config.save(self.anchor.path, state)
        installed = json.loads((self.directory / 'installed.json').read_bytes())
        release.RELAY_RECOVERY_ARTIFACTS['compose'][installed['image'].split('@', 1)[1]] = 3
        config.atomic(self.directory / 'relay-deny-policy-key-v1', self.key.hex().encode('ascii'))
        confirm(self.second)
        state['minimumProtocol'] = 4
        config.save(self.anchor.path, state)
        with self.assertRaisesRegex(ValueError, 'Relay pre-accept Host migration is incomplete'):
            confirm(self.second)
        marker = self.directory / release.RELAY_PREACCEPT_MARKER
        marker.write_bytes(b'v4 migration fence')
        with self.assertRaisesRegex(ValueError, 'Server does not meet the Relay recovery protocol floor'):
            confirm(self.second)
        marker.unlink()
        state['minimumProtocol'] = 3
        config.save(self.anchor.path, state)

        with self.assertRaisesRegex(ValueError, 'committed and clean'):
            confirm(self.first)
        with self.assertRaisesRegex(ValueError, 'key is missing'):
            key = self.directory / 'relay-deny-policy-key-v1'
            key.unlink()
            confirm(self.second)
        config.atomic(key, self.key.hex().encode('ascii'))
        protected = self.policy_file.read_bytes()
        self.policy_file.unlink()
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            confirm(self.second)
        config.atomic(self.policy_file, b'corrupt')
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            confirm(self.second)
        config.atomic(self.policy_file, protected)

        self.anchor.prepare(self.project, self.generation, self.second, self.third)
        with self.assertRaisesRegex(ValueError, 'quarantined|committed and clean'):
            confirm(self.second)
        self.anchor.finalize(self.project, self.generation, self.third)
        with self.assertRaisesRegex(ValueError, 'exact reconciled evidence'):
            confirm(self.third)

    def test_failed_publication_preserves_exact_retry_or_requires_recovery(self):
        self.establish()
        before = self.policy_file.read_bytes()
        with patch.object(relay_deny_policy, 'atomic', side_effect=OSError('injected')):
            with self.assertRaisesRegex(OSError, 'injected'):
                self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban)
        self.assertEqual(self.policy_file.read_bytes(), before)
        self.store.prepare(self.generation, self.first, self.second, self.denied_digest, change=self.ban)
        self.anchor.prepare(self.project, self.generation, self.first, self.second)
        self.anchor.finalize(self.project, self.generation, self.second)
        before = self.policy_file.read_bytes()
        with patch.object(relay_deny_policy, 'atomic', side_effect=OSError('injected')):
            with self.assertRaisesRegex(OSError, 'injected'):
                self.store.reconcile_committed(self.generation, self.second)
        self.assertEqual(self.policy_file.read_bytes(), before)
        self.assertEqual(self.store.reconcile_committed(self.generation, self.second)['rows'], self.denied)

    def test_interrupted_activation_never_creates_a_replacement_empty_policy(self):
        def fail_policy_write(path, data):
            if path == self.policy_file:
                raise OSError('injected')
            config.atomic(path, data)

        with patch.object(relay_deny_policy, 'atomic', side_effect=fail_policy_write):
            with self.assertRaisesRegex(OSError, 'injected'):
                self.establish(self.denied)
        self.assertTrue(self.marker_file.exists())
        self.assertFalse(self.policy_file.exists())
        with self.assertRaisesRegex(ValueError, 'evidence unavailable'):
            self.store.current(self.generation, self.first)
        with self.assertRaisesRegex(ValueError, 'already activated'):
            self.establish()

    def test_ordinary_head_advance_must_stage_unchanged_policy_before_host_prepare(self):
        self.ban_and_finalize()
        self.anchor.prepare(self.project, self.generation, self.second, self.third)
        with self.assertRaisesRegex(ValueError, 'no staged deny policy'):
            self.store.prepare(self.generation, self.second, self.third, self.denied_digest)
        self.anchor.finalize(self.project, self.generation, self.third)
        with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
            self.store.reconcile_committed(self.generation, self.third)

    def test_ordinary_head_advance_preserves_existing_deny_rows(self):
        self.ban_and_finalize()
        self.store.prepare(self.generation, self.second, self.third, self.denied_digest)
        self.anchor.prepare(self.project, self.generation, self.second, self.third)
        self.anchor.finalize(self.project, self.generation, self.third)
        self.assertEqual(self.store.reconcile_committed(self.generation, self.third)['rows'], self.denied)

    def test_row_bounds_and_noncanonical_projection_rejected(self):
        self.store = self.open_store(max_rows=1)
        foreign = ['5' * 64, True, 1, 100]
        with self.assertRaisesRegex(ValueError, 'size'):
            self.establish(self.denied + [foreign])
        with self.assertRaisesRegex(ValueError, 'row'):
            self.establish([[self.profile, 1, 1, 100]])
        self.establish(self.denied)
        with self.assertRaisesRegex(ValueError, 'size'):
            self.store.prepare(self.generation, self.first, self.second, self.denied_digest,
                               change=self.ban | {'profileId': foreign[0]})
