"""Stopped migration guards read the actual Host control directory."""

from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import release, runtime, relay_v2_budget_migration


class RuntimeMigrationGuardTests(unittest.TestCase):
    def test_f7_broker_verify_worker_uses_existing_readonly_server_mode(self):
        with TemporaryDirectory() as root:
            control = Path(root)
            instance = runtime.Runtime(control / 'template', control)
            state = {'project': 'pawtalk-' + 'a' * 12, 'volume': 'pawtalk-data'}
            observed = []
            def refuse_create(*args, **_kwargs):
                observed.append(args)
                raise RuntimeError('synthetic Docker stop')
            with (patch.object(instance, 'relay_reset_daemon', return_value=nullcontext()),
                  patch.object(instance, 'assert_no_reset_worker'),
                  patch.object(instance, '_require_relay_reset_volume_offline'),
                  patch.object(runtime, '_docker_run', side_effect=refuse_create)):
                with self.assertRaisesRegex(RuntimeError, 'Unable to identify'):
                    instance._run_relay_migration_worker(state, {}, 'qualified-image',
                        commit=False, lane='v2-budget', verify_broker=True)
            self.assertEqual(len(observed), 1)
            self.assertEqual(observed[0][-3:], ('qualified-image', 'serve',
                             'relay-v2-budget-broker-verify'))
            self.assertIn('type=volume,source=pawtalk-data,target=/data,volume-nocopy,readonly', observed[0])
            self.assertIn('--read-only', observed[0])
            self.assertEqual(observed[0][observed[0].index('--tmpfs') + 1],
                             '/run/pawtalk-broker-copy:uid=65532,gid=65532,mode=0700,size=1073741824,noexec,nosuid,nodev')

    def test_f7_broker_verify_requires_exact_host_checkpoint_before_worker(self):
        with TemporaryDirectory() as root:
            control = Path(root)
            instance = runtime.Runtime(control / 'template', control)
            project, relay_id, generation = 'pawtalk-' + 'a' * 12, 'b' * 64, 'c' * 64
            image = 'ghcr.io/ilyarusskikh/pawtalk-server@sha256:' + 'd' * 64
            state = {'project': project, 'image': image}
            head = {'revision': 7, 'operation': 'e' * 64, 'digest': 'f' * 64}
            binding = {'project': project, 'relayId': relay_id, 'generation': generation,
                       'runtimeId': '3' * 32}
            policy = {'exact': 'synthetic'}
            request = {'binding': binding, 'head': head, 'policy': policy,
                       'policyDigest': '4' * 64, 'expectedPhysicalDigest': '5' * 64,
                       'maxEnvelopeBytes': '900'}
            floor = {'minimumProtocol': 7, 'authority': {'relayId': relay_id,
                     'generation': generation, 'committed': head, 'pending': None}}
            checkpoint = {'successor': head, 'splitDigest': request['policyDigest'],
                          'physicalDigest': request['expectedPhysicalDigest'],
                          'maxEnvelopeBytes': request['maxEnvelopeBytes']}
            with (patch.object(instance, '_relay_reset_image', return_value=(image, floor)),
                  patch.object(relay_v2_budget_migration, 'qualified_host_checkpoint',
                               return_value=({}, {'policy': policy}, b'K' * 32, '900', checkpoint)),
                  patch.object(instance, '_run_relay_migration_worker', return_value={'worker': True}) as worker):
                self.assertEqual(instance.run_relay_v2_budget_broker_verify_worker(state, request),
                                 {'worker': True})
                worker.assert_called_once_with(state, request, image, commit=False,
                                               lane='v2-budget', verify_broker=True)
                with self.assertRaisesRegex(ValueError, 'checkpoint changed'):
                    instance.run_relay_v2_budget_broker_verify_worker(
                        state, dict(request, expectedPhysicalDigest='6' * 64))

    def test_f6_plan_and_commit_use_retained_control_directory(self):
        with TemporaryDirectory() as root:
            control = Path(root)
            instance = runtime.Runtime(control / 'template', control)
            self.assertFalse(hasattr(instance, 'directory'))
            project, relay_id, generation = 'pawtalk-' + 'a' * 12, 'b' * 64, 'c' * 64
            image = 'ghcr.io/ilyarusskikh/pawtalk-server@sha256:' + 'd' * 64
            state = {'project': project, 'image': image}
            predecessor = {'revision': 4, 'operation': 'e' * 64, 'digest': 'f' * 64}
            successor = {'revision': 5, 'operation': '1' * 64, 'digest': '2' * 64}
            binding = {'project': project, 'relayId': relay_id, 'generation': generation,
                       'runtimeId': '3' * 32}
            request = {'binding': binding, 'head': predecessor, 'operation': successor['operation']}
            floor = {'minimumProtocol': 5, 'authority': {'relayId': relay_id,
                     'generation': generation, 'committed': predecessor, 'pending': None}}
            with (patch.object(instance, '_relay_reset_image', return_value=(image, floor)),
                  patch.object(instance, '_run_relay_migration_worker', return_value={'worker': True}) as worker,
                  patch.dict(release.RELAY_RECOVERY_ARTIFACTS['compose'], {'sha256:' + 'd' * 64: 6}),
                  patch.object(release, 'has_relay_decision_evidence', return_value=True) as decision,
                  patch.object(release, 'has_relay_successor_prekey_evidence', return_value=False) as f6):
                self.assertEqual(instance.run_relay_successor_prekey_plan_worker(state, request),
                                 {'worker': True})
                decision.assert_called_once_with(control)
                f6.assert_called_once_with(control)
                worker.assert_called_once()
            floor['authority']['pending'] = successor
            request['successor'] = successor
            with (patch.object(instance, '_relay_reset_image', return_value=(image, floor)),
                  patch.object(instance, '_run_relay_migration_worker', return_value={'worker': True}) as worker,
                  patch.dict(release.RELAY_RECOVERY_ARTIFACTS['compose'], {'sha256:' + 'd' * 64: 6}),
                  patch.object(release, 'has_relay_decision_evidence', return_value=True) as decision,
                  patch.object(release, 'has_relay_successor_prekey_evidence', return_value=True) as f6):
                self.assertEqual(instance.run_relay_successor_prekey_commit_worker(state, request),
                                 {'worker': True})
                decision.assert_called_once_with(control)
                f6.assert_called_once_with(control)
                worker.assert_called_once()


if __name__ == '__main__':
    unittest.main()
