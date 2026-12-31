"""Stopped migration guards read the actual Host control directory."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import release, runtime


class RuntimeMigrationGuardTests(unittest.TestCase):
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
