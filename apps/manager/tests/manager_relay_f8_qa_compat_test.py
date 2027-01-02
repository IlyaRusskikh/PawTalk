"""An exact disposable F8 image cannot relax ordinary Relay launch fences."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import release


class F8QACompatibilityTests(unittest.TestCase):
    def test_exact_image_clean_markers_and_lineage_are_required(self):
        digest = 'sha256:' + 'a' * 64
        state = {'project': 'pawtalk-' + '1' * 12, 'image': release.IMAGE + '@' + digest}
        floor = {'schema': 2, 'project': state['project'], 'minimumProtocol': 8,
                 'authority': {'pending': None}}
        checks = ('has_relay_deny_policy_evidence', 'has_relay_capacity_evidence',
                  'has_relay_preaccept_evidence', 'has_relay_decision_evidence',
                  'has_relay_successor_prekey_evidence', 'has_relay_v2_budget_evidence',
                  'has_relay_f7_lease_marker_evidence')
        marker = 'pawtalk_manager.relay_f7_lease_marker_migration.qualified_host_marker'
        with (patch.dict(release.RELAY_RECOVERY_ARTIFACTS['compose'], {digest: 8}),
              patch.object(release, 'read_relay_recovery_floor', return_value=floor),
              patch.object(release, 'require_relay_community_artifact'),
              patch.object(release, 'has_relay_native_host_evidence', return_value=False),
              patch.object(Path, 'lstat', side_effect=FileNotFoundError),
              patch(marker) as qualified):
            stack = [patch.object(release, name, return_value=True) for name in checks]
            from contextlib import ExitStack
            with ExitStack() as context:
                for item in stack: context.enter_context(item)
                with self.assertRaisesRegex(ValueError, 'pre-accept'):
                    release.require_compatible_relay_server(Path('/host'), state, windows=False)
                self.assertTrue(release.require_compatible_relay_server(Path('/host'), state,
                    windows=False, qa_f8_image=digest))
                qualified.assert_called_once()
                for changed in ({**state, 'image': release.IMAGE + '@sha256:' + 'b' * 64},
                                {**state, 'project': 'pawtalk-' + '2' * 12}):
                    with self.assertRaises(ValueError):
                        release.require_compatible_relay_server(Path('/host'), changed,
                            windows=False, qa_f8_image=digest)
                with self.assertRaises(ValueError):
                    release.require_compatible_relay_server(Path('/host'), state,
                        windows=True, qa_f8_image=digest)
                with patch.object(release, 'has_relay_f7_lease_marker_evidence', return_value=False):
                    with self.assertRaises(ValueError):
                        release.require_compatible_relay_server(Path('/host'), state,
                            windows=False, qa_f8_image=digest)
                with patch.object(release, 'read_relay_recovery_floor', return_value={
                    **floor, 'authority': {'pending': {'operation': 'x'}}}):
                    with self.assertRaises(ValueError):
                        release.require_compatible_relay_server(Path('/host'), state,
                            windows=False, qa_f8_image=digest)


if __name__ == '__main__':
    unittest.main()
