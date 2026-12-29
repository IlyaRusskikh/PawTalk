"""Read-only rejection tests for the dedicated Windows postreset child."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import native, release


class ProtectedResetCommunityHandoffTest(unittest.TestCase):
    def test_partial_or_foreign_handoff_cannot_start_community(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = native.NativeRuntime(temporary)
            runtime.control.mkdir(parents=True)
            operation = 'a' * 64
            with self.assertRaises(ValueError):
                with native._qualified_protected_reset_community(runtime, operation, '1'):
                    self.fail('missing handoff started Community')
            path = runtime.control / 'relay-reset-community-handoff-v1.json'
            path.write_text(json.dumps({'schema': 1, 'operationId': operation}), encoding='utf-8')
            with self.assertRaises(ValueError):
                with native._qualified_protected_reset_community(runtime, operation, '1'):
                    self.fail('partial handoff started Community')
            with self.assertRaises(ValueError):
                with native._qualified_protected_reset_community(runtime, 'b' * 64, '1'):
                    self.fail('foreign operation started Community')
            self.assertTrue(release.has_relay_recovery_evidence(runtime.control),
                            'partial handoff must retain the legacy startup fence')

    def test_health_result_requires_exact_operation_and_selected_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = native.NativeRuntime(temporary)
            runtime.control.mkdir(parents=True)
            operation = 'a' * 64
            with self.assertRaises(ValueError):
                native.check_protected_reset_community_health(temporary, 'foreign')
            with self.assertRaises(ValueError):
                native.check_protected_reset_community_health(temporary, operation)
            marker = runtime.control / 'relay-reset-community-handoff-v1.json'
            marker.write_text(json.dumps({'schema': 1, 'operationId': operation}), encoding='utf-8')
            with self.assertRaises(ValueError):
                native.check_protected_reset_community_health(temporary, 'b' * 64)
            with self.assertRaises(ValueError):
                native.check_protected_reset_community_health(temporary, operation)


if __name__ == '__main__':
    unittest.main()
