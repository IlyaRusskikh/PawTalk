"""The Manager must pin the exact V38 plan in Docker's observed container."""

import json
import base64
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.runtime import _require_relay_launch_identity


class CommunityDisclosureLaunchIdentityTests(unittest.TestCase):
    def test_exact_plan_is_required_and_unrequested_plan_is_denied(self):
        binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                   'generation': '3' * 64, 'runtimeId': '4' * 32}
        scope = {'project': binding['project'], 'serverId': '5' * 32,
                 'cutoverDigest': '6' * 64, 'relayId': binding['relayId'],
                 'generationId': binding['generation']}
        plan = {'scope': scope, 'operationId': '7' * 64}
        info = {'Config': {'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding)]}}
        with patch('pawtalk_manager.runtime._relay_authority_mount_matches', return_value=True):
            _require_relay_launch_identity(info, Path('/run/relay'), binding)
            with self.assertRaisesRegex(ValueError, 'launch plan'):
                _require_relay_launch_identity(info, Path('/run/relay'), binding, plan)
            info['Config']['Env'].append('PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN=' + json.dumps(plan))
            _require_relay_launch_identity(info, Path('/run/relay'), binding, plan)
            with self.assertRaisesRegex(ValueError, 'Unexpected'):
                _require_relay_launch_identity(info, Path('/run/relay'), binding)
            info['Config']['Env'][-1] = 'PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN=' + json.dumps(
                {**plan, 'operationId': '8' * 64})
            with self.assertRaisesRegex(ValueError, 'changed'):
                _require_relay_launch_identity(info, Path('/run/relay'), binding, plan)
            info['Config']['Env'][-1] = 'PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN=' + json.dumps(plan)
            info['Config']['Env'].append(info['Config']['Env'][-1])
            with self.assertRaisesRegex(ValueError, 'exact'):
                _require_relay_launch_identity(info, Path('/run/relay'), binding, plan)

    def test_optional_issuer_and_migration_are_exact_and_canonical(self):
        binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                   'generation': '3' * 64, 'runtimeId': '4' * 32}
        scope = {'project': binding['project'], 'serverId': '5' * 32,
                 'cutoverDigest': '6' * 64, 'relayId': binding['relayId'],
                 'generationId': binding['generation']}
        public = base64.urlsafe_b64encode(b'K' * 32).rstrip(b'=').decode('ascii')
        plan = {'scope': scope, 'operationId': None, 'issuerPublicKey': public,
                'migrationOperationId': '7' * 64}
        info = {'Config': {'Env': ['PAWTALK_RELAY_HOST_BINDING=' + json.dumps(binding),
                                  'PAWTALK_RELAY_COMMUNITY_DISCLOSURE_PLAN=' + json.dumps(plan)]}}
        with patch('pawtalk_manager.runtime._relay_authority_mount_matches', return_value=True):
            _require_relay_launch_identity(info, Path('/run/relay'), binding, plan)
            for bad in ({**plan, 'issuerPublicKey': public[:-1] + '!'},
                        {**plan, 'operationId': '8' * 64},
                        {**plan, 'migrationOperationId': 'Z' * 64}):
                with self.assertRaises(ValueError):
                    _require_relay_launch_identity(info, Path('/run/relay'), binding, bad)
