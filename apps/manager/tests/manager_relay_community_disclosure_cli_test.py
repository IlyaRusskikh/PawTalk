"""Explicit stopped-host provisioning, one-way arming, and public pin export."""

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
import shutil
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager import cli
from pawtalk_manager.relay_community_disclosure_authority import CommunityDisclosureAuthority


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('openssl'), 'Linux Host signer required')
class CommunityDisclosureCLIActivationTests(unittest.TestCase):
    def test_explicit_key_arm_and_clean_bundle(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            relay = {'relayId': '2' * 64, 'generation': '3' * 64}
            controller = SimpleNamespace(directory=root, root=Path('/'),
                qualified_relay_scope=lambda: dict(relay))
            def invoke(action, **options):
                args = SimpleNamespace(action=action, yes=options.pop('yes', False),
                    no_systemd=False, **options)
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(cli.relay_authority_command(controller, args), 0)
                return output.getvalue().strip()
            with (patch.object(cli, '_require_relay_host_manager'),
                  patch.object(cli, '_require_relay_systemd'),
                  patch.object(cli, '_relay_stopped_supervisor', return_value={'stopped': True}),
                  patch.object(cli.bundles, 'has_linux_relay_modules', return_value=True),
                  patch.object(cli.release, 'read_relay_installation', return_value={'project': 'pawtalk-' + '1' * 12})):
                with self.assertRaises(FileNotFoundError):
                    invoke('community-disclosure-bundle')
                identity = json.loads(invoke('community-disclosure-key', yes=True))
                self.assertEqual(identity['status'], 'provisioned')
                self.assertEqual(json.loads(invoke('community-disclosure-key', yes=True)), identity)
                with self.assertRaisesRegex(ValueError, 'confirmation'):
                    invoke('community-disclosure-arm', server_id='4' * 32, cutover_digest='5' * 64)
                armed = json.loads(invoke('community-disclosure-arm', yes=True,
                    server_id='4' * 32, cutover_digest='5' * 64))
                self.assertEqual(armed['status'], 'armed')
                with self.assertRaisesRegex(ValueError, 'clean activated'):
                    invoke('community-disclosure-bundle')
                with self.assertRaisesRegex(ValueError, 'verified recovery'):
                    invoke('community-disclosure-arm', yes=True,
                        server_id='4' * 32, cutover_digest='5' * 64)
                authority = CommunityDisclosureAuthority(root, *[armed['scope'][key] for key in
                    ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')])
                head = {'sequence': 1, 'operationId': armed['operationId'], 'authorityDigest': '6' * 64}
                authority.finish_initialization('7' * 32, head, lambda value: value == head)
                with self.assertRaisesRegex(ValueError, 'clean activated'):
                    invoke('community-disclosure-bundle')
                authority.end_runtime('7' * 32, head, lambda value: value == head)
                encoded = invoke('community-disclosure-bundle')
                bundle = json.loads(encoded)
                self.assertEqual(list(bundle), ['version', 'scope', 'publicKey', 'issuerKeyId'])
                self.assertEqual(list(bundle['scope']),
                    ['project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'])
                self.assertEqual(bundle['scope'], armed['scope'])
                self.assertEqual(bundle['issuerKeyId'], identity['issuerKeyId'])
                self.assertEqual(encoded, json.dumps(bundle, separators=(',', ':')))
                with self.assertRaisesRegex(ValueError, 'confirmation'):
                    invoke('community-disclosure-migrate', server_id='4' * 32,
                           cutover_digest='5' * 64)
                migration = json.loads(invoke('community-disclosure-migrate', yes=True,
                    server_id='4' * 32, cutover_digest='5' * 64))
                self.assertEqual(migration['status'], 'migration-armed')
                self.assertEqual(migration['scope'], armed['scope'])
                self.assertNotEqual(migration['operationId'], armed['operationId'])
                with self.assertRaisesRegex(ValueError, 'already exists'):
                    invoke('community-disclosure-migrate', yes=True,
                           server_id='4' * 32, cutover_digest='5' * 64)
                (root / 'relay-community-disclosure-key.pem').unlink()
                with self.assertRaisesRegex(ValueError, 'verified recovery'):
                    invoke('community-disclosure-key', yes=True)
