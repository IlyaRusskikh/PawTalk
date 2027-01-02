from source_layout import bundle_source, copy_manager
from contextlib import redirect_stderr
import base64
import hashlib
import io
import json
import os
import subprocess
import socket
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'apps/manager/linux'))
from pawtalk_manager import bundles, cli, native, preflight, release
from pawtalk_manager.config import save
import controller_test


class BundleTests(unittest.TestCase):
    def test_windows_version_gate_distinguishes_server_and_client(self):
        from types import SimpleNamespace
        for product,build in [(1,10240),(1,22000),(3,17763),(3,20348),(3,26100)]:
            preflight.supported_windows(SimpleNamespace(major=10,product_type=product,build=build),'AMD64')
        for major,product,build,machine in [(6,1,9600,'AMD64'),(10,3,14393,'AMD64'),(10,1,26100,'ARM64')]:
            with self.assertRaises(ValueError):
                preflight.supported_windows(SimpleNamespace(major=major,product_type=product,build=build),machine)

    def test_bilingual_wizard_keeps_secret_keys_off_the_server(self):
        import contextlib
        for lang in ['ru','en']:
            answers = ['203.0.113.10','18443','128','true']
            with patch.object(preflight,'public_candidates',return_value=['203.0.113.10']),patch('builtins.input',side_effect=answers),contextlib.redirect_stdout(io.StringIO()):
                values = cli.wizard(lang)
            self.assertEqual(values['PAWTALK_LANGUAGE'],lang)
            self.assertNotIn('PAWTALK_E2EE_KEY_ID',values)
            self.assertNotIn('PAWTALK_E2EE',values)
            self.assertNotIn('PAWTALK_E2EE_KEY',values)
            self.assertNotIn('PAWTALK_SERVER_CHANNEL',values)
            self.assertNotIn('PAWTALK_MANAGER_CHANNEL',values)
            self.assertEqual(values['PAWTALK_MANAGER_AUTO_UPDATE'],'true')
    def test_port_preflight_distinguishes_tcp_time_wait_from_active_listeners(self):
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        server.bind(('127.0.0.1',0))
        port = server.getsockname()[1]
        server.listen(1)
        client = socket.create_connection(('127.0.0.1',port))
        accepted,_ = server.accept()
        accepted.close() # Server actively closes: leave its port in TIME_WAIT.
        client.close()
        server.close()
        preflight.check_ports(port)
        for kind,blocked in [(socket.SOCK_STREAM,port+1),(socket.SOCK_DGRAM,port+2)]:
            listener = socket.socket(socket.AF_INET,kind)
            try:
                listener.bind(('0.0.0.0',blocked))
                if kind == socket.SOCK_STREAM: listener.listen(1)
                with self.assertRaises(ValueError): preflight.check_ports(port)
            finally:
                listener.close()
    def test_archive_traversal_links_and_missing_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            for name,kind in [('../escape',tarfile.REGTYPE),('manager/pawtalkctl',tarfile.SYMTYPE),('manager/VERSION',tarfile.REGTYPE)]:
                archive = p/'bad.tar.gz'
                with tarfile.open(archive,'w:gz') as output:
                    item = tarfile.TarInfo(name)
                    item.type = kind
                    item.size = 1 if kind == tarfile.REGTYPE else 0
                    item.linkname = '/etc/passwd'
                    output.addfile(item,io.BytesIO(b'x') if item.size else None)
                with self.assertRaises(ValueError): bundles.unpack(archive,p/'output')

    @unittest.skipUnless(sys.platform == 'linux', 'Expanded bundles are for Linux Manager')
    def test_relay_archive_bridge_requires_one_complete_layout(self):
        extension = bundles.LINUX_RELAY_FILES - bundles.FILES
        deny_extension = bundles.LINUX_RELAY_DENY_POLICY_FILES - bundles.LINUX_RELAY_FILES
        bootstrap_extension = bundles.LINUX_RELAY_BOOTSTRAP_FILES - bundles.LINUX_RELAY_DENY_POLICY_FILES
        operator_extension = bundles.LINUX_RELAY_OPERATOR_FILES - bundles.LINUX_RELAY_BOOTSTRAP_FILES
        disclosure_extension = bundles.LINUX_RELAY_B38_FILES - bundles.LINUX_RELAY_OPERATOR_FILES
        f7_extension = bundles.LINUX_RELAY_F7_FILES - bundles.LINUX_RELAY_B38_FILES
        self.assertTrue(extension)
        self.assertEqual(len(deny_extension), 3)
        self.assertEqual(bootstrap_extension, {
            'manager/pawtalk_manager/relay_deny_policy_bootstrap.py',
            'manager/pawtalk_manager/relay_authority_lineage.py',
            'manager/pawtalk_manager/relay_capacity_anchor.py',
            'manager/pawtalk_manager/relay_capacity_command_journal.py',
            'manager/pawtalk_manager/relay_capacity_coordinator.py',
            'manager/pawtalk_manager/relay_capacity_identity.py',
            'manager/pawtalk_manager/relay_capacity_installed_identity.py',
            'manager/pawtalk_manager/relay_capacity_installed_observer.py',
            'manager/pawtalk_manager/relay_capacity_live_f.py',
            'manager/pawtalk_manager/relay_capacity_live_refresh.py',
            'manager/pawtalk_manager/relay_capacity_observation.py',
            'manager/pawtalk_manager/relay_capacity_proof.py',
            'manager/pawtalk_manager/relay_capacity_records.py',
            'manager/pawtalk_manager/relay_capacity_schema_journal.py',
            'manager/pawtalk_manager/relay_capacity_store.py',
            'manager/pawtalk_manager/relay_capacity_wire.py',
        })
        self.assertEqual(operator_extension, {
            'manager/pawtalk_manager/relay_capacity_operator_plan.py',
            'manager/pawtalk_manager/relay_operator_launch_plan.py',
        })
        self.assertEqual(disclosure_extension, {
            'manager/pawtalk_manager/'+name+'.py' for name in bundles.LINUX_RELAY_B38_MODULES
        })
        self.assertEqual(f7_extension, {
            'manager/pawtalk_manager/'+name+'.py' for name in bundles.LINUX_RELAY_F7_MODULES
        })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for label, members in (
                ('legacy', bundles.FILES),
                ('legacy-relay', bundles.LINUX_RELAY_LEGACY_FILES),
                ('expanded', bundles.LINUX_RELAY_FILES),
                ('deny-policy', bundles.LINUX_RELAY_DENY_POLICY_FILES),
                ('deny-bootstrap', bundles.LINUX_RELAY_BOOTSTRAP_FILES),
                ('operator-plan', bundles.LINUX_RELAY_OPERATOR_FILES),
                ('community-disclosure', bundles.LINUX_RELAY_B38_FILES),
                ('f7', bundles.LINUX_RELAY_F7_FILES),
                ('partial-operator', bundles.LINUX_RELAY_BOOTSTRAP_FILES | {min(operator_extension)}),
                ('partial-disclosure', bundles.LINUX_RELAY_OPERATOR_FILES | {min(disclosure_extension)}),
                ('partial-f7', bundles.LINUX_RELAY_B38_FILES | {min(f7_extension)}),
                ('journal-only', bundles.FILES | (bundles.LINUX_RELAY_FILES - bundles.LINUX_RELAY_LEGACY_FILES)),
                ('partial', bundles.FILES | {min(extension)}),
                ('partial-deny-policy', bundles.LINUX_RELAY_FILES | {min(deny_extension)}),
                ('partial-deny-bootstrap', bundles.LINUX_RELAY_FILES | bootstrap_extension),
                ('deny-policy-without-journal', bundles.LINUX_RELAY_LEGACY_FILES | deny_extension),
                ('foreign', bundles.LINUX_RELAY_F7_FILES | {'manager/pawtalk_manager/extra.py'}),
            ):
                with self.subTest(label=label):
                    archive = root/f'{label}.tar.gz'
                    destination = root/label
                    with tarfile.open(archive, 'w:gz') as output:
                        for name in sorted(members):
                            data = bundle_source(name).read_bytes() if name in bundles.LINUX_RELAY_F7_FILES else b''
                            item = tarfile.TarInfo(name)
                            item.size = len(data)
                            output.addfile(item, io.BytesIO(data))
                    if label in ('partial', 'foreign', 'journal-only', 'partial-deny-policy', 'partial-deny-bootstrap', 'partial-operator',
                                 'partial-disclosure', 'partial-f7',
                                 'deny-policy-without-journal'):
                        with self.assertRaises(ValueError):
                            bundles.unpack(archive, destination)
                    else:
                        bundles.unpack(archive, destination)
                        bundles.self_test(destination)
                        package = destination/'manager/pawtalk_manager'
                        self.assertEqual(bundles.has_linux_relay_modules(package),
                                     label in ('expanded', 'legacy-relay', 'deny-policy', 'deny-bootstrap', 'operator-plan',
                                               'community-disclosure', 'f7'))
                        if label == 'legacy-relay':
                            subprocess.run([sys.executable, '-B', '-I', '-c',
                                            'import sys; sys.path.insert(0, sys.argv[1]); '
                                            'from pawtalk_manager.relay_checkpoint_operator import RelayCheckpointOperator',
                                            str(package.parent)], check=True, capture_output=True)
                        if label == 'deny-policy':
                            subprocess.run([sys.executable, '-B', '-I', '-c',
                                            'import sys; sys.path.insert(0, sys.argv[1]); '
                                            'from pawtalk_manager.relay_deny_policy_commit import drive_relay_deny_policy_reset',
                                            str(package.parent)], check=True, capture_output=True)
                        if label == 'deny-bootstrap':
                            subprocess.run([sys.executable, '-B', '-I', '-c',
                                            'import sys; sys.path.insert(0, sys.argv[1]); '
                                            'from pawtalk_manager.relay_deny_policy_bootstrap import make_request',
                                            str(package.parent)], check=True, capture_output=True)
                        if label in ('expanded', 'deny-policy'):
                            save(destination/'verified.json', {'linuxRelay': True})
                            for name in extension:
                                (destination/name).unlink()
                            with self.assertRaisesRegex(ValueError, 'self-test failed'):
                                bundles.self_test(destination)
                        else:
                            script = '''
import sys
sys.path.insert(0, sys.argv[1])
from pawtalk_manager.cli import tui_relay_archive_actions
assert tui_relay_archive_actions(lambda *_: (1, ''), ('checkpoint', 'active', False, False)) == {}
'''
                            subprocess.run([sys.executable, '-B', '-I', '-c', script, str(package.parent)],
                                           check=True, timeout=15)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux signed Manager bundles')
    def test_signed_deny_policy_bundle_stages_only_complete_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root/'manager-key.pem'
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(private)],
                           check=True, capture_output=True)
            public = subprocess.check_output(['openssl', 'pkey', '-in', str(private), '-pubout']).decode()
            keys = {'server': {}, 'manager': {'test': public}}
            version = bundle_source('manager/VERSION').read_text().strip()
            trust = json.loads(bundle_source('manager/trust.json').read_text())
            trust['manager']['test'] = public

            def signed_archive(label, members, changes=None):
                archive = root/f'{label}.tar.gz'
                with tarfile.open(archive, 'w:gz') as output:
                    for name in sorted(members):
                        data = (json.dumps(trust).encode() if name == 'manager/trust.json'
                                else bundle_source(name).read_bytes())
                        if changes and name in changes:
                            data = changes[name]
                        item = tarfile.TarInfo(name)
                        item.size = len(data)
                        output.addfile(item, io.BytesIO(data))
                payload = root/f'{label}.json'
                now = int(time.time())
                payload.write_text(json.dumps(dict(
                    schema=1, component='manager', repository=release.REPO, version=version,
                    channel='preview', publishedAt=now, expiresAt=now+3600, apiProtocol=2, dataSchema=2,
                    bundle=f'PawTalk.Manager.{version}.tar.gz', size=archive.stat().st_size,
                    sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), launcherProtocol=1,
                    configSchema=1)))
                signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin',
                                                     '-inkey', str(private), '-in', str(payload)])
                envelope = json.dumps(dict(keyId='test', payload=base64.b64encode(payload.read_bytes()).decode(),
                                           signature=base64.b64encode(signature).decode())).encode()
                return archive, release.verify(envelope, 'manager', keys)

            archive, manifest = signed_archive('complete', bundles.LINUX_RELAY_DENY_POLICY_FILES)
            installed = bundles.stage(root/'complete-host', manifest, keys, file=archive)
            self.assertEqual(json.loads((installed/'verified.json').read_text()),
                             {'sha256': manifest['sha256'], 'version': version,
                              'linuxRelay': True, 'linuxRelayPolicy': True})
            self.assertEqual((installed/'manager-manifest.json').read_bytes(), manifest['_signed'].encode())
            self.assertEqual((installed/'verified-bundle.tar.gz').read_bytes(), archive.read_bytes())
            self.assertTrue((installed/'manager/pawtalk_manager/relay_deny_policy_commit.py').is_file())
            legacy_policy_archive, legacy_policy_manifest = archive, manifest

            bootstrap_archive, bootstrap_manifest = signed_archive(
                'deny-bootstrap', bundles.LINUX_RELAY_BOOTSTRAP_FILES)
            bootstrap_installed = bundles.stage(root/'bootstrap-host', bootstrap_manifest, keys, file=bootstrap_archive)
            self.assertEqual(json.loads((bootstrap_installed/'verified.json').read_text()),
                             {'sha256': bootstrap_manifest['sha256'], 'version': version,
                              'linuxRelay': True, 'linuxRelayPolicy': True, 'linuxRelayDenyBootstrap': True})
            self.assertTrue((bootstrap_installed/'manager/pawtalk_manager/relay_deny_policy_bootstrap.py').is_file())
            operator_archive, operator_manifest = signed_archive(
                'operator-plan', bundles.LINUX_RELAY_OPERATOR_FILES)
            operator_installed = bundles.stage(root/'operator-host', operator_manifest, keys,
                                               file=operator_archive)
            self.assertTrue((operator_installed/'manager/pawtalk_manager/relay_operator_launch_plan.py').is_file())
            self.assertTrue(json.loads((operator_installed/'verified.json').read_text())['linuxRelayOperatorPlan'])
            disclosure_archive, disclosure_manifest = signed_archive(
                'community-disclosure', bundles.LINUX_RELAY_B38_FILES)
            disclosure_installed = bundles.stage(root/'disclosure-host', disclosure_manifest, keys,
                                                 file=disclosure_archive)
            self.assertTrue((disclosure_installed/'manager/pawtalk_manager/relay_community_disclosure_guard_live.py').is_file())
            f7_archive, f7_manifest = signed_archive('f7', bundles.LINUX_RELAY_F7_FILES)
            f7_installed = bundles.stage(root/'f7-host', f7_manifest, keys, file=f7_archive)
            self.assertTrue((f7_installed/'manager/pawtalk_manager/relay_v2_budget_broker_checkpoint.py').is_file())
            malformed_bootstrap, signed_malformed_bootstrap = signed_archive(
                'malformed-bootstrap', bundles.LINUX_RELAY_BOOTSTRAP_FILES,
                {'manager/pawtalk_manager/relay_deny_policy_bootstrap.py': b'def malformed(:\n'})
            with self.assertRaisesRegex(ValueError, 'self-test failed'):
                bundles.stage(root/'malformed-bootstrap-host', signed_malformed_bootstrap, keys,
                              file=malformed_bootstrap)
            self.assertFalse((root/'malformed-bootstrap-host/opt/pawtalk-manager/versions'/version).exists())
            # The complete bootstrap package must also survive the actual
            # retained-policy switch and its injected rollback boundaries.
            archive, manifest = bootstrap_archive, bootstrap_manifest

            # A valid older Relay bundle may stage, but it cannot become the
            # active Manager after the Host has retained v3 policy evidence.
            older_archive, older_manifest = signed_archive('older-relay', bundles.LINUX_RELAY_FILES)
            older_root = root/'older-host'
            older_controller = controller_test.Controller(older_root)
            save(older_controller.state_file, {'managerVersion': '0.1.0'})
            marker = older_controller.directory/release.RELAY_DENY_POLICY_MARKER
            marker.write_bytes(b'retained policy evidence')
            with patch.object(older_controller, 'config', return_value={}):
                with self.assertRaisesRegex(ValueError, 'requires a Manager package with Linux Relay support'):
                    bundles.activate(older_controller, older_manifest, keys, file=older_archive)
            self.assertTrue((older_root/'opt/pawtalk-manager/versions'/version).is_dir())
            self.assertFalse((older_root/'opt/pawtalk-manager/current').exists())
            self.assertEqual(older_controller.state()['managerVersion'], '0.1.0')
            self.assertEqual(marker.read_bytes(), b'retained policy evidence')

            legacy_root = root/'legacy-policy-host'
            legacy_controller = controller_test.Controller(legacy_root)
            save(legacy_controller.state_file, {'managerVersion': '0.1.0'})
            legacy_marker = legacy_controller.directory/release.RELAY_DENY_POLICY_MARKER
            legacy_marker.write_bytes(b'retained policy evidence')
            with patch.object(legacy_controller, 'config', return_value={}):
                with self.assertRaisesRegex(ValueError, 'requires a Manager package with Linux Relay support'):
                    bundles.activate(legacy_controller, legacy_policy_manifest, keys, file=legacy_policy_archive)
            self.assertFalse((legacy_root/'opt/pawtalk-manager/current').exists())
            self.assertEqual(legacy_controller.state()['managerVersion'], '0.1.0')
            self.assertEqual(legacy_marker.read_bytes(), b'retained policy evidence')

            # A lost marker is not a downgrade signal when the independent
            # compatibility floor still requires protocol 3.
            marker.unlink()
            save(older_controller.directory/release.FLOOR_FILE,
                 {'schema': 1, 'project': 'pawtalk-'+'a'*12,
                  'minimumProtocol': release.RELAY_DENY_POLICY_PROTOCOL})
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, older_root/'opt/pawtalk-manager/versions'/version/'manager/pawtalk_manager'))
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, installed/'manager/pawtalk_manager'))
            self.assertTrue(bundles.has_required_linux_relay_modules(
                older_controller, bootstrap_installed/'manager/pawtalk_manager'))
            lineage_marker = older_controller.directory/'relay-authority-witness-required'
            lineage_marker.write_bytes(b'authority-lineage-v1\n')
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, installed/'manager/pawtalk_manager'))
            self.assertTrue(bundles.has_required_linux_relay_modules(
                older_controller, bootstrap_installed/'manager/pawtalk_manager'))
            staged_plan = older_controller.directory/'relay-operator-plan.json'
            staged_plan.write_bytes(b'pending operator plan')
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, bootstrap_installed/'manager/pawtalk_manager'))
            self.assertTrue(bundles.has_required_linux_relay_modules(
                older_controller, operator_installed/'manager/pawtalk_manager'))
            staged_plan.unlink()
            disclosure_marker = older_controller.directory/'relay-community-disclosure-activated.json'
            disclosure_marker.write_bytes(b'protected disclosure marker')
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, operator_installed/'manager/pawtalk_manager'))
            self.assertTrue(bundles.has_required_linux_relay_modules(
                older_controller, disclosure_installed/'manager/pawtalk_manager'))
            disclosure_marker.unlink()
            f7_marker = older_controller.directory/'relay-v2-broker-checkpoint-v1.json'
            f7_marker.write_bytes(b'protected broker checkpoint marker')
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, disclosure_installed/'manager/pawtalk_manager'))
            self.assertTrue(bundles.has_required_linux_relay_modules(
                older_controller, f7_installed/'manager/pawtalk_manager'))
            f7_marker.unlink()
            self.assertIsInstance(older_controller.state(), dict)
            lineage_marker.unlink()
            witness_root = older_controller.directory.parent/'pawtalk-relay-authority-witness'
            witness_root.mkdir()
            self.assertFalse(bundles.has_required_linux_relay_modules(
                older_controller, installed/'manager/pawtalk_manager'))
            witness_root.rmdir()
            for name in ('pawtalk-host-identity', 'pawtalk-relay-capacity-schema',
                         'pawtalk-relay-capacity-command', 'pawtalk-relay-capacity-witness'):
                capacity_root = older_controller.directory.parent/name
                capacity_root.mkdir()
                self.assertFalse(bundles.has_required_linux_relay_modules(
                    older_controller, installed/'manager/pawtalk_manager'))
                self.assertTrue(bundles.has_required_linux_relay_modules(
                    older_controller, bootstrap_installed/'manager/pawtalk_manager'))
                capacity_root.rmdir()
            policy_module = installed/'manager/pawtalk_manager/relay_deny_policy_commit.py'
            policy_module.unlink()
            with self.assertRaisesRegex(ValueError, 'self-test failed'):
                bundles.self_test(installed)

            malformed, signed_malformed = signed_archive('malformed', bundles.LINUX_RELAY_DENY_POLICY_FILES,
                {'manager/pawtalk_manager/relay_deny_policy_commit.py': b'def malformed(:\n'})
            with self.assertRaisesRegex(ValueError, 'self-test failed'):
                bundles.stage(root/'malformed-host', signed_malformed, keys, file=malformed)
            self.assertFalse((root/'malformed-host/opt/pawtalk-manager/versions'/version).exists())
            broken_import, signed_broken_import = signed_archive('broken-import', bundles.LINUX_RELAY_DENY_POLICY_FILES,
                {'manager/pawtalk_manager/relay_deny_policy_commit.py': b'from .absent_policy_module import run\n'})
            with self.assertRaisesRegex(ValueError, 'self-test failed'):
                bundles.stage(root/'broken-import-host', signed_broken_import, keys, file=broken_import)
            self.assertFalse((root/'broken-import-host/opt/pawtalk-manager/versions'/version).exists())

            missing = bundles.LINUX_RELAY_DENY_POLICY_FILES - {
                'manager/pawtalk_manager/relay_deny_policy_commit.py'}
            partial, signed_partial = signed_archive('partial', missing)
            with self.assertRaisesRegex(ValueError, 'Incomplete Manager bundle'):
                bundles.stage(root/'partial-host', signed_partial, keys, file=partial)
            self.assertFalse((root/'partial-host/opt/pawtalk-manager/versions'/version).exists())
            with self.assertRaisesRegex(ValueError, 'hash/size mismatch'):
                bundles.stage(root/'tampered-host', manifest, keys, file=partial)

            fixture = controller_test.ControllerTests()
            fixture.setUp()
            try:
                controller = fixture.c
                agent = controller.root/'opt/pawtalk-manager'
                previous = agent/'versions/0.1.0'
                copy_manager(previous)
                (agent/'current').symlink_to('versions/0.1.0')
                policy_marker = controller.directory/release.RELAY_DENY_POLICY_MARKER
                policy_marker.write_bytes(b'retained host policy evidence')
                save(controller.etc/'trust.json', keys)
                old_template = controller.template.read_bytes()
                old_state = controller.state()
                with (patch.object(controller.runtime, 'compose', return_value='{"services":{}}'),
                      patch('pawtalk_manager.runtime.Runtime', return_value=controller.runtime)):
                    self.assertTrue(bundles.activate(controller, manifest, keys, file=archive, no_systemd=True))
                self.assertEqual(controller.state()['managerVersion'], version)
                self.assertTrue(json.loads((agent/'current/verified.json').read_text())['linuxRelayDenyBootstrap'])
                self.assertEqual(os.readlink(agent/'current'), 'versions/'+version)
                self.assertEqual(os.readlink(agent/'previous'), 'versions/0.1.0')
                self.assertEqual(policy_marker.read_bytes(), b'retained host policy evidence')
                self.assertEqual(controller.template.read_bytes(), bundle_source('manager/compose.server.yaml').read_bytes())
                self.assertFalse(controller.journal.exists())
                self.assertEqual(json.loads((controller.directory/'last-operation.json').read_text())['kind'],
                                 'manager-update')
                self.assertNotEqual(old_template, controller.template.read_bytes())
                self.assertEqual(old_state['version'], controller.state()['version'])
                bundles.self_test(agent/'current')
            finally:
                fixture.tearDown()

            interrupted = controller_test.ControllerTests()
            interrupted.setUp()
            try:
                controller = interrupted.c
                agent = controller.root/'opt/pawtalk-manager'
                copy_manager(agent/'versions/0.1.0')
                (agent/'current').symlink_to('versions/0.1.0')
                policy_marker = controller.directory/release.RELAY_DENY_POLICY_MARKER
                policy_marker.write_bytes(b'retained host policy evidence')
                save(controller.etc/'trust.json', keys)
                old_unit = controller.root/'etc/systemd/system/pawtalk-health.service'
                old_unit.parent.mkdir(parents=True, exist_ok=True)
                old_unit.write_bytes(b'original local health unit')
                bundles.stage(controller.root, manifest, keys, file=archive)
                old_template = controller.template.read_bytes()
                old_state = controller.state()
                old_trust = (controller.etc/'trust.json').read_bytes()

                def fail_after_switch(path, value):
                    if Path(path) == controller.state_file:
                        raise OSError('injected state write after pointer switch')
                    return save(path, value)

                with (patch.object(controller.runtime, 'compose', return_value='{"services":{}}'),
                      patch('pawtalk_manager.runtime.Runtime', return_value=controller.runtime),
                      patch.object(controller, 'require_compatible_server'),
                      patch.object(bundles, 'save', side_effect=fail_after_switch)):
                    with self.assertRaisesRegex(OSError, 'injected state write'):
                        bundles.activate(controller, manifest, keys, no_systemd=True)
                self.assertEqual(controller.state(), old_state)
                self.assertEqual(os.readlink(agent/'current'), 'versions/0.1.0')
                self.assertFalse((agent/'previous').is_symlink())
                self.assertEqual(controller.template.read_bytes(), old_template)
                self.assertEqual((controller.etc/'trust.json').read_bytes(), old_trust)
                self.assertEqual(policy_marker.read_bytes(), b'retained host policy evidence')
                self.assertFalse(controller.journal.exists())
                self.assertEqual(list((controller.root/'etc/systemd/system').glob('pawtalk-*')), [old_unit])
                self.assertEqual(old_unit.read_bytes(), b'original local health unit')
            finally:
                interrupted.tearDown()

            early = controller_test.ControllerTests()
            early.setUp()
            try:
                controller = early.c
                agent = controller.root/'opt/pawtalk-manager'
                copy_manager(agent/'versions/0.1.0')
                (agent/'current').symlink_to('versions/0.1.0')
                marker = controller.directory/release.RELAY_DENY_POLICY_MARKER
                marker.write_bytes(b'retained host policy evidence')
                save(controller.etc/'trust.json', keys)
                bundles.stage(controller.root, manifest, keys, file=archive)
                units = controller.root/'etc/systemd/system'
                self.assertFalse(units.exists())
                old_state = controller.state()
                old_template = controller.template.read_bytes()
                with (patch.object(controller.runtime, 'compose', return_value='{"services":{}}'),
                      patch('pawtalk_manager.runtime.Runtime', return_value=controller.runtime),
                      patch.object(controller, 'require_compatible_server'),
                      patch.object(bundles, 'install_units', side_effect=OSError('injected before units'))):
                    with self.assertRaisesRegex(OSError, 'injected before units'):
                        bundles.activate(controller, manifest, keys, no_systemd=True)
                self.assertEqual(controller.state(), old_state)
                self.assertEqual(controller.template.read_bytes(), old_template)
                self.assertEqual(os.readlink(agent/'current'), 'versions/0.1.0')
                self.assertFalse((agent/'previous').is_symlink())
                self.assertFalse(units.exists())
                self.assertEqual(marker.read_bytes(), b'retained host policy evidence')
                self.assertFalse(controller.journal.exists())
            finally:
                early.tearDown()

    def test_unsupported_os_and_architecture_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory)/'os-release'
            file.write_text('ID=debian\nVERSION_ID="12"\n')
            self.assertEqual(preflight.supported(file,'x86_64'),('debian','bookworm','amd64'))
            self.assertEqual(preflight.supported(file,'aarch64'),('debian','bookworm','arm64'))
            with self.assertRaises(ValueError): preflight.supported(file,'mips')
            file.write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
            self.assertEqual(preflight.supported(file,'aarch64')[1],'noble')
            file.write_text('ID=ubuntu\nVERSION_ID="22.04"\n')
            with self.assertRaises(ValueError): preflight.supported(file,'x86_64')

    def test_launcher_restores_previous_and_cancels_operation(self):
        source = Path(__file__).resolve().parents[3]/'apps/manager/linux'
        with tempfile.TemporaryDirectory() as directory:
            agent = Path(directory)/'opt/pawtalk-manager'
            versions = agent/'versions'
            good,bad = versions/'0.1.0',versions/'0.1.1'
            import shutil
            copy_manager(good)
            (bad/'manager').mkdir(parents=True)
            (bad/'manager/pawtalkctl').write_text('raise RuntimeError("broken")')
            (agent/'current').symlink_to('versions/0.1.1')
            (agent/'previous').symlink_to('versions/0.1.0')
            process = subprocess.run([sys.executable,str(source/'launcher'),'--root',directory,'periodic'],capture_output=True)
            self.assertEqual(process.returncode,1)
            self.assertEqual(os.readlink(agent/'current'),'versions/0.1.0')

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root is required for the packaged Manager CLI')
    def test_launcher_fallback_keeps_the_bridge_fenced_when_only_deny_policy_survives(self):
        source = Path(__file__).resolve().parents[3]/'apps/manager/linux'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            agent = root/'opt/pawtalk-manager'
            bridge = agent/'versions/0.1.0'
            broken = agent/'versions/0.1.1/manager'
            copy_manager(bridge)
            broken.mkdir(parents=True)
            (broken/'pawtalkctl').write_text('raise RuntimeError("broken controller")')
            (agent/'current').symlink_to('versions/0.1.1')
            (agent/'previous').symlink_to('versions/0.1.0')
            host = root/'var/lib/pawtalk-manager'
            host.mkdir(parents=True)
            evidence = host/release.RELAY_DENY_POLICY_MARKER
            evidence.write_bytes(b'interrupted deny policy publication')

            command = [sys.executable, str(source/'launcher'), '--root', directory, '--no-systemd', '--lang', 'en', 'start']
            fallback = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(fallback.returncode, 1)
            self.assertIn(b'Previous controller restored', fallback.stderr)
            self.assertEqual(os.readlink(agent/'current'), 'versions/0.1.0')

            refused = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(refused.returncode, 1)
            self.assertIn(b'Restore a verified Manager package with Linux Relay support', refused.stderr)
            self.assertEqual(evidence.read_bytes(), b'interrupted deny policy publication')
            self.assertFalse((host/'transaction.json').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux signed Manager bundles')
    def test_deny_policy_alone_blocks_switch_to_a_bridge_only_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            controller = controller_test.Controller(root)
            save(controller.state_file, {'managerVersion': '0.1.0'})
            destination = root/'legacy-candidate'
            copy_manager(destination)
            marker = controller.directory/release.RELAY_DENY_POLICY_FILE
            marker.write_bytes(b'retained deny policy file')
            with (patch.object(controller, 'config', return_value={}),
                  patch.object(bundles, 'stage', return_value=destination),
                  patch.object(controller.runtime, 'compose') as compose,
                  patch.object(bundles, 'switch') as switch):
                with self.assertRaisesRegex(ValueError, 'requires a Manager package with Linux Relay support'):
                    bundles.activate(controller, {'version': '0.1.1'}, {})
                compose.assert_not_called()
                switch.assert_not_called()
            self.assertEqual(marker.read_bytes(), b'retained deny policy file')
            self.assertEqual(controller.state()['managerVersion'], '0.1.0')

    def test_retained_relay_state_requires_windows_installer_for_manager_update(self):
        with tempfile.TemporaryDirectory() as directory:
            controller = controller_test.Controller(Path(directory))
            save(controller.state_file, {'managerVersion': '0.1.0'})
            marker = controller.directory/release.RELAY_PROVISIONED_FILE
            marker.write_bytes(b'retained')
            with (patch.object(bundles, 'WINDOWS', True),
                  patch.object(controller, 'config', return_value={}),
                  patch.object(native, 'manager_installer_field', return_value='windowsInstaller'),
                  patch.object(native, 'queue_manager_installer', return_value=True) as installer,
                  patch.object(bundles, 'stage') as stage,
                  patch.object(bundles, 'switch') as switch):
                manifest = {'version': '0.1.1'}
                with self.assertRaisesRegex(ValueError, 'requires a verified Windows Manager installer'):
                    bundles.activate(controller, manifest, {})
                installer.assert_not_called()
                stage.assert_not_called()
                switch.assert_not_called()
                exact_installer = {**manifest, 'windowsInstaller': 'candidate.exe'}
                self.assertTrue(bundles.activate(controller, exact_installer, {}))
                installer.assert_called_once_with(controller, exact_installer)

    def test_missing_installation_with_retained_relay_state_never_hands_off_to_archived_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            controller = controller_test.Controller(Path(directory))
            controller.directory.mkdir(parents=True, exist_ok=True)
            for name in (release.RELAY_DENY_POLICY_MARKER, release.FLOOR_FILE, release.RELAY_PROVISIONED_FILE):
                marker = controller.directory/name
                marker.write_bytes(b'retained')
                for windows in (False, True):
                    for args in (['install'], ['backup', 'restore', 'backup-fixture', '--yes']):
                        with (self.subTest(name=name, windows=windows, args=args), patch.object(cli, 'WINDOWS', windows),
                              patch.object(cli, 'admin', return_value=True), patch.object(cli, 'protect'),
                              patch.object(cli, 'Controller', return_value=controller),
                              patch.object(bundles, 'has_linux_relay_modules', return_value=True),
                              patch.object(preflight, 'check') as preflight_install,
                              patch.object(controller, 'snapshot') as snapshot, patch.object(bundles, 'stage') as stage,
                              patch.object(cli, 'handoff') as handoff, redirect_stderr(io.StringIO()) as errors):
                            self.assertEqual(cli.main(['--root', directory, '--lang', 'en', *args]), 1)
                            self.assertIn('Recover the verified Host installation state', errors.getvalue())
                            preflight_install.assert_not_called()
                            snapshot.assert_not_called()
                            stage.assert_not_called()
                            handoff.assert_not_called()
                self.assertEqual(marker.read_bytes(), b'retained')
                marker.unlink()
            self.assertFalse(controller.state_file.exists())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux Manager uses the versioned installer')
    def test_existing_install_does_not_handoff_to_a_bridge_only_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            controller = controller_test.Controller(root)
            save(controller.state_file, {'managerVersion': '0.1.0'})
            destination = root/'opt/pawtalk-manager/versions/0.1.0'
            copy_manager(destination)
            for name in bundles.LINUX_RELAY_FILES - bundles.FILES:
                target = destination/name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(bundle_source(name).read_bytes())
            marker = controller.directory/release.RELAY_DENY_POLICY_MARKER
            marker.write_bytes(b'retained')
            with (patch.object(cli, 'admin', return_value=True), patch.object(cli, 'Controller', return_value=controller),
                  patch.object(bundles, 'self_test') as self_test,
                  patch.object(cli, 'handoff') as handoff, redirect_stderr(io.StringIO()) as errors):
                self.assertEqual(cli.main(['--root', directory, '--lang', 'en', 'install']), 1)
                self.assertIn('Restore a verified Manager package with Linux Relay support', errors.getvalue())
                self_test.assert_not_called()
                handoff.assert_not_called()

    @unittest.skipUnless(sys.platform == 'linux', 'Local Relay readers require the Linux Manager')
    def test_packaged_manager_can_read_local_relay_views(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            bundle = scratch / 'bundle'
            copy_manager(bundle)
            probe = """
import json
import sys
from pathlib import Path

manager = Path(sys.argv[1])
sys.path.insert(0, str(manager))
from pawtalk_manager import cli, controller

for module in (cli, controller):
    assert Path(module.__file__).resolve().is_relative_to(manager)
host = controller.Controller(sys.argv[2])
host.directory.mkdir(parents=True)
print(json.dumps({
    'overview': cli.read_relay_overview(host.directory),
    'reset_progress': cli.read_relay_reset_progress(host.directory),
}))
"""
            process = subprocess.run(
                [sys.executable, '-I', '-S', '-B', '-c', probe, str(bundle / 'manager'), str(scratch / 'host')],
                cwd=scratch, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(json.loads(process.stdout), {
                'overview': {'hostState': 'not-installed'},
                'reset_progress': {'available': True, 'current': None, 'lastConfirmed': None},
            })

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0,'CLI administrative path requires Linux root')
    def test_failed_metadata_check_records_no_payload_or_secret(self):
        import contextlib
        fixture = controller_test.ControllerTests()
        fixture.setUp()
        try:
            save(fixture.c.etc/'trust.json',{'server':{},'manager':{}})
            manifest = Path(fixture.temp.name)/'bad-manifest.json'
            manifest.write_text('{"keyId":"unknown","payload":"synthetic-sensitive-input","signature":""}')
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(['--root',fixture.temp.name,'update','check','--manifest',str(manifest)]),1)
            raw = (fixture.c.directory/'last-error.json').read_text()
            self.assertNotIn('synthetic-sensitive-input',raw)
            self.assertEqual(json.loads(raw)['category'],'validation')
        finally:
            fixture.tearDown()

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0,'CLI administrative path requires Linux root')
    def test_disabled_periodic_performs_no_fetch(self):
        fixture = controller_test.ControllerTests()
        fixture.setUp()
        try:
            save(fixture.c.etc/'trust.json',{'server':{},'manager':{}})
            with patch.object(release,'discover',side_effect=AssertionError('Unexpected network request')):
                self.assertEqual(cli.main(['--root',fixture.temp.name,'periodic']),0)
        finally:
            fixture.tearDown()


if __name__ == '__main__': unittest.main()
