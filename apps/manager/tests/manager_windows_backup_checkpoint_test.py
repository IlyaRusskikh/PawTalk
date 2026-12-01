"""Windows Manager archive admission using a local room and an injected SCM boundary."""
import io
import json
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import cli, release
from pawtalk_manager.config import save, write_config
from pawtalk_manager.controller import Controller
from pawtalk_manager.native import NativeRuntime


class WindowsBackupCheckpointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.runtime = NativeRuntime(self.root)
        self.controller = Controller(self.root, self.runtime)
        self.state = {
            'project': 'pawtalk-012345abcdef', 'volume': 'pawtalk-012345abcdef',
            'version': '1.2.3', 'managerVersion': '1.0.0', 'dataSchema': 2, 'identity': 'fixture',
            'windows': {'sha256': 'a' * 64},
        }
        self.config = {'PAWTALK_PUBLIC_IP': '203.0.113.10'}
        for module in ('native', 'controller', 'config'):
            self.enterContext(patch(f'pawtalk_manager.{module}.secure'))
        self.enterContext(patch('pawtalk_manager.controller.WINDOWS', True))
        self.host = self.enterContext(patch('pawtalk_manager.native.host', side_effect=AssertionError('unexpected SCM request')))
        self.controller.template.parent.mkdir(parents=True)
        self.controller.template.write_text('services: {}')
        save(self.controller.state_file, self.state)
        write_config(self.controller.etc / 'config.env', self.config)
        room = self.runtime.data(self.state)
        room.mkdir(parents=True)
        (room.parent / (room.name + '.owner')).write_text(self.state['project'])
        (room / 'state.json').write_text('{"name":"test room"}')
        (room / 'membership-v2.sqlite').write_bytes(b'fixture database')
        self._source_stat = Path.lstat

    def test_ordinary_and_provision_only_backup_archive_and_resume(self):
        for provisioned in (False, True):
            with self.subTest(provisioned=provisioned):
                if provisioned:
                    save(self.runtime.control / release.RELAY_PROVISIONED_FILE, {'schema': 1, 'project': self.state['project']})
                    save(self.runtime.control / release.FLOOR_FILE, {
                        'schema': 2, 'project': self.state['project'], 'minimumProtocol': 2,
                        'authority': {'generation': 'b' * 64, 'committed': {}, 'pending': None},
                    })
                self.host.reset_mock()
                self.host.side_effect = lambda *args: SimpleNamespace(returncode=0)
                with (patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {'a' * 64: 2}),
                      patch.object(self.runtime, 'container', return_value={'State': {'Running': True}}),
                      patch.object(self.runtime, 'start') as start,
                      patch.object(self.runtime, 'healthy') as healthy):
                    name = self.controller.create_backup()
                self.host.assert_called_once_with('stop-server', self.root)
                start.assert_called_once()
                healthy.assert_called_once()
                meta, path = self.controller.snapshot(name)
                self.assertEqual(meta['state'], self.state)
                with tarfile.open(path) as archive:
                    self.assertEqual(archive.extractfile('membership-v2.sqlite').read(), b'fixture database')
                self.assertFalse(self.controller.journal.exists())

    def test_managed_evidence_denies_backup_before_journal_volume_and_export(self):
        for name in ('relay-windows-enrollment', 'relay-windows-enrollment-journal', 'relay-windows-launch.lock'):
            with self.subTest(name=name):
                artifact = self.runtime.control / name
                if name.endswith('-journal'):
                    artifact.mkdir()
                else:
                    artifact.write_bytes(b'partial or unsupported evidence')
                try:
                    destination = self.root / 'direct.tar'
                    with (patch.object(self.runtime, 'container', side_effect=AssertionError('unexpected status read')),
                          patch.object(self.runtime, 'data_size', side_effect=AssertionError('unexpected volume read')),
                          patch.object(self.runtime, 'check_volume', side_effect=AssertionError('unexpected export read'))):
                        for run in (self.controller.create_backup,
                                    lambda: self.controller.backup({'previous': self.state, 'config': self.config}),
                                    lambda: self.runtime.export(self.state, destination)):
                            with self.assertRaisesRegex(ValueError, 'verified application checkpoint'):
                                run()
                    for kind in ('backup', 'configure', 'protected-migration', 'restore', 'server-update'):
                        with self.assertRaisesRegex(ValueError, 'verified application checkpoint'):
                            self.controller.transaction(self.state, self.config, kind)
                    self.host.assert_not_called()
                    self.assertFalse(self.controller.journal.exists())
                    self.assertFalse(self.controller.backups.exists())
                    self.assertFalse(destination.exists())
                finally:
                    if artifact.is_dir():
                        artifact.rmdir()
                    else:
                        artifact.unlink()

    def test_unreadable_enrollment_is_not_legacy_absence(self):
        marker = self.runtime.control / 'relay-windows-enrollment'

        def stat(path):
            if path == marker:
                raise PermissionError('fixture cannot inspect enrollment')
            return self._source_stat(path)

        with patch.object(Path, 'lstat', stat):
            with self.assertRaisesRegex(ValueError, 'Cannot verify Windows Relay enrollment'):
                self.runtime.export(self.state, self.root / 'direct.tar')
        self.host.assert_not_called()
        self.assertFalse((self.root / 'direct.tar').exists())

    def test_desktop_snapshot_projects_native_archive_admission(self):
        marker = self.runtime.control / 'relay-windows-enrollment'

        def stat(path):
            if path == marker:
                raise PermissionError('fixture cannot inspect enrollment')
            return self._source_stat(path)

        with (patch.object(cli, 'WINDOWS', True), patch.object(cli, 'publish_desktop_status'),
              patch.object(self.runtime, 'initialized', return_value=True)):
            read = lambda: cli.desktop_execute(self.controller, 'snapshot', {})['backupArchiveStatus']
            self.assertEqual(read(), 'community')
            marker.touch()
            self.assertEqual(read(), 'checkpoint-required')
            with patch.object(Path, 'lstat', stat):
                self.assertEqual(read(), 'unverified')
        self.host.assert_not_called()

    def test_desktop_rechecks_admission_before_archive_recovery_under_lock(self):
        marker = self.runtime.control / 'relay-windows-enrollment-journal'
        marker.touch()
        for action, request in (('backup-create', {}), ('backup-restore', {'name': 'backup-0123456789ab'})):
            with (
                self.subTest(action=action),
                patch.object(cli, 'WINDOWS', True), patch.object(cli, 'admin', return_value=True),
                patch.object(cli, 'protect'), patch.object(cli, 'Controller', return_value=self.controller),
                patch.object(self.controller, 'recover') as recover,
                patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))),
                redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(cli.desktop_main(self.root, action), 1)
                self.assertEqual(json.loads(output.getvalue()), {'error': 'backupRelayCheckpointRequired'})
                recover.assert_not_called()
        self.host.assert_not_called()
        self.assertFalse(self.controller.journal.exists())

    def test_failed_stop_does_not_leave_staged_archive_or_resume(self):
        self.host.side_effect = lambda *args: SimpleNamespace(returncode=1)
        with (patch.object(self.runtime, 'start') as start,
              patch.object(self.runtime, 'export') as export):
            with self.assertRaisesRegex(RuntimeError, 'Unable to stop PawTalk Windows service'):
                self.controller.backup({'previous': self.state, 'config': self.config})
            export.assert_not_called()
            start.assert_not_called()
        self.assertEqual(list(self.controller.backups.iterdir()), [])

    def test_export_rechecks_after_successful_stop_without_legacy_restart(self):
        def stop(*args):
            (self.runtime.control / 'relay-windows-enrollment').write_bytes(b'just published')
            return SimpleNamespace(returncode=0)

        self.host.side_effect = stop
        with patch.object(self.runtime, 'start') as start:
            with self.assertRaisesRegex(ValueError, 'verified application checkpoint'):
                self.controller.backup({'previous': self.state, 'config': self.config})
            start.assert_not_called()
        self.host.assert_called_once_with('stop-server', self.root)
        self.assertEqual(list(self.controller.backups.iterdir()), [])

    def test_enrollment_appearing_during_export_prevents_archive_publication(self):
        export = self.runtime.export

        def write_then_enroll(state, destination):
            export(state, destination)
            (self.runtime.control / 'relay-windows-enrollment').write_bytes(b'just published')

        self.host.side_effect = lambda *args: SimpleNamespace(returncode=0)
        entry = self.controller.transaction(self.state, self.config, 'backup', resume=False)
        with (patch.object(self.runtime, 'export', side_effect=write_then_enroll),
              patch.object(self.runtime, 'start') as start):
            with self.assertRaisesRegex(ValueError, 'verified application checkpoint'):
                self.controller.backup(entry, resume=False)
            start.assert_not_called()
        self.assertEqual(list(self.controller.backups.iterdir()), [])

    def test_prepared_legacy_backup_cannot_restart_managed_server_on_recovery(self):
        self.controller.transaction(self.state, self.config, 'backup', resume=True)
        journal = self.controller.journal.read_bytes()
        (self.runtime.control / 'relay-windows-enrollment').write_bytes(b'just published')
        with patch.object(self.runtime, 'start') as start:
            with self.assertRaisesRegex(ValueError, 'verified application checkpoint'):
                self.controller.recover()
            start.assert_not_called()
        self.host.assert_not_called()
        self.assertEqual(self.controller.journal.read_bytes(), journal)


if __name__ == '__main__':
    unittest.main()
