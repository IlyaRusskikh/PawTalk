"""Restore a verified Windows Relay candidate without selecting or starting it."""
from contextlib import contextmanager
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import cli, native, release
from pawtalk_manager.native import NativeRuntime


class WindowsRelayCandidateTests(unittest.TestCase):
    project = 'pawtalk-012345abcdef'
    operation = 'a' * 64
    room_files = {'state.json': b'{"name":"restored room"}', 'membership-v2.sqlite': b'archived membership data'}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.runtime = NativeRuntime(self.root)
        self.candidate = {'project': self.project, 'volume': self.project + '-restore-abcdef012345'}
        self.data = self.runtime.data(self.candidate)
        self.owner = self.data.with_name(self.data.name + '.owner')
        self.creation = native._candidate_record_path(self.runtime.control, self.data)
        self.current = self.data.with_name(self.project)
        self.current.mkdir(parents=True)
        (self.current / 'state.json').write_bytes(b'current room data')
        self.runtime.control.mkdir()
        self.selection = self.runtime.control / 'runtime.json'
        self.original_selection = b'{"state":{"volume":"pawtalk-012345abcdef"}}'
        self.selection.write_bytes(self.original_selection)
        self.enterContext(patch('pawtalk_manager.native.admin', return_value=True))
        for module in ('native', 'config'):
            self.enterContext(patch(f'pawtalk_manager.{module}.secure'))
        self.host = self.enterContext(patch('pawtalk_manager.native.host', side_effect=AssertionError('unexpected SCM request')))
        if sys.platform != 'win32':
            @contextmanager
            def fixture_directory_pin(directory):
                info = directory.stat()
                yield {'volumeSerial': f'{info.st_dev:08x}', 'fileIndex': f'{info.st_ino:016x}'}

            self.enterContext(patch.object(native, '_pin_candidate_directory', fixture_directory_pin))

    def archive(self, *, files=None, members=(), mode='w', archive_format=tarfile.USTAR_FORMAT):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode=mode, format=archive_format) as archive:
            for name, body in (self.room_files if files is None else files).items():
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
            for entry, body in members:
                archive.addfile(entry, io.BytesIO(body))
        stream.seek(0)
        return stream

    def stage(self, source, *, state=None, operation=None, deadline=None):
        return self.runtime.import_backup(self.candidate if state is None else state, source,
                                          restore_operation=self.operation if operation is None else operation,
                                          deadline=time.monotonic() + 20 if deadline is None else deadline)

    def assert_room_unchanged(self):
        self.assertEqual((self.current / 'state.json').read_bytes(), b'current room data')
        self.assertEqual(self.selection.read_bytes(), self.original_selection)
        self.host.assert_not_called()

    def test_installs_files_in_a_separate_candidate_without_selecting_it(self):
        directory = tarfile.TarInfo('attachments')
        directory.type = tarfile.DIRTYPE
        payload = b'ciphertext fixture'
        cipher = tarfile.TarInfo('attachments/' + 'f' * 64)
        cipher.size = len(payload)
        with self.archive(members=((directory, b''), (cipher, payload))) as source:
            self.stage(source)
        self.assertEqual(self.owner.read_text(), self.project)
        self.assertEqual((self.data / cipher.name).read_bytes(), payload)
        for name, body in self.room_files.items():
            self.assertEqual((self.data / name).read_bytes(), body)
        self.assertEqual(json.loads(self.creation.read_text())['restoreOperation'], self.operation)
        self.assert_room_unchanged()

    def test_selection_requires_exact_restore_operation_and_created_directory(self):
        with self.archive() as source:
            self.stage(source)
        selected = {**self.candidate, 'relayRoomRestoreOperation': self.operation}
        with self.assertRaisesRegex(ValueError, 'must be selected with its creation record'):
            self.runtime.check_volume(self.candidate)
        self.runtime.check_volume(selected)
        with self.assertRaisesRegex(ValueError, 'does not match the selected volume'):
            self.runtime.check_volume({**selected, 'relayRoomRestoreOperation': 'b' * 64})

        # A same-name directory and unchanged owner witness cannot replace
        # the directory object whose creation was recorded by Manager.
        self.data.rename(self.data.with_name(self.data.name + '-original'))
        self.data.mkdir()
        with self.assertRaisesRegex(ValueError, 'does not match the selected volume'):
            self.runtime.check_volume(selected)
        self.assert_room_unchanged()

    def test_incomplete_creation_records_cannot_be_reused_or_selected(self):
        self.creation.write_text('{}')
        with self.archive() as source, self.assertRaisesRegex(ValueError, 'creation record already exists'):
            self.stage(source)
        self.assertFalse(self.data.exists())
        self.assertFalse(self.owner.exists())
        self.assert_room_unchanged()

    def test_service_child_does_not_launch_a_candidate_with_a_different_operation(self):
        with self.archive() as source:
            self.stage(source)
        selected = {**self.candidate, 'relayRoomRestoreOperation': 'b' * 64}
        data = json.dumps({'state': selected, 'config': {}})
        self.selection.write_text(data)
        with (patch.object(release, 'community_start_mode', return_value='relay-eligible'),
              patch.object(native.subprocess, 'Popen') as spawn,
              self.assertRaisesRegex(ValueError, 'does not match the selected volume')):
            native.serve(self.root)
        self.assertEqual(self.selection.read_text(), data)
        spawn.assert_not_called()
        self.host.assert_not_called()

    def prepare_recovered_service(self):
        with self.archive() as source:
            self.stage(source)
        state = {**self.candidate, 'relayRoomRestoreOperation': self.operation,
                 'image': release.IMAGE + '@sha256:' + '5' * 64, 'version': '0.1.0', 'windows': {'sha256': '6' * 64}}
        runtime = {'state': state, 'config': {'PAWTALK_PUBLIC_IP': '127.0.0.1', 'PAWTALK_PORT': '19999'}}
        authority = {'relayId': '1' * 64, 'generation': '2' * 64, 'pending': None, 'quarantined': True,
                     'committed': {'revision': 2, 'operation': '3' * 64, 'digest': '4' * 64}}
        floor = {'schema': 2, 'project': self.project, 'minimumProtocol': 2, 'authority': authority}
        receipt = {'schema': 1, 'phase': 'complete', 'project': self.project, 'image': state['image'],
                   'volume': self.candidate['volume'], 'previousRelayId': authority['relayId'],
                   'previousGeneration': authority['generation'], 'archiveSha256': '7' * 64, 'restoreOperation': self.operation}
        self.selection.write_text(json.dumps(runtime))
        (self.runtime.control/'installed.json').write_text(json.dumps(state))
        (self.runtime.control/'relay-recovery-floor.json').write_text(json.dumps(floor))
        (self.runtime.control/'relay-recovery-provisioned.json').write_text(json.dumps({'schema': 1, 'project': self.project}))
        (self.runtime.control/'relay-restore-receipt.json').write_text(json.dumps(receipt))
        executable = self.runtime.binary(state)
        executable.parent.mkdir(parents=True)
        files = {}
        for name in native.SERVER_FILES:
            body = name.encode()
            executable.with_name(name).write_bytes(body)
            files[name] = hashlib.sha256(body).hexdigest()
        executable.with_name('verified.json').write_text(json.dumps({'sha256': state['windows']['sha256'], 'files': files}))
        self.enterContext(patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {state['windows']['sha256']: 2}))
        return state, executable

    @contextmanager
    def recovery_fence(self, path=None, *, inheritable=True):
        if sys.platform != 'win32':
            @contextmanager
            def fixture_fence(control, handle):
                self.assertEqual(control, self.runtime.control)
                self.assertEqual(handle, '123')
                yield 123

            with (patch.object(native, '_inherited_recovery_fence', fixture_fence),
                  patch.object(native.subprocess, 'STARTUPINFO', Mock, create=True)):
                yield '123'
            return

        from _winapi import CloseHandle, CreateFile

        path = path if path is not None else self.runtime.control/'relay-windows-launch.lock'
        path.touch(exist_ok=True)
        handle = CreateFile(str(path), 0x80000000, 0, 0, 3, 0x00200000, 0)
        try:
            os.set_handle_inheritable(handle, inheritable)
            yield str(handle)
        finally:
            try:
                CloseHandle(handle)
            except OSError as error:
                if error.winerror != 6:  # A qualified launch owns and closes its inherited copy.
                    raise

    def test_recovered_community_starts_exact_pinned_candidate_without_relay_activation(self):
        state, executable = self.prepare_recovered_service()
        candidate_pins = []
        pin = native._pin_candidate_directory

        @contextmanager
        def track_pin(directory):
            with pin(directory) as identity:
                candidate_pins.append(directory)
                try:
                    yield identity
                finally:
                    candidate_pins.pop()

        def spawn(command, **options):
            self.assertEqual(candidate_pins, [self.data])
            self.assertEqual(command, [str(executable), 'serve'])
            self.assertEqual(options['stdin'], native.subprocess.PIPE)
            self.assertEqual(options['stdout'], options['stderr'])
            self.assertIs(options['close_fds'], True)
            self.assertEqual(options['startupinfo'].lpAttributeList, {'handle_list': [int(fence)]})
            environment = options['env']
            self.assertFalse(any(key.upper().startswith(('PAWTALK_RELAY_', 'PAWTALK_TEST_RELAY_')) for key in environment))
            self.assertEqual(environment['PAWTALK_MANAGED_STDIN'], 'true')
            self.assertEqual(environment['PAWTALK_DATA_DIR'], str(self.runtime.data(state)))
            self.assertEqual(environment['PAWTALK_LIVEKIT_EXECUTABLE'], str(executable.with_name('livekit-server.exe')))
            self.assertEqual(environment['PAWTALK_PORT'], '19999')
            child = Mock()
            child.poll.return_value = 19
            child.wait.return_value = 19
            return child

        with (patch.dict(native.os.environ, {'PAWTALK_RELAY_HOST_BINDING': 'stale', 'PAWTALK_RELAY_GENESIS_OPERATION': 'stale',
                                              'pawtalk_relay_future_activation': 'stale', 'PAWTALK_TEST_RELAY_HOST': 'stale'}),
              self.recovery_fence() as fence, patch.object(native, '_pin_candidate_directory', track_pin),
              patch.object(native.subprocess, 'Popen', side_effect=spawn) as start):
            self.assertEqual(native.serve_recovered_community(self.root, self.operation, fence), 19)
            if sys.platform == 'win32':
                with self.assertRaises(OSError):
                    os.get_handle_inheritable(int(fence))
        self.assertEqual(candidate_pins, [])
        start.assert_called_once()
        self.host.assert_not_called()

    def test_recovered_community_refuses_unproved_selection_before_launch(self):
        state, executable = self.prepare_recovered_service()
        control = self.runtime.control
        runtime = json.loads(self.selection.read_text())
        floor = json.loads((control/'relay-recovery-floor.json').read_text())
        receipt = json.loads((control/'relay-restore-receipt.json').read_text())
        variants = (
            ('runtime.json', {**runtime, 'state': {**state, 'identity': 'other'}}, 'does not match installed selection'),
            ('runtime.json', {**runtime, 'config': {'PAWTALK_RELAY_HOST_BINDING': 'forbidden'}}, 'configuration field'),
            ('relay-recovery-floor.json', None, 'matching .* Host Anchor'),
            ('relay-recovery-floor.json', {**floor, 'authority': {**floor['authority'], 'quarantined': False}}, 'quarantined'),
            ('relay-recovery-floor.json', {**floor, 'authority': {**floor['authority'], 'pending': {}}}, 'quarantined'),
            ('relay-recovery-floor.json', {**floor, 'authority': {**floor['authority'], 'reset': {}}}, 'quarantined'),
            ('relay-recovery-floor.json', {**floor, 'authority': {**floor['authority'], 'genesisAvailable': True}}, 'quarantined'),
            ('relay-restore-receipt.json', None, 'Missing managed Relay restore receipt'),
            ('relay-restore-receipt.json', {**receipt, 'phase': 'consumed'}, 'exact completed'),
            ('relay-restore-receipt.json', {**receipt, 'restoreOperation': '8' * 64}, 'does not match a completed import'),
            ('relay-restore-receipt.json', {**receipt, 'previousGeneration': '8' * 64}, 'does not match a completed import'),
            ('relay-restore-receipt.json', {**receipt, 'image': release.IMAGE + '@sha256:' + '8' * 64}, 'exact completed'),
            ('transaction.json', {}, 'transaction or Relay reset is pending'),
            ('relay-reset-operation.json', {}, 'transaction or Relay reset is pending'),
        )

        def launch(operation=self.operation):
            with self.recovery_fence() as fence:
                return native.serve_recovered_community(self.root, operation, fence)

        with patch.object(native.subprocess, 'Popen') as spawn:
            for name, changed, wanted in variants:
                with self.subTest(name=name, wanted=wanted):
                    file = control/name
                    original = file.read_bytes() if file.exists() else None
                    if changed is None:
                        file.unlink(missing_ok=True)
                    else:
                        file.write_text(json.dumps(changed))
                    try:
                        with self.assertRaisesRegex(ValueError, wanted):
                            launch()
                    finally:
                        if original is None:
                            file.unlink()
                        else:
                            file.write_bytes(original)
            with self.assertRaisesRegex(ValueError, 'operation does not match the admitted selection'):
                launch('b' * 64)
            with patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {state['windows']['sha256']: 0}):
                with self.assertRaisesRegex(ValueError, 'protocol floor'):
                    launch()
            policy_evidence = control/release.RELAY_DENY_POLICY_MARKER
            policy_evidence.write_bytes(b'interrupted policy publication')
            try:
                with patch.dict(release.RELAY_RECOVERY_ARTIFACTS['windows'], {state['windows']['sha256']: 2}):
                    with self.assertRaisesRegex(ValueError, 'protocol floor'):
                        launch()
            finally:
                policy_evidence.unlink()
            marker = json.loads(self.creation.read_text())
            self.creation.write_text(json.dumps({**marker, 'restoreOperation': 'b' * 64}))
            with self.assertRaisesRegex(ValueError, 'does not match the selected volume'):
                launch()
            self.creation.write_text(json.dumps(marker))
            executable.write_bytes(b'changed binary')
            with self.assertRaisesRegex(ValueError, 'executable changed'):
                launch()
        spawn.assert_not_called()
        self.host.assert_not_called()

    @unittest.skipUnless(sys.platform == 'win32', 'Windows inherited kernel handles')
    def test_recovered_community_refuses_invalid_or_substituted_inherited_fence(self):
        self.prepare_recovered_service()
        control = self.runtime.control
        with patch.object(native.subprocess, 'Popen') as spawn:
            for malformed in ('0', '0123', '+123', '0x83', '9'*20):
                with self.subTest(handle=malformed), self.assertRaisesRegex(ValueError, 'Invalid .* fence handle'):
                    native.serve_recovered_community(self.root, self.operation, malformed)
            with self.recovery_fence(inheritable=False) as fence, self.assertRaisesRegex(ValueError, 'Invalid .* fence handle'):
                native.serve_recovered_community(self.root, self.operation, fence)
            foreign_control = self.root/'foreign'
            foreign_control.mkdir()
            with (self.recovery_fence(foreign_control/'relay-windows-launch.lock') as fence,
                  self.assertRaisesRegex(ValueError, 'fence does not match')):
                native.serve_recovered_community(self.root, self.operation, fence)
            canonical = control/'relay-windows-launch.lock'
            os.link(canonical, control/'other-link')
            with self.recovery_fence() as fence, self.assertRaisesRegex(ValueError, 'fence does not match'):
                native.serve_recovered_community(self.root, self.operation, fence)
        spawn.assert_not_called()

    def test_cli_dispatches_recovered_bootstrap_without_requesting_admin(self):
        with (patch.object(cli, 'WINDOWS', True),
              patch.object(cli, 'admin', side_effect=AssertionError('SCM bootstrap must run as LocalService')),
              patch.object(native, 'serve_recovered_community', return_value=19) as serve):
            self.assertEqual(cli.main(['--root', str(self.root), 'run-recovered-community', self.operation, '123']), 19)
        serve.assert_called_once_with(str(self.root), self.operation, '123')

    def candidate_write_root(self):
        return Path('\\\\?\\' + str(self.data)) if sys.platform == 'win32' else self.data

    def test_protects_exact_generation_directory_before_writing_long_ciphertext(self):
        generation = 'relay-payload-' + 'a' * 64 + '-' + 'b' * 64
        write_root = self.candidate_write_root()
        filename = generation + '/' + 'c' * 64
        protected_generation = write_root / generation
        self.addCleanup((write_root / filename).unlink, missing_ok=True)

        def secure(path):
            self.assertFalse(self.owner.exists())
            self.assertEqual(list(path.iterdir()), [])

        files = {**self.room_files, 'ordinary/notes': b'room data', filename: b'ciphertext'}
        with (self.archive(files=files, archive_format=tarfile.GNU_FORMAT) as source,
              patch('pawtalk_manager.native.secure', side_effect=secure) as protect):
            self.stage(source)
        self.assertEqual(protect.call_args_list, [call(self.data), call(protected_generation)])
        self.assertEqual((write_root / filename).read_bytes(), b'ciphertext')
        self.assertEqual(self.owner.read_text(), self.project)
        self.assert_room_unchanged()

    def test_generation_acl_failure_never_writes_ciphertext_or_publishes_owner(self):
        generation = 'relay-payload-' + 'a' * 64 + '-' + 'b' * 64
        protected_generation = self.candidate_write_root() / generation
        files = {**self.room_files, generation + '/' + 'c' * 64: b'ciphertext'}

        def secure(path):
            if path == protected_generation:
                raise ValueError('generation ACL rejected')

        with (self.archive(files=files, archive_format=tarfile.GNU_FORMAT) as source,
              patch('pawtalk_manager.native.secure', side_effect=secure) as protect,
              self.assertRaisesRegex(ValueError, 'generation ACL rejected')):
            self.stage(source)
        self.assertEqual(protect.call_args_list, [call(self.data), call(protected_generation)])
        self.assertEqual(list(protected_generation.iterdir()), [])
        self.assertFalse(self.owner.exists())
        self.assertFalse(self.creation.exists())
        self.assert_room_unchanged()

    def test_rejects_case_conflicts_and_noncanonical_windows_member_names(self):
        payload_alias = 'RELAY-PAYLOAD-' + 'a' * 64 + '-' + 'b' * 64 + '/' + 'c' * 64 + '.blob'
        rejected = ('STATE.JSON', 'loose/CON.txt', 'loose/CONOUT$.log', 'loose/lpt¹.log', 'loose/prn .txt',
                    'loose/c:data', 'loose/name:metadata', 'loose\\item', 'loose/name*', 'loose/name\x01',
                    'loose/name.', 'loose/name ', payload_alias)
        for name in rejected:
            with self.subTest(name=name), self.archive(files={**self.room_files, name: b'fixture'}) as source:
                with self.assertRaises(ValueError):
                    self.stage(source)
                self.assertFalse(self.data.exists())
                self.assertFalse(self.owner.exists())
        with self.archive(files={**self.room_files, 'folder/a': b'a', 'FOLDER/b': b'b'}) as source:
            with self.assertRaises(ValueError):
                self.stage(source)
            self.assertFalse(self.data.exists())
            self.assertFalse(self.owner.exists())
        self.assert_room_unchanged()

    def test_rejects_link_entries_and_requires_both_room_files(self):
        for link_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            link = tarfile.TarInfo('linked-copy')
            link.type = link_type
            link.linkname = 'state.json'
            with self.subTest(link_type=link_type), self.archive(members=((link, b''),)) as source:
                with self.assertRaises(ValueError):
                    self.stage(source)
                self.assertFalse(self.owner.exists())
        for absent in self.room_files:
            with self.subTest(absent=absent), self.archive(files={name: body for name, body in self.room_files.items()
                                                                 if name != absent}) as source:
                with self.assertRaises(ValueError):
                    self.stage(source)
                self.assertFalse(self.owner.exists())
        self.assertFalse(self.data.exists())
        self.assert_room_unchanged()

    def test_rejects_compressed_archive_and_expired_or_unqualified_operation(self):
        with (self.archive(mode='w:gz') as compressed,
              self.assertRaises((ValueError, tarfile.ReadError))):
            self.stage(compressed)
        with self.archive() as source:
            for operation in ('', 'A' * 64, 'a' * 63):
                with self.subTest(operation=operation), self.assertRaises(ValueError):
                    self.stage(source, operation=operation)
            with self.assertRaises((ValueError, TimeoutError)):
                self.stage(source, deadline=time.monotonic() - 1)
            with patch('pawtalk_manager.native.admin', return_value=False), self.assertRaises((ValueError, PermissionError)):
                self.stage(source)
        self.assertFalse(self.data.exists())
        self.assertFalse(self.owner.exists())
        self.assert_room_unchanged()

    def test_refuses_to_reuse_an_existing_candidate_or_marker(self):
        self.owner.write_bytes(b'existing marker')
        with self.archive() as source, self.assertRaises((ValueError, FileExistsError)):
            self.stage(source)
        self.assertEqual(self.owner.read_bytes(), b'existing marker')
        self.assertFalse(self.data.exists())
        self.owner.unlink()
        self.data.mkdir()
        existing = self.data / 'existing'
        existing.write_bytes(b'candidate from another operation')
        with self.archive() as source, self.assertRaises((ValueError, FileExistsError)):
            self.stage(source)
        self.assertEqual(existing.read_bytes(), b'candidate from another operation')
        self.assertFalse(self.owner.exists())
        self.assert_room_unchanged()

    def test_refuses_live_or_another_project_volume(self):
        for volume in (self.project, 'pawtalk-abcdef012345-restore-abcdef012345'):
            with self.subTest(volume=volume), self.archive() as source, self.assertRaises(ValueError):
                self.stage(source, state={**self.candidate, 'volume': volume})
        self.assertEqual(list(self.current.parent.iterdir()), [self.current])
        self.assert_room_unchanged()

    def test_refuses_to_recreate_a_selected_volume_missing_from_disk(self):
        known_volume = {'volume': self.candidate['volume']}
        records = {'installed.json': known_volume, 'runtime.json': {'state': known_volume}}
        for name, record in records.items():
            selected = self.runtime.control / name
            data = json.dumps(record).encode('utf-8')
            selected.write_bytes(data)
            with self.subTest(name=name), self.archive() as source, self.assertRaises(ValueError):
                self.stage(source)
            self.assertEqual(selected.read_bytes(), data)
            self.assertFalse(self.data.exists())
            self.assertFalse(self.owner.exists())
            if selected == self.selection:
                selected.write_bytes(self.original_selection)
            else:
                selected.unlink()
        self.assert_room_unchanged()

    def test_interrupted_file_sync_does_not_publish_an_owner_or_select_the_candidate(self):
        with (self.archive() as source,
              patch('pawtalk_manager.native.os.fsync', side_effect=OSError('interrupted file sync')),
              self.assertRaisesRegex(OSError, 'interrupted file sync')):
            self.stage(source)
        self.assertFalse(self.owner.exists())
        self.assert_room_unchanged()

    @unittest.skipUnless(sys.platform == 'win32', 'Windows path namespaces')
    def test_rejects_non_dos_restore_roots_before_opening_them(self):
        for root in ('\\\\unreachable.invalid\\share\\pawtalk', '\\\\?\\' + str(self.root), str(self.root) + ':stream'):
            with self.subTest(root=root), self.archive() as source:
                with self.assertRaisesRegex(ValueError, 'ordinary local NTFS path'):
                    NativeRuntime(root).import_backup(self.candidate, source, restore_operation=self.operation,
                                                      deadline=time.monotonic() + 20)
        self.assertFalse(self.data.exists())
        self.assert_room_unchanged()

    @unittest.skipUnless(sys.platform == 'win32', 'Windows ordinary path aliases')
    def test_rejects_roots_that_change_meaning_in_extended_paths(self):
        for root in (self.root.with_name(self.root.name + '.'), self.root.with_name(self.root.name + ' '),
                     self.root / 'CON.txt' / 'room', self.root / 'LPT1' / 'room'):
            with self.subTest(root=root), self.archive() as source:
                with self.assertRaisesRegex(ValueError, 'ordinary local NTFS path'):
                    NativeRuntime(root).import_backup(self.candidate, source, restore_operation=self.operation,
                                                      deadline=time.monotonic() + 20)
        self.assertFalse(self.data.exists())
        self.assert_room_unchanged()

    def test_existing_community_restore_still_accepts_ordinary_archive(self):
        path = self.root / 'ordinary.tar'
        with self.archive(files={'state.json': b'legacy room data'}) as source:
            path.write_bytes(source.read())
        self.runtime.import_backup(self.candidate, path)
        self.assertEqual(self.owner.read_text(), self.project)
        self.assertEqual((self.data / 'state.json').read_bytes(), b'legacy room data')
        self.assertFalse(self.creation.exists())
        self.runtime.check_volume(self.candidate)
        self.assert_room_unchanged()


def import_server_fixture(root, room):
    """Stage the actual Server test database using the private import path."""
    root = Path(root).resolve(strict=True)
    room = Path(room).resolve(strict=True)
    if root.name != 'recovery-installation' or room.name != 'room':
        raise ValueError('Invalid isolated recovery test paths')
    room = Path('\\\\?\\' + str(room))
    runtime = NativeRuntime(root)
    project = WindowsRelayCandidateTests.project
    candidate = {'project': project, 'volume': project + '-restore-abcdef012345'}
    current = runtime.data({'project': project, 'volume': project})
    current.mkdir(parents=True)
    runtime.control.mkdir()
    current.joinpath('state.json').write_bytes(b'{"name":"current"}')
    runtime.control.joinpath('runtime.json').write_text(json.dumps({'state': {'volume': project}}), encoding='utf-8')
    # This disposable current-user fixture exercises the NTFS importer without
    # requesting elevation or installing a service. ACL qualification is separate.
    with (tempfile.TemporaryFile(dir=root) as stream,
          patch('pawtalk_manager.native.admin', return_value=True),
          patch('pawtalk_manager.native.secure'), patch('pawtalk_manager.config.secure'),
          patch('pawtalk_manager.native.host', side_effect=AssertionError('unexpected SCM request'))):
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.GNU_FORMAT) as archive:
            for path in sorted(room.rglob('*')):
                archive.add(path, arcname=path.relative_to(room).as_posix(), recursive=False)
        stream.seek(0)
        runtime.import_backup(candidate, stream, restore_operation=WindowsRelayCandidateTests.operation,
                              deadline=time.monotonic() + 20)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == 'import-server-fixture':
        import_server_fixture(*sys.argv[2:])
    else:
        unittest.main()
