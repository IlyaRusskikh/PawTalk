"""The Relay wipe marker binds operator confirmation and survives room restore."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from source_layout import REPOSITORY

sys.path.insert(0, str(REPOSITORY / 'apps/manager/linux'))
from pawtalk_manager import cli, controller, release, runtime
from pawtalk_manager.relay_checkpoint_storage import finish_wipe, prepare_wipe, read_wipe, wipe_proposal


class RelayWipeTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.manager = controller.Controller(Path(directory.name))
        self.manager.directory.mkdir(parents=True)
        self.project = 'pawtalk-' + '1' * 12
        self.image = 'sha256:' + '2' * 64
        self.state = {'project': self.project, 'volume': self.project, 'image': release.IMAGE + '@' + self.image}
        self.floor = {'schema': 2, 'project': self.project, 'minimumProtocol': 2,
                      'authority': {'relayId': '3' * 64, 'generation': '4' * 64, 'pending': None,
                                    'committed': {'revision': 2, 'operation': '5' * 64, 'digest': '6' * 64}}}
        self.path = self.manager.directory / release.FLOOR_FILE
        self.path.write_text(json.dumps(self.floor))
        self.manager.state_file.write_text(json.dumps(self.state))
        (self.manager.directory / release.RELAY_PROVISIONED_FILE).write_text(json.dumps({'schema': 1, 'project': self.project}))
        self.volume = {'Name': self.project, 'CreatedAt': 'exact volume creation'}
        self.stopped = {'MainPID': '0', 'StateChangeTimestampMonotonic': '1'}
        self.operation = '7' * 64

    def confirm(self):
        proposal = wipe_proposal(self.state, self.floor, self.stopped, self.volume)['proposal']
        return prepare_wipe(self.path, proposal, self.state, self.floor, self.stopped, self.volume, self.operation)

    def test_exact_confirmation_and_resume_retains_original_scope(self):
        original = self.path.read_bytes()
        review = wipe_proposal(self.state, self.floor, self.stopped, self.volume)
        self.assertEqual(self.path.read_bytes(), original)
        for state, stopped, volume in ((self.state, self.stopped | {'MainPID': '42'}, self.volume),
                                       (self.state, self.stopped, self.volume | {'CreatedAt': 'different'}),
                                       (self.state | {'relayRecoveryActivated': True}, self.stopped, self.volume)):
            with self.assertRaisesRegex(ValueError, 'conditions changed'):
                prepare_wipe(self.path, review['proposal'], state, self.floor, stopped, volume, self.operation)
            self.assertEqual(self.path.read_bytes(), original)
        prepared = self.confirm()
        self.assertEqual(read_wipe(prepared['authority'])['phase'], 'cleaning')
        self.assertEqual(prepared['authority']['committed'], self.floor['authority']['committed'])
        self.assertTrue(prepared['authority']['quarantined'])
        resume = wipe_proposal(self.state, prepared, self.stopped, self.volume)
        self.assertEqual(resume['mode'], 'resume')
        retried = prepare_wipe(self.path, resume['proposal'], self.state, prepared, self.stopped, self.volume, '8' * 64)
        self.assertEqual(retried, prepared)
        self.assertEqual(read_wipe(retried['authority'])['operation'], self.operation)
        with self.assertRaises(ValueError):
            finish_wipe(self.path, prepared, '8' * 64)
        done = finish_wipe(self.path, prepared, self.operation)
        self.assertEqual(read_wipe(done['authority'])['phase'], 'disabled')
        self.assertEqual(release.read_relay_recovery_floor(self.manager.directory), done)
        with self.assertRaises(ValueError):
            wipe_proposal(self.state, done, self.stopped, self.volume)

    def test_disabled_restore_preserves_marker_and_pending_wipe_blocks_start(self):
        prepared = self.confirm()
        meta = {'state': self.state}
        compose = runtime.Runtime(self.manager.template, self.manager.directory)
        with (patch.object(release, 'RELAY_RECOVERY_ARTIFACTS', {'compose': {self.image: 2}, 'windows': {}}),
              patch.object(controller.sys, 'platform', 'linux'), patch.object(controller, 'WINDOWS', False),
              patch.object(self.manager.relay_recovery, '_require_admin'),
              patch.object(compose, 'relay_reset_daemon', side_effect=AssertionError('Pending wipe reached Docker')),
              patch.object(self.manager, '_import_snapshot', return_value={'volume': 'new Community room'}) as restore):
            with self.assertRaisesRegex(ValueError, 'before restoring Community'):
                self.manager._restore_snapshot(meta, Path('fixture.archive'), resume=True)
            with self.assertRaisesRegex(ValueError, 'before restarting this room'):
                compose.compose(self.state, {}, 'restart')
            with self.assertRaisesRegex(ValueError, 'before changing the installed room'):
                self.manager.update_server({})
            restore.assert_not_called()
            done = finish_wipe(self.path, prepared, self.operation)
            self.assertEqual(self.manager._restore_snapshot(meta, Path('fixture.archive'), resume=True),
                             {'volume': 'new Community room'})
            restore.assert_called_once_with(meta, Path('fixture.archive'), resume=True)
            self.assertEqual(release.read_relay_recovery_floor(self.manager.directory), done)

    def test_tui_requires_confirmation_and_preserves_exact_wipe_proposal(self):
        proposal = 'a' * 64
        generation = 'b' * 64
        for state, mode, action, confirm in (('checkpoint', 'new', 'wipe', False), ('wiping', 'resume', 'wipe_resume', True)):
            for lang in ('ru', 'en'):
                with (self.subTest(lang=lang, state=state), patch.object(cli, 'WINDOWS', False), patch.object(cli.sys, 'platform', 'linux')):
                    status = dict(hostState=state, supervisorState='inactive', startAllowed=False,
                                  registerAllowed=False, mailboxReadiness='unverified',
                                  wipeReview=dict(proposal=proposal, mode=mode, generation=generation))
                    called, picked = [], []

                    def execute(*command):
                        if command == ('relay-authority', 'status'):
                            return 0, json.dumps(status)
                        if command == ('status',):
                            return 0, '{"installed":false}'
                        return 1, ''

                    def choose(_title, items, **_options):
                        if picked:
                            return None
                        picked.append(items)
                        return items.index(cli.text(f'tui_relay_{action}', lang))

                    def approve(_label, message):
                        self.assertEqual(message, cli.text(f'tui_relay_{action}_confirm', lang).format(generation=generation[:12]))
                        return confirm

                    ui = SimpleNamespace(lang=lang, choose=choose, approve=approve, run=lambda _, command: called.append(command))
                    cli.tui_relay_overview(execute, ui)
                    expected = [('relay-authority', 'wipe-confirmed', '--proposal', proposal, '--yes')] if confirm else []
                    self.assertEqual(called, expected)

    def test_tui_refuses_wipe_when_review_changes_after_confirmation(self):
        proposal = 'a' * 64
        generation = 'b' * 64
        for lang in ('ru', 'en'):
            for change in ('proposal', 'host', 'service'):
                with (self.subTest(lang=lang, change=change), patch.object(cli, 'WINDOWS', False),
                      patch.object(cli.sys, 'platform', 'linux')):
                    status = dict(hostState='checkpoint', supervisorState='inactive', startAllowed=False,
                                  registerAllowed=False, mailboxReadiness='unverified',
                                  wipeReview=dict(proposal=proposal, mode='new', generation=generation))
                    commands, messages, picked = [], [], []
                    reads = 0
                    def execute(*command):
                        nonlocal reads
                        if command == ('relay-authority', 'status'):
                            reads += 1
                            current = dict(status)
                            if reads == 2:
                                if change == 'proposal':
                                    current['wipeReview'] = dict(status['wipeReview'], proposal='c' * 64)
                                elif change == 'host':
                                    current['hostState'] = 'unavailable'
                                else:
                                    current['supervisorState'] = 'active'
                            return 0, json.dumps(current)
                        if command == ('status',):
                            return 0, '{"installed":false}'
                        return 1, ''
                    def choose(_title, items, **_options):
                        if picked:
                            return None
                        picked.append(True)
                        return items.index(cli.text('tui_relay_wipe', lang))
                    ui = SimpleNamespace(lang=lang, choose=choose, approve=lambda *_: True,
                                         run=lambda _, command: commands.append(command),
                                         show=lambda label, body: messages.append((label, body)))
                    cli.tui_relay_overview(execute, ui)
                    self.assertEqual(commands, [])
                    self.assertEqual(messages, [(cli.text('tui_relay_wipe', lang),
                                                 cli.text('tui_relay_action_changed', lang))])
