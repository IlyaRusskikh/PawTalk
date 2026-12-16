"""Exact-process retirement before an installed Relay replacement launch."""

from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pawtalk_manager.config import lock
from pawtalk_manager.runtime import Runtime


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'pidfd_open') and os.geteuid() == 0,
                     'Linux root with pidfd is required')
class RetireRelayProcessTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name) / 'manager'
        self.control.mkdir(mode=0o700)
        self.runtime = Runtime(self.control / 'compose.yml', self.control)
        self.child = subprocess.Popen(['sleep', '30'])
        self.addCleanup(self.stop_child)
        self.container_id = 'a' * 64
        self.started_at = '2026-12-17T12:34:56.123456789Z'
        self.image_id = 'sha256:' + 'b' * 64
        self.epoch = (self.container_id, self.child.pid, self.started_at)
        self.restart = 'unless-stopped'
        self.state = {'volume': 'pawtalk-test-volume'}

    def stop_child(self):
        if self.child.poll() is None:
            self.child.terminate()
        self.child.wait(timeout=5)

    def container(self, _state, _config):
        running = self.child.poll() is None
        return {'Id': self.container_id, 'Image': self.image_id,
                'State': {'StartedAt': self.started_at, 'Running': running,
                          'Status': 'running' if running else 'exited',
                          'Pid': self.child.pid if running else 0,
                          'Restarting': False, 'Paused': False},
                'HostConfig': {'RestartPolicy': {'Name': self.restart}},
                'RestartCount': 0,
                'Mounts': [{'Destination': '/data', 'Type': 'volume',
                            'Name': self.state['volume'], 'RW': True}]}

    def retire(self, epoch=None):
        commands = []

        def docker(*args, **_kwargs):
            commands.append(args)
            if args[0] == 'image':
                return self.image_id.encode()
            if args[0] == 'update':
                self.restart = 'no'
                return b''
            if args[0] == 'stop':
                self.stop_child()
                return b''
            self.fail(f'Unexpected Docker command: {args!r}')

        with (patch.object(self.runtime, 'relay_reset_daemon', return_value=nullcontext()),
              patch.object(self.runtime, 'pinned_image', return_value='pinned-image'),
              patch.object(self.runtime, 'container', side_effect=self.container),
              patch('pawtalk_manager.runtime._docker_run', side_effect=docker),
              patch('pawtalk_manager.runtime._require_relay_compose_process')):
            with lock(self.control / 'relay-supervisor.lock', timeout=0), \
                 lock(self.control / 'operation.lock', timeout=0):
                result = self.runtime.retire_relay_open_epoch(self.state, {}, epoch or self.epoch)
        return result, commands

    def test_running_exact_process_is_stopped_and_restart_disabled(self):
        result, commands = self.retire()
        self.assertEqual(result, self.epoch)
        self.assertEqual([command[0] for command in commands], ['image', 'update', 'stop'])
        self.assertEqual(self.restart, 'no')
        self.assertIsNotNone(self.child.poll())

    def test_already_exited_process_is_confirmed_without_a_second_stop(self):
        self.stop_child()
        result, commands = self.retire()
        self.assertEqual(result, self.epoch)
        self.assertEqual([command[0] for command in commands], ['image', 'update'])

    def test_changed_container_epoch_cannot_stop_a_different_process(self):
        with self.assertRaisesRegex(ValueError, 'epoch changed'):
            self.retire((self.container_id, self.child.pid, '2026-12-18T12:34:56Z'))
        self.assertIsNone(self.child.poll())
        self.assertEqual(self.restart, 'unless-stopped')


if __name__ == '__main__':
    unittest.main()
