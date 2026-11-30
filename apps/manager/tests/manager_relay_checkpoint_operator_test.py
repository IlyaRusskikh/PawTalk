"""Exercise the separate root-only operator socket with a pinned peer."""

import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

from pawtalk_manager.relay_checkpoint_operator import (
    RelayCheckpointOperator, observe_relay_checkpoint_operator, request_relay_checkpoint,
)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0 and os.getegid() == 0,
                     'Requires a private Linux root fixture')
class LinuxRelayCheckpointOperatorTest(unittest.TestCase):
    def test_wrong_supervisor_pid_does_not_trigger_a_capture(self):
        with tempfile.TemporaryDirectory() as runtime:
            root = Path(runtime)
            operator = RelayCheckpointOperator(SimpleNamespace(directory=root), root)
            cancellation = Event()
            outcome = {'status': 'published', 'checkpointOperation': 'a' * 32}
            binding = {'runtimeId': 'b' * 32}
            process = SimpleNamespace(require_live=lambda: None)
            with (patch.object(operator, '_capture', side_effect=[{'status': 'not-ready'}, outcome]) as capture,
                  ThreadPoolExecutor(max_workers=1) as worker):
                running = worker.submit(operator.serve, object(), process, binding, b'', '', cancellation)
                try:
                    operator.require_ready()
                    with self.assertRaisesRegex(ValueError, 'registered supervisor'):
                        request_relay_checkpoint(root, os.getpid() + 1)
                    self.assertEqual(observe_relay_checkpoint_operator(root, os.getpid()), binding['runtimeId'])
                    self.assertEqual(request_relay_checkpoint(root, os.getpid(), expected_runtime='c' * 32),
                                     {'status': 'runtime-changed'})
                    capture.assert_not_called()
                    self.assertEqual(request_relay_checkpoint(root, os.getpid()), {'status': 'not-ready'})
                    self.assertTrue((root / 'checkpoint-operator.sock').is_socket())
                    self.assertEqual(request_relay_checkpoint(root, os.getpid(), expected_runtime=binding['runtimeId']), outcome)
                    running.result(timeout=2)
                    self.assertEqual(capture.call_count, 2)
                    self.assertFalse((root / 'checkpoint-operator.sock').exists())
                finally:
                    cancellation.set()
