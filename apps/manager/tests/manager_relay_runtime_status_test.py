import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager, ExitStack
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))

from pawtalk_manager import cli, relay_checkpoint_operator as operator
from pawtalk_manager.controller import _relay_host_mac
from pawtalk_manager.relay_checkpoint_wire import _read_frame, _send_frame


@unittest.skipUnless(sys.platform == 'linux', 'private Linux authority transport')
class RelayRuntimeStatusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64, 'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.head = {'revision': 1, 'operation': '5' * 64, 'digest': '6' * 64}
        self.secret = b'a' * 32
        self.cancel = threading.Event()

    def run_observation(self, *, changed_scope=False, changed_head=False, wrong_peer=False, stale=False, responder=True):
        endpoint = str(Path(tempfile.mkdtemp(dir=self.tmp.name)) / 'status.sock')
        started = threading.Event()
        head_reads = 0

        def exact_head(_):
            nonlocal head_reads
            head_reads += 1
            return self.head if not changed_head or head_reads == 1 else {**self.head, 'revision': 2}

        @contextmanager
        def listen():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(endpoint)
                listener.listen(1)
                listener.setblocking(False)
                started.set()
                yield listener

        def reply():
            if not started.wait(1):
                return
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                try:
                    peer.connect(endpoint)
                    deadline = time.monotonic() + 1
                    nonce = _read_frame(peer, 32, deadline)
                    now = time.time_ns() // 1_000_000
                    raw = json.dumps({
                        'version': 1, 'serverId': '7' * 32, 'observedAtMs': now - (6000 if stale else 0),
                        'desiredMode': 'running', 'appliedMode': None, 'health': 'unknown', 'pressure': 'unknown',
                        'metrics': {'profiles': {'value': 2}},
                    }).encode()
                    scope = dict(self.binding, runtimeId='8' * 32) if changed_scope else self.binding
                    fields = (*scope.values(), str(self.head['revision']), self.head['operation'], self.head['digest'],
                              nonce.hex(), hashlib.sha256(raw).hexdigest())
                    mac = _relay_host_mac(self.secret, 'pawtalk-relay-runtime-status-reply-v1', fields)
                    _send_frame(peer, bytes.fromhex(mac) + raw, deadline)
                except (OSError, ValueError):
                    if not wrong_peer:
                        raise

        with ExitStack() as cleanup:
            fd = os.pidfd_open(os.getpid())
            cleanup.callback(os.close, fd)
            process = SimpleNamespace(peer=(os.getpid() + int(wrong_peer), os.getuid(), os.getgid()),
                                      require_live=lambda: None, fileno=lambda: fd)
            if responder:
                thread = threading.Thread(target=reply, daemon=True)
                thread.start()
                cleanup.callback(thread.join, 2)
            with patch.object(operator, '_RUNTIME_STATUS_TIMEOUT', .25):
                return operator._observe_current_runtime(listen, process, self.binding, self.secret, exact_head, self.cancel)

    def test_private_status_round_trip_projects_only_observed_aggregates(self):
        status = self.run_observation()
        self.assertEqual(set(status), {'observedAtMs', 'metrics'})
        self.assertEqual(status['metrics'], {'profiles': {'value': 2}})

    def test_wrong_runtime_proof(self):
        with self.assertRaisesRegex(ValueError, 'authenticate this request'):
            self.run_observation(changed_scope=True)

    def test_authority_changes_before_reply(self):
        with self.assertRaisesRegex(ValueError, 'authority changed'):
            self.run_observation(changed_head=True)

    def test_unqualified_peer_and_old_server_supply_no_observation(self):
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.run_observation(wrong_peer=True)
        # A previous build does not advertise an observation by opening the offer.
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.run_observation(responder=False)

    def test_old_signed_sample_is_not_published(self):
        with self.assertRaisesRegex(ValueError, 'authority changed'):
            self.run_observation(stale=True)

    def test_old_server_and_quarantine_keep_safe_ui(self):
        for state in ('checkpoint', 'quarantined'):
            for measured in (None, {'observedAtMs': time.time_ns() // 1_000_000, 'metrics': {'profiles': {'value': 2}}}):
                result = dict(hostState=state, supervisorState='active', startAllowed=state == 'checkpoint',
                              mailboxReadiness='unverified')
                if measured is not None:
                    result['runtimeObservation'] = measured
                snapshot, observation = cli._tui_relay_supervisor_read(lambda *_: (0, json.dumps(result)))
                self.assertEqual(snapshot[0], state)
                self.assertEqual(observation, measured if state == 'checkpoint' else None)
