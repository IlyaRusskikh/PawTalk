"""Live broker status is a one-use Host challenge, not a retained checkpoint."""

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json
import sys
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.config import lock
from pawtalk_manager.controller import RelayRecoveryAuthority, _relay_host_mac
from pawtalk_manager.relay_v2_broker_status_runtime import (
    BEGIN_REQUEST_DOMAIN, FINISH_REQUEST_DOMAIN, LiveBrokerStatus,
    _begin_fields, _finish_fields)


class BrokerStatusRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.binding = {'project': 'pawtalk-' + '1' * 12, 'relayId': '2' * 64,
                        'generation': '3' * 64, 'runtimeId': '4' * 32}
        self.head = {'revision': 8, 'operation': '5' * 64, 'digest': '6' * 64}
        self.secret = b'k' * 32
        self.now = 1_800_000_000_000
        self.physical = '7' * 64
        self.calls = []
        def current(head):
            self.calls.append(head)
            self.assertEqual(head, self.head)
            return self.physical
        self.status = LiveBrokerStatus(self.binding, self.secret, current)

    def begin(self):
        request = {'version': 1, 'binding': self.binding, 'head': self.head,
                   'nonce': '8' * 64, 'issuedAtMs': self.now,
                   'expiresAtMs': self.now + 5000}
        request['mac'] = _relay_host_mac(self.secret, BEGIN_REQUEST_DOMAIN,
                                         _begin_fields(self.binding, {**request, 'mac': '0' * 64}, self.now))
        return request, self.status.begin(request, self.now)

    def finish(self, begin, challenge, *, digest=None):
        request = {'version': 1, 'binding': self.binding, 'head': self.head,
                   'nonce': begin['nonce'], 'challenge': challenge['challenge'],
                   'issuedAtMs': begin['issuedAtMs'], 'expiresAtMs': challenge['expiresAtMs'],
                   'physicalDigest': digest or self.physical, 'brokerReady': True}
        request['mac'] = _relay_host_mac(self.secret, FINISH_REQUEST_DOMAIN,
                                         _finish_fields(self.binding, {**request, 'mac': '0' * 64}, self.now))
        return request

    def test_challenge_consumes_only_exact_current_ready_status(self):
        begin, challenge = self.begin()
        self.assertEqual(len(self.calls), 1)
        result = self.status.finish(self.finish(begin, challenge), self.now + 1)
        self.assertEqual(result['physicalDigest'], self.physical)
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(self.status.consume(self.head, self.physical, self.now + 2))
        self.assertFalse(self.status.consume(self.head, self.physical, self.now + 2))
        with self.assertRaises(ValueError):
            self.status.finish(self.finish(begin, challenge), self.now + 2)

    def test_wrong_digest_or_expiry_never_creates_ready_status(self):
        begin, challenge = self.begin()
        with self.assertRaises(ValueError):
            self.status.finish(self.finish(begin, challenge, digest='9' * 64), self.now + 1)
        self.assertFalse(self.status.consume(self.head, self.physical, self.now + 1))
        with self.assertRaises(ValueError):
            self.status.finish(self.finish(begin, challenge), self.now + 1)
        begin, challenge = self.begin()
        with self.assertRaises(ValueError):
            self.status.finish(self.finish(begin, challenge), self.now + 5000)
        self.assertFalse(self.status.consume(self.head, self.physical, self.now + 4999))

    def test_changed_host_physical_checkpoint_rejects_finish(self):
        begin, challenge = self.begin()
        self.physical = 'a' * 64
        with self.assertRaises(ValueError):
            self.status.finish(self.finish(begin, challenge, digest='7' * 64), self.now + 1)
        self.assertFalse(self.status.consume(self.head, '7' * 64, self.now + 1))

    def test_runtime_dispatch_stays_closed_without_qualification(self):
        request, _ = self.begin()
        with tempfile.TemporaryDirectory() as directory:
            authority = RelayRecoveryAuthority(directory)
            authority._broker_status_state = self.status
            frame = json.dumps({'operation': 'relay-v2-broker-status-begin-v1',
                                'request': request}).encode('utf-8')
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                authority.handle_runtime_request(frame, self.binding, self.secret,
                                                 float('inf'), lambda: None)
        self.assertFalse(self.status.consume(self.head, self.physical, self.now + 1))

    def test_go_signed_frame_vectors_match_linux_host(self):
        key = bytes(range(1, 33))
        binding = {'project': 'pawtalk-012345abcdef', 'relayId': 'a' * 64,
                   'generation': 'b' * 64, 'runtimeId': 'c' * 32}
        head = {'revision': 10, 'operation': 'f' * 64, 'digest': '1' * 64}
        begin = {'version': 1, 'binding': binding, 'head': head,
                 'nonce': '0' * 64, 'issuedAtMs': self.now,
                 'expiresAtMs': self.now + 5000, 'mac': '0' * 64}
        begin['mac'] = _relay_host_mac(key, BEGIN_REQUEST_DOMAIN,
                                       _begin_fields(binding, begin, self.now))
        self.assertEqual(begin['mac'],
                         '47a2f652c6685d1a874637dd4ba1f6eaf5952bee37e1b06636c1ba90c456c796')
        finish = {**begin, 'challenge': '2' * 64, 'expiresAtMs': self.now + 4000,
                  'physicalDigest': '3' * 64, 'brokerReady': True}
        finish['mac'] = _relay_host_mac(key, FINISH_REQUEST_DOMAIN,
                                        _finish_fields(binding, finish, self.now))
        self.assertEqual(finish['mac'],
                         '6ca985f50538b09e779ba84a73f888246a2e01defe4bb492dd572eda4086e650')

    def test_interleaved_begin_never_leaves_previous_finish_ready(self):
        begin, challenge = self.begin()
        entered, second_entered, release = Event(), Event(), Event()
        calls = 0

        def current(head):
            nonlocal calls
            self.assertEqual(head, self.head)
            calls += 1
            if calls == 1:
                entered.set()
                self.assertTrue(release.wait(2))
            else:
                second_entered.set()
            return self.physical

        self.status.require_current = current
        later = {**begin, 'nonce': '9' * 64, 'issuedAtMs': self.now + 1,
                 'expiresAtMs': self.now + 5001}
        later['mac'] = _relay_host_mac(self.secret, BEGIN_REQUEST_DOMAIN,
                                       _begin_fields(self.binding, later, self.now + 1))
        with ThreadPoolExecutor(max_workers=2) as workers:
            finished = workers.submit(self.status.finish,
                                      self.finish(begin, challenge), self.now + 1)
            self.assertTrue(entered.wait(2))
            started = workers.submit(self.status.begin, later, self.now + 1)
            self.assertTrue(second_entered.wait(2))
            release.set()
            self.assertTrue(finished.result(timeout=2)['brokerReady'])
            self.assertEqual(started.result(timeout=2)['nonce'], later['nonce'])
        self.assertFalse(self.status.consume(self.head, self.physical, self.now + 2))

    def test_enabled_dispatch_can_take_host_lock_without_reentry(self):
        with tempfile.TemporaryDirectory() as directory:
            now = time.time_ns() // 1_000_000
            request = {'version': 1, 'binding': self.binding, 'head': self.head,
                       'nonce': '8' * 64, 'issuedAtMs': now,
                       'expiresAtMs': now + 5000, 'mac': '0' * 64}
            request['mac'] = _relay_host_mac(self.secret, BEGIN_REQUEST_DOMAIN,
                                             _begin_fields(self.binding, request, now))

            def current(head):
                with lock(Path(directory) / 'operation.lock', timeout=1):
                    self.assertEqual(head, self.head)
                    return self.physical

            authority = RelayRecoveryAuthority(directory)
            authority._broker_status_state = LiveBrokerStatus(self.binding, self.secret, current)
            frame = json.dumps({'operation': 'relay-v2-broker-status-begin-v1',
                                'request': request}).encode('utf-8')
            with patch('pawtalk_manager.controller._F8_LIVE_BROKER_STATUS_QUALIFIED', True):
                result = json.loads(authority.handle_runtime_request(
                    frame, self.binding, self.secret, time.monotonic() + 5,
                    lambda: None))
            self.assertEqual(result['nonce'], request['nonce'])
            self.assertEqual(len(result['challenge']), 64)
