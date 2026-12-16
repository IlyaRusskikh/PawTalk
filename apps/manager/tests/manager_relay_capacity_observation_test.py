"""Actual Linux peer and signed F/S/C observation over the neutral socket."""

import multiprocessing
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic
import unittest

from pawtalk_manager.relay_capacity_observation import (CapacityObservationCache,
    validate_observation)
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST
from pawtalk_manager.relay_capacity_records import canonical_bytes, CapacityRecordError
from pawtalk_manager.relay_capacity_wire import (CapacityWireError,
    NeutralCapacityWire, OBSERVATION_REQUEST_DOMAIN, QUALIFIED_REQUEST_DOMAIN, REQUEST_DOMAIN,
    RESPONSE_DOMAIN, _read_frame, _signed, _verify_signed, _write_frame,
    command_digest, neutral_capacity_listener)


RUNTIME, SESSION = '1' * 64, '2' * 64
KEY = bytes(range(1, 33))
F = {'revision': '7', 'operation': '3' * 64, 'digest': '4' * 64}
COMMAND = {'wireVersion': '1', 'commandRevision': '2', 'operationID': '5' * 64,
    'desiredState': 'OPEN', 'hostAuthorityID': '6' * 64, 'authorityEpoch': '7' * 64,
    'hostAuthorityHead': F['digest'], 'relayID': '8' * 64,
    'relayGeneration': '9' * 64, 'capacityRevision': '1',
    'policyDigest': 'a' * 64, 'runtimeInstanceID': RUNTIME, 'sessionNonce': SESSION}
S = {'schemaVersion': '1', 'hostAuthorityID': COMMAND['hostAuthorityID'],
     'authorityEpoch': COMMAND['authorityEpoch'], 'relayID': COMMAND['relayID'],
     'relayGeneration': COMMAND['relayGeneration'],
     'capacityRevision': COMMAND['capacityRevision'], 'policyDigest': COMMAND['policyDigest'],
     'capacityHeadDigest': 'b' * 64}
C = {'commandRevision': '2', 'commandDigest': command_digest(COMMAND), 'command': COMMAND}
SCOPE = {name: COMMAND[name] for name in
         ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')}
OBSERVATION = {'scope': SCOPE, 'f': F, 's': S, 'c': C}
PINNED_BUDGETS = {'state': 'PINNED', 'device': {
    'streamID': 'PAWTALK_MAILBOX_' + 'a' * 64, 'maxRecords': '1000', 'maxBytes': '160000000',
    'payloadOverheadBytes': '512', 'markerBytes': '512'}, 'firstContact': {
    'maxEnvelopeBytes': '4096', 'maxReservedBytes': '4000000', 'maxReservations': '100',
    'maxRetainedReservations': '100', 'resolutions': '1'}}
_EMPTY = {'commandRevision': '0', 'commandDigest': ZERO_DIGEST,
          'operationID': ZERO_DIGEST, 'state': 'NONE'}


def _client_process(directory_fd, ready, release):
    os.setgid(65532)
    os.setuid(65532)
    path = f'/proc/self/fd/{directory_fd}/capacity.sock'
    with open(f'/proc/self/fd/{directory_fd}/runtime.key', 'rb') as stream:
        key = stream.read()
    assert len(key) == 32

    def exchange(kind, nonce, *, challenge=None):
        value = {'wireVersion': '1', 'kind': kind,
                 'runtimeInstanceID': RUNTIME, 'requestNonce': nonce,
                 'sessionNonce': SESSION, **_EMPTY}
        if challenge is not None:
            value.update(observationNonce=challenge, observation=OBSERVATION)
        domain = OBSERVATION_REQUEST_DOMAIN if kind == 'OBSERVE' else REQUEST_DOMAIN
        with socket.socket(socket.AF_UNIX) as connection:
            connection.connect(path)
            deadline = monotonic() + 5
            _write_frame(connection, _signed(value, key, domain), deadline)
            answer = _read_frame(connection, deadline)
        fields = (set(value) - {'observation', 'observationNonce'}) | {'command', 'mac'}
        if kind == 'OBSERVE_CHALLENGE':
            fields.add('observationNonce')
            fields.add('observationScope')
        _verify_signed(answer, key, RESPONSE_DOMAIN, fields)
        return answer

    challenge = exchange('OBSERVE_CHALLENGE', 'c' * 64)
    assert challenge['kind'] == 'CHALLENGE'
    assert challenge['observationScope'] == SCOPE
    observed = exchange('OBSERVE', 'd' * 64,
                        challenge=challenge['observationNonce'])
    assert observed['kind'] == 'OBSERVED'
    ready.set()
    assert release.wait(5)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                     'Actual Linux neutral socket requires root and uid 65532')
class CapacityObservationTest(unittest.TestCase):
    def test_exact_pinned_budgets_are_validated_and_copied(self):
        observed = validate_observation(dict(OBSERVATION, brokerBudgets=PINNED_BUDGETS), scope=SCOPE)
        self.assertEqual(observed['brokerBudgets'], PINNED_BUDGETS)
        observed['brokerBudgets']['device']['maxBytes'] = '1'
        self.assertEqual(PINNED_BUDGETS['device']['maxBytes'], '160000000')
        for budgets in ({'state': 'PINNED'}, {'state': 'ABSENT', 'device': {}},
                        dict(PINNED_BUDGETS, device=dict(PINNED_BUDGETS['device'], maxBytes='1')),
                        dict(PINNED_BUDGETS, firstContact=dict(PINNED_BUDGETS['firstContact'],
                                                               maxEnvelopeBytes='160000000',
                                                               maxReservedBytes='160000000')),
                        dict(PINNED_BUDGETS, firstContact=dict(PINNED_BUDGETS['firstContact'],
                                                               resolutions='2'))):
            with self.assertRaises(CapacityWireError):
                validate_observation(dict(OBSERVATION, brokerBudgets=budgets), scope=SCOPE)

    def test_two_process_peer_pin_rollback_and_old_runtime(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = CapacityObservationCache(lambda: dict(SCOPE))
            worker = [None]

            def current_runtime(runtime, session, peer):
                process = worker[0]
                return (process is not None and process.is_alive()
                        and peer == (process.pid, 65532, 65532)
                        and (runtime, session) == (RUNTIME, SESSION))

            with neutral_capacity_listener(root) as (mounted, listener, key):
                channel = NeutralCapacityWire(key, current_runtime, lambda _: False,
                                              observation_cache=cache)
                fd = os.open(mounted, os.O_RDONLY | os.O_DIRECTORY)
                self.addCleanup(os.close, fd)
                ready, release = multiprocessing.Event(), multiprocessing.Event()
                worker[0] = multiprocessing.Process(target=_client_process,
                    args=(fd, ready, release))
                worker[0].start()

                def serve():
                    listener.settimeout(5)
                    for _ in range(2):
                        connection, _ = listener.accept()
                        channel.serve_connection(connection)

                host = Thread(target=serve)
                host.start()
                self.assertTrue(ready.wait(5))
                peer = (worker[0].pid, 65532, 65532)
                live_f, server_c, server_s = cache.predicates(peer, current_runtime)
                self.assertTrue(live_f(COMMAND, {'revision': 7,
                    'operation': F['operation'], 'digest': F['digest']}, peer))
                self.assertTrue(server_c(COMMAND, '2', C['commandDigest']))
                self.assertTrue(server_s(COMMAND, S))
                self.assertFalse(server_s(COMMAND, dict(S, capacityRevision='2')))
                self.assertFalse(server_c(COMMAND, '0', ZERO_DIGEST))
                release.set()
                worker[0].join(5)
                host.join(5)
                self.assertEqual(worker[0].exitcode, 0)
                self.assertFalse(worker[0].is_alive())
                self.assertFalse(live_f(COMMAND, {'revision': 7,
                    'operation': F['operation'], 'digest': F['digest']}, peer))

    def test_one_use_challenge_old_session_and_invalid_snapshot(self):
        time = [10.0]
        cache = CapacityObservationCache(lambda: dict(SCOPE), clock=lambda: time[0])
        peer = (123, 65532, 65532)
        nonce = cache.challenge(RUNTIME, SESSION, peer)
        with self.assertRaises(CapacityWireError):
            cache.observe(RUNTIME, 'f' * 64, peer, nonce, OBSERVATION)
        with self.assertRaises(CapacityWireError):
            cache.observe(RUNTIME, SESSION, peer, nonce, OBSERVATION)
        nonce = cache.challenge(RUNTIME, SESSION, peer)
        with self.assertRaises(CapacityWireError):
            cache.observe(RUNTIME, SESSION, peer, nonce,
                {'f': F, 's': S, 'c': dict(C, commandDigest='f' * 64)})
        # A bad payload does not create an observation; the challenge may be
        # consumed later, but can never authorize a partial S/C snapshot.
        self.assertIsNone(cache.snapshot(RUNTIME, SESSION, peer))
        nonce = cache.challenge(RUNTIME, SESSION, peer)
        cache.observe(RUNTIME, SESSION, peer, nonce, OBSERVATION)
        altered = cache.snapshot(RUNTIME, SESSION, peer)
        altered['c']['command']['relayID'] = 'f' * 64
        altered['s']['relayID'] = 'f' * 64
        altered['scope']['relayID'] = 'f' * 64
        self.assertEqual(cache.snapshot(RUNTIME, SESSION, peer), OBSERVATION)
        virgin = {'scope': dict(SCOPE, relayID='f' * 64), 'f': F, 's': None, 'c': None}
        with self.assertRaises(CapacityWireError):
            validate_observation(virgin, scope=SCOPE)
        time[0] = 15.1
        self.assertIsNone(cache.snapshot(RUNTIME, SESSION, peer))
        with self.assertRaises(CapacityWireError):
            validate_observation({'f': F, 's': S, 'c': None})
        received = cache.snapshot(RUNTIME, SESSION, peer)
        self.assertIsNone(received)

    def test_nullable_genesis_wire_is_canonical_and_narrow(self):
        request = _signed({'wireVersion': '1', 'kind': 'OBSERVE',
            'runtimeInstanceID': RUNTIME, 'requestNonce': 'e' * 64,
            'sessionNonce': SESSION, **_EMPTY, 'observationNonce': 'f' * 64,
            'observation': {'scope': SCOPE, 'f': F, 's': None, 'c': None}},
            KEY, OBSERVATION_REQUEST_DOMAIN)

        def decode(value):
            left, right = socket.socketpair()
            try:
                raw = canonical_bytes(value) if type(value) is dict else value
                left.sendall(len(raw).to_bytes(4, 'big') + raw)
                return _read_frame(right, monotonic() + 1)
            finally:
                left.close()
                right.close()

        self.assertEqual(decode(request), request)
        qualified = _signed(dict(request, kind='GET_CAPACITY'), KEY,
                            QUALIFIED_REQUEST_DOMAIN)
        self.assertEqual(decode(qualified), qualified)
        present = _signed(dict(qualified, observation=OBSERVATION), KEY,
                          QUALIFIED_REQUEST_DOMAIN)
        self.assertLessEqual(len(canonical_bytes(present)), 4096)
        self.assertEqual(decode(present), present)
        with self.assertRaises((CapacityWireError, CapacityRecordError)):
            decode(dict(request, observation=dict(request['observation'], c={})))
        with self.assertRaises((CapacityWireError, CapacityRecordError)):
            decode(dict(request, observation=dict(request['observation'],
                f=dict(F, digest=None))))
        duplicate = canonical_bytes(request).replace(b'"kind":"OBSERVE"',
            b'"kind":"OBSERVE","kind":"OBSERVE"', 1)
        with self.assertRaises((CapacityWireError, CapacityRecordError)):
            decode(duplicate)

    def test_bound_get_predicates_ignore_later_cache_replacement_and_expire(self):
        time = [10.0]
        peer = (123, 65532, 65532)
        cache = CapacityObservationCache(lambda: dict(SCOPE), clock=lambda: time[0])
        stale = dict(OBSERVATION, f=dict(F, digest='f' * 64))
        nonce = cache.challenge(RUNTIME, SESSION, peer)
        checked, expiry = cache.consume(RUNTIME, SESSION, peer, nonce, stale)
        live_f, server_c, server_s = cache.bound_predicates(RUNTIME, SESSION, peer,
            checked, expiry, lambda r, s, p: (r, s, p) == (RUNTIME, SESSION, peer))
        nonce = cache.challenge(RUNTIME, SESSION, peer)
        cache.observe(RUNTIME, SESSION, peer, nonce, OBSERVATION)
        self.assertEqual(cache.snapshot(RUNTIME, SESSION, peer), OBSERVATION)
        self.assertFalse(live_f(COMMAND, {'revision': 7, 'operation': F['operation'],
            'digest': F['digest']}, peer))
        self.assertTrue(server_c(COMMAND, C['commandRevision'], C['commandDigest']))
        self.assertTrue(server_s(COMMAND, S))
        time[0] = 9.9
        self.assertFalse(server_s(COMMAND, S))
        time[0] = 15.1
        self.assertFalse(server_s(COMMAND, S))


if __name__ == '__main__':
    unittest.main()
