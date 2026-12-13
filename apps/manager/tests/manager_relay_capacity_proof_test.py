"""Isolated Host GET_CAPACITY proof and signed neutral exchange tests."""

import os
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pawtalk_manager import controller, release
from pawtalk_manager.config import save
from pawtalk_manager.relay_capacity_anchor import CapacityAnchorJournal
from pawtalk_manager.relay_capacity_command_journal import CapacityCommandJournal
from pawtalk_manager.relay_capacity_identity import CapacityHostIdentity
from pawtalk_manager.relay_capacity_observation import CapacityObservationCache
from pawtalk_manager.relay_capacity_proof import make_capacity_proof
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST, canonical_bytes, make_policy, head_digest
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityStore
from pawtalk_manager.relay_capacity_wire import (CapacityWireError, NeutralCapacityWire,
    REQUEST_DOMAIN, QUALIFIED_REQUEST_DOMAIN, BOOTSTRAP_REQUEST_DOMAIN, _signed, command_digest)
from pawtalk_manager.relay_authority_lineage import AuthorityLineage
from pawtalk_manager.config import lock


PROJECT = 'pawtalk-' + 'a' * 12
F = {'revision': 7, 'operation': '6' * 64, 'digest': '3' * 64}
CONTEXT = {'hostAuthorityID': '1' * 64, 'authorityEpoch': '2' * 64,
           'authorityAnchor': F['digest'], 'relayID': '4' * 64,
           'relayGeneration': '5' * 64, 'minimumRelayCapacityProtocol': '1'}
LIMITS = {'maxProfiles': '50', 'maxConnections': '25', 'maxAttachmentBytes': '2000000000',
          'maxQueuedBytes': '128000000', 'messageTTLMs': '1209600000'}
RUNTIME, SESSION, OPERATION = '7' * 64, '8' * 64, '9' * 64
KEY = bytes(range(1, 33))


class FakeFloor:
    def __init__(self, directory):
        self.directory = directory
        self.lineage = AuthorityLineage(directory)
        self.record = {'schema': 2, 'project': PROJECT, 'minimumProtocol': 2,
                       'authority': {'relayId': CONTEXT['relayID'],
                                     'generation': CONTEXT['relayGeneration'],
                                     'committed': dict(F), 'pending': None}}
        with lock(directory / 'operation.lock', timeout=5):
            self.lineage.initialize_new(self.record)

    def _read(self, project, generation, *, require_artifact, relay_id):
        if (project != PROJECT or generation != CONTEXT['relayGeneration']
                or relay_id != CONTEXT['relayID'] or not require_artifact):
            raise CapacityQuarantined('Wrong Host F scope')
        return self.record

    def _lineage_available(self):
        return self.lineage.required()


@unittest.skipUnless(os.name == 'posix', 'Linux Host proof only')
class CapacityProofTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.control, witness = root / 'manager', root / 'pawtalk-relay-capacity-witness'
        self.control.mkdir(mode=0o700)
        with patch('pawtalk_manager.relay_capacity_identity.secrets.token_hex',
                   side_effect=[CONTEXT['hostAuthorityID'], CONTEXT['authorityEpoch']]):
            self.identity = CapacityHostIdentity.initialize(self.control, PROJECT)
        self.commands = CapacityCommandJournal.initialize(self.control, PROJECT, self.identity)
        witness.mkdir(mode=0o700)
        self.store = CapacityStore.initialize(self.control, witness)
        self.anchors = CapacityAnchorJournal.initialize(self.control, self.store.key)
        self.floor = FakeFloor(self.control)
        self.command = {'wireVersion': '1', 'commandRevision': '2', 'operationID': OPERATION,
                        'desiredState': 'OPEN', 'hostAuthorityID': CONTEXT['hostAuthorityID'],
                        'authorityEpoch': CONTEXT['authorityEpoch'], 'hostAuthorityHead': F['digest'],
                        'relayID': CONTEXT['relayID'], 'relayGeneration': CONTEXT['relayGeneration'],
                        'capacityRevision': '1', 'policyDigest': ZERO_DIGEST,
                        'runtimeInstanceID': RUNTIME, 'sessionNonce': SESSION}
        self.current = True
        self.live = True
        self.server_c = ('0', ZERO_DIGEST)
        self.server_s = None

    def issue(self):
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, OPERATION, self.store.key)
        self.command['policyDigest'] = policy['policyDigest']
        self.anchors.append_before_policy(policy, F, lambda _: True)
        self.store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION, lambda: True)
        drain = dict(self.command, desiredState='DRAIN', commandRevision='1')
        with lock(self.control / 'operation.lock', timeout=5):
            for phase, command in (('DRAIN_INTENT', drain), ('DRAINED', drain),
                                   ('POLICY_COMMITTED', drain), ('OPEN_INTENT', self.command)):
                self.commands.append_locked(phase, command, '0', ZERO_DIGEST,
                    verified_server_c=(lambda _c, r, d: (str(r), d) == self.server_c)
                    if phase == 'DRAIN_INTENT' else None)

    def proof(self):
        return make_capacity_proof(self.store, self.anchors, self.floor, PROJECT, self.command,
                                   'a' * 64, (1234, 65532, 65532), lambda _c, _p: self.current,
                                   lambda _c, _f, _p: self.live,
                                   lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                                            'authorityEpoch': CONTEXT['authorityEpoch']},
                                   self.commands,
                                   lambda _c, r, d: (str(r), d) == self.server_c,
                                   lambda _c, projection: projection == self.server_s,
                                   clock_ms=lambda: 12000)

    def confirm(self):
        state = self.store.read()
        policy, head = state['policy'], state['head']
        self.server_s = {'schemaVersion': '1', 'hostAuthorityID': policy['hostAuthorityID'],
            'authorityEpoch': policy['authorityEpoch'], 'relayID': policy['relayID'],
            'relayGeneration': policy['relayGeneration'], 'capacityRevision': policy['capacityRevision'],
            'policyDigest': policy['policyDigest'], 'capacityHeadDigest': head_digest(head)}
        self.server_c = (self.command['commandRevision'], command_digest(self.command))
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_locked('OPEN_CONFIRMED', self.command,
                self.server_c[0], self.server_c[1],
                verified_server_c=lambda _c, r, d: (str(r), d) == self.server_c)

    def observed_request(self, channel, nonce, peer=(1234, 65532, 65532)):
        challenge = channel.exchange(_signed({'wireVersion': '1', 'kind': 'OBSERVE_CHALLENGE',
            'runtimeInstanceID': RUNTIME, 'requestNonce': 'e' * 63 + nonce[:1],
            'commandRevision': '0', 'commandDigest': ZERO_DIGEST,
            'sessionNonce': SESSION, 'operationID': ZERO_DIGEST, 'state': 'NONE'},
            KEY, REQUEST_DOMAIN), peer)
        observation = {'scope': challenge['observationScope'],
            'f': {'revision': str(F['revision']), 'operation': F['operation'], 'digest': F['digest']},
            's': self.server_s, 'c': None}
        if self.server_c != ('0', ZERO_DIGEST):
            observation['c'] = {'commandRevision': self.server_c[0],
                'commandDigest': self.server_c[1], 'command': self.command}
        return _signed({'wireVersion': '1', 'kind': 'GET_CAPACITY', 'runtimeInstanceID': RUNTIME,
            'requestNonce': nonce, 'commandRevision': '2', 'commandDigest': command_digest(self.command),
            'sessionNonce': SESSION, 'operationID': OPERATION, 'state': 'OPEN',
            'observationNonce': challenge['observationNonce'], 'observation': observation},
            KEY, QUALIFIED_REQUEST_DOMAIN)

    def test_exact_proof_and_signed_wire(self):
        self.issue()
        proof = self.proof()
        self.assertEqual(proof['kind'], 'CAPACITY_PROOF')
        self.assertEqual(proof['requestNonce'], 'a' * 64)
        self.assertEqual(proof['currentFHead'], F['digest'])
        self.assertEqual(proof['limits'], LIMITS)
        self.assertEqual(proof['commandDigest'], command_digest(self.command))
        self.confirm()
        cache = CapacityObservationCache(lambda: {name: CONTEXT[name] for name in
            ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')})
        channel = NeutralCapacityWire(KEY, lambda runtime, session, peer:
            (runtime, session, peer) == (RUNTIME, SESSION, (1234, 65532, 65532)),
            lambda _: True, lambda command, nonce, peer, predicates: make_capacity_proof(
                self.store, self.anchors, self.floor, PROJECT, command, nonce, peer,
                lambda _c, _p: True, predicates[0],
                lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                         'authorityEpoch': CONTEXT['authorityEpoch']}, self.commands,
                predicates[1], predicates[2], clock_ms=lambda: 12000),
            observation_cache=cache)
        channel.publish(self.command)
        legacy = _signed({'wireVersion': '1', 'kind': 'GET_CAPACITY', 'runtimeInstanceID': RUNTIME,
            'requestNonce': 'a' * 64, 'commandRevision': '2',
            'commandDigest': command_digest(self.command), 'sessionNonce': SESSION,
            'operationID': OPERATION, 'state': 'OPEN'}, KEY, REQUEST_DOMAIN)
        with self.assertRaises(CapacityWireError):
            channel.exchange(legacy, (1234, 65532, 65532))
        request = self.observed_request(channel, 'b' * 64)
        response = channel.exchange(request, (1234, 65532, 65532))
        self.assertEqual(response['kind'], 'PROOF')
        self.assertEqual(response['command'], {})
        self.assertEqual(response['proof']['requestNonce'], 'b' * 64)
        self.assertLessEqual(len(canonical_bytes(response)), 4096)
        with self.assertRaises(CapacityWireError):
            channel.exchange(request, (1234, 65532, 65532))
        channel.authorize_open = lambda _: False
        with self.assertRaises(CapacityWireError):
            channel.exchange(self.observed_request(channel, 'c' * 64), (1234, 65532, 65532))

    def test_first_genesis_observation_cannot_get_capacity_proof(self):
        self.issue()
        peer = (1234, 65532, 65532)
        calls = []
        cache = CapacityObservationCache(lambda: {name: CONTEXT[name] for name in
            ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')})
        channel = NeutralCapacityWire(KEY,
            lambda runtime, session, actual: (runtime, session, actual) == (RUNTIME, SESSION, peer),
            lambda _: True, lambda *args: calls.append(args), observation_cache=cache)
        channel.publish(self.command)
        request = self.observed_request(channel, 'f' * 64, peer)
        with self.assertRaisesRegex(CapacityWireError, 'projection is not witnessed'):
            channel.exchange(request, peer)
        self.assertEqual(calls, [])
        self.assertIsNone(cache.snapshot(RUNTIME, SESSION, peer)['s'])
        with self.assertRaises(CapacityWireError):
            channel.exchange(request, peer)

    def test_separate_bootstrap_proof_stays_closed_until_fresh_confirmation(self):
        self.issue()
        peer = (1234, 65532, 65532)
        cache = CapacityObservationCache(lambda: {name: CONTEXT[name] for name in
            ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')})
        channel = NeutralCapacityWire(KEY,
            lambda runtime, session, actual: (runtime, session, actual) == (RUNTIME, SESSION, peer),
            lambda _: True, lambda command, nonce, actual, predicates: make_capacity_proof(
                self.store, self.anchors, self.floor, PROJECT, command, nonce, actual,
                lambda _c, _p: True, predicates[0],
                lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                         'authorityEpoch': CONTEXT['authorityEpoch']}, self.commands,
                predicates[1], predicates[2], clock_ms=lambda: 12000),
            observation_cache=cache)
        channel.publish(self.command)
        ordinary = self.observed_request(channel, '1' * 64, peer)
        with self.assertRaisesRegex(CapacityWireError, 'projection is not witnessed'):
            channel.exchange(ordinary, peer)
        request = self.observed_request(channel, '2' * 64, peer)
        request = _signed(dict({name: value for name, value in request.items() if name != 'mac'},
                               kind='BOOTSTRAP_CAPACITY'), KEY, BOOTSTRAP_REQUEST_DOMAIN)
        wrong_domain = _signed({name: value for name, value in request.items() if name != 'mac'},
                               KEY, QUALIFIED_REQUEST_DOMAIN)
        with self.assertRaisesRegex(CapacityWireError, 'authentication failed'):
            channel.exchange(wrong_domain, peer)
        proof = channel.exchange(request, peer)
        self.assertEqual(proof['kind'], 'PROOF')
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')
        with self.assertRaises(CapacityWireError):
            channel.exchange(request, peer)
        # A committed first S/C is not itself an OPEN authorization. The Host
        # must observe it and durably append OPEN_CONFIRMED first.
        state = self.store.read()
        policy, head = state['policy'], state['head']
        self.server_s = {'schemaVersion': '1', 'hostAuthorityID': policy['hostAuthorityID'],
            'authorityEpoch': policy['authorityEpoch'], 'relayID': policy['relayID'],
            'relayGeneration': policy['relayGeneration'], 'capacityRevision': policy['capacityRevision'],
            'policyDigest': policy['policyDigest'], 'capacityHeadDigest': head_digest(head)}
        self.server_c = (self.command['commandRevision'], command_digest(self.command))
        with self.assertRaises(CapacityQuarantined):
            channel.exchange(self.observed_request(channel, '3' * 64, peer), peer)
        filled = self.observed_request(channel, '4' * 64, peer)
        filled = _signed(dict({name: value for name, value in filled.items() if name != 'mac'},
                              kind='BOOTSTRAP_CAPACITY'), KEY, BOOTSTRAP_REQUEST_DOMAIN)
        with self.assertRaisesRegex(CapacityWireError, 'first absent Server projection'):
            channel.exchange(filled, peer)
        self.confirm()
        self.assertEqual(channel.exchange(self.observed_request(channel, '5' * 64, peer), peer)['kind'], 'PROOF')

    def test_first_genesis_rejects_filled_unwitnessed_server_projection(self):
        self.issue()
        state = self.store.read()
        policy = state['policy']
        self.server_s = {'schemaVersion': '1', 'hostAuthorityID': policy['hostAuthorityID'],
            'authorityEpoch': policy['authorityEpoch'], 'relayID': policy['relayID'],
            'relayGeneration': policy['relayGeneration'], 'capacityRevision': policy['capacityRevision'],
            'policyDigest': policy['policyDigest'], 'capacityHeadDigest': head_digest(state['head'])}
        self.server_c = (self.command['commandRevision'], command_digest(self.command))
        peer = (1234, 65532, 65532)
        cache = CapacityObservationCache(lambda: {name: CONTEXT[name] for name in
            ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')})
        reached_proof = []

        def produce(command, nonce, actual, predicates):
            reached_proof.append(True)
            return make_capacity_proof(self.store, self.anchors, self.floor, PROJECT,
                command, nonce, actual, lambda _c, _p: True, predicates[0],
                lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                         'authorityEpoch': CONTEXT['authorityEpoch']}, self.commands,
                predicates[1], predicates[2], clock_ms=lambda: 12000)

        channel = NeutralCapacityWire(KEY,
            lambda runtime, session, actual: (runtime, session, actual) == (RUNTIME, SESSION, peer),
            lambda _: True, produce, observation_cache=cache)
        channel.publish(self.command)
        with self.assertRaises(CapacityQuarantined):
            channel.exchange(self.observed_request(channel, 'd' * 64, peer), peer)
        self.assertEqual(reached_proof, [True])
        self.assertEqual(self.commands.read()[-1]['phase'], 'OPEN_INTENT')

    def test_fail_closed_on_host_server_and_journal_divergence(self):
        self.issue()
        for attr in ('current', 'live'):
            setattr(self, attr, False)
            with self.assertRaises((CapacityWireError, CapacityQuarantined)):
                self.proof()
            setattr(self, attr, True)
        self.floor.record['authority']['pending'] = {'revision': 8, 'operation': 'a' * 64, 'digest': 'b' * 64}
        with self.assertRaises(CapacityQuarantined):
            self.proof()
        self.floor.record['authority']['pending'] = None
        for field, value in (('genesisAvailable', True), ('quarantined', True),
                             ('reset', {'phase': 'issued'})):
            self.floor.record['authority'][field] = value
            with self.assertRaises(CapacityQuarantined):
                self.proof()
            del self.floor.record['authority'][field]
        self.floor.record['authority']['committed'] = {'revision': 8, 'operation': 'a' * 64, 'digest': 'b' * 64}
        self.command['hostAuthorityHead'] = 'b' * 64
        with self.assertRaises(CapacityQuarantined):
            self.proof()
        self.floor.record['authority']['committed'] = dict(F)
        self.command['hostAuthorityHead'] = F['digest']
        self.command['policyDigest'] = 'c' * 64
        with self.assertRaises(CapacityQuarantined):
            self.proof()

    def test_partial_host_commit_and_missing_anchor_rejected(self):
        self.issue()
        self.confirm()
        self.anchors.path.write_bytes(b'')
        with self.assertRaises(CapacityQuarantined):
            self.proof()
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, OPERATION, self.store.key)
        self.anchors.append_before_policy(policy, F, lambda _: True)
        self.store.paths['head'].write_bytes(b'')
        with self.assertRaises(CapacityQuarantined):
            self.proof()
        self.store.paths['policy'].write_bytes(b'')
        with self.assertRaises(CapacityQuarantined):
            self.proof()  # M-only survivor cannot recreate P or authorize OPEN.

    def test_confirmed_open_rejects_restored_older_valid_server_s(self):
        self.issue()
        first_command = dict(self.command)
        first = self.store.read()
        first_s = {'schemaVersion': '1', 'hostAuthorityID': CONTEXT['hostAuthorityID'],
                   'authorityEpoch': CONTEXT['authorityEpoch'], 'relayID': CONTEXT['relayID'],
                   'relayGeneration': CONTEXT['relayGeneration'], 'capacityRevision': '1',
                   'policyDigest': first['policy']['policyDigest'],
                   'capacityHeadDigest': head_digest(first['head'])}
        self.server_c = ('2', command_digest(self.command))
        self.server_s = first_s
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_locked('OPEN_CONFIRMED', self.command, *self.server_c,
                verified_server_c=lambda _c, r, d: (str(r), d) == self.server_c)
        self.assertEqual(self.proof()['capacityRevision'], '1')

        second_limits = dict(LIMITS, maxProfiles='49')
        second_policy = make_policy(CONTEXT, second_limits, '2', head_digest(first['head']),
                                    'e' * 64, self.store.key)
        drain = dict(self.command, desiredState='DRAIN', commandRevision='3',
                     operationID='e' * 64, capacityRevision='2',
                     policyDigest=second_policy['policyDigest'])
        opened = dict(drain, desiredState='OPEN', commandRevision='4', operationID='f' * 64)
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_locked('DRAIN_INTENT', drain, *self.server_c,
                verified_server_c=lambda _c, r, d: (str(r), d) == self.server_c)
            self.commands.append_locked('DRAINED', drain, *self.server_c)
        self.anchors.append_before_policy(second_policy, F, lambda _: True)
        self.store.commit_after_drain(CONTEXT, second_limits, 1, 'e' * 64, lambda: True)
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_locked('POLICY_COMMITTED', drain, *self.server_c)
            self.commands.append_locked('OPEN_INTENT', opened, *self.server_c)
        self.command = opened
        self.assertEqual(self.proof()['capacityRevision'], '2')  # exact predecessor S/C
        second = self.store.read()
        second_s = dict(first_s, capacityRevision='2',
                        policyDigest=second['policy']['policyDigest'],
                        capacityHeadDigest=head_digest(second['head']))
        self.server_c = ('4', command_digest(opened))
        self.server_s = second_s
        with lock(self.control / 'operation.lock', timeout=5):
            self.commands.append_locked('OPEN_CONFIRMED', opened, *self.server_c,
                verified_server_c=lambda _c, r, d: (str(r), d) == self.server_c)
        self.assertEqual(self.proof()['capacityRevision'], '2')
        self.server_s = first_s  # Valid old signed/persisted S from the prior cycle.
        with self.assertRaises(CapacityQuarantined):
            self.proof()
        self.server_c = ('2', command_digest(first_command))
        with self.assertRaises(CapacityQuarantined):
            self.proof()

    def test_real_recovery_floor_and_f_witness(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            manager = controller.Controller(root)
            manager.directory.mkdir(parents=True)
            manager.directory.chmod(0o700)
            image_digest = 'sha256:' + 'a' * 64
            windows_digest = 'b' * 64
            save(manager.state_file, {'project': PROJECT,
                'image': release.IMAGE + '@' + image_digest,
                'windows': {'sha256': windows_digest}})
            self.enterContext(patch.object(controller, 'admin', return_value=True))
            self.enterContext(patch.object(release, 'RELAY_RECOVERY_ARTIFACTS',
                                   {'compose': {image_digest: 2}, 'windows': {windows_digest: 2}}))
            floor = manager.relay_recovery
            floor.provision(CONTEXT['relayGeneration'], 2, F, relay_id=CONTEXT['relayID'])
            witness = manager.directory.parent / 'pawtalk-relay-capacity-witness'
            with patch('pawtalk_manager.relay_capacity_identity.secrets.token_hex',
                       side_effect=[CONTEXT['hostAuthorityID'], CONTEXT['authorityEpoch']]):
                identity = CapacityHostIdentity.initialize(manager.directory, PROJECT)
            commands = CapacityCommandJournal.initialize(manager.directory, PROJECT, identity)
            witness.mkdir(mode=0o700)
            store = CapacityStore.initialize(manager.directory, witness)
            anchors = CapacityAnchorJournal.initialize(manager.directory, store.key)
            policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, OPERATION, store.key)
            anchors.append_before_policy(policy, F, lambda _: True)
            store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION, lambda: True)
            command = dict(self.command, policyDigest=policy['policyDigest'])
            drain = dict(command, desiredState='DRAIN', commandRevision='1')
            with lock(manager.directory / 'operation.lock', timeout=5):
                for phase, candidate in (('DRAIN_INTENT', drain), ('DRAINED', drain),
                                         ('POLICY_COMMITTED', drain), ('OPEN_INTENT', command)):
                    commands.append_locked(phase, candidate, '0', ZERO_DIGEST,
                        verified_server_c=(lambda _c, r, d: (str(r), d) == ('0', ZERO_DIGEST))
                        if phase == 'DRAIN_INTENT' else None)

            def prove():
                return make_capacity_proof(store, anchors, floor, PROJECT, command, 'a' * 64,
                    (1234, 65532, 65532), lambda _c, _p: True,
                    lambda _c, _f, _p: True,
                    lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                             'authorityEpoch': CONTEXT['authorityEpoch']}, commands,
                    lambda _c, r, d: (str(r), d) == ('0', ZERO_DIGEST),
                    lambda _c, projection: projection is None, clock_ms=lambda: 12000)

            self.assertEqual(prove()['anchorFHead'], F['digest'])
            changed = json.loads(floor.path.read_text())
            changed['authority']['committed']['digest'] = 'f' * 64
            save(floor.path, changed)
            with self.assertRaises((ValueError, CapacityQuarantined)):
                prove()
            floor.path.unlink()
            with self.assertRaises(ValueError):
                prove()

    def test_command_aba_and_runtime_change_during_proof_rejected(self):
        self.issue()
        live_runtime = [True]
        channel = None
        action = ['aba']

        def produce(command, nonce, peer, predicates):
            proof = make_capacity_proof(self.store, self.anchors, self.floor, PROJECT,
                command, nonce, peer, lambda _c, _p: True,
                predicates[0],
                lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                         'authorityEpoch': CONTEXT['authorityEpoch']}, self.commands,
                predicates[1], predicates[2],
                clock_ms=lambda: 12000)
            if action[0] == 'aba':
                channel.clear(command)
                channel.publish(command)
            else:
                live_runtime[0] = False
            return proof

        cache = CapacityObservationCache(lambda: {name: CONTEXT[name] for name in
            ('hostAuthorityID', 'authorityEpoch', 'relayID', 'relayGeneration')})
        channel = NeutralCapacityWire(KEY, lambda r, s, p: live_runtime[0] and
            (r, s, p) == (RUNTIME, SESSION, (1234, 65532, 65532)), lambda _: True, produce,
            observation_cache=cache)
        channel.publish(self.command)

        def request(nonce):
            return self.observed_request(channel, nonce)

        with self.assertRaises(CapacityWireError):
            channel.exchange(request('c' * 64), (1234, 65532, 65532))
        action[0] = 'runtime'
        with self.assertRaises(CapacityWireError):
            channel.exchange(request('d' * 64), (1234, 65532, 65532))


if __name__ == '__main__':
    unittest.main()
