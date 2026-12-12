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
from pawtalk_manager.relay_capacity_proof import make_capacity_proof
from pawtalk_manager.relay_capacity_records import ZERO_DIGEST, canonical_bytes, make_policy
from pawtalk_manager.relay_capacity_store import CapacityQuarantined, CapacityStore
from pawtalk_manager.relay_capacity_wire import (CapacityWireError, NeutralCapacityWire,
    REQUEST_DOMAIN, _signed, command_digest)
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

    def issue(self):
        policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, OPERATION, self.store.key)
        self.command['policyDigest'] = policy['policyDigest']
        self.anchors.append_before_policy(policy, F, lambda _: True)
        self.store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION, lambda: True)

    def proof(self):
        return make_capacity_proof(self.store, self.anchors, self.floor, PROJECT, self.command,
                                   'a' * 64, (1234, 65532, 65532), lambda _c, _p: self.current,
                                   lambda _c, _f, _p: self.live,
                                   lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                                            'authorityEpoch': CONTEXT['authorityEpoch']},
                                   clock_ms=lambda: 12000)

    def test_exact_proof_and_signed_wire(self):
        self.issue()
        proof = self.proof()
        self.assertEqual(proof['kind'], 'CAPACITY_PROOF')
        self.assertEqual(proof['requestNonce'], 'a' * 64)
        self.assertEqual(proof['currentFHead'], F['digest'])
        self.assertEqual(proof['limits'], LIMITS)
        self.assertEqual(proof['commandDigest'], command_digest(self.command))
        channel = NeutralCapacityWire(KEY, lambda runtime, session, peer:
            (runtime, session, peer) == (RUNTIME, SESSION, (1234, 65532, 65532)),
            lambda _: True, lambda command, nonce, peer: make_capacity_proof(
                self.store, self.anchors, self.floor, PROJECT, command, nonce, peer,
                lambda _c, _p: True, lambda _c, _f, _p: True,
                lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                         'authorityEpoch': CONTEXT['authorityEpoch']}, clock_ms=lambda: 12000))
        channel.publish(self.command)
        request = _signed({'wireVersion': '1', 'kind': 'GET_CAPACITY', 'runtimeInstanceID': RUNTIME,
            'requestNonce': 'b' * 64, 'commandRevision': '2', 'commandDigest': command_digest(self.command),
            'sessionNonce': SESSION, 'operationID': OPERATION, 'state': 'OPEN'}, KEY, REQUEST_DOMAIN)
        response = channel.exchange(request, (1234, 65532, 65532))
        self.assertEqual(response['kind'], 'PROOF')
        self.assertEqual(response['command'], {})
        self.assertEqual(response['proof']['requestNonce'], 'b' * 64)
        self.assertLessEqual(len(canonical_bytes(response)), 4096)
        with self.assertRaises(CapacityWireError):
            channel.exchange(request, (1234, 65532, 65532))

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
            witness.mkdir(mode=0o700)
            store = CapacityStore.initialize(manager.directory, witness)
            anchors = CapacityAnchorJournal.initialize(manager.directory, store.key)
            policy = make_policy(CONTEXT, LIMITS, '1', ZERO_DIGEST, OPERATION, store.key)
            anchors.append_before_policy(policy, F, lambda _: True)
            store.commit_after_drain(CONTEXT, LIMITS, 0, OPERATION, lambda: True)
            command = dict(self.command, policyDigest=policy['policyDigest'])

            def prove():
                return make_capacity_proof(store, anchors, floor, PROJECT, command, 'a' * 64,
                    (1234, 65532, 65532), lambda _c, _p: True,
                    lambda _c, _f, _p: True,
                    lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                             'authorityEpoch': CONTEXT['authorityEpoch']}, clock_ms=lambda: 12000)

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

        def produce(command, nonce, peer):
            proof = make_capacity_proof(self.store, self.anchors, self.floor, PROJECT,
                command, nonce, peer, lambda _c, _p: True,
                lambda _c, _f, _p: True,
                lambda: {'hostAuthorityID': CONTEXT['hostAuthorityID'],
                         'authorityEpoch': CONTEXT['authorityEpoch']}, clock_ms=lambda: 12000)
            if action[0] == 'aba':
                channel.clear(command)
                channel.publish(command)
            else:
                live_runtime[0] = False
            return proof

        channel = NeutralCapacityWire(KEY, lambda r, s, p: live_runtime[0] and
            (r, s, p) == (RUNTIME, SESSION, (1234, 65532, 65532)), lambda _: True, produce)
        channel.publish(self.command)

        def request(nonce):
            return _signed({'wireVersion': '1', 'kind': 'GET_CAPACITY', 'runtimeInstanceID': RUNTIME,
                'requestNonce': nonce, 'commandRevision': '2', 'commandDigest': command_digest(self.command),
                'sessionNonce': SESSION, 'operationID': OPERATION, 'state': 'OPEN'}, KEY, REQUEST_DOMAIN)

        with self.assertRaises(CapacityWireError):
            channel.exchange(request('c' * 64), (1234, 65532, 65532))
        action[0] = 'runtime'
        with self.assertRaises(CapacityWireError):
            channel.exchange(request('d' * 64), (1234, 65532, 65532))


if __name__ == '__main__':
    unittest.main()
