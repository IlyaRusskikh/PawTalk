"""A changed F never reuses the old installed OPEN command."""

from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pawtalk_manager.relay_capacity_live_refresh import live_refresh_candidate, retire_live_predecessor
from pawtalk_manager.relay_capacity_installed_observer import refresh_live_observation_after_drain
from pawtalk_manager.relay_capacity_store import CapacityUnavailable


class LiveRefreshCandidateTest(unittest.TestCase):
    def setUp(self):
        self.runtime, self.session = '7' * 64, '8' * 64
        self.relay, self.generation = '4' * 64, '5' * 64
        self.command = {'desiredState': 'OPEN', 'relayID': self.relay,
                        'relayGeneration': self.generation,
                        'runtimeInstanceID': self.runtime, 'sessionNonce': self.session,
                        'hostAuthorityHead': '1' * 64, 'capacityRevision': '2',
                        'policyDigest': '2' * 64, 'commandRevision': '4'}
        self.records = [{'phase': 'OPEN_CONFIRMED', 'command': self.command,
                         'commandDigest': '3' * 64, 'observedServerRevision': '4',
                         'observedServerDigest': '3' * 64}]
        self.state = {'status': 'ready', 'revision': 2,
                      'witness': {'capacityHeadDigest': '6' * 64},
                      'policy': {'schemaVersion': '2', 'capacityRevision': '2',
                                 'policyDigest': '2' * 64, 'hostAuthorityID': '9' * 64,
                                 'authorityEpoch': 'a' * 64, 'limits': {'maxProfiles': '50'},
                                 'operatorPlan': {'admission': 'signed'}}}
        self.new_f = {'revision': 8, 'operation': 'b' * 64, 'digest': 'c' * 64}
        self.observed = {'scope': {'hostAuthorityID': '9' * 64,
                                   'authorityEpoch': 'a' * 64, 'relayID': self.relay,
                                   'relayGeneration': self.generation},
                         'f': {'revision': '8', 'operation': 'b' * 64, 'digest': 'c' * 64},
                         's': {'schemaVersion': '1', 'hostAuthorityID': '9' * 64,
                               'authorityEpoch': 'a' * 64, 'relayID': self.relay,
                               'relayGeneration': self.generation, 'capacityRevision': '2',
                               'policyDigest': '2' * 64, 'capacityHeadDigest': '6' * 64},
                         'c': {'commandRevision': '4', 'commandDigest': '3' * 64,
                               'command': self.command}}

    def select(self, records=None, state=None, observed=None, current_f=None):
        return live_refresh_candidate(self.records if records is None else records,
            self.state if state is None else state,
            self.observed if observed is None else observed,
            self.new_f if current_f is None else current_f,
            relay_id=self.relay, generation=self.generation,
            runtime=self.runtime, session=self.session)

    def test_exact_new_f_requires_new_host_command(self):
        selected = self.select()
        self.assertEqual((selected['expected_revision'], selected['command_revision']), (2, 5))
        self.assertIs(selected['predecessor'], self.records[0])
        self.assertEqual(selected['new_f'], self.new_f)
        self.assertEqual(self.select(current_f={'revision': 7, 'operation': '1' * 64,
            'digest': self.command['hostAuthorityHead']}), None)

    def test_old_or_foreign_observations_cannot_reopen(self):
        for field, value in (('f', {'revision': '7', 'operation': '1' * 64,
                                  'digest': self.command['hostAuthorityHead']}),
                             ('s', None), ('c', None), ('scope', {'relayID': self.relay})):
            with self.subTest(field=field):
                changed = deepcopy(self.observed)
                changed[field] = value
                self.assertIsNone(self.select(observed=changed))
        changed = deepcopy(self.records)
        changed[-1]['observedServerDigest'] = 'f' * 64
        with self.assertRaises(ValueError):
            self.select(records=changed)

    def test_interrupted_transition_and_malformed_witness_never_reopen(self):
        for phase in ('DRAIN_INTENT', 'DRAINED', 'OPEN_INTENT'):
            with self.subTest(phase=phase):
                records = deepcopy(self.records)
                records[-1]['phase'] = phase
                self.assertIsNone(self.select(records=records))
        state = deepcopy(self.state)
        state['witness'] = None
        with self.assertRaises(ValueError):
            self.select(state=state)

    def test_exact_old_open_must_be_retired_once_before_new_drain(self):
        candidate = self.select()
        class Wire:
            pending = candidate['predecessor']['command']
            def clear(self, command):
                if self.pending != command:
                    raise ValueError('Another capacity command is pending')
                self.pending = None
        wire = Wire()
        retire_live_predecessor(wire, candidate)
        self.assertIsNone(wire.pending)
        with self.assertRaises(ValueError):
            retire_live_predecessor(wire, candidate)
        candidate = deepcopy(candidate)
        candidate['predecessor']['phase'] = 'DRAIN_INTENT'
        with self.assertRaises(ValueError):
            retire_live_predecessor(Wire(), candidate)
        changed = deepcopy(self.records)
        changed[-1]['command']['runtimeInstanceID'] = 'e' * 64
        with self.assertRaises(ValueError):
            self.select(records=changed)

    def test_post_drain_challenge_requires_same_runtime_and_exact_fsc(self):
        candidate = self.select()
        epoch = ('d' * 64, 17, '2027-01-02T00:00:00Z')
        process = SimpleNamespace(compose_epoch=epoch, require_live=lambda: None)
        cache = SimpleNamespace(snapshot=lambda *_: deepcopy(self.observed))
        route = 'pawtalk_manager.relay_checkpoint_operator.'
        with (patch(route + 'observe_relay_checkpoint_operator', return_value={'runtime': 'exact'}),
              patch(route + 'request_relay_capacity_observation', return_value={'status': 'observed'})):
            refresh_live_observation_after_drain(Path('/tmp'), process, epoch, cache,
                self.runtime, self.session, object(), self.observed, candidate)
            for field in ('f', 's', 'c', 'scope'):
                with self.subTest(field=field):
                    changed = deepcopy(self.observed)
                    changed[field] = None
                    cache.snapshot = lambda *_, changed=changed: changed
                    with self.assertRaises(CapacityUnavailable):
                        refresh_live_observation_after_drain(Path('/tmp'), process, epoch, cache,
                            self.runtime, self.session, object(), self.observed, candidate)
            cache.snapshot = lambda *_: deepcopy(self.observed)
            process.compose_epoch = ('e' * 64, 17, '2027-01-02T00:00:00Z')
            with self.assertRaises(CapacityUnavailable):
                refresh_live_observation_after_drain(Path('/tmp'), process, epoch, cache,
                    self.runtime, self.session, object(), self.observed, candidate)


if __name__ == '__main__':
    unittest.main()
