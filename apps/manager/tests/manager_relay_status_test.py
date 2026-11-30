import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.relay_status import (
    RelayHealth, RelayHealthReason, RelayMetric, RelayMetricName, RelayMode,
    RelayPressure, RelayStatusState, decode_relay_status,
    decode_verified_runtime_projection, validate_runtime_projection,
)


_SERVER_ID = 'a' * 32
_OBSERVED_AT = 1_795_665_600_000
_MAX_INTEGER = 2**53 - 1


class RelayRuntimeProjectionTests(unittest.TestCase):
    def test_state_only_attestation_retains_confirmed_pause_and_omits_expired_disk(self):
        state = {'desiredMode': 'running', 'appliedMode': 'paused-ingress',
                 'health': 'degraded', 'reason': 'broker', 'pressure': 'unknown'}
        raw = json.dumps(snapshot(**state, disk={'observedAtMs': _OBSERVED_AT - 1, 'expiresAtMs': _OBSERVED_AT + 1,
                                                 'freeBytes': 0, 'minimum': 20, 'recovery': 40})).encode()
        observed = decode_verified_runtime_projection(raw)
        self.assertEqual(observed['state'], state)
        self.assertEqual(validate_runtime_projection(observed, now_ms=_OBSERVED_AT + 1),
                         {'observedAtMs': _OBSERVED_AT, 'metrics': {}, 'state': state})
        with self.assertRaises(ValueError):
            validate_runtime_projection(observed, now_ms=_OBSERVED_AT + 5000)

    def test_a_metrics_only_bridge_does_not_infer_current_mode(self):
        legacy = {'observedAtMs': _OBSERVED_AT, 'metrics': {'profiles': {'value': 2}}}
        self.assertEqual(validate_runtime_projection(legacy, now_ms=_OBSERVED_AT), legacy)
        with self.assertRaises(ValueError):
            validate_runtime_projection(legacy | {'state': {'desiredMode': 'running'}}, now_ms=_OBSERVED_AT)


def snapshot(**overrides):
    return dict({
        'version': 1,
        'serverId': _SERVER_ID,
        'observedAtMs': _OBSERVED_AT,
        'desiredMode': 'running',
        'appliedMode': 'running',
        'health': 'healthy',
        'pressure': 'normal',
    }, **overrides)


def decode(payload):
    return decode_relay_status(json.dumps(payload).encode(), expected_server_id=_SERVER_ID)


class RelayStatusTest(unittest.TestCase):
    def assert_no_snapshot(self, result, state=RelayStatusState.UNAVAILABLE):
        self.assertIs(result.state, state)
        self.assertIsNone(result.snapshot)

    def test_absent_and_unknown_versions_are_unsupported(self):
        self.assert_no_snapshot(
            decode_relay_status(None, expected_server_id=_SERVER_ID), RelayStatusState.UNSUPPORTED,
        )
        self.assert_no_snapshot(decode({'version': 2, 'futureField': True}), RelayStatusState.UNSUPPORTED)
        for invalid_version in (None, True, 0, -1, 1.0, '1', _MAX_INTEGER + 1):
            with self.subTest(version=invalid_version):
                self.assert_no_snapshot(decode(snapshot(version=invalid_version)))

    def test_preserves_observation_modes_and_explicit_metrics(self):
        result = decode(snapshot(
            desiredMode='running', appliedMode='paused-ingress', health='degraded',
            reason='broker', pressure='over-limit',
            metrics={'queueBytes': {'value': 10, 'limit': 9}, 'connections': {'value': 1}},
        ))
        self.assertIs(result.state, RelayStatusState.AVAILABLE)
        evidence = result.snapshot
        self.assertEqual((evidence.server_id, evidence.observed_at_ms), (_SERVER_ID, _OBSERVED_AT))
        self.assertIs(evidence.desired_mode, RelayMode.RUNNING)
        self.assertIs(evidence.applied_mode, RelayMode.PAUSED_INGRESS)
        self.assertIs(evidence.health, RelayHealth.DEGRADED)
        self.assertIs(evidence.reason, RelayHealthReason.BROKER)
        self.assertIs(evidence.pressure, RelayPressure.OVER_LIMIT)
        self.assertEqual(evidence.metrics, (
            RelayMetric(RelayMetricName.CONNECTIONS, 1, None),
            RelayMetric(RelayMetricName.QUEUE_BYTES, 10, 9),
        ))

    def test_reports_external_capacity_separately_from_the_total(self):
        metrics = {
            'profiles': {'value': 3, 'limit': 5},
            'externalProfiles': {'value': 2, 'limit': 1},
            'grantRecords': {'value': 6, 'limit': 8},
        }
        result = decode(snapshot(pressure='over-limit', metrics=metrics))
        self.assertIs(result.state, RelayStatusState.AVAILABLE)
        self.assertIn(RelayMetric(RelayMetricName.EXTERNAL_PROFILES, 2, 1), result.snapshot.metrics)
        self.assertIn(RelayMetric(RelayMetricName.GRANT_RECORDS, 6, 8), result.snapshot.metrics)
        self.assert_no_snapshot(decode(snapshot(pressure='normal', metrics=metrics)))
        for inconsistent in ({'value': 4, 'limit': 1}, {'value': 2, 'limit': 6}):
            self.assert_no_snapshot(decode(snapshot(pressure='over-limit', metrics={
                **metrics, 'externalProfiles': inconsistent,
            })))

    def test_preserves_unknown_observations_without_creating_measurements(self):
        result = decode(snapshot(appliedMode=None, health='unknown', pressure='unknown'))
        self.assertIs(result.state, RelayStatusState.AVAILABLE)
        self.assertIsNone(result.snapshot.applied_mode)
        self.assertIs(result.snapshot.health, RelayHealth.UNKNOWN)
        self.assertIs(result.snapshot.pressure, RelayPressure.UNKNOWN)
        self.assertIsNone(result.snapshot.reason)
        self.assertEqual(result.snapshot.metrics, ())

    def test_preserves_quarantine_reason_without_claiming_active_relay(self):
        result = decode(snapshot(
            desiredMode='running', appliedMode='stopped', health='quarantined',
            reason='auth-freshness', pressure='unknown',
        ))
        self.assertIs(result.state, RelayStatusState.AVAILABLE)
        self.assertIs(result.snapshot.desired_mode, RelayMode.RUNNING)
        self.assertIs(result.snapshot.applied_mode, RelayMode.STOPPED)
        self.assertIs(result.snapshot.health, RelayHealth.QUARANTINED)
        self.assertIs(result.snapshot.reason, RelayHealthReason.AUTH_FRESHNESS)

    def test_health_and_pressure_cannot_be_synthesized_or_contradicted(self):
        for overrides in (
            {'health': True},
            {'health': 'degraded'},
            {'health': 'healthy', 'reason': 'broker'},
            {'health': 'quarantined', 'appliedMode': None},
            {'health': 'quarantined', 'reason': 'auth-freshness'},
            {'health': 'quarantined', 'reason': 'broker', 'appliedMode': None},
            {'pressure': 'over-limit'},
            {'pressure': 'over-limit', 'metrics': {'profiles': {'value': 2, 'limit': 2}}},
            {'pressure': 'over-limit', 'metrics': {'profiles': {'value': 2}}},
            {'pressure': 'normal', 'metrics': {'profiles': {'value': 2, 'limit': 1}}},
            {'pressure': False},
            {'overLimit': True},
            {'quarantined': True},
        ):
            with self.subTest(overrides=overrides):
                self.assert_no_snapshot(decode(snapshot(**overrides)))

        result = decode(snapshot(metrics={'profiles': {'value': 2, 'limit': 2}}))
        self.assertIs(result.state, RelayStatusState.AVAILABLE)
        self.assertIs(result.snapshot.pressure, RelayPressure.NORMAL)

    def test_invalid_v1_payload_is_unavailable(self):
        for overrides in (
            {'serverId': 'b' * 32},
            {'serverId': 'invalid'},
            {'observedAtMs': True},
            {'observedAtMs': 0},
            {'observedAtMs': _MAX_INTEGER + 1},
            {'desiredMode': 'unknown-mode'},
            {'appliedMode': False},
            {'storagePath': 'synthetic-path'},
            {'metrics': {'other': {'value': 0}}},
            {'metrics': {'profiles': {'value': 1, 'overLimit': True}}},
            {'metrics': {'profiles': {'value': -1}}},
            {'metrics': {'profiles': {'value': True}}},
            {'metrics': {'profiles': {'value': 0, 'limit': False}}},
            {'metrics': {'profiles': {'value': 1.0}}},
            {'metrics': {'profiles': {'value': _MAX_INTEGER + 1}}},
            {'metrics': {'profiles': {'value': 0, 'limit': _MAX_INTEGER + 1}}},
            {'metrics': None},
        ):
            with self.subTest(overrides=overrides):
                self.assert_no_snapshot(decode(snapshot(**overrides)))

        without_health = snapshot()
        del without_health['health']
        self.assert_no_snapshot(decode(without_health))
        result = decode(snapshot(metrics={'queueBytes': {'value': _MAX_INTEGER, 'limit': _MAX_INTEGER}}))
        self.assertEqual(result.snapshot.metrics, (
            RelayMetric(RelayMetricName.QUEUE_BYTES, _MAX_INTEGER, _MAX_INTEGER),
        ))

    def test_malformed_oversized_and_ambiguous_bytes_are_unavailable(self):
        valid = json.dumps(snapshot()).encode()
        for raw in (
            b'', b'null', b'[]', b'[', b'\xff', b' ' * 5000 + valid,
            b'{"version":1,"version":2}', valid[:-1] + b',"metrics":{"profiles":{"value":NaN}}}',
            valid[:-1] + b',"metrics":{"profiles":{"value":1,"value":2}}}',
            b'[' * 1500 + b']' * 1500,
        ):
            with self.subTest(raw=raw[:40]):
                self.assert_no_snapshot(decode_relay_status(raw, expected_server_id=_SERVER_ID))


if __name__ == '__main__':
    unittest.main()
