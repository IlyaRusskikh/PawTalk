"""The private F8 issuer consumes a fresh broker sample before signing."""

from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'apps/manager/linux'))
from pawtalk_manager.config import lock
from pawtalk_manager.relay_friend_decision_holder_lease_issue import (
    attest_committed_holder_batch, issue_holder_lease)


MODULE = 'pawtalk_manager.relay_friend_decision_holder_lease_issue.'


class HolderLeaseIssueTests(unittest.TestCase):
    def test_fresh_broker_and_exact_holder_basis_required_before_signing(self):
        with tempfile.TemporaryDirectory() as directory:
            head = {'revision': 8, 'operation': 'a' * 64, 'digest': 'b' * 64}
            predecessor = {'revision': 7, 'operation': 'c' * 64, 'digest': 'd' * 64}
            old = {'revision': 6, 'operation': 'e' * 64, 'digest': 'f' * 64}
            scope = {'project': 'pawtalk-' + '1' * 12, 'serverId': '2' * 64,
                     'cutoverDigest': '3' * 64, 'relayId': '4' * 64,
                     'generationId': '5' * 64}
            current = {'minimumProtocol': 8, 'authority': {
                'committed': head, 'pending': None, 'quarantined': None,
                'genesisAvailable': None, 'reset': None, 'wipe': None}}
            state = {'project': scope['project']}
            marker = {'predecessor': predecessor, 'successor': head,
                      'brokerPhysicalDigest': '6' * 64,
                      'denyPolicyDigest': '7' * 64,
                      'f7Budget': {'maxAudienceCount': 17,
                                   'maxEventsPerCapability': 16,
                                   'maxEnvelopeBytes': 8192,
                                   'maxCapabilityLifetimeMs': 900000}}
            prior = {'predecessor': old, 'successor': predecessor,
                     'approvalDigest': '8' * 64}
            now = time.time_ns() // 1_000_000
            request = {'expiresAtMs': now + 5000, 'genesisBytes': 'e30',
                       'requesterId': '9' * 64, 'requestId': 'a' * 64,
                       'friendRequestDigest': 'b' * 64, 'holderDeviceId': 'c' * 64,
                       'clientNonce': 'd' * 64, 'capabilityDigest': 'e' * 64}
            changed = [False]
            change_on_verify = [False]

            class Authority:
                def __init__(self):
                    self.directory = Path(directory)
                    self.lock_file = self.directory / 'operation.lock'

                def _require_admin(self):
                    return None

                def _read(self, *args, **kwargs):
                    result = deepcopy(current)
                    if changed[0]:
                        result['authority']['committed']['digest'] = '0' * 64
                    return result

            class Policy:
                def __init__(self, *args, **kwargs):
                    pass

                def _read(self):
                    return {'generation': scope['generationId'], 'head': head,
                            'pending': None, 'policyDigest': marker['denyPolicyDigest']}

                def _require_confirmed_anchor(self, generation, selected):
                    self_test.assertEqual((generation, selected),
                                          (scope['generationId'], head))

            self_test = self
            calls = []

            def verifier(*args):
                calls.append('verifier')
                if change_on_verify[0]:
                    changed[0] = True
                return ({'phase': 'ACTIVE'}, {'deviceId': request['holderDeviceId']},
                        2, now + 60000)

            def signer(*args, **kwargs):
                calls.append('signer')
                self.assertEqual(args[6]['audienceCount'], 2)
                self.assertEqual(args[6]['maxCapabilitiesPerRequest'], 7)
                return {'signature': 'signed'}

            def fresh_sample(selected, when):
                with lock(Path(directory) / 'operation.lock', timeout=1):
                    return '6' * 64 if selected == head else None

            patches = {'request_fields': (scope, head, ('frame',)),
                       'read_relay_installation': state,
                       'read_relay_recovery_floor': current,
                       'qualified_host_marker': (marker, None, None, None,
                                                 {'physicalDigest': marker['brokerPhysicalDigest']}),
                       'v2_marker': prior, 'read_key': b'k' * 32,
                       'RelayDenyPolicy': Policy,
                       'lineage_fields': ('lineage',),
                       '_genesis_bytes': b'{}',
                       'response': {'ok': True}}
            with ExitStack() as stack:
                for name, value in patches.items():
                    stack.enter_context(patch(MODULE + name, side_effect=value if callable(value) else None,
                                              return_value=None if callable(value) else value))
                stack.enter_context(patch(MODULE + 'sign_holder_lease', side_effect=signer))
                stack.enter_context(patch(MODULE + 'RELAY_F7_LEASE_PROTOCOL', 8))
                result = issue_holder_lease(Authority(), {}, request, b'k' * 32,
                    now, time.monotonic() + 5, lambda: None,
                    fresh_sample, verifier)
                self.assertEqual(result, {'ok': True})
                self.assertEqual(calls, ['verifier', 'signer'])
                calls.clear()
                change_on_verify[0] = True
                with self.assertRaisesRegex(ValueError, 'authority changed during verification'):
                    issue_holder_lease(Authority(), {}, request, b'k' * 32,
                        now, time.monotonic() + 5, lambda: None,
                        lambda *args: '6' * 64, verifier)
                self.assertEqual(calls, ['verifier'])
                changed[0] = False
                change_on_verify[0] = False
                calls.clear()
                with self.assertRaisesRegex(ValueError, 'broker status unavailable'):
                    issue_holder_lease(Authority(), {}, request, b'k' * 32,
                        now, time.monotonic() + 5, lambda: None,
                        lambda *args: None, verifier)
                self.assertEqual(calls, [])

                identity = {'publicKey': 'pinned-host-key', 'issuerKeyId': 'c' * 64}
                stack.enter_context(patch(MODULE + 'read_host_key_identity', return_value=identity))
                signed = stack.enter_context(patch(MODULE + 'sign_committed_batch',
                                                   return_value={'verified': True}))
                holders = [{'recipientDeviceId': 'c' * 64, 'capabilityDigest': 'e' * 64,
                            'clientNonce': 'd' * 64}]

                def verify_batch(*args):
                    self.assertEqual(args[2], identity['publicKey'])
                    self.assertEqual(args[9], holders)
                    if change_on_verify[0]:
                        changed[0] = True
                    return 'f' * 64

                def observe_batch():
                    observed = time.time_ns() // 1_000_000
                    return attest_committed_holder_batch(Authority(), scope, head, request['requesterId'],
                        request['requestId'], request['friendRequestDigest'], b'{}', 'a' * 64,
                        observed + 60000, holders, observed + 5000, time.monotonic() + 5,
                        lambda: None, verify_batch)

                self.assertEqual(observe_batch(), {'verified': True})
                self.assertEqual(signed.call_args.args[-3:-1], ('f' * 64, 1))
                change_on_verify[0] = True
                with self.assertRaisesRegex(ValueError, 'batch authority changed'):
                    observe_batch()
                signed.assert_called_once()


if __name__ == '__main__':
    unittest.main()
