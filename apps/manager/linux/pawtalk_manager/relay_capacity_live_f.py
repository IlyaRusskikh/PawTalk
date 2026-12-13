"""One-use live-F witness for explicit first Host capacity identity creation.

Only the existing, pidfd-bound Relay authority exchange can feed this latch.
It does not create identity, policy, S/C, or a Relay command automatically.
"""

import hmac
from threading import Lock
from time import monotonic, time_ns

from . import controller
from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
from .relay_capacity_store import CapacityUnavailable


class LiveRelayFObservation:
    def __init__(self, binding, secret, process, *, clock=monotonic):
        controller._relay_host_binding_scope(binding, 'capacity identity')
        controller._require_relay_host_secret(secret, 'capacity identity')
        if not callable(getattr(process, 'require_live', None)) or not callable(clock):
            raise CapacityUnavailable('Exact live Relay process is required')
        self.binding = dict(binding)
        self.secret = secret
        self.process = process
        self.clock = clock
        self._lock = Lock()
        self._observed = None
        self._used_nonces = {}

    def record_authenticated_exchange(self, request_data, response_data):
        """Latch only a successful existing Host response after socket sendall."""
        self.process.require_live()
        operation, request = controller._decode_relay_host_request(request_data)
        now_ms = time_ns() // 1_000_000
        if operation == 'observe':
            _, head, fields, remaining_ms = controller._verify_relay_observation_request(
                self.binding, request, self.secret, now_ms)
            response = controller.loads(response_data.decode('utf-8'))
            expected = controller._relay_host_mac(self.secret, controller._RESPONSE_DOMAIN, fields)
            if (type(response) is not dict or response.keys() != {'mac'} or
                    not controller._relay_observation_matches(response['mac'], r'[a-f0-9]{64}') or
                    not hmac.compare_digest(response['mac'], expected)):
                raise CapacityUnavailable('Unverified Relay F observation response')
            policy_digest = None
        elif operation == 'deny-policy-capabilities':
            _, fields, remaining_ms = controller._verify_relay_deny_policy_request(
                operation, self.binding, request, self.secret, now_ms)
            head = controller._relay_authority_head(request['head'])
            response = controller.loads(response_data.decode('utf-8'))
            if (type(response) is not dict or response.keys() != {'version', 'status', 'policyDigest', 'mac'}
                    or response['version'] != controller._DENY_POLICY_VERSION
                    or response['status'] != 'available'
                    or not controller._relay_observation_matches(response['policyDigest'], r'[a-f0-9]{64}') or
                    not controller._relay_observation_matches(response['mac'], r'[a-f0-9]{64}')):
                raise CapacityUnavailable('Unverified Relay deny policy capability')
            expected = controller._relay_host_mac(self.secret,
                'pawtalk-relay-host-deny-policy-capabilities-response-v1',
                (*fields, 'available', response['policyDigest']))
            if not hmac.compare_digest(response['mac'], expected):
                raise CapacityUnavailable('Unverified Relay deny policy capability response')
            policy_digest = response['policyDigest']
        else:
            raise CapacityUnavailable('Relay exchange cannot witness live F')
        if remaining_ms <= 0 or remaining_ms > 5000:
            raise CapacityUnavailable('Relay F observation expired')
        self.process.require_live()
        with self._lock:
            now = self.clock()
            self._used_nonces = {nonce: expires for nonce, expires in self._used_nonces.items()
                                 if expires > now}
            if request['nonce'] in self._used_nonces:
                raise CapacityUnavailable('Relay F observation nonce was reused')
            if len(self._used_nonces) >= 256:
                raise CapacityUnavailable('Relay F observation capacity is exhausted')
            expires = now + remaining_ms / 1000
            self._used_nonces[request['nonce']] = expires
            self._observed = (dict(head), expires, operation, policy_digest)

    def initialize_fresh(self, control_root):
        """Explicit Host operation; never called by the supervisor startup path."""
        with self._lock:
            observed = self._observed
            self._observed = None
        if observed is None:
            raise CapacityUnavailable('No unspent live Server F observation')
        head, expires, operation, policy_digest = observed

        def verified_live_f(floor, candidate):
            if self.clock() >= expires or candidate != head or floor['project'] != self.binding['project']:
                return False
            authority = floor['authority']
            if (authority.get('relayId') != self.binding['relayId'] or
                    authority.get('generation') != self.binding['generation'] or
                    authority.get('pending') is not None or authority.get('committed') != head or
                    (floor['minimumProtocol'] >= controller.RELAY_DENY_POLICY_PROTOCOL) !=
                    (operation == 'deny-policy-capabilities')):
                return False
            if operation == 'deny-policy-capabilities':
                # This callback runs under Host operation.lock. Re-read only
                # local protected Host evidence: no Server IPC or fresh wire
                # exchange can occur inside the identity transaction.
                from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS, deny_policy_digest
                from .relay_deny_policy_bootstrap import read_key
                try:
                    key = read_key(control_root)
                    if key is None:
                        return False
                    policy = RelayDenyPolicy(control_root, self.binding['project'],
                                             self.binding['relayId'], key, max_rows=_MAX_ROWS)
                    state = policy._read()
                    policy._require_confirmed_anchor(self.binding['generation'], head)
                    if (state['generation'] != self.binding['generation'] or state['head'] != head or
                            state['pending'] is not None or deny_policy_digest(state['rows']) != policy_digest):
                        return False
                except (OSError, ValueError, KeyError, TypeError):
                    return False
            try:
                self.process.require_live()
            except (OSError, ValueError):
                return False
            return self.clock() < expires

        return InstalledCapacityHostIdentity.initialize_fresh(control_root, verified_live_f)
