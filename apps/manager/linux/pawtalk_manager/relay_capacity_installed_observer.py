"""Closed-only capacity observation lane for an existing installed Host identity.

This never publishes OPEN or installs capacity policy. It lets the exact
Compose Server present fresh F/S/C evidence while Community remains available.
First identity creation requires a separate witnessed bootstrap protocol.
"""

from .relay_capacity_installed_identity import InstalledCapacityHostIdentity
from .relay_capacity_observation import CapacityObservationCache
from .relay_capacity_store import CapacityUnavailable
from .relay_capacity_wire import NeutralCapacityWire, neutral_runtime_ids


def installed_closed_observer_factory(control_root):
    identity = InstalledCapacityHostIdentity(control_root)
    identity.current_scope()

    def factory(process, binding, transport_key, runtime_id, session_nonce):
        scope = identity.current_scope()
        expected_runtime, expected_session = neutral_runtime_ids(binding, transport_key)
        if (scope['relayID'] != binding['relayId'] or
                scope['relayGeneration'] != binding['generation'] or
                (runtime_id, session_nonce) != (expected_runtime, expected_session)):
            raise CapacityUnavailable('Installed capacity observation scope changed')
        peer = process.peer

        def current_runtime(runtime, session, candidate_peer):
            if (runtime, session, candidate_peer) != (runtime_id, session_nonce, peer):
                return False
            try:
                process.require_live()
            except (OSError, ValueError):
                return False
            return True

        cache = CapacityObservationCache(identity.current_scope)
        return NeutralCapacityWire(transport_key, current_runtime, lambda _command: False,
                                   observation_cache=cache)

    return factory
