"""Guarded Linux Host issuer for one exact, current F8 holder lease."""

import time

from .config import lock
from .controller import _remaining_relay_host_window
from .relay_deny_policy import RelayDenyPolicy, _MAX_ROWS
from .relay_deny_policy_bootstrap import read_key
from .relay_f7_lease_marker_migration import qualified_host_marker
from .relay_community_disclosure_attestation import read_host_key_identity
from .relay_friend_decision_holder_lease import sign_committed_batch, sign_holder_lease
from .relay_friend_decision_holder_lease_runtime import _genesis_bytes, request_fields, response
from .relay_friend_decision_runtime import lineage_fields
from .relay_v2_budget_migration import _marker as v2_marker
from .release import (RELAY_F7_LEASE_PROTOCOL, read_relay_installation,
                      read_relay_recovery_floor)


def issue_holder_lease(authority, binding, request, secret, now_ms, deadline,
                       require_live, consume_broker_status, verifier):
    """Issue only after one fresh physical sample and a pinned Server read."""
    if not all(callable(item) for item in
                   (require_live, consume_broker_status, verifier)):
        raise ValueError('F8 holder lease runtime unavailable')
    authority._require_admin()
    scope, head, fields = request_fields(binding, request, secret, now_ms)
    # finish takes status.lock before operation.lock. Consume here so issuer
    # never acquires those locks in the opposite order.
    sampled_physical = consume_broker_status(head, now_ms)
    if sampled_physical is None:
        raise ValueError('F8 holder lease live broker status unavailable')
    deadline = min(deadline, time.monotonic() +
                   (request['expiresAtMs'] - now_ms) / 1000)
    with lock(authority.lock_file,
              timeout=_remaining_relay_host_window(deadline, 'F8 holder lease')):
        require_live()
        current = authority._read(scope['project'], scope['generationId'],
                                  require_artifact=True, relay_id=scope['relayId'])
        host = current['authority']
        if (current['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL or
                host['committed'] != head or host['pending'] is not None or
                host.get('quarantined') is True or host.get('genesisAvailable') is True or
                host.get('reset') is not None or host.get('wipe') is not None):
            raise ValueError('F8 holder lease Host floor changed')
        state = read_relay_installation(authority.directory)
        floor = read_relay_recovery_floor(authority.directory)
        if (state is None or state['project'] != scope['project'] or floor is None or
                floor != current):
            raise ValueError('F8 holder lease installation changed')
        marker, _, _, _, checkpoint = qualified_host_marker(authority.directory,
                                                              state, floor, live=True)
        prior = v2_marker(authority.directory, state, floor)
        if (prior is None or prior['successor'] != marker['predecessor'] or
                marker['brokerPhysicalDigest'] != checkpoint['physicalDigest']):
            raise ValueError('F8 holder lease lineage changed')
        lineage = {'predecessorHead': prior['predecessor'],
                   'transitionHead': prior['successor'],
                   'approvalDigest': prior['approvalDigest']}
        lineage_fields(lineage, head)
        key = read_key(authority.directory)
        if key is None:
            raise ValueError('F8 holder lease deny policy unavailable')
        policy = RelayDenyPolicy(authority.directory, scope['project'],
                                 scope['relayId'], key, max_rows=_MAX_ROWS)
        protected = policy._read()
        policy._require_confirmed_anchor(scope['generationId'], head)
        if (protected['generation'] != scope['generationId'] or
                protected['head'] != head or protected['pending'] is not None or
                marker['denyPolicyDigest'] != protected['policyDigest']):
            raise ValueError('F8 holder lease policy changed')
        if sampled_physical != marker['brokerPhysicalDigest']:
            raise ValueError('F8 holder lease physical broker changed')
        genesis = _genesis_bytes(request['genesisBytes'])
        decision, holder, audience, holder_expiry = verifier(
            scope, head, request['requesterId'], request['requestId'],
            request['friendRequestDigest'], genesis, request['holderDeviceId'],
            request['clientNonce'], now_ms)
        require_live()
        _remaining_relay_host_window(deadline, 'F8 holder lease')
        fresh = authority._read(scope['project'], scope['generationId'],
                                require_artifact=True, relay_id=scope['relayId'])
        if (fresh != current or policy._read() != protected or
                read_relay_installation(authority.directory) != state):
            raise ValueError('F8 holder lease authority changed during verification')
        if qualified_host_marker(authority.directory, state, fresh, live=True)[0] != marker:
            raise ValueError('F8 holder lease marker changed during verification')
        approved = marker['f7Budget']
        if audience > approved['maxAudienceCount']:
            raise ValueError('F8 holder lease audience exceeds Host budget')
        budget = {'audienceCount': audience,
                  'maxCapabilitiesPerRequest': 3 + 2 * audience,
                  'maxEventsPerCapability': approved['maxEventsPerCapability'],
                  'maxEnvelopeBytes': approved['maxEnvelopeBytes'],
                  'maxReservedBytes': (3 + 2 * audience) *
                                      approved['maxEventsPerCapability'] *
                                      approved['maxEnvelopeBytes'],
                  'maxCapabilityLifetimeMs': approved['maxCapabilityLifetimeMs']}
        issued = time.time_ns() // 1_000_000
        expires = min(holder_expiry, issued + 30000,
                      request['expiresAtMs'] + 30000)
        artifact = sign_holder_lease(authority.directory, scope, head, lineage,
                                     decision, holder, budget,
                                     request['capabilityDigest'], request['clientNonce'],
                                     issued, expires, now_ms=issued)
        require_live()
        _remaining_relay_host_window(deadline, 'F8 holder lease')
        if (time.time_ns() // 1_000_000 >= request['expiresAtMs'] or
                time.time_ns() // 1_000_000 >= expires):
            raise ValueError('F8 holder lease expired before response')
        if (authority._read(scope['project'], scope['generationId'],
                            require_artifact=True, relay_id=scope['relayId']) != current or
                policy._read() != protected or
                qualified_host_marker(authority.directory, state, current, live=True)[0] != marker):
            raise ValueError('F8 holder lease authority changed before response')
        return response(request, fields, secret, artifact)


def attest_committed_holder_batch(authority, scope, head, requester_id, request_id, request_digest,
                                  genesis_bytes, client_nonce, expires_at_ms, holders, proof_expiry,
                                  deadline, require_live, verifier):
    """Private post-commit check. No lease issuance, mutation or bearer transfer."""
    authority._require_admin()
    now = time.time_ns() // 1_000_000
    if (type(proof_expiry) is not int or type(expires_at_ms) is not int or
            not now < proof_expiry <= min(now + 5000, expires_at_ms)):
        raise ValueError('F8 holder batch observation expired')
    deadline = min(deadline, time.monotonic() + (proof_expiry - now) / 1000)
    with lock(authority.lock_file, timeout=_remaining_relay_host_window(deadline, 'F8 holder batch')):
        require_live()
        current = authority._read(scope['project'], scope['generationId'], require_artifact=True,
                                  relay_id=scope['relayId'])
        host = current['authority']
        state = read_relay_installation(authority.directory)
        if (current['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL or host['committed'] != head or
                host['pending'] is not None or any(host.get(name) for name in
                    ('quarantined', 'genesisAvailable', 'reset', 'wipe')) or
                state is None or state['project'] != scope['project']):
            raise ValueError('F8 holder batch Host scope changed')
        marker = qualified_host_marker(authority.directory, state, current, live=True)[0]
        key = read_key(authority.directory)
        if key is None:
            raise ValueError('F8 holder batch deny policy unavailable')
        policy = RelayDenyPolicy(authority.directory, scope['project'], scope['relayId'], key, max_rows=_MAX_ROWS)
        protected = policy._read()
        policy._require_confirmed_anchor(scope['generationId'], head)
        if (protected['generation'] != scope['generationId'] or protected['head'] != head or
                protected['pending'] is not None or protected['policyDigest'] != marker['denyPolicyDigest']):
            raise ValueError('F8 holder batch policy changed')
        identity = read_host_key_identity(authority.directory)

        def recheck():
            require_live()
            _remaining_relay_host_window(deadline, 'F8 holder batch')
            if (authority._read(scope['project'], scope['generationId'], require_artifact=True,
                                relay_id=scope['relayId']) != current or policy._read() != protected or
                    read_relay_installation(authority.directory) != state or
                    qualified_host_marker(authority.directory, state, current, live=True)[0] != marker or
                    time.time_ns() // 1_000_000 >= proof_expiry):
                raise ValueError('F8 holder batch authority changed')

        digest = verifier(scope, head, identity['publicKey'], requester_id, request_id, request_digest,
                          genesis_bytes, client_nonce, expires_at_ms, holders, now)
        recheck()
        artifact = sign_committed_batch(authority.directory, identity, scope, head, requester_id, request_id,
                                        request_digest, client_nonce, digest, len(holders), proof_expiry)
        recheck()
        return artifact


__all__ = ['issue_holder_lease', 'attest_committed_holder_batch']
