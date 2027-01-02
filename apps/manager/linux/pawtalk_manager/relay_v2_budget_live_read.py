"""Private F8 read of the retained, authenticated F7 broker policy."""

import hmac
import re
import time

from .config import lock
from .controller import (_relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _remaining_relay_host_window)
from .relay_f7_lease_marker_migration import qualified_host_marker
from .relay_v2_budget_policy import split_digest
from .release import RELAY_F7_LEASE_PROTOCOL, read_relay_installation


REQUEST_DOMAIN = 'pawtalk-relay-v2-budget-live-read-request-v8'
RESPONSE_DOMAIN = 'pawtalk-relay-v2-budget-live-read-response-v8'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_FIELDS = {'version', 'binding', 'head', 'nonce', 'issuedAtMs', 'expiresAtMs', 'mac'}


def read_live_budget(authority, binding, request, secret, now_ms, deadline, require_live):
    if (not callable(require_live) or type(request) is not dict or set(request) != _FIELDS or
            type(request['version']) is not int or request['version'] != 1 or
            request['binding'] != binding or type(now_ms) is not int or
            type(request['issuedAtMs']) is not int or type(request['expiresAtMs']) is not int or
            not request['issuedAtMs'] <= now_ms < request['expiresAtMs'] <= request['issuedAtMs'] + 5000 or
            any(type(request[key]) is not str or _HEX64.fullmatch(request[key]) is None
                for key in ('nonce', 'mac')) or type(secret) is not bytes or len(secret) != 32 or
            secret == bytes(32)):
        raise ValueError('F8 live budget read unavailable')
    scope = _relay_host_binding_scope(binding, 'F8 live budget read')
    head = _relay_authority_head(request['head'])
    fields = (*scope, str(head['revision']), head['operation'], head['digest'],
              request['nonce'], str(request['issuedAtMs']), str(request['expiresAtMs']))
    if not hmac.compare_digest(request['mac'], _relay_host_mac(secret, REQUEST_DOMAIN, fields)):
        raise ValueError('F8 live budget read MAC changed')
    authority._require_admin()
    deadline = min(deadline, time.monotonic() +
                   (request['expiresAtMs'] - now_ms) / 1000)
    with lock(authority.lock_file,
              timeout=_remaining_relay_host_window(deadline, 'F8 live budget read')):
        require_live()
        floor = authority._read(binding['project'], binding['generation'],
                                require_artifact=True, relay_id=binding['relayId'])
        host = floor['authority']
        if (floor['minimumProtocol'] != RELAY_F7_LEASE_PROTOCOL or
                host['committed'] != head or host['pending'] is not None or
                host.get('quarantined') is True or host.get('reset') is not None or
                host.get('wipe') is not None or host.get('genesisAvailable') is True):
            raise ValueError('F8 live budget Host head changed')
        state = read_relay_installation(authority.directory)
        if state is None or state['project'] != binding['project']:
            raise ValueError('F8 live budget installation changed')
        marker, approved, _, max_envelope, checkpoint = qualified_host_marker(
            authority.directory, state, floor)
        if (marker['successor'] != head or marker['brokerPhysicalDigest'] !=
                checkpoint['physicalDigest']):
            raise ValueError('F8 live budget retained policy changed')
        # The original operator approval and stopped broker checkpoint are
        # authenticated independently by qualified_host_marker.
        policy = approved['policy']
        digest = approved['splitDigest']
        if digest != split_digest({'relayId': binding['relayId'],
                                   'generation': binding['generation']}, policy):
            raise ValueError('F8 live budget approval digest changed')
        if (type(max_envelope) is not str or re.fullmatch(r'[1-9][0-9]*', max_envelope) is None or
                int(max_envelope) > 256 * 1024):
            raise ValueError('F8 live budget envelope changed')
        require_live()
        _remaining_relay_host_window(deadline, 'F8 live budget read')
        if authority._read(binding['project'], binding['generation'],
                           require_artifact=True, relay_id=binding['relayId']) != floor:
            raise ValueError('F8 live budget Host changed before response')
        result = {'version': 1, 'nonce': request['nonce'], 'head': head,
                  'policy': policy, 'policyDigest': digest,
                  'maxEnvelopeBytes': max_envelope,
                  'physicalDigest': checkpoint['physicalDigest']}
        result['mac'] = _relay_host_mac(secret, RESPONSE_DOMAIN,
            (*fields, digest, result['maxEnvelopeBytes'], result['physicalDigest']))
        return result


__all__ = ['REQUEST_DOMAIN', 'RESPONSE_DOMAIN', 'read_live_budget']
