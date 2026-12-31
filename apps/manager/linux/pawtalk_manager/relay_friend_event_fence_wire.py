"""Disabled F7 Host read contract for an opaque friend-decision event fence.

This module authenticates a pinned Server worker result. It does not issue a
Host attestation or enable an event route.
"""

import hmac
import json
import re
import secrets

from .controller import (_relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _require_relay_host_secret)
from .relay_community_disclosure_attestation import _scope
from .relay_community_disclosure_verify import _unique_pairs


_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_REQUEST = {'version', 'binding', 'scope', 'head', 'lineage', 'requesterId',
            'requestId', 'eventDigest', 'nonce', 'key', 'issuedAtMs', 'expiresAtMs', 'mac'}
_EVIDENCE = {'decisionHeadDigest', 'currentDecisionHeadDigest', 'audienceDigest',
             'phase', 'receiptCount', 'receiptsRoot', 'evidenceDigest'}
_RESPONSE = _REQUEST.difference({'key'}).union(_EVIDENCE)
_DOMAIN = 'pawtalk-relay-friend-event-fence-host-read-'
FRAME_LIMIT = 8192


def _hex(value):
    return type(value) is str and _HEX64.fullmatch(value) is not None


def _lineage(value, head):
    if type(value) is not dict or set(value) != {'predecessorHead', 'transitionHead', 'approvalDigest'}:
        raise ValueError('Invalid event fence lineage')
    predecessor = _relay_authority_head(value['predecessorHead'])
    transition = _relay_authority_head(value['transitionHead'])
    if (transition['revision'] != predecessor['revision'] + 1
            or transition['operation'] == predecessor['operation']
            or head['revision'] < transition['revision'] or not _hex(value['approvalDigest'])):
        raise ValueError('Invalid event fence transition')
    return predecessor, transition, value['approvalDigest']


def _fields(frame, response=False):
    binding = _relay_host_binding_scope(frame['binding'], 'event fence')
    scope = _scope(frame['scope'])
    if (scope['project'] != binding[0] or scope['relayId'] != binding[1]
            or scope['generationId'] != binding[2]):
        raise ValueError('Event fence scope changed')
    head = _relay_authority_head(frame['head'])
    predecessor, transition, approval = _lineage(frame['lineage'], head)
    if (type(frame['version']) is not int or frame['version'] != 1
            or not all(_hex(frame[name]) for name in ('requesterId', 'requestId', 'eventDigest', 'nonce'))
            or type(frame['issuedAtMs']) is not int or type(frame['expiresAtMs']) is not int
            or frame['issuedAtMs'] <= 0 or frame['expiresAtMs'] > 2**53 - 1
            or not 0 < frame['expiresAtMs'] - frame['issuedAtMs'] <= 5000):
        raise ValueError('Invalid event fence request')
    fields = (*binding, *(scope[name] for name in ('project', 'serverId', 'cutoverDigest', 'relayId', 'generationId')),
              str(head['revision']), head['operation'], head['digest'],
              str(predecessor['revision']), predecessor['operation'], predecessor['digest'],
              str(transition['revision']), transition['operation'], transition['digest'], approval,
              frame['requesterId'], frame['requestId'], frame['eventDigest'], frame['nonce'],
              str(frame['issuedAtMs']), str(frame['expiresAtMs']))
    if response:
        if (not all(_hex(frame[name]) for name in ('decisionHeadDigest', 'currentDecisionHeadDigest',
                                                'audienceDigest', 'receiptsRoot', 'evidenceDigest'))
                or frame['phase'] not in ('PENDING', 'COMPLETE', 'CLOSED')
                or type(frame['receiptCount']) is not int or not 0 <= frame['receiptCount'] <= 17
                or frame['phase'] == 'COMPLETE' and frame['receiptCount'] == 0):
            raise ValueError('Invalid event fence evidence')
        fields += (*(frame[name] for name in ('decisionHeadDigest', 'currentDecisionHeadDigest',
                                             'audienceDigest', 'phase')),
                   str(frame['receiptCount']), frame['receiptsRoot'], frame['evidenceDigest'])
    return fields


def make_request(binding, scope, head, lineage, requester_id, request_id, event_digest,
                 secret, now_ms, *, nonce=None):
    _require_relay_host_secret(secret, 'event fence')
    request = {'version': 1, 'binding': dict(binding), 'scope': dict(scope), 'head': dict(head),
               'lineage': dict(lineage), 'requesterId': requester_id, 'requestId': request_id,
               'eventDigest': event_digest, 'nonce': nonce or secrets.token_hex(32),
               'key': secret.hex(), 'issuedAtMs': now_ms, 'expiresAtMs': now_ms + 5000}
    if type(now_ms) is not int or now_ms <= 0 or now_ms > 2**53 - 5001:
        raise ValueError('Invalid event fence deadline')
    request['mac'] = _relay_host_mac(secret, _DOMAIN + 'request-v1', _fields(request))
    return request


def encode_request(request):
    if type(request) is not dict or set(request) != _REQUEST or not _hex(request['mac']):
        raise ValueError('Invalid event fence frame')
    _fields(request)
    raw = json.dumps(request, separators=(',', ':'), sort_keys=True).encode('ascii') + b'\n'
    if len(raw) > FRAME_LIMIT:
        raise ValueError('Event fence frame too large')
    return raw


def decode_response(raw):
    if type(raw) is not bytes or not 1 < len(raw) <= FRAME_LIMIT or raw[-1:] != b'\n':
        raise ValueError('Invalid event fence reply frame')
    try:
        response = json.loads(raw[:-1], object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, ValueError) as error:
        raise ValueError('Invalid event fence reply JSON') from error
    if type(response) is not dict or set(response) != _RESPONSE:
        raise ValueError('Invalid event fence reply fields')
    return response


def verify_response(request, response, secret, now_ms, consume_nonce):
    """Consume the Host nonce before releasing authenticated evidence.

    The caller owns a process-bound one-use nonce store and rechecks the CLEAN7
    Host floor, live broker and pinned Server after this function returns.
    """
    _require_relay_host_secret(secret, 'event fence')
    if (type(request) is not dict or set(request) != _REQUEST or
            type(response) is not dict or set(response) != _RESPONSE or
            type(now_ms) is not int or not request['issuedAtMs'] <= now_ms < request['expiresAtMs'] or
            any(response[name] != request[name] for name in _REQUEST - {'key', 'mac'}) or
            response['phase'] != 'COMPLETE' or not _hex(request['mac']) or not _hex(response['mac']) or
            request['key'] != secret.hex()):
        raise ValueError('Event fence worker reply changed')
    request_mac = _relay_host_mac(secret, _DOMAIN + 'request-v1', _fields(request))
    response_mac = _relay_host_mac(secret, _DOMAIN + 'response-v1', _fields(response, True))
    if (not hmac.compare_digest(request['mac'], request_mac)
            or not hmac.compare_digest(response['mac'], response_mac)
            or not callable(consume_nonce) or consume_nonce(request['nonce']) is not True):
        raise ValueError('Event fence worker proof changed')
    return {name: response[name] for name in _EVIDENCE}


__all__ = ['make_request', 'encode_request', 'decode_response', 'verify_response']
