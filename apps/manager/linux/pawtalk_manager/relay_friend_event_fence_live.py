"""Disabled live Host challenge for an opaque F7 friend-event fence.

Only a caller holding the pinned Server session, CLEAN7 floor and fresh broker
evidence may use these frames. No Host signature or public route is issued here.
"""

import hmac
import secrets
from threading import Lock

from .controller import _relay_host_mac, _require_relay_host_secret
from .relay_friend_event_fence_wire import _fields, _hex


_DOMAIN = 'pawtalk-relay-friend-event-fence-live-'
_BEGIN = {'version', 'binding', 'scope', 'head', 'lineage', 'requesterId',
          'requestId', 'eventDigest', 'nonce', 'issuedAtMs', 'expiresAtMs', 'mac'}
_FINISH = _BEGIN.union({'challenge', 'decisionHeadDigest', 'currentDecisionHeadDigest',
                        'audienceDigest', 'phase', 'receiptCount', 'receiptsRoot', 'evidenceDigest'})


def begin(request, secret, now_ms, *, challenge=None):
    _require_relay_host_secret(secret, 'event fence live')
    if (type(request) is not dict or set(request) != _BEGIN or not _hex(request['mac'])
            or type(now_ms) is not int or not request['issuedAtMs'] <= now_ms < request['expiresAtMs']):
        raise ValueError('Invalid event fence begin')
    fields = _fields(request)
    wanted = _relay_host_mac(secret, _DOMAIN + 'begin-request-v1', fields)
    if not hmac.compare_digest(wanted, request['mac']):
        raise ValueError('Invalid event fence begin MAC')
    challenge = challenge or secrets.token_hex(32)
    deadline = min(request['expiresAtMs'], now_ms + 4000)
    if not _hex(challenge) or deadline <= now_ms:
        raise ValueError('Invalid event fence Host challenge')
    receipt = {'version': 1, 'nonce': request['nonce'], 'challenge': challenge,
               'expiresAtMs': deadline,
               'mac': _relay_host_mac(secret, _DOMAIN + 'begin-response-v1',
                                      (*fields, challenge, str(deadline)))}
    pending = {'begin': request, 'challenge': challenge, 'deadline': deadline,
               'active': True, '_lock': Lock()}
    return receipt, pending


def finish(request, pending, secret, now_ms):
    _require_relay_host_secret(secret, 'event fence live')
    if type(pending) is not dict or type(pending.get('_lock')) is not type(Lock()):
        raise ValueError('Event fence Host challenge unavailable')
    with pending['_lock']:
        if pending.get('active') is not True:
            raise ValueError('Event fence Host challenge unavailable')
        pending['active'] = False  # malformed/replayed replies also consume
    begin_request = pending['begin']
    if (type(request) is not dict or set(request) != _FINISH or not _hex(request['mac'])
            or type(now_ms) is not int or not begin_request['issuedAtMs'] <= now_ms < pending['deadline']
            or request['expiresAtMs'] != pending['deadline']
            or request['challenge'] != pending['challenge']
            or any(request[name] != begin_request[name] for name in _BEGIN - {'mac', 'expiresAtMs'})
            or request['phase'] != 'COMPLETE'):
        raise ValueError('Invalid event fence finish')
    evidence = {name: request[name] for name in _FINISH - _BEGIN - {'challenge'}}
    fields = (*_fields(request, True)[:-7], request['challenge'], *_fields(request, True)[-7:])
    if not hmac.compare_digest(request['mac'], _relay_host_mac(secret, _DOMAIN + 'finish-request-v1', fields)):
        raise ValueError('Invalid event fence finish MAC')
    receipt = {'version': 1, 'nonce': request['nonce'], 'challenge': request['challenge'],
               'evidenceDigest': request['evidenceDigest'],
               'mac': _relay_host_mac(secret, _DOMAIN + 'finish-response-v1', fields)}
    return evidence, receipt


__all__ = ['begin', 'finish']
