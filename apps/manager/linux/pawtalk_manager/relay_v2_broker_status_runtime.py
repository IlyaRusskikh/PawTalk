"""One-use, process-local Host challenge for a live physical Relay broker sample."""

import hmac
import re
import secrets
from threading import Lock

from .controller import (_relay_authority_head, _relay_host_binding_scope,
                         _relay_host_mac, _require_relay_host_secret)


BEGIN_REQUEST_DOMAIN = 'pawtalk-relay-v2-broker-status-begin-request-v1'
BEGIN_RESPONSE_DOMAIN = 'pawtalk-relay-v2-broker-status-begin-response-v1'
FINISH_REQUEST_DOMAIN = 'pawtalk-relay-v2-broker-status-finish-request-v1'
FINISH_RESPONSE_DOMAIN = 'pawtalk-relay-v2-broker-status-finish-response-v1'
_HEX64 = re.compile(r'[a-f0-9]{64}\Z')
_BEGIN = {'version', 'binding', 'head', 'nonce', 'issuedAtMs', 'expiresAtMs', 'mac'}
_FINISH = _BEGIN | {'challenge', 'physicalDigest', 'brokerReady'}


def _scope(binding, request, now_ms, fields):
    expected = _relay_host_binding_scope(binding, 'live broker status')
    if (type(request) is not dict or set(request) != fields or
            type(request['version']) is not int or request['version'] != 1 or
            request['binding'] != binding or type(now_ms) is not int or
            type(request['issuedAtMs']) is not int or
            type(request['expiresAtMs']) is not int or
            not 0 < request['issuedAtMs'] <= now_ms < request['expiresAtMs'] <= 2**53-1 or
            request['expiresAtMs'] - request['issuedAtMs'] > 5000 or
            any(type(request[name]) is not str or _HEX64.fullmatch(request[name]) is None
                for name in ('nonce', 'mac'))):
        raise ValueError('Invalid live broker status request')
    return expected, _relay_authority_head(request['head'])


def _begin_fields(binding, request, now_ms):
    expected, head = _scope(binding, request, now_ms, _BEGIN)
    return (*expected, str(head['revision']), head['operation'], head['digest'],
            request['nonce'], str(request['issuedAtMs']), str(request['expiresAtMs']))


def _finish_fields(binding, request, now_ms):
    expected, head = _scope(binding, request, now_ms, _FINISH)
    if (any(type(request[name]) is not str or _HEX64.fullmatch(request[name]) is None
            for name in ('challenge', 'physicalDigest')) or request['brokerReady'] is not True):
        raise ValueError('Invalid live broker physical status')
    return (*expected, str(head['revision']), head['operation'], head['digest'],
            request['nonce'], request['challenge'], str(request['issuedAtMs']),
            str(request['expiresAtMs']), request['physicalDigest'], '1')


class LiveBrokerStatus:
    """One pending challenge and one consumable result for one pinned runtime."""

    def __init__(self, binding, secret, require_current):
        _relay_host_binding_scope(binding, 'live broker status')
        _require_relay_host_secret(secret, 'live broker status')
        if not callable(require_current):
            raise ValueError('Current Host broker predicate is required')
        self.binding = dict(binding)
        self.secret = secret
        self.require_current = require_current
        self.lock = Lock()
        self.pending = None
        self.ready = None

    def begin(self, request, now_ms):
        fields = _begin_fields(self.binding, request, now_ms)
        if not hmac.compare_digest(request['mac'],
                _relay_host_mac(self.secret, BEGIN_REQUEST_DOMAIN, fields)):
            raise ValueError('Invalid live broker begin MAC')
        physical = self.require_current(request['head'])
        if type(physical) is not str or _HEX64.fullmatch(physical) is None:
            raise ValueError('Host broker physical checkpoint unavailable')
        with self.lock:
            if self.pending is not None and now_ms < self.pending['expiresAtMs']:
                raise ValueError('Another live broker challenge is pending')
            challenge = secrets.token_hex(32)
            expires = min(request['expiresAtMs'], now_ms + 5000)
            if expires <= now_ms:
                raise ValueError('Live broker challenge expired')
            result = {'version': 1, 'nonce': request['nonce'], 'challenge': challenge,
                      'expiresAtMs': expires}
            result['mac'] = _relay_host_mac(self.secret, BEGIN_RESPONSE_DOMAIN,
                                           (*fields, challenge, str(expires)))
            self.pending = {'request': request, 'challenge': challenge,
                            'expiresAtMs': expires, 'physicalDigest': physical}
            self.ready = None
            return result

    def finish(self, request, now_ms):
        # Keep verification and publication in one critical section. Otherwise
        # another begin can replace pending before an older finish sets ready.
        with self.lock:
            pending = self.pending
            self.pending = None
            self.ready = None
            fields = _finish_fields(self.binding, request, now_ms)
            if (pending is None or now_ms >= pending['expiresAtMs'] or
                    request['head'] != pending['request']['head'] or
                    request['nonce'] != pending['request']['nonce'] or
                    request['challenge'] != pending['challenge'] or
                    request['issuedAtMs'] != pending['request']['issuedAtMs'] or
                    request['expiresAtMs'] != pending['expiresAtMs'] or
                    request['physicalDigest'] != pending['physicalDigest'] or
                    not hmac.compare_digest(request['mac'],
                        _relay_host_mac(self.secret, FINISH_REQUEST_DOMAIN, fields))):
                raise ValueError('Live broker challenge changed')
            physical = self.require_current(request['head'])
            if physical != pending['physicalDigest']:
                raise ValueError('Live broker Host checkpoint changed')
            result = {'version': 1, 'nonce': request['nonce'],
                      'challenge': request['challenge'], 'physicalDigest': physical,
                      'brokerReady': True}
            result['mac'] = _relay_host_mac(self.secret, FINISH_RESPONSE_DOMAIN, fields)
            self.ready = {'head': request['head'], 'physicalDigest': physical,
                          'expiresAtMs': pending['expiresAtMs']}
            return result

    def consume_head(self, head, now_ms):
        """Take one sample before acquiring the Host operation lock."""
        with self.lock:
            ready = self.ready
            self.ready = None
        if (ready is None or type(now_ms) is not int or now_ms >= ready['expiresAtMs'] or
                ready['head'] != head):
            return None
        return ready['physicalDigest']

    def consume(self, head, physical, now_ms):
        taken = self.consume_head(head, now_ms)
        return taken is not None and taken == physical

    def close(self):
        with self.lock:
            self.pending = None
            self.ready = None
