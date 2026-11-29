'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);

// The writer identity survives a route change. A prepared addressed envelope
// remains bound to the exact consent and route revision used for that attempt.
function nativeInteractiveScope(lease, sending) {
  const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = lease?.context ?? {};
  const { digest, sendRevision, receiveRevision } = lease?.routeBinding ?? {};
  const routeRevision = sending ? sendRevision : receiveRevision;
  if (![localProfileId, localDeviceId, peerProfileId, peerDeviceId, digest].every(isId) ||
      localProfileId === peerProfileId || !route || !Number.isSafeInteger(routeRevision) || routeRevision <= 0) return null;
  const address = sending ? [localProfileId, localDeviceId, peerProfileId, peerDeviceId]
    : [peerProfileId, peerDeviceId, localProfileId, localDeviceId];
  const [originProfileId, originDeviceId, recipientProfileId] = address;
  const originAuthorization = createHash('sha256').update(signatureFrame('pawtalk-friends-interactive-origin-v1',
    originProfileId, originDeviceId, recipientProfileId)).digest('hex');
  const recipientAuthorization = createHash('sha256').update(signatureFrame('pawtalk-friends-interactive-recipient-v1',
    digest, ...address, String(routeRevision))).digest('hex');
  const permission = Object.freeze({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, consentDigest: digest });
  return Object.freeze({ originAuthorization, recipientAuthorization, routeRevision, permission });
}

module.exports = { nativeInteractiveScope };
