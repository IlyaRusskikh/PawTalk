'use strict';

const { verifyPrivateFriendRequest } = require('./friends-request-proof.cjs');
const { verifyPrivateFriendRequestV2 } = require('./friends-request-v2.cjs');

const v1 = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId',
  'issuedAtMs', 'expiresAtMs', 'signature'];
const v2 = ['version', 'requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId',
  'senderDeviceId', 'senderDeviceKey', 'senderRosterHead',
  'recipientDeviceId', 'recipientDeviceKey', 'decisionFloor', 'issuedAtMs', 'expiresAtMs',
  'deviceSignature', 'signature'];
function snapshotVersionedRequestProof(value) {
  const fields = value?.version === 2 ? v2 : v1;
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Reflect.ownKeys(value).length !== fields.length ||
      !fields.every(field => Object.hasOwn(value, field))) return null;
  return Object.freeze(Object.fromEntries(fields.map(field => [field, value[field]])));
}
async function verifyVersionedRequest({ proof, verifyRecipientDevice, verifySenderDevice, ...context }) {
  const exact = snapshotVersionedRequestProof(proof);
  if (!exact) return { status: 'malformed' };
  return exact.version === 2
    ? verifyPrivateFriendRequestV2({ proof: exact, verifyRecipientDevice, verifySenderDevice, ...context })
    : verifyPrivateFriendRequest({ proof: exact, ...context });
}
module.exports = { snapshotVersionedRequestProof, verifyVersionedRequest };
