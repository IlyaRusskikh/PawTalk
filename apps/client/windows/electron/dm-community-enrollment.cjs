'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');

const exactFields = [
  ['serverId', 32], ['cutoverDigest', 64],
  ['communityProfileId', 64], ['communityDeviceId', 64], ['communitySessionId', 32],
  ['relayAudience', 64], ['relayGeneration', 64],
  ['friendsProfileId', 64], ['friendsDeviceId', 64], ['friendsRosterHead', 64],
];
const fields = ['communityApi', ...exactFields.map(([field]) => field), 'nonce', 'expiresAt', 'grantExpiresAt'];
const hex = (value, width) => typeof value === 'string' && value.length === width && !/[^a-f0-9]/.test(value);
const deadline = value => Number.isSafeInteger(value) && value > 0;

// This is the existing Go enrollment frame, restricted to a verified API 3
// Community session. The expected scope and policy come from trusted UI/main.
function prepareCommunityRelayEnrollment({ expected, intent, nowMs, maxIntentMs, maxGrantMs }) {
  if (!intent || typeof intent !== 'object' || Array.isArray(intent) ||
      Object.keys(intent).length !== fields.length || !fields.every(field => Object.hasOwn(intent, field)) ||
      ![nowMs, maxIntentMs, maxGrantMs].every(deadline)) return null;
  const exact = Object.freeze(Object.fromEntries(fields.map(field => [field, intent[field]])));
  if (exact.communityApi !== 3 || expected?.communityApi !== 3 ||
      !exactFields.every(([field, width]) => hex(exact[field], width) && exact[field] === expected[field]) ||
      !hex(exact.nonce, 64) || ![exact.expiresAt, exact.grantExpiresAt].every(deadline) ||
      exact.expiresAt <= nowMs || exact.expiresAt - nowMs > maxIntentMs ||
      exact.grantExpiresAt <= exact.expiresAt || exact.grantExpiresAt - nowMs > maxGrantMs) return null;
  const frame = signatureFrame('pawtalk-community-relay-enrollment-prototype-v1',
    ...fields.map(field => String(exact[field])));
  return { intent: exact, frame };
}

module.exports = { prepareCommunityRelayEnrollment };
