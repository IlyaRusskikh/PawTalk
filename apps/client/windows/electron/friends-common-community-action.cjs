'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');

const fields = ['version', 'serverId', 'cutoverDigest', 'relayId', 'generationId',
  'ownerFriendsProfileId', 'peerFriendsProfileId', 'friendsDeviceId', 'friendsRosterHead',
  'communityProfileId', 'communityDeviceId', 'grantId', 'purpose', 'state', 'revision',
  'issuedAtMs', 'expiresAtMs', 'friendsSignature', 'communitySignature'];
const hex64 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const exact = value => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === fields.slice().sort().join(',');

function sharedCommunityConsentFrame(action) {
  if (!exact(action) || action.version !== 1 || action.purpose !== 'shared-community-card-v1' ||
      !['active', 'revoked'].includes(action.state) ||
      !/^[a-f0-9]{32}$/.test(action.serverId) ||
      !['cutoverDigest', 'relayId', 'generationId', 'ownerFriendsProfileId',
        'peerFriendsProfileId', 'friendsDeviceId', 'friendsRosterHead',
        'communityProfileId'].every(key => hex64(action[key])) ||
      action.ownerFriendsProfileId === action.peerFriendsProfileId ||
      !positive(action.revision) || !positive(action.issuedAtMs) ||
      !positive(action.expiresAtMs) || action.expiresAtMs <= action.issuedAtMs ||
      (action.state === 'active' ? !hex64(action.communityDeviceId) ||
        typeof action.grantId !== 'string' || action.grantId.length < 1 ||
        action.grantId.length > 128 : action.communityDeviceId !== '' || action.grantId !== '')) return null;
  return signatureFrame('pawtalk-shared-community-consent-v1', String(action.version),
    action.serverId, action.cutoverDigest, action.relayId, action.generationId,
    action.ownerFriendsProfileId, action.peerFriendsProfileId,
    action.friendsDeviceId, action.friendsRosterHead, action.communityProfileId,
    action.communityDeviceId, action.grantId, action.purpose, action.state,
    String(action.revision), String(action.issuedAtMs), String(action.expiresAtMs));
}

function validSharedCommunityConsentAction(action) {
  if (!sharedCommunityConsentFrame(action) || typeof action.friendsSignature !== 'string' ||
      !/^[A-Za-z0-9_-]{86}$/.test(action.friendsSignature)) return false;
  if (action.state === 'revoked') return action.communitySignature === '';
  return typeof action.communitySignature === 'string' &&
    /^[A-Za-z0-9_-]{86}$/.test(action.communitySignature);
}

function canonicalSharedCommunityConsentAction(action) {
  if (!validSharedCommunityConsentAction(action)) return null;
  return Object.fromEntries(fields.map(field => [field, action[field]]));
}

module.exports = { sharedCommunityConsentFrame, validSharedCommunityConsentAction,
  canonicalSharedCommunityConsentAction };
