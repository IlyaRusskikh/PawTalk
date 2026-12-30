'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { consentScope, readSharedCommunityConsent } = require('./friends-common-community-consent.cjs');
const { validSharedCommunityConsentAction, canonicalSharedCommunityConsentAction } =
  require('./friends-common-community-action.cjs');

const namespace = 'dm-common-community-local';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Shared Community local action unavailable');

function slot(scope, action) {
  if (!validSharedCommunityConsentAction(action) ||
      action.ownerFriendsProfileId !== scope.localProfileId ||
      action.peerFriendsProfileId !== scope.peerProfileId ||
      action.communityProfileId !== scope.communityProfileId ||
      action.serverId !== scope.serverId || action.cutoverDigest !== scope.cutoverDigest) throw invalid();
  return slotFor(scope, action);
}

function slotFor(scope, { relayId, generationId, friendsDeviceId }) {
  if (![relayId, generationId, friendsDeviceId].every(id)) throw invalid();
  return createHash('sha256').update(signatureFrame(namespace,
    scope.localProfileId, scope.peerProfileId, scope.serverId,
    scope.cutoverDigest, scope.communityProfileId, relayId, generationId,
    friendsDeviceId)).digest('hex');
}

// Store only after the pinned Relay has acknowledged this exact revision.
// A reply cannot by itself activate the card: the current protected consent
// and original friendship episode are checked in the same SQLCipher commit.
async function recordAcceptedLocalSharedCommunityAction(tx,
  { consent: scopeInput, action, episodeId, relayRevision, currentEpisode }) {
  if (typeof tx?.putState !== 'function' || typeof currentEpisode !== 'function' ||
      !id(episodeId) || !Number.isSafeInteger(relayRevision) || relayRevision < 1) throw invalid();
  const scope = consentScope(scopeInput);
  const key = slot(scope, action);
  const intent = await readSharedCommunityConsent(tx, scope);
  if (!intent || intent.episodeId !== episodeId || intent.revision !== relayRevision ||
      intent.revision !== action.revision || intent.state !== action.state ||
      (action.state === 'active' && await currentEpisode(tx, scope) !== episodeId)) throw invalid();
  const value = { version: 1, episodeId, action: canonicalSharedCommunityConsentAction(action) };
  const raw = Buffer.from(JSON.stringify(value));
  try { await tx.putState(namespace, key, raw); }
  finally { raw.fill(0); }
  return value;
}

async function readAcceptedLocalSharedCommunityAction(tx,
  { consent: scopeInput, relayId, generationId, friendsDeviceId, currentEpisode }) {
  if (typeof tx?.getState !== 'function' || typeof currentEpisode !== 'function' ||
      ![relayId, generationId, friendsDeviceId].every(id)) throw invalid();
  const scope = consentScope(scopeInput);
  const key = slotFor(scope, { relayId, generationId, friendsDeviceId });
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 4096) throw invalid();
    const value = JSON.parse(raw.toString('utf8'));
    const action = canonicalSharedCommunityConsentAction(value?.action);
    const intent = await readSharedCommunityConsent(tx, scope);
    if (value?.version !== 1 || !id(value?.episodeId) || !action ||
        JSON.stringify(value) !== JSON.stringify({ version: 1, episodeId: value.episodeId, action }) ||
        slot(scope, action) !== key ||
        action.state !== 'active' || !intent || intent.state !== 'active' ||
        intent.episodeId !== value.episodeId || intent.revision !== action.revision ||
        await currentEpisode(tx, scope) !== value.episodeId) return null;
    return { action, episodeId: value.episodeId };
  } catch { throw invalid(); }
  finally { raw.fill(0); }
}

module.exports = { recordAcceptedLocalSharedCommunityAction,
  readAcceptedLocalSharedCommunityAction };
