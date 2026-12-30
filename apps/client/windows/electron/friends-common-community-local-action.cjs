'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { consentScope, readSharedCommunityConsent } = require('./friends-common-community-consent.cjs');
const { validSharedCommunityConsentAction, canonicalSharedCommunityConsentAction } =
  require('./friends-common-community-action.cjs');

const namespace = 'dm-common-community-local';
const pendingNamespace = 'dm-common-community-pending';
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

async function matchingIntent(tx, scope, action, episodeId, currentEpisode) {
  const intent = await readSharedCommunityConsent(tx, scope);
  return Boolean(intent && intent.episodeId === episodeId &&
    intent.revision === action.revision && intent.state === action.state &&
    (action.state === 'revoked' || await currentEpisode(tx, scope) === episodeId));
}

// Persist the exact signed bytes before contacting the Relay. An uncertain
// response or crash must resume this same revision, not sign a new action.
async function prepareLocalSharedCommunityAction(tx,
  { consent: scopeInput, action, episodeId, currentEpisode }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.insertState !== 'function' ||
      typeof tx?.putState !== 'function' ||
      typeof currentEpisode !== 'function' || !id(episodeId)) throw invalid();
  const scope = consentScope(scopeInput);
  const key = slot(scope, action);
  if (!await matchingIntent(tx, scope, action, episodeId, currentEpisode)) throw invalid();
  const value = { version: 1, episodeId, action: canonicalSharedCommunityConsentAction(action) };
  const bytes = Buffer.from(JSON.stringify(value));
  try {
    const previous = await tx.getState(pendingNamespace, key);
    if (previous !== null) {
      try {
        if (!previous.equals(bytes)) {
          // The only replaceable predecessor is the exact active revision
          // already acknowledged by the Relay. An uncertain active write
          // cannot be overwritten by a later revoke.
          const old = JSON.parse(previous.toString('utf8'));
          const acceptedRaw = await tx.getState(namespace, key);
          try {
            if (!['active', 'revoked'].includes(action.state) || old?.version !== 1 ||
                (action.state === 'revoked' ? old.episodeId !== episodeId : old.episodeId === episodeId) ||
                old.action?.state !== 'active' ||
                old.action?.revision + 1 !== action.revision ||
                !acceptedRaw || !acceptedRaw.equals(previous) ||
                slot(scope, old.action) !== key) throw invalid();
          } finally { acceptedRaw?.fill(0); }
          await tx.putState(pendingNamespace, key, bytes);
        }
      }
      finally { previous.fill(0); }
    } else await tx.insertState(pendingNamespace, key, bytes);
  } finally { bytes.fill(0); }
  return value;
}

async function readPreparedLocalSharedCommunityAction(tx,
  { consent: scopeInput, relayId, generationId, friendsDeviceId, currentEpisode }) {
  if (typeof tx?.getState !== 'function' || typeof currentEpisode !== 'function') throw invalid();
  const scope = consentScope(scopeInput);
  const key = slotFor(scope, { relayId, generationId, friendsDeviceId });
  const raw = await tx.getState(pendingNamespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 4096) throw invalid();
    const value = JSON.parse(raw.toString('utf8'));
    const action = canonicalSharedCommunityConsentAction(value?.action);
    if (value?.version !== 1 || !id(value?.episodeId) || !action ||
        JSON.stringify(value) !== JSON.stringify({ version: 1, episodeId: value.episodeId, action }) ||
        slot(scope, action) !== key ||
        !await matchingIntent(tx, scope, action, value.episodeId, currentEpisode)) return null;
    return { action, episodeId: value.episodeId };
  } catch { throw invalid(); }
  finally { raw.fill(0); }
}

// Called only after a fresh signed Host read. A failed/unknown read cannot
// replace bytes that might already have reached the Relay.
async function replaceExpiredPreparedLocalSharedCommunityAction(tx, { consent: scopeInput,
  previousAction, action, episodeId, currentEpisode, hostResult, nowMs }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.putState !== 'function' ||
      typeof currentEpisode !== 'function' || !id(episodeId) ||
      !Number.isSafeInteger(nowMs) || !validSharedCommunityConsentAction(previousAction) ||
      !validSharedCommunityConsentAction(action) || nowMs < previousAction.expiresAtMs ||
      action.issuedAtMs <= previousAction.issuedAtMs || action.issuedAtMs > nowMs ||
      action.expiresAtMs <= nowMs ||
      action.revision !== previousAction.revision || action.state !== previousAction.state) throw invalid();
  const scope = consentScope(scopeInput);
  const key = slot(scope, action);
  if (slot(scope, previousAction) !== key ||
      !await matchingIntent(tx, scope, action, episodeId, currentEpisode)) throw invalid();
  const mutable = new Set(['issuedAtMs', 'expiresAtMs', 'friendsSignature', 'communitySignature']);
  if (Object.keys(action).some(field => !mutable.has(field) && action[field] !== previousAction[field])) throw invalid();
  const previous = await tx.getState(pendingNamespace, key);
  if (!previous) throw invalid();
  try {
    if (!previous.equals(Buffer.from(JSON.stringify({ version: 1, episodeId,
      action: canonicalSharedCommunityConsentAction(previousAction) })))) throw invalid();
    if (action.state === 'active') {
      const accepted = await tx.getState(namespace, key);
      try {
        if (action.revision === 1 && hostResult?.status === 'absent') {
          if (accepted) throw invalid();
        } else {
          const prior = accepted && JSON.parse(accepted.toString('utf8'));
          const { sharedCommunityActionDigest } = require('./friends-common-community-read.cjs');
          if (hostResult?.status !== 'active' || hostResult.revision + 1 !== action.revision ||
              !prior || prior.version !== 1 || prior.episodeId === episodeId ||
              prior.action?.state !== 'active' || prior.action?.revision !== hostResult.revision ||
              sharedCommunityActionDigest(prior.action) !== hostResult.actionDigest ||
              !accepted.equals(Buffer.from(JSON.stringify({ version: 1,
                episodeId: prior.episodeId,
                action: canonicalSharedCommunityConsentAction(prior.action) })))) throw invalid();
        }
      } finally { accepted?.fill(0); }
    } else {
      const accepted = await tx.getState(namespace, key);
      try {
        const prior = accepted && JSON.parse(accepted.toString('utf8'));
        const { sharedCommunityActionDigest } = require('./friends-common-community-read.cjs');
        if (hostResult?.status !== 'active' || !prior || prior.version !== 1 ||
            prior.episodeId !== episodeId || prior.action?.state !== 'active' ||
            prior.action?.revision + 1 !== action.revision ||
            sharedCommunityActionDigest(prior.action) !== hostResult.actionDigest ||
            !accepted.equals(Buffer.from(JSON.stringify({ version: 1, episodeId,
              action: canonicalSharedCommunityConsentAction(prior.action) })))) throw invalid();
      } finally { accepted?.fill(0); }
    }
    const bytes = Buffer.from(JSON.stringify({ version: 1, episodeId,
      action: canonicalSharedCommunityConsentAction(action) }));
    try { await tx.putState(pendingNamespace, key, bytes); }
    finally { bytes.fill(0); }
  } finally { previous.fill(0); }
  return { action, episodeId };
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
  readAcceptedLocalSharedCommunityAction, prepareLocalSharedCommunityAction,
  readPreparedLocalSharedCommunityAction, replaceExpiredPreparedLocalSharedCommunityAction };
