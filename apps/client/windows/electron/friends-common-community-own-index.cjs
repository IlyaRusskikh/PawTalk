'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { consentScope, readSharedCommunityConsent } = require('./friends-common-community-consent.cjs');

const namespace = 'friends-shared-community-own-index-v1';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Invalid shared Community local index');

function key({ localProfileId, localDeviceId, peerProfileId, hostScope }) {
  if (![localProfileId, localDeviceId, peerProfileId,
    hostScope?.cutoverDigest, hostScope?.relayId, hostScope?.generationId].every(id) ||
      !/^[a-f0-9]{32}$/.test(hostScope.serverId)) throw invalid();
  return createHash('sha256').update(signatureFrame(namespace, localProfileId,
    localDeviceId, peerProfileId, hostScope.serverId, hostScope.cutoverDigest,
    hostScope.relayId, hostScope.generationId)).digest('hex');
}

// Selector only. A row here never proves that the Host accepted consent.
async function readOwnSharedCommunityIndex(tx, input) {
  const raw = await tx.getState(namespace, key(input));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 1024) throw invalid();
    const value = JSON.parse(raw.toString('utf8'));
    const consent = consentScope(value?.consent);
    if (value?.version !== 1 || !id(value?.episodeId) ||
        consent.localProfileId !== input.localProfileId ||
        consent.peerProfileId !== input.peerProfileId ||
        consent.serverId !== input.hostScope.serverId ||
        consent.cutoverDigest !== input.hostScope.cutoverDigest ||
        !raw.equals(Buffer.from(JSON.stringify({ version: 1, consent, episodeId: value.episodeId })))) throw invalid();
    return Object.freeze({ consent, episodeId: value.episodeId });
  } finally { raw.fill(0); }
}

async function saveOwnSharedCommunityIndex(tx, input, { consent: supplied, episodeId }) {
  if (typeof tx?.insertState !== 'function' || typeof tx?.putState !== 'function' || !id(episodeId)) throw invalid();
  const consent = consentScope(supplied);
  if (consent.localProfileId !== input.localProfileId ||
      consent.peerProfileId !== input.peerProfileId ||
      consent.serverId !== input.hostScope.serverId ||
      consent.cutoverDigest !== input.hostScope.cutoverDigest) throw invalid();
  const current = await readSharedCommunityConsent(tx, consent);
  if (current?.state !== 'active' || current.episodeId !== episodeId) throw invalid();
  const prior = await readOwnSharedCommunityIndex(tx, input);
  if (prior) {
    if (JSON.stringify(prior.consent) !== JSON.stringify(consent)) throw invalid();
    if (prior.episodeId === episodeId) return prior;
  }
  const raw = Buffer.from(JSON.stringify({ version: 1, consent, episodeId }));
  try {
    if (prior) await tx.putState(namespace, key(input), raw);
    else await tx.insertState(namespace, key(input), raw);
  }
  finally { raw.fill(0); }
  return Object.freeze({ consent, episodeId });
}

module.exports = { readOwnSharedCommunityIndex, saveOwnSharedCommunityIndex };
