'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-shared-community-consent-v1';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const serverId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const fields = ['localProfileId', 'localRoot', 'peerProfileId', 'peerRoot',
  'serverId', 'cutoverDigest', 'communityProfileId'];
const recordFields = ['version', 'scope', 'episodeId', 'revision', 'state',
  'operationId', 'updatedAtMs'];
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...names].sort().join(',');
const denied = () => new Error('Invalid protected shared Community consent');

function consentScope(input) {
  if (!exact(input, fields) || !serverId(input.serverId) ||
      ![input.peerProfileId, input.communityProfileId, input.cutoverDigest].every(id) ||
      friendsProfileIdForRoot(input.localRoot) !== input.localProfileId ||
      friendsProfileIdForRoot(input.peerRoot) !== input.peerProfileId ||
      input.localProfileId === input.peerProfileId) throw denied();
  return Object.freeze(Object.fromEntries(fields.map(field => [field, input[field]])));
}

function consentSlot(scope) {
  const current = consentScope(scope);
  return createHash('sha256').update(signatureFrame('pawtalk-shared-community-consent-slot-v1',
    ...fields.map(field => current[field]))).digest('hex');
}

function validRecord(record, scope) {
  return exact(record, recordFields) && record.version === 1 &&
    exact(record.scope, fields) && fields.every(field => record.scope[field] === scope[field]) &&
    id(record.episodeId) && positive(record.revision) &&
    ['active', 'revoked'].includes(record.state) && id(record.operationId) && positive(record.updatedAtMs);
}

async function readSharedCommunityConsent(tx, input) {
  if (typeof tx?.getState !== 'function') throw denied();
  const scope = consentScope(input);
  const raw = await tx.getState(namespace, consentSlot(scope));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 2048) throw denied();
    const value = JSON.parse(raw.toString('utf8'));
    if (!validRecord(value, scope) || !raw.equals(Buffer.from(JSON.stringify(value)))) throw denied();
    return Object.freeze({ ...value, scope });
  } catch { throw denied(); }
  finally { raw.fill(0); }
}

// This local record is an intent, not proof that Community authority accepted
// it. A restored local database cannot establish freshness of the remote
// consent ledger; only a fresh Host-attested reply may unlock display.
// The caller obtains a fresh user decision outside this module. Activation is
// legal only for the current original signed friendship episode, checked by
// the trusted writer callback in this transaction. Revocation remains possible
// after the Community session or friendship has disappeared. A previous
// active record cannot silently authorize a later episode.
async function stageSharedCommunityConsent(tx, input, { state, episodeId,
  expectedRevision, nowMs, currentEpisode }) {
  if (typeof tx?.putState !== 'function' || !['active', 'revoked'].includes(state) ||
      !id(episodeId) || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0 ||
      !positive(nowMs) || typeof currentEpisode !== 'function') throw denied();
  const scope = consentScope(input);
  const previous = await readSharedCommunityConsent(tx, scope);
  if ((previous?.revision ?? 0) !== expectedRevision || (previous && nowMs < previous.updatedAtMs)) throw denied();
  if (state === 'active' && await currentEpisode(tx, scope) !== episodeId) throw denied();
  if (state === 'revoked' && (!previous || previous.episodeId !== episodeId)) throw denied();
  if (previous?.state === state && previous.episodeId === episodeId) return previous;
  const record = { version: 1, scope, episodeId, revision: expectedRevision + 1,
    state, operationId: randomBytes(32).toString('hex'), updatedAtMs: nowMs };
  const raw = Buffer.from(JSON.stringify(record));
  try { await tx.putState(namespace, consentSlot(scope), raw); }
  finally { raw.fill(0); }
  return Object.freeze(record);
}

function currentSharedCommunityConsent(record, episodeId) {
  return Boolean(record && record.state === 'active' && record.episodeId === episodeId);
}

module.exports = { consentScope, consentSlot, readSharedCommunityConsent,
  stageSharedCommunityConsent, currentSharedCommunityConsent };
