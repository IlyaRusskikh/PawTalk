'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { isOwnDeviceCategory } = require('./friends-own-device-categories.cjs');

// This is content consent, not Relay admission or the shared-unpin pair grant.
// The Relay sees only its existing exact-pair transport permission. The terms
// and votes remain in each device's protected Friends store.
const space = 'own-device-persistent-content-consent';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const fields = ['profileId', 'deviceIds', 'relayId', 'generationId', 'origin', 'tlsFingerprint',
  'rosterHead', 'transportDigest', 'permissionRevisions', 'category', 'peerId', 'episodeId', 'nonce', 'expiresAtMs'];
const invalid = () => new Error('Invalid protected persistent own-device consent');

function exact(value, names) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
}

function terms(input) {
  if (!exact(input, fields) || !Array.isArray(input.deviceIds) || input.deviceIds.length !== 2 ||
      !Array.isArray(input.permissionRevisions) || input.permissionRevisions.length !== 2 ||
      input.deviceIds[0] >= input.deviceIds[1] || !input.deviceIds.every(hex) ||
      ![input.profileId, input.relayId, input.generationId, input.tlsFingerprint, input.rosterHead,
        input.transportDigest, input.peerId, input.episodeId, input.nonce].every(hex) ||
      !input.permissionRevisions.every(value => Number.isSafeInteger(value) && value > 0) ||
      !isOwnDeviceCategory(input.category) || !time(input.expiresAtMs)) return null;
  let url;
  try { url = new URL(input.origin); } catch { return null; }
  if (url.protocol !== 'https:' || url.origin !== input.origin || url.username || url.password) return null;
  return Object.freeze({ ...input, deviceIds: Object.freeze([...input.deviceIds]),
    permissionRevisions: Object.freeze([...input.permissionRevisions]) });
}

function digest(input) {
  const parsed = terms(input);
  if (!parsed) return null;
  return createHash('sha256').update(signatureFrame('pawtalk-persistent-own-device-content-consent-v1',
    parsed.profileId, ...parsed.deviceIds, parsed.relayId, parsed.generationId, parsed.origin,
    parsed.tlsFingerprint, parsed.rosterHead, parsed.transportDigest,
    ...parsed.permissionRevisions.map(String), parsed.category, parsed.peerId, parsed.episodeId,
    parsed.nonce, String(parsed.expiresAtMs))).digest('hex');
}

function voteFrame(approvalDigest, deviceId) {
  return hex(approvalDigest) && hex(deviceId)
    ? signatureFrame('pawtalk-persistent-own-device-content-vote-v1', approvalDigest, deviceId) : null;
}

function verifiedVotes(input, approvalDigest, deviceKeys) {
  if (!Array.isArray(input) || input.length !== 2 || !Array.isArray(deviceKeys) || deviceKeys.length !== 2) return null;
  for (let i = 0; i < 2; i++) {
    const vote = input[i];
    if (!exact(vote, ['deviceId', 'signature']) || !hex(vote.deviceId) || !hex(deviceKeys[i]?.deviceId) ||
        vote.deviceId !== deviceKeys[i].deviceId || typeof deviceKeys[i].deviceKey !== 'string' ||
        typeof vote.signature !== 'string') return null;
    let key, signature;
    try {
      key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: deviceKeys[i].deviceKey } });
      signature = Buffer.from(vote.signature, 'base64url');
      if (signature.length !== 64 || signature.toString('base64url') !== vote.signature ||
          !verify(null, voteFrame(approvalDigest, vote.deviceId), key, signature)) return null;
    } catch { return null; }
  }
  return Object.freeze(input.map(vote => Object.freeze({ deviceId: vote.deviceId, signature: vote.signature })));
}

function keyFor(parsed, localDeviceId) {
  return createHash('sha256').update(signatureFrame('pawtalk-persistent-own-device-content-key-v1',
    parsed.profileId, localDeviceId, ...parsed.deviceIds, parsed.relayId, parsed.generationId,
    parsed.peerId, parsed.episodeId, parsed.category)).digest('hex');
}

async function read(tx, parsed, localDeviceId) {
  const raw = await tx.getState(space, keyFor(parsed, localDeviceId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 3072) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!exact(saved, ['version', 'revision', 'status', 'digest', 'terms', 'votes']) ||
        saved.version !== 1 || !Number.isSafeInteger(saved.revision) || saved.revision < 1 ||
        !['active', 'revoked'].includes(saved.status) || !hex(saved.digest) ||
        digest(saved.terms) !== saved.digest || !Array.isArray(saved.votes) || saved.votes.length !== 2 ||
        saved.terms.profileId !== parsed.profileId || saved.terms.relayId !== parsed.relayId ||
        saved.terms.generationId !== parsed.generationId || saved.terms.peerId !== parsed.peerId ||
        saved.terms.episodeId !== parsed.episodeId || saved.terms.category !== parsed.category ||
        saved.terms.deviceIds.join('.') !== parsed.deviceIds.join('.')) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function write(tx, parsed, localDeviceId, row) {
  const bytes = Buffer.from(JSON.stringify(row));
  try { await tx.putState(space, keyFor(parsed, localDeviceId), bytes); } finally { bytes.fill(0); }
}

// Caller supplies device keys from the CURRENT verified signed roster and a
// current exact transport-pair fence, held through the protected transaction.
async function activateInTransaction(tx, { localDeviceId, terms: input, votes, deviceKeys, requireCurrent, nowMs }) {
  const parsed = terms(input);
  const approvalDigest = digest(parsed);
  if (!parsed || !hex(localDeviceId) || !parsed.deviceIds.includes(localDeviceId) ||
      !time(nowMs) || nowMs >= parsed.expiresAtMs || typeof requireCurrent !== 'function' ||
      requireCurrent(parsed) !== true || !Array.isArray(deviceKeys) ||
      deviceKeys.some((key, index) => key?.deviceId !== parsed.deviceIds[index])) return null;
  const checkedVotes = verifiedVotes(votes, approvalDigest, deviceKeys);
  if (!checkedVotes) return null;
  if (requireCurrent(parsed) !== true) return null;
  const prior = await read(tx, parsed, localDeviceId);
  if (prior?.status === 'revoked') return null;
  if (prior?.status === 'active') return prior.digest === approvalDigest ? prior : null;
  const row = { version: 1, revision: 1, status: 'active', digest: approvalDigest, terms: parsed, votes: checkedVotes };
  await write(tx, parsed, localDeviceId, row);
  return requireCurrent(parsed) === true ? Object.freeze(row) : null;
}

async function activate({ storage, requireCurrent, terms: input, ...scope }) {
  const parsed = terms(input);
  if (!parsed || typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') return null;
  return storage.transaction(tx => activateInTransaction(tx,
    { ...scope, terms: parsed, requireCurrent }), () => requireCurrent(parsed) === true);
}

async function revoke({ storage, localDeviceId, terms: input, expectedDigest, requireCurrent }) {
  const parsed = terms(input);
  if (!parsed || !hex(localDeviceId) || !parsed.deviceIds.includes(localDeviceId) ||
      !hex(expectedDigest) || typeof requireCurrent !== 'function') return null;
  return storage.transaction(async tx => {
    const prior = await read(tx, parsed, localDeviceId);
    if (!prior || prior.digest !== expectedDigest || requireCurrent(parsed) !== true) return null;
    if (prior.status === 'revoked') return prior;
    const row = { ...prior, revision: prior.revision + 1, status: 'revoked' };
    await write(tx, parsed, localDeviceId, row);
    return Object.freeze(row);
  }, () => requireCurrent(parsed) === true);
}

async function authorizedInTransaction(tx, { localDeviceId, terms: input, requireCurrent, nowMs }) {
  const parsed = terms(input);
  if (!parsed || !hex(localDeviceId) || !parsed.deviceIds.includes(localDeviceId) ||
      !time(nowMs) || nowMs >= parsed.expiresAtMs || typeof requireCurrent !== 'function' ||
      requireCurrent(parsed) !== true) return false;
  await tx.readInboxActivityHead({ profileId: parsed.profileId });
  const row = await read(tx, parsed, localDeviceId);
  return row?.status === 'active' && row.digest === digest(parsed) && requireCurrent(parsed) === true;
}

async function statusInTransaction(tx, { localDeviceId, terms: input }) {
  const parsed = terms(input);
  if (!parsed || !hex(localDeviceId) || !parsed.deviceIds.includes(localDeviceId)) return null;
  return (await read(tx, parsed, localDeviceId))?.status ?? null;
}

module.exports = { persistentOwnDeviceContentConsentDigest: digest, persistentOwnDeviceContentVoteFrame: voteFrame,
  activatePersistentOwnDeviceContentConsent: activate,
  activatePersistentOwnDeviceContentConsentInTransaction: activateInTransaction,
  revokePersistentOwnDeviceContentConsent: revoke,
  persistentOwnDeviceContentAuthorizedInTransaction: authorizedInTransaction,
  persistentOwnDeviceContentStatusInTransaction: statusInTransaction };
