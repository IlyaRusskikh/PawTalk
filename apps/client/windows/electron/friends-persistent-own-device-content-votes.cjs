'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { persistentOwnDeviceContentConsentDigest: digest,
  persistentOwnDeviceContentVoteFrame: voteFrame,
  activatePersistentOwnDeviceContentConsentInTransaction: activate,
  persistentOwnDeviceContentStatusInTransaction: status } =
  require('./friends-persistent-own-device-content-consent.cjs');

const space = 'own-device-persistent-content-pending-vote';
const indexSpace = 'own-device-persistent-content-pending-index';
const maxPending = 8;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const keyFor = (approvalDigest, localDeviceId) => createHash('sha256')
  .update(signatureFrame('pawtalk-persistent-content-pending-vote-v1', approvalDigest, localDeviceId)).digest('hex');
const indexKey = (profileId, localDeviceId) => createHash('sha256')
  .update(signatureFrame('pawtalk-persistent-content-pending-index-v1', profileId, localDeviceId)).digest('hex');

async function readIndex(tx, profileId, localDeviceId) {
  const raw = await tx.getState(indexSpace, indexKey(profileId, localDeviceId));
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 12 * 1024) throw new Error('Invalid protected content index');
    const saved = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(saved) || saved.length > maxPending ||
        saved.some((entry, index) => !exact(entry, ['digest', 'terms']) ||
          entry.digest !== digest(entry.terms) ||
          (index > 0 && saved[index - 1].digest >= entry.digest)) ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw new Error('Invalid protected content index');
    return saved;
  } finally { raw.fill(0); }
}

async function writeIndex(tx, profileId, localDeviceId, entries) {
  const bytes = Buffer.from(JSON.stringify(entries));
  try {
    if (bytes.length > 12 * 1024) throw new Error('Protected content index full');
    await tx.putState(indexSpace, indexKey(profileId, localDeviceId), bytes);
  } finally { bytes.fill(0); }
}

function verifiedVote(vote, approvalDigest, rosterDevice) {
  if (!exact(vote, ['deviceId', 'signature']) || !hex(vote.deviceId) ||
      rosterDevice?.deviceId !== vote.deviceId || typeof rosterDevice.deviceKey !== 'string' ||
      typeof vote.signature !== 'string') return false;
  try {
    const bytes = Buffer.from(vote.signature, 'base64url');
    return bytes.length === 64 && bytes.toString('base64url') === vote.signature &&
      verify(null, voteFrame(approvalDigest, vote.deviceId),
        createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: rosterDevice.deviceKey } }), bytes);
  } catch { return false; }
}

function current(scope) {
  const approvalDigest = digest(scope?.terms);
  return approvalDigest && hex(scope.localDeviceId) && scope.terms.deviceIds.includes(scope.localDeviceId) &&
    Array.isArray(scope.deviceKeys) && scope.deviceKeys.length === 2 &&
    scope.terms.deviceIds.every((deviceId, index) => scope.deviceKeys[index]?.deviceId === deviceId) &&
    Number.isSafeInteger(scope.nowMs) && scope.nowMs > 0 && scope.nowMs < scope.terms.expiresAtMs &&
    typeof scope.requireCurrent === 'function' && scope.requireCurrent(scope.terms) === true
    ? approvalDigest : null;
}

async function read(tx, scope, approvalDigest) {
  const raw = await tx.getState(space, keyFor(approvalDigest, scope.localDeviceId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 4096) throw new Error('Invalid protected content vote');
    const row = JSON.parse(raw.toString('utf8'));
    if (!exact(row, ['version', 'digest', 'terms', 'vote']) || row.version !== 1 ||
        row.digest !== approvalDigest || digest(row.terms) !== approvalDigest ||
        JSON.stringify(row.terms) !== JSON.stringify(scope.terms) ||
        row.vote?.deviceId !== scope.localDeviceId || JSON.stringify(row) !== raw.toString('utf8')) {
      throw new Error('Invalid protected content vote');
    }
    return row;
  } finally { raw.fill(0); }
}

async function stage(tx, scope, vote) {
  const approvalDigest = current(scope);
  if (!approvalDigest || !verifiedVote(vote, approvalDigest,
      scope.deviceKeys.find(device => device.deviceId === scope.localDeviceId)) ||
      await status(tx, scope) === 'revoked') return null;
  const prior = await read(tx, scope, approvalDigest);
  if (prior) return JSON.stringify(prior.vote) === JSON.stringify(vote) ? prior : null;
  const row = { version: 1, digest: approvalDigest, terms: scope.terms, vote };
  const bytes = Buffer.from(JSON.stringify(row));
  try {
    if (await tx.insertState(space, keyFor(approvalDigest, scope.localDeviceId), bytes) !== true) return null;
  } finally { bytes.fill(0); }
  const index = [];
  for (const entry of await readIndex(tx, scope.terms.profileId, scope.localDeviceId)) {
    if (entry.terms.expiresAtMs > scope.nowMs &&
        await status(tx, { terms: entry.terms, localDeviceId: scope.localDeviceId }) !== 'revoked') index.push(entry);
  }
  if (index.length >= maxPending) throw new Error('Protected content index full');
  index.push({ digest: approvalDigest, terms: scope.terms });
  index.sort((left, right) => left.digest.localeCompare(right.digest));
  await writeIndex(tx, scope.terms.profileId, scope.localDeviceId, index);
  return scope.requireCurrent(scope.terms) === true ? row : null;
}

async function list(tx, scope) {
  if (!hex(scope?.profileId) || !hex(scope?.localDeviceId) ||
      !Number.isSafeInteger(scope.nowMs) || scope.nowMs <= 0 ||
      typeof scope.requireCurrent !== 'function') return [];
  const entries = await readIndex(tx, scope.profileId, scope.localDeviceId);
  const result = [];
  for (const entry of entries) {
    const held = { ...scope, terms: entry.terms };
    if (current(held) !== entry.digest || await status(tx, held) === 'revoked' ||
        !await read(tx, held, entry.digest)) continue;
    result.push(entry.terms);
  }
  return result;
}

async function capture(tx, scope) {
  const approvalDigest = current(scope);
  if (!approvalDigest || await status(tx, scope) === 'revoked') return null;
  const row = await read(tx, scope, approvalDigest);
  return row && verifiedVote(row.vote, approvalDigest,
    scope.deviceKeys.find(device => device.deviceId === scope.localDeviceId)) &&
    scope.requireCurrent(scope.terms) === true ? row.vote : null;
}

async function applyRemote(tx, scope, vote) {
  const approvalDigest = current(scope);
  if (!approvalDigest || await status(tx, scope) === 'revoked') return null;
  const row = await read(tx, scope, approvalDigest);
  if (!row || !verifiedVote(row.vote, approvalDigest,
      scope.deviceKeys.find(device => device.deviceId === scope.localDeviceId)) ||
      !verifiedVote(vote, approvalDigest,
        scope.deviceKeys.find(device => device.deviceId !== scope.localDeviceId))) return null;
  const votes = scope.terms.deviceIds.map(deviceId => deviceId === scope.localDeviceId ? row.vote : vote);
  const wasActive = await status(tx, scope) === 'active';
  const applied = await activate(tx, { localDeviceId: scope.localDeviceId, terms: scope.terms,
    votes, deviceKeys: scope.deviceKeys, requireCurrent: scope.requireCurrent, nowMs: scope.nowMs });
  return applied && scope.requireCurrent(scope.terms) === true ? wasActive ? 'duplicate' : 'applied' : null;
}

module.exports = { stagePersistentOwnDeviceContentVoteInTransaction: stage,
  listPersistentOwnDeviceContentVotesFromTransaction: list,
  capturePersistentOwnDeviceContentVoteInTransaction: capture,
  applyPersistentOwnDeviceContentVoteInTransaction: applyRemote };
