'use strict';

const { randomBytes, createHash } = require('node:crypto');
const { listFriendsDirectRoutesFromTransaction } = require('./friends-consent-revocations.cjs');
const { readSignedLifecycleClosuresFromTransaction, entryDigest } = require('./friends-lifecycle-journal.cjs');
const { verifyLocalLifecycleClosureFromTransaction } = require('./friends-lifecycle-local-closure-proof.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const space = 'friends-peer-closure-v1';
const maxEntries = 32;
const maxBytes = 128 * 1024;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const key = value => [value.peerId, value.peerDeviceId, value.consentDigest].join('.');
const routeFields = ['origin', 'relayId', 'generationId', 'tlsFingerprint'];
const entryFields = ['version', 'profileId', 'deviceId', 'peerId', 'peerDeviceId', 'episodeId', 'action',
  'pairRevision', 'consentDigest', 'route', 'peerSignalPin', 'localRosterHead', 'entryDigest', 'ticket',
  'routeExpiresAtMs', 'packetExpiresAtMs', 'ciphertext', 'submitted'];

function consentBindsAcceptedEpisode(pair, context, profileId, peerId, episodeId) {
  return acceptedFriendsEpisode(pair, profileId, peerId) === episodeId &&
    context?.localProfileId === profileId && context.peerProfileId === peerId &&
    context.pairRevision === pair.revision && context.friendSinceMs === pair.friendSinceMs &&
    (context.episodeId === undefined || context.episodeId === episodeId) &&
    pair.requests.some(row => row.status === 'accepted' && row.requestId === context.requestId &&
      row.requestDigest === context.requestDigest);
}

function valid(entry, profileId) {
  if (!exact(entry, entryFields) || entry.version !== 1 || entry.profileId !== profileId ||
      ![entry.profileId, entry.deviceId, entry.peerId, entry.peerDeviceId, entry.episodeId,
        entry.consentDigest, entry.localRosterHead, entry.entryDigest, entry.ticket].every(hex) ||
      entry.peerId === profileId || !['remove', 'block'].includes(entry.action) || !positive(entry.pairRevision) ||
      !exact(entry.route, routeFields) || !readPrivateContactCardRoutes([entry.route])?.length ||
      typeof entry.peerSignalPin !== 'string' || entry.peerSignalPin.length !== 44 ||
      Buffer.from(entry.peerSignalPin, 'base64url').length !== 33 ||
      Buffer.from(entry.peerSignalPin, 'base64url').toString('base64url') !== entry.peerSignalPin ||
      Buffer.from(entry.peerSignalPin, 'base64url')[0] !== 5 || !positive(entry.routeExpiresAtMs) ||
      typeof entry.submitted !== 'boolean') return false;
  if (entry.ciphertext === null) return entry.packetExpiresAtMs === null && entry.submitted === false;
  if (!positive(entry.packetExpiresAtMs) || entry.packetExpiresAtMs > entry.routeExpiresAtMs ||
      typeof entry.ciphertext !== 'string') return false;
  const bytes = Buffer.from(entry.ciphertext, 'base64');
  return bytes.length >= 2 && bytes.length <= 4096 && bytes.toString('base64') === entry.ciphertext;
}

async function read(tx, profileId) {
  if (!hex(profileId)) return null;
  const raw = await tx.getState(space, profileId);
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxBytes) return null;
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!exact(parsed, ['version', 'entries']) || parsed.version !== 1 || !Array.isArray(parsed.entries) ||
        parsed.entries.length > maxEntries || JSON.stringify(parsed) !== raw.toString('utf8') ||
        parsed.entries.some((entry, index) => !valid(entry, profileId) || index && key(parsed.entries[index - 1]) >= key(entry))) return null;
    return parsed.entries;
  } catch { return null; }
  finally { raw.fill(0); }
}

async function write(tx, profileId, entries) {
  const bytes = Buffer.from(JSON.stringify({ version: 1, entries }));
  try { if (bytes.length > maxBytes) return false; await tx.putState(space, profileId, bytes); return true; }
  finally { bytes.fill(0); }
}

// Invoke in the same SQLCipher writer as local pair closure and signed journal.
// Failure leaves local block/remove intact but never creates a transport grant.
async function stageFromLocalClosureTransaction(tx, { profileId, peerId, episodeId, action,
  pairRevision, previousPair, nowMs }) {
  if (![profileId, peerId, episodeId].every(hex) || !['remove', 'block'].includes(action) ||
      !positive(pairRevision) || !positive(nowMs) ||
      acceptedFriendsEpisode(previousPair, profileId, peerId) !== episodeId ||
      pairRevision !== previousPair.revision + 1) return false;
  const routes = await listFriendsDirectRoutesFromTransaction(tx, { localProfileId: profileId, nowMs });
  const current = await read(tx, profileId);
  if (!current) return false;
  const next = current.filter(row => row.routeExpiresAtMs > nowMs);
  let added = 0;
  for (const candidate of routes) {
    const context = candidate.direct?.context;
    const deviceId = context?.localDeviceId;
    if (!hex(deviceId)) continue;
    const journal = await readSignedLifecycleClosuresFromTransaction(tx, { profileId, deviceId, peerId });
    const entry = journal?.at(-1);
    if (!entry || entry.episodeId !== episodeId || entry.action !== action || entry.pairRevision !== pairRevision) continue;
    if (!candidate.active || candidate.active.expiresAtMs <= nowMs || context?.localProfileId !== profileId ||
        context.localDeviceId !== deviceId || !consentBindsAcceptedEpisode(previousPair, context,
          profileId, peerId, episodeId) ||
        !hex(candidate.digest) || !hex(context.peerDeviceId) || !hex(candidate.direct.authority.localRosterHead) ||
        candidate.direct.authority.localRosterHead !== entry.rosterHead ||
        next.some(row => row.peerId === peerId && row.peerDeviceId === context.peerDeviceId && row.consentDigest === candidate.digest)) continue;
    if (next.length >= maxEntries) break;
    const row = { version: 1, profileId, deviceId, peerId, peerDeviceId: context.peerDeviceId,
      episodeId, action, pairRevision, consentDigest: candidate.digest, route: candidate.route,
      peerSignalPin: candidate.direct.pin, localRosterHead: entry.rosterHead, entryDigest: entryDigest(entry),
      ticket: randomBytes(32).toString('hex'), routeExpiresAtMs: candidate.routeExpiresAtMs,
      packetExpiresAtMs: null, ciphertext: null, submitted: false };
    if (!valid(row, profileId)) continue;
    next.push(row); added++;
  }
  if (!added) return false;
  next.sort((left, right) => key(left).localeCompare(key(right)));
  return write(tx, profileId, next);
}

async function listPendingPeerClosuresFromTransaction(tx, { profileId, nowMs }) {
  const rows = await read(tx, profileId);
  return rows?.filter(row => !row.submitted && row.routeExpiresAtMs > nowMs) ?? null;
}

async function preparePeerClosureFromTransaction(tx, { storage, profileId, peerId, deviceId, peerDeviceId,
  consentDigest, currentRosterProof, nowMs, requireCurrent, encrypt }) {
  const rows = await read(tx, profileId);
  const row = rows?.find(item => item.peerId === peerId && item.deviceId === deviceId &&
    item.peerDeviceId === peerDeviceId && item.consentDigest === consentDigest);
  if (!row || row.submitted || row.routeExpiresAtMs <= nowMs || requireCurrent() !== true) return null;
  const entries = await readSignedLifecycleClosuresFromTransaction(tx, { profileId, deviceId, peerId });
  const entry = entries?.at(-1);
  if (!entry || entryDigest(entry) !== row.entryDigest || entry.rosterHead !== row.localRosterHead ||
      !await verifyLocalLifecycleClosureFromTransaction(tx, { storage, profileId, peerId, deviceId,
        episodeId: row.episodeId, evidence: { kind: 'closure', entry }, currentRosterProof, nowMs, requireCurrent })) return null;
  if (row.ciphertext !== null) return row.packetExpiresAtMs > nowMs ? row : null;
  if (typeof encrypt !== 'function') return null;
  const expiresAtMs = Math.min(row.routeExpiresAtMs, nowMs + 10 * 60_000);
  if (expiresAtMs <= nowMs) return null;
  const plaintext = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-evidence', episodeId: row.episodeId,
    evidence: { kind: 'closure', entry } }));
  let ciphertext;
  try {
    ciphertext = await encrypt(tx, row, plaintext);
    // Encryption advances the Signal session in this transaction. Abort the
    // transaction if the matching durable packet cannot be written.
    if (!Buffer.isBuffer(ciphertext) || ciphertext.length < 2 || ciphertext.length > 4096 ||
        requireCurrent() !== true) throw new Error('Lifecycle closure encryption lost authority');
    const prepared = { ...row, packetExpiresAtMs: expiresAtMs, ciphertext: ciphertext.toString('base64') };
    if (!await write(tx, profileId, rows.map(item => item === row ? prepared : item)))
      throw new Error('Lifecycle closure packet was not persisted');
    return prepared;
  } finally { plaintext.fill(0); ciphertext?.fill(0); }
}

async function markPeerClosureSubmittedFromTransaction(tx, { profileId, ticket, ciphertextDigest }) {
  const rows = await read(tx, profileId);
  const row = rows?.find(item => item.ticket === ticket);
  if (!row || row.ciphertext === null || !hex(ciphertextDigest) ||
      createHash('sha256').update(Buffer.from(row.ciphertext, 'base64')).digest('hex') !== ciphertextDigest) return false;
  if (row.submitted) return true;
  return write(tx, profileId, rows.map(item => item === row ? { ...item, submitted: true } : item));
}

module.exports = { consentBindsAcceptedEpisode, stageFromLocalClosureTransaction, listPendingPeerClosuresFromTransaction,
  preparePeerClosureFromTransaction, markPeerClosureSubmittedFromTransaction };
