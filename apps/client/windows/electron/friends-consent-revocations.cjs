'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');

const namespace = 'friends-consent-revocations';
const maxEntries = 128;
const maxRecordBytes = 256 * 1024;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function invalid() { return new Error('Invalid protected Friends consent revocation index'); }

function checkScope(localProfileId, nowMs) {
  if (!isId(localProfileId) || !isTime(nowMs)) throw new TypeError('Invalid Friends consent revocation scope');
}

function revocationRequestId({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, digest }) {
  return createHash('sha256').update(signatureFrame('pawtalk-friends-consent-revocation-v1',
    localProfileId, localDeviceId, peerProfileId, peerDeviceId, route.origin, route.relayId, route.generationId,
    route.tlsFingerprint, digest)).digest('hex');
}

function normalizeEntry(localProfileId, input) {
  const { localDeviceId, peerProfileId, peerDeviceId, digest, routeExpiresAtMs, offerRequestId, pending } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (input?.localProfileId !== localProfileId || peerProfileId === localProfileId || !route || !isId(route.generationId) ||
      ![localDeviceId, peerProfileId, peerDeviceId, digest, offerRequestId].every(isId) ||
      !isTime(routeExpiresAtMs) || typeof pending !== 'boolean') throw invalid();
  const selected = { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, digest, routeExpiresAtMs };
  return { ...selected, requestId: revocationRequestId(selected), offerRequestId, pending };
}

function encode(entries) {
  return Buffer.from(JSON.stringify({ version: 1, entries }), 'utf8');
}

async function readEntries(tx, localProfileId) {
  await tx.readInboxActivityHead({ profileId: localProfileId });
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecordBytes) throw invalid();
    const input = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(input?.entries) || input.entries.length === 0 || input.entries.length > maxEntries) throw invalid();
    const entries = input.entries.map(entry => normalizeEntry(localProfileId, entry));
    canonical = encode(entries);
    if (!raw.equals(canonical) || entries.some((entry, index) => index > 0 && entries[index - 1].digest >= entry.digest)) throw invalid();
    return entries;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeEntries(tx, localProfileId, entries) {
  if (entries.length === 0) return tx.removeState(namespace, localProfileId);
  const raw = encode(entries);
  try {
    if (entries.length > maxEntries || raw.length > maxRecordBytes) throw invalid();
    await tx.putState(namespace, localProfileId, raw);
  } finally { raw.fill(0); }
}

function pendingItem({ offerRequestId: _offerRequestId, pending: _pending, ...item }) {
  return Object.freeze(item);
}

// The confirmation worker records the exact offer in its writer immediately
// before handoff. A lost confirmation reply must leave revocation possible.
async function trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest, routeExpiresAtMs, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!job || (job.localProfileId !== undefined && job.localProfileId !== localProfileId)) return false;
  const entry = normalizeEntry(localProfileId, { localProfileId, localDeviceId: job.localDeviceId,
    peerProfileId: job.peerProfileId, peerDeviceId: job.peerDeviceId, route: job.route, digest, routeExpiresAtMs,
    offerRequestId: job.requestId, pending: false });
  const stored = await readEntries(tx, localProfileId);
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  const existing = stored.find(item => item.digest === entry.digest);
  // A contradictory expiry must never extend an already authenticated offer.
  const same = existing && JSON.stringify(existing) === JSON.stringify(entry);
  const tracked = routeExpiresAtMs > nowMs && (existing ? same : entries.length < maxEntries);
  if (tracked && !existing) {
    entries.push(entry);
    entries.sort((left, right) => left.digest < right.digest ? -1 : 1);
  }
  if (entries.length !== stored.length || (tracked && !existing)) await writeEntries(tx, localProfileId, entries);
  return tracked === true;
}

// Called by the same protected transaction that removes or blocks the peer.
async function queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(peerProfileId) || peerProfileId === localProfileId) throw new TypeError('Invalid Friends consent revocation peer');
  const stored = await readEntries(tx, localProfileId);
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  let queued = 0;
  for (const entry of entries) {
    if (entry.peerProfileId === peerProfileId && !entry.pending) {
      entry.pending = true;
      queued++;
    }
  }
  if (queued || entries.length !== stored.length) await writeEntries(tx, localProfileId, entries);
  return queued;
}

async function listFriendsConsentRevocations({ storage, localProfileId, nowMs }) {
  checkScope(localProfileId, nowMs);
  return storage.transaction(async tx => {
    const stored = await readEntries(tx, localProfileId);
    const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
    if (entries.length !== stored.length) await writeEntries(tx, localProfileId, entries);
    return entries.filter(item => item.pending).map(pendingItem);
  });
}

async function readFriendsConsentRevocationFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends consent revocation digest');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  return entry?.pending && entry.routeExpiresAtMs > nowMs ? pendingItem(entry) : null;
}

// Only the caller that received a matching authenticated ACK may settle it.
async function settleFriendsConsentRevocationFromTransaction(tx, { localProfileId, digest, requestId, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(requestId)) throw new TypeError('Invalid Friends consent revocation acknowledgement');
  const stored = await readEntries(tx, localProfileId);
  let settled = false;
  const entries = stored.filter(entry => {
    if (entry.routeExpiresAtMs <= nowMs) return false;
    if (entry.pending && entry.digest === digest && entry.requestId === requestId) {
      settled = true;
      return false;
    }
    return true;
  });
  if (entries.length !== stored.length) await writeEntries(tx, localProfileId, entries);
  return settled;
}

module.exports = { trackFriendsConsentFromTransaction, queueFriendsConsentRevocationsFromTransaction, listFriendsConsentRevocations,
  readFriendsConsentRevocationFromTransaction, settleFriendsConsentRevocationFromTransaction };
