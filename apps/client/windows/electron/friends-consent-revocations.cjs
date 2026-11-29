'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { consumeSiblingIntentFromTransaction } = require('./friends-sibling-consent-intent-store.cjs');

const namespace = 'friends-consent-revocations';
const maxEntries = 128;
const maxRecordBytes = 512 * 1024;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const siblingContextFields = ['kind', 'localProfileId', 'peerProfileId', 'localDeviceId', 'peerDeviceId',
  'requestId', 'pairRevision', 'friendSinceMs', 'expiresAtMs', 'route', 'selectionRevision'];

function invalid() { return new Error('Invalid protected Friends consent revocation index'); }

function checkScope(localProfileId, nowMs) {
  if (!isId(localProfileId) || !isTime(nowMs)) throw new TypeError('Invalid Friends consent revocation scope');
}

function revocationRequestId({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, digest }) {
  return createHash('sha256').update(signatureFrame('pawtalk-friends-consent-revocation-v1',
    localProfileId, localDeviceId, peerProfileId, peerDeviceId, route.origin, route.relayId, route.generationId,
    route.tlsFingerprint, digest)).digest('hex');
}

function acceptedConsentBinding(localProfileId, job) {
  return createHash('sha256').update('pawtalk-friends-accepted-consent-v1\0')
    .update(JSON.stringify({ localProfileId, ...job })).digest('hex');
}

function normalizeSiblingContext(input) {
  const { kind, localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId, pairRevision,
    friendSinceMs, expiresAtMs, selectionRevision } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (kind !== 'sibling' || Object.keys(input).length !== siblingContextFields.length ||
      !siblingContextFields.every(key => Object.hasOwn(input, key)) || localProfileId === peerProfileId ||
      ![localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId].every(isId) ||
      !route || !isId(route.generationId) ||
      ![pairRevision, friendSinceMs, expiresAtMs, selectionRevision].every(isTime) || expiresAtMs <= friendSinceMs) throw invalid();
  return Object.freeze({ kind, localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId,
    pairRevision, friendSinceMs, expiresAtMs, route, selectionRevision });
}

function siblingConsentBinding(input, bootstrapRole) {
  if (bootstrapRole !== 'initiator' && bootstrapRole !== 'receiver') throw invalid();
  const context = normalizeSiblingContext(input);
  return createHash('sha256').update(signatureFrame('pawtalk-friends-sibling-consent-binding-v1',
    JSON.stringify(context), bootstrapRole)).digest('hex');
}

function normalizeContext(entry, input) {
  const { localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest,
    returnBinding, pairRevision, friendSinceMs, expiresAtMs, direction, selectionRevision } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (localProfileId !== entry.localProfileId || peerProfileId !== entry.peerProfileId ||
      localDeviceId !== entry.localDeviceId || peerDeviceId !== entry.peerDeviceId || requestId !== entry.offerRequestId ||
      !route || JSON.stringify(route) !== JSON.stringify(entry.route)) throw invalid();
  if (input.kind === 'sibling') return normalizeSiblingContext(input);
  if (input.kind !== undefined || ![requestDigest, acceptanceDigest, returnBinding].every(isId) ||
      ![pairRevision, friendSinceMs, expiresAtMs, selectionRevision].every(isTime) || expiresAtMs <= friendSinceMs ||
      !['incoming', 'outgoing'].includes(direction)) throw invalid();
  return Object.freeze({ localProfileId, peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest,
    acceptanceDigest, returnBinding, pairRevision, friendSinceMs, expiresAtMs, direction, route, selectionRevision });
}

function directBinding(context, bootstrapRole) {
  if (context.kind === 'sibling') return siblingConsentBinding(context, bootstrapRole);
  if (bootstrapRole !== undefined) throw invalid();
  return acceptedConsentBinding(context.localProfileId, context);
}

function normalizeDirect(entry, input) {
  const context = normalizeContext(entry, input?.context);
  const { binding, pin, bootstrapRole } = input ?? {};
  const { grantId, grantRevision, localRosterHead, peerRosterHead } = input?.authority ?? {};
  if (!isId(binding) || directBinding(context, bootstrapRole) !== binding ||
      typeof pin !== 'string' || pin.length !== 44 || !validRelayPublicationGrant(grantId) || !isTime(grantRevision) ||
      ![localRosterHead, peerRosterHead].every(isId)) throw invalid();
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 5 || bytes.toString('base64url') !== pin) throw invalid();
  return Object.freeze({ context, binding, pin, authority: Object.freeze({ grantId, grantRevision, localRosterHead, peerRosterHead }),
    ...(bootstrapRole !== undefined && { bootstrapRole }) });
}

function normalizeActive(entry, input) {
  const { sendRevision, receiveRevision, expiresAtMs, observedAtMs } = input ?? {};
  if (!entry.direct || ![sendRevision, receiveRevision, expiresAtMs, observedAtMs].every(isTime) ||
      observedAtMs < entry.direct.context.friendSinceMs || expiresAtMs <= observedAtMs || expiresAtMs > entry.routeExpiresAtMs) {
    return null;
  }
  return Object.freeze({ sendRevision, receiveRevision, expiresAtMs, observedAtMs });
}

function normalizeEntry(localProfileId, input) {
  const { localDeviceId, peerProfileId, peerDeviceId, digest, routeExpiresAtMs, offerRequestId, pending } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (input?.localProfileId !== localProfileId || peerProfileId === localProfileId || !route || !isId(route.generationId) ||
      ![localDeviceId, peerProfileId, peerDeviceId, digest, offerRequestId].every(isId) ||
      !isTime(routeExpiresAtMs) || typeof pending !== 'boolean') throw invalid();
  const selected = { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, digest, routeExpiresAtMs };
  const entry = { ...selected, requestId: revocationRequestId(selected), offerRequestId, pending };
  if (input.direct !== undefined) entry.direct = normalizeDirect(entry, input.direct);
  if (input.active !== undefined) {
    entry.active = normalizeActive(entry, input.active);
    if (!entry.active) throw invalid();
  }
  if (input.retired !== undefined) {
    if (input.retired !== true || !entry.active) throw invalid();
    entry.retired = true;
  }
  return entry;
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

function pendingItem({ offerRequestId: _offerRequestId, pending: _pending, direct: _direct,
  active: _active, retired: _retired, ...item }) {
  return Object.freeze(item);
}

// The confirmation worker records the exact offer in its writer immediately
// before handoff. A lost confirmation reply must leave revocation possible.
async function trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest, routeExpiresAtMs, nowMs, direct }) {
  checkScope(localProfileId, nowMs);
  if (!job || (job.localProfileId !== undefined && job.localProfileId !== localProfileId)) return false;
  const entry = normalizeEntry(localProfileId, { localProfileId, localDeviceId: job.localDeviceId,
    peerProfileId: job.peerProfileId, peerDeviceId: job.peerDeviceId, route: job.route, digest, routeExpiresAtMs,
    offerRequestId: job.requestId, pending: false, direct });
  if (entry.direct) {
    const context = normalizeContext(entry, { localProfileId, ...job });
    if (entry.direct.binding !== directBinding(context, entry.direct.bootstrapRole) ||
        nowMs < context.friendSinceMs || nowMs >= context.expiresAtMs) return false;
  }
  const stored = await readEntries(tx, localProfileId);
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  const existing = stored.find(item => item.digest === entry.digest);
  // A contradictory expiry must never extend an already authenticated offer.
  const same = existing && !existing.pending && !existing.retired && existing.offerRequestId === entry.offerRequestId &&
    JSON.stringify(pendingItem(existing)) === JSON.stringify(pendingItem(entry));
  const enrich = same && existing.direct === undefined && entry.direct !== undefined;
  const tracked = routeExpiresAtMs > nowMs && (existing ? same && (enrich ||
    JSON.stringify(existing.direct) === JSON.stringify(entry.direct)) : entries.length < maxEntries);
  if (tracked && enrich) existing.direct = entry.direct;
  if (tracked && !existing) {
    entries.push(entry);
    entries.sort((left, right) => left.digest < right.digest ? -1 : 1);
  }
  if (entries.length !== stored.length || (tracked && (enrich || !existing))) await writeEntries(tx, localProfileId, entries);
  return tracked === true;
}

// A relationship change closes all offers for the peer. A selection change
// supplies the exact previous route and local device from its writer.
async function queueFriendsConsentRevocationsFromTransaction(tx, { localProfileId, peerProfileId, localDeviceId, route, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(peerProfileId) || peerProfileId === localProfileId) throw new TypeError('Invalid Friends consent revocation peer');
  const scoped = localDeviceId !== undefined || route !== undefined;
  const previous = scoped ? readPrivateContactCardRoutes([route])?.[0] : null;
  if (scoped && (!isId(localDeviceId) || !previous || !isId(previous.generationId))) {
    throw new TypeError('Invalid Friends consent revocation route or device');
  }
  const routeBinding = scoped ? JSON.stringify(previous) : null;
  const stored = await readEntries(tx, localProfileId);
  const entries = stored.filter(item => item.routeExpiresAtMs > nowMs);
  let queued = 0;
  for (const entry of entries) {
    if (entry.peerProfileId === peerProfileId && !entry.pending &&
        (!scoped || (entry.localDeviceId === localDeviceId && JSON.stringify(entry.route) === routeBinding))) {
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

function canReadDirect(entry, nowMs) {
  return entry?.direct && !entry.pending && !entry.retired && entry.routeExpiresAtMs > nowMs &&
    entry.direct.context.friendSinceMs <= nowMs &&
    (entry.direct.context.kind !== 'sibling' || entry.direct.context.expiresAtMs > nowMs) &&
    (!entry.active || entry.active.observedAtMs <= nowMs);
}

function directItem(entry, nowMs) {
  const { direct, active } = entry;
  return Object.freeze({ ...pendingItem(entry), direct, ...(active?.expiresAtMs > nowMs && { active }) });
}

async function readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest)) throw new TypeError('Invalid Friends direct consent digest');
  const entry = (await readEntries(tx, localProfileId)).find(item => item.digest === digest);
  return canReadDirect(entry, nowMs) ? directItem(entry, nowMs) : null;
}

async function listFriendsDirectRoutesFromTransaction(tx, { localProfileId, nowMs }) {
  checkScope(localProfileId, nowMs);
  return (await readEntries(tx, localProfileId)).filter(entry => canReadDirect(entry, nowMs)).map(entry => directItem(entry, nowMs));
}

async function listFriendsDirectRoutes({ storage, ...scope }) {
  return storage.transaction(tx => listFriendsDirectRoutesFromTransaction(tx, scope));
}

async function noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding, sendRevision,
  receiveRevision, expiresAtMs, observedAtMs }) {
  checkScope(localProfileId, observedAtMs);
  if (!isId(digest) || !isId(binding)) throw new TypeError('Invalid Friends direct consent binding');
  const entries = await readEntries(tx, localProfileId);
  const entry = entries.find(item => item.digest === digest);
  if (!canReadDirect(entry, observedAtMs) || entry.direct.binding !== binding) return false;
  const active = normalizeActive(entry, { sendRevision, receiveRevision, expiresAtMs, observedAtMs });
  if (!active) return false;
  const previous = entry.active;
  if (previous) {
    if (previous.sendRevision !== sendRevision || previous.receiveRevision !== receiveRevision ||
        expiresAtMs > previous.expiresAtMs) return false;
  }
  if (!previous || observedAtMs !== previous.observedAtMs || expiresAtMs !== previous.expiresAtMs) {
    entry.active = active;
    await writeEntries(tx, localProfileId, entries);
  }
  await consumeSiblingIntentFromTransaction(tx, entry, active);
  return true;
}

// Only an authenticated inactive reply can retire a route with recorded active
// consent. Keep the tombstone alongside the offer so it cannot be reactivated.
async function retireFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, binding, nowMs }) {
  checkScope(localProfileId, nowMs);
  if (!isId(digest) || !isId(binding)) throw new TypeError('Invalid Friends direct consent binding');
  const entries = await readEntries(tx, localProfileId);
  const entry = entries.find(item => item.digest === digest);
  if (!canReadDirect(entry, nowMs) || !entry.active || entry.direct.binding !== binding) return false;
  entry.retired = true;
  await writeEntries(tx, localProfileId, entries);
  return true;
}

module.exports = { acceptedConsentBinding, siblingConsentBinding, trackFriendsConsentFromTransaction, queueFriendsConsentRevocationsFromTransaction,
  listFriendsConsentRevocations, readFriendsConsentRevocationFromTransaction, settleFriendsConsentRevocationFromTransaction,
  noteFriendsDirectRouteFromTransaction, readFriendsDirectRouteFromTransaction, listFriendsDirectRoutes, listFriendsDirectRoutesFromTransaction,
  retireFriendsDirectRouteFromTransaction };
