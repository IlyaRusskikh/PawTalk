'use strict';

const { createHash } = require('node:crypto');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-temp-accepted-consent';
const maximumEntries = 64;
const maximumBytes = 128 * 1024;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid protected temporary Friends consent'), { code: 'TEMPORARY_FRIENDS_CONSENT_INVALID' });
const exactFields = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function readRoom(input) {
  const { serverId, authorityId, relayId, generationId } = input ?? {};
  if (!exactFields(input, ['serverId', 'authorityId', 'relayId', 'generationId']) ||
      typeof serverId !== 'string' || serverId.length !== 32 || /[^a-f0-9]/.test(serverId) ||
      ![authorityId, relayId, generationId].every(isId)) throw invalid();
  return Object.freeze({ serverId, authorityId, relayId, generationId });
}

function readJob(input, localProfileId) {
  const { localDeviceId, peerProfileId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding,
    pairRevision, friendSinceMs, expiresAtMs, direction, peerRoot, peerSignalPublicKey } = input ?? {};
  if (input?.localProfileId !== localProfileId || localProfileId === peerProfileId ||
      ![localDeviceId, peerProfileId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding].every(isId) ||
      ![pairRevision, friendSinceMs, expiresAtMs].every(isTime) || expiresAtMs <= friendSinceMs ||
      !['incoming', 'outgoing'].includes(direction) || friendsProfileIdForRoot(peerRoot) !== peerProfileId ||
      typeof peerSignalPublicKey !== 'string' || peerSignalPublicKey.length !== 44) throw invalid();
  const signalKey = Buffer.from(peerSignalPublicKey, 'base64url');
  if (signalKey.length !== 33 || signalKey[0] !== 5 || signalKey.toString('base64url') !== peerSignalPublicKey) throw invalid();
  return Object.freeze({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId, requestDigest, acceptanceDigest,
    returnBinding, pairRevision, friendSinceMs, expiresAtMs, direction, peerRoot, peerSignalPublicKey });
}

function readOffer(input, job) {
  const { digest, challengeExpiresAtMs, routeExpiresAtMs } = input ?? {};
  if (!exactFields(input, ['digest', 'challengeExpiresAtMs', 'routeExpiresAtMs']) ||
      !isId(digest) || !isTime(challengeExpiresAtMs) || !isTime(routeExpiresAtMs) ||
      challengeExpiresAtMs <= job.friendSinceMs || routeExpiresAtMs <= challengeExpiresAtMs) throw invalid();
  return Object.freeze({ digest, challengeExpiresAtMs, routeExpiresAtMs });
}

function readActive(input, offer, job) {
  const { sendRevision, receiveRevision, expiresAtMs } = input ?? {};
  if (!offer || !exactFields(input, ['sendRevision', 'receiveRevision', 'expiresAtMs']) || ![sendRevision, receiveRevision, expiresAtMs].every(isTime) ||
      expiresAtMs <= job.friendSinceMs || expiresAtMs > offer.routeExpiresAtMs) throw invalid();
  return Object.freeze({ sendRevision, receiveRevision, expiresAtMs });
}

function readRosterHeads(input) {
  const { localRosterHead, peerRosterHead } = input ?? {};
  if (!exactFields(input, ['localRosterHead', 'peerRosterHead']) || ![localRosterHead, peerRosterHead].every(isId)) throw invalid();
  return Object.freeze({ localRosterHead, peerRosterHead });
}

function readRefresh(input, { active, offer, rosterHeads, job }) {
  if (!active || !rosterHeads || !exactFields(input, ['offer', 'rosterHeads'])) throw invalid();
  const proposal = readOffer(input.offer, job);
  const heads = readRosterHeads(input.rosterHeads);
  if (proposal.digest === offer.digest || proposal.routeExpiresAtMs > offer.routeExpiresAtMs || same(heads, rosterHeads)) throw invalid();
  return Object.freeze({ offer: proposal, rosterHeads: heads });
}

function readEntry(input, localProfileId) {
  const job = readJob(input?.job, localProfileId);
  const binding = readRoom(input.binding);
  const offer = input.offer === undefined ? undefined : readOffer(input.offer, job);
  const active = input.active === undefined ? undefined : readActive(input.active, offer, job);
  const rosterHeads = input.rosterHeads === undefined ? undefined : readRosterHeads(input.rosterHeads);
  if (rosterHeads && !active) throw invalid();
  const refresh = input.refresh === undefined ? undefined : readRefresh(input.refresh, { active, offer, rosterHeads, job });
  const { revoked } = input;
  if (revoked !== undefined && (revoked !== true || !offer)) throw invalid();
  return Object.freeze({ job, binding, ...(offer && { offer }), ...(active && { active }),
    ...(rosterHeads && { rosterHeads }), ...(refresh && { refresh }), ...(revoked && { revoked }) });
}

const entryKey = ({ job }) => `${job.peerProfileId}.${job.requestId}`;
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
const encode = entries => Buffer.from(JSON.stringify({ version: 1, entries }));
const retained = (entry, nowMs) => nowMs < Math.max(entry.job.expiresAtMs, entry.offer?.routeExpiresAtMs ?? 0);

async function readEntries(tx, localProfileId) {
  if (!isId(localProfileId)) throw invalid();
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maximumBytes) throw invalid();
    const data = JSON.parse(raw.toString('utf8'));
    if (data.version !== 1 || !Array.isArray(data.entries) || !data.entries.length || data.entries.length > maximumEntries) throw invalid();
    const entries = data.entries.map(entry => readEntry(entry, localProfileId));
    if (entries.some((entry, index) => index > 0 && entryKey(entries[index - 1]) >= entryKey(entry))) throw invalid();
    canonical = encode(entries);
    if (!raw.equals(canonical)) throw invalid();
    return entries;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeEntries(tx, localProfileId, entries) {
  const raw = encode(entries);
  try {
    if (raw.length > maximumBytes) throw invalid();
    await tx.putState(namespace, localProfileId, raw);
  } finally {
    raw.fill(0);
  }
}

function acceptedRequest(pair, job) {
  if (!pair || pair.blocked || pair.localProfileId !== job.localProfileId || pair.peerProfileId !== job.peerProfileId ||
      pair.revision !== job.pairRevision || pair.friendSinceMs !== job.friendSinceMs) return null;
  const senderId = job.direction === 'incoming' ? job.peerProfileId : job.localProfileId;
  const recipientId = job.direction === 'incoming' ? job.localProfileId : job.peerProfileId;
  return pair.requests.find(request => request.requestId === job.requestId && request.requestDigest === job.requestDigest &&
    request.status === 'accepted' && request.senderProfileId === senderId && request.recipientProfileId === recipientId) ?? null;
}

async function exactLocator(tx, { job, binding }, nowMs) {
  const locator = await readFirstContactReturnFromTransaction(tx, { ...job, temporaryRoom: binding }, nowMs);
  return locator && firstContactReturnBinding(locator) === job.returnBinding ? locator : null;
}

// Store only the exact locator and acceptance provenance from the transaction
// that authenticated the resolution and advanced the pair.
async function stageTemporaryAcceptedConsentFromTransaction(tx, { locator, proof, pair, nowMs, expiresAtMs }) {
  if (!locator?.temporaryRoom || !isTime(nowMs) || !isTime(expiresAtMs) || !isTime(pair?.friendSinceMs) ||
      nowMs < pair.friendSinceMs || proof?.kind !== 'accept' || proof.requestId !== locator.requestId ||
      proof.requestDigest !== locator.requestDigest ||
      proof.actorProfileId !== (locator.direction === 'incoming' ? locator.localProfileId : locator.peerProfileId)) return false;
  const localProfileId = locator.localProfileId;
  const scope = { ...locator, pairRevision: pair.revision, friendSinceMs: pair.friendSinceMs };
  const request = acceptedRequest(pair, scope);
  if (!request) return false;
  const deadline = Math.min(expiresAtMs, locator.expiresAtMs, request.expiresAtMs);
  if (!isTime(deadline) || nowMs >= deadline) return false;
  const job = readJob({ ...scope, acceptanceDigest: createHash('sha256').update(JSON.stringify(proof)).digest('hex'),
    returnBinding: firstContactReturnBinding(locator), expiresAtMs: deadline }, localProfileId);
  const entry = readEntry({ job, binding: locator.temporaryRoom }, localProfileId);
  if (!await exactLocator(tx, entry, nowMs)) return false;
  const entries = (await readEntries(tx, localProfileId)).filter(previous => retained(previous, nowMs));
  const previous = entries.find(item => entryKey(item) === entryKey(entry));
  if (previous) return same(previous.job, job) && same(previous.binding, entry.binding);
  if (entries.length >= maximumEntries) return false;
  const index = entries.findIndex(item => entryKey(item) > entryKey(entry));
  entries.splice(index === -1 ? entries.length : index, 0, entry);
  await writeEntries(tx, localProfileId, entries);
  return true;
}

async function listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs }) {
  if (!isTime(nowMs)) throw invalid();
  return (await readEntries(tx, localProfileId)).filter(entry => retained(entry, nowMs));
}

async function exactEntry(tx, localProfileId, entry, nowMs) {
  return (await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs })).find(current => same(current, entry));
}

async function pairIsCurrent(tx, storage, job, nowMs) {
  const { localProfileId, peerProfileId } = job;
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
  return snapshot?.peerRoot === job.peerRoot && nowMs >= snapshot.pair.changedAtMs && acceptedRequest(snapshot.pair, job) !== null;
}

async function isTemporaryConsentPairCurrentFromTransaction(tx, { storage, localProfileId, entry, nowMs }) {
  const current = await exactEntry(tx, localProfileId, entry, nowMs);
  return current && !current.revoked ? pairIsCurrent(tx, storage, current.job, nowMs) : false;
}

async function readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId, entry, nowMs }) {
  const current = await exactEntry(tx, localProfileId, entry, nowMs);
  if (!current || current.revoked || nowMs >= (current.active?.expiresAtMs ?? current.job.expiresAtMs)) return null;
  const { job } = current;
  if (!await pairIsCurrent(tx, storage, job, nowMs)) return null;
  // An installed route can outlive the first request. The historical locator
  // is provenance only, with the live route expiry and pair just checked.
  return exactLocator(tx, current, current.active ? Math.min(nowMs, job.expiresAtMs - 1) : nowMs);
}

async function readTemporaryConsentLocatorFromTransaction(tx, { localProfileId, entry, nowMs }) {
  const current = await exactEntry(tx, localProfileId, entry, nowMs);
  if (!current || current.revoked || !current.offer || nowMs >= current.offer.routeExpiresAtMs || nowMs < current.job.friendSinceMs) return null;
  // Only for revoking the exact persisted offer, even after the friendship
  // closes or its originating request expires.
  return exactLocator(tx, current, Math.min(nowMs, current.job.expiresAtMs - 1));
}

async function saveTemporaryConsentFromTransaction(tx, { localProfileId, entry, offer, active, revoked, rosterHeads, nowMs,
  replaceExpiredOffer = false }) {
  const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs });
  const index = entries.findIndex(current => same(current, entry));
  if (index === -1) return null;
  const current = entries[index];
  if (current.revoked || nowMs < current.job.friendSinceMs || (offer === undefined && active === undefined && revoked === undefined) ||
      (rosterHeads !== undefined && (active === undefined || current.active))) return null;
  if (revoked !== undefined) {
    if (revoked !== true || !current.offer || offer !== undefined || active !== undefined) return null;
  } else {
    if (nowMs >= current.job.expiresAtMs || (active !== undefined && !current.offer)) return null;
    if (offer !== undefined) {
      offer = readOffer(offer, current.job);
      if (nowMs >= offer.routeExpiresAtMs) return null;
      if (current.offer && !same(current.offer, offer) && (replaceExpiredOffer !== true || current.active || active !== undefined ||
          current.offer.digest === offer.digest || nowMs < current.offer.challengeExpiresAtMs || nowMs >= offer.challengeExpiresAtMs)) return null;
    }
    if (active !== undefined) {
      active = readActive(active, current.offer, current.job);
      if (nowMs >= active.expiresAtMs || (current.active && !same(current.active, active))) return null;
    }
  }
  const updated = readEntry({ ...current, ...(offer !== undefined && { offer }), ...(active !== undefined && { active }),
    ...(rosterHeads !== undefined && { rosterHeads }), ...(revoked && { revoked }) }, localProfileId);
  if (same(current, updated)) return current;
  entries[index] = updated;
  await writeEntries(tx, localProfileId, entries);
  return updated;
}

// Refreshes keep the same exact accepted pair and room. Only a trusted caller
// holding both retained device rosters and the local grant may advance terms.
async function updateTemporaryConsentRefreshFromTransaction(tx, { storage, localProfileId, entry, nowMs,
  rosterHeads, offer, active }) {
  const selector = { storage, localProfileId, entry, nowMs };
  if (!entry?.active || !await readCurrentTemporaryConsentFromTransaction(tx, selector)) return null;
  const heads = readRosterHeads(rosterHeads);
  let updated;
  if (!entry.rosterHeads) {
    if (offer !== undefined || active !== undefined) return null;
    updated = { ...entry, rosterHeads: heads };
  } else if (offer !== undefined && active === undefined) {
    if (same(entry.rosterHeads, heads) || nowMs >= offer.challengeExpiresAtMs) return null;
    const refresh = readRefresh({ offer, rosterHeads: heads }, entry);
    if (entry.refresh && !same(entry.refresh, refresh) && nowMs < entry.refresh.offer.challengeExpiresAtMs) return null;
    updated = { ...entry, refresh };
  } else if (offer === undefined && active !== undefined) {
    if (!entry.refresh || !same(entry.refresh.rosterHeads, heads) || nowMs >= active.expiresAtMs ||
        active.sendRevision !== entry.active.sendRevision + 1 || active.receiveRevision !== entry.active.receiveRevision + 1) return null;
    const { refresh, ...retainedEntry } = entry;
    updated = { ...retainedEntry, offer: refresh.offer, active, rosterHeads: heads };
  } else {
    return null;
  }
  updated = readEntry(updated, localProfileId);
  const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs });
  const index = entries.findIndex(current => same(current, entry));
  if (index === -1) return null;
  if (!same(entries[index], updated)) {
    entries[index] = updated;
    await writeEntries(tx, localProfileId, entries);
  }
  return updated;
}

module.exports = { maxTemporaryFriendsConsents: maximumEntries, stageTemporaryAcceptedConsentFromTransaction, listTemporaryConsentsFromTransaction,
  readCurrentTemporaryConsentFromTransaction, isTemporaryConsentPairCurrentFromTransaction,
  readTemporaryConsentLocatorFromTransaction, saveTemporaryConsentFromTransaction, updateTemporaryConsentRefreshFromTransaction };
