'use strict';

const { readFriendsReauthPredecessorFromTransaction } = require('./friends-consent-revocations.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { relayReauthOfferMatchesLocalTerms } = require('./friends-reauth-offer.cjs');

// EAR-15 qualification state. Nothing in this module grants a route or sends a
// packet. In particular, a local approval is not the other device's vote.
const namespace = 'friends-reauth-operations';
const maxEntries = 128;
const maxRecordBytes = 256 * 1024;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected Friends reauthorization operation');
const keys = (value, expected) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === expected.slice().sort().join(',');

function normalizeTerms(input) {
  if (!keys(input, ['operationId', 'offerDigest', 'predecessorDigest', 'predecessorFence', 'episodeId',
    'localProfileId', 'localDeviceId', 'peerProfileId', 'peerDeviceId', 'route', 'pin',
    'selectionRevision', 'pairRevision', 'localGrantId', 'peerGrantId', 'localRosterHead',
    'peerRosterHead', 'sendRevision', 'receiveRevision', 'scope', 'challengeExpiresAtMs',
    'leaseExpiresAtMs'])) throw invalid();
  const { operationId, offerDigest, predecessorDigest, predecessorFence, episodeId,
    localProfileId, localDeviceId, peerProfileId, peerDeviceId, route, pin,
    selectionRevision, pairRevision, localGrantId, peerGrantId, localRosterHead,
    peerRosterHead, sendRevision, receiveRevision, scope, challengeExpiresAtMs,
    leaseExpiresAtMs } = input;
  if (![operationId, offerDigest, predecessorDigest, episodeId, localProfileId, localDeviceId,
    peerProfileId, peerDeviceId, localRosterHead, peerRosterHead].every(isId) ||
      localProfileId === peerProfileId || localDeviceId === peerDeviceId ||
      !Number.isSafeInteger(predecessorFence) || predecessorFence < 0 ||
      ![selectionRevision, pairRevision, sendRevision, receiveRevision, challengeExpiresAtMs,
        leaseExpiresAtMs].every(isTime) || challengeExpiresAtMs >= leaseExpiresAtMs ||
      typeof localGrantId !== 'string' || !localGrantId || localGrantId.length > 128 ||
      typeof peerGrantId !== 'string' || !peerGrantId || peerGrantId.length > 128 ||
      scope !== 'direct-text' ||
      !keys(route, ['origin', 'relayId', 'generationId', 'tlsFingerprint']) ||
      typeof route.origin !== 'string' || !route.origin.startsWith('https://') ||
      ![route.relayId, route.generationId, route.tlsFingerprint].every(isId) ||
      typeof pin !== 'string' || pin.length !== 44) throw invalid();
  const pinBytes = Buffer.from(pin, 'base64url');
  if (pinBytes.length !== 33 || pinBytes[0] !== 5 || pinBytes.toString('base64url') !== pin) throw invalid();
  return { operationId, offerDigest, predecessorDigest, predecessorFence, episodeId,
    localProfileId, localDeviceId, peerProfileId, peerDeviceId,
    route: { relayId: route.relayId, generationId: route.generationId, origin: route.origin,
      tlsFingerprint: route.tlsFingerprint }, pin, selectionRevision, pairRevision,
    localGrantId, peerGrantId, localRosterHead, peerRosterHead, sendRevision, receiveRevision,
    scope, challengeExpiresAtMs, leaseExpiresAtMs };
}

function normalizeRecord(input) {
  if (!keys(input, ['version', 'terms', 'createdAtMs', 'status', 'approvedAtMs', 'closedAtMs', 'result'])) throw invalid();
  const terms = normalizeTerms(input.terms);
  const { createdAtMs, approvedAtMs, closedAtMs, status, result } = input;
  if (input.version !== 1 || !isTime(createdAtMs) || createdAtMs >= terms.challengeExpiresAtMs ||
      !['pending', 'committed', 'invalidated', 'expired'].includes(status) ||
      (approvedAtMs !== null && (!isTime(approvedAtMs) || approvedAtMs < createdAtMs ||
        approvedAtMs >= terms.challengeExpiresAtMs)) ||
      (status === 'pending' && (closedAtMs !== null || result !== null)) ||
      (status !== 'pending' && (!isTime(closedAtMs) || closedAtMs < createdAtMs)) ||
      (closedAtMs !== null && approvedAtMs !== null && closedAtMs < approvedAtMs) ||
      (status !== 'committed' && result !== null)) throw invalid();
  let normalizedResult = null;
  if (status === 'committed') {
    if (approvedAtMs === null || !keys(result, ['consentDigest', 'sendRevision', 'receiveRevision',
      'expiresAtMs', 'committedAtMs']) || !isId(result.consentDigest) ||
        ![result.sendRevision, result.receiveRevision, result.expiresAtMs, result.committedAtMs].every(isTime) ||
        result.sendRevision <= terms.sendRevision || result.receiveRevision <= terms.receiveRevision ||
        result.committedAtMs < approvedAtMs || result.committedAtMs >= terms.challengeExpiresAtMs ||
        result.expiresAtMs > terms.leaseExpiresAtMs || result.expiresAtMs <= result.committedAtMs ||
        closedAtMs < result.committedAtMs) throw invalid();
    normalizedResult = { consentDigest: result.consentDigest, sendRevision: result.sendRevision,
      receiveRevision: result.receiveRevision, expiresAtMs: result.expiresAtMs,
      committedAtMs: result.committedAtMs };
  }
  return { version: 1, terms, createdAtMs, status, approvedAtMs, closedAtMs, result: normalizedResult };
}

async function readAll(tx, localProfileId) {
  if (!isId(localProfileId)) throw new TypeError('Invalid Friends reauthorization profile');
  await tx.readInboxActivityHead({ profileId: localProfileId });
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecordBytes) throw invalid();
    const data = JSON.parse(raw.toString('utf8'));
    if (!keys(data, ['version', 'records']) || data.version !== 1 || !Array.isArray(data.records) ||
        !data.records.length || data.records.length > maxEntries) throw invalid();
    const records = data.records.map(normalizeRecord);
    if (records.some((record, i) => record.terms.localProfileId !== localProfileId ||
        (i > 0 && record.terms.operationId <= records[i - 1].terms.operationId))) throw invalid();
    const pendingPairs = new Set();
    for (const record of records) {
      if (record.status !== 'pending') continue;
      const { localDeviceId, peerProfileId, peerDeviceId, route } = record.terms;
      const key = [localDeviceId, peerProfileId, peerDeviceId, route.relayId, route.generationId].join(':');
      if (pendingPairs.has(key)) throw invalid();
      pendingPairs.add(key);
    }
    canonical = Buffer.from(JSON.stringify({ version: 1, records }));
    if (!raw.equals(canonical)) throw invalid();
    return records;
  } catch { throw invalid(); }
  finally { raw.fill(0); canonical?.fill(0); }
}

async function writeAll(tx, localProfileId, records) {
  if (!records.length || records.length > maxEntries) throw invalid();
  const raw = Buffer.from(JSON.stringify({ version: 1, records: records.map(normalizeRecord) }));
  try {
    if (raw.length > maxRecordBytes) throw invalid();
    await tx.putState(namespace, localProfileId, raw);
  } finally { raw.fill(0); }
}

async function currentPredecessor(tx, terms, nowMs, pairStore) {
  if (!isTime(nowMs) || typeof pairStore?.readPairFromTransaction !== 'function') throw new TypeError('Invalid Friends reauthorization scope');
  const predecessor = await readFriendsReauthPredecessorFromTransaction(tx, {
    localProfileId: terms.localProfileId, digest: terms.predecessorDigest, nowMs,
  });
  if (!predecessor || predecessor.episodeId !== terms.episodeId ||
      predecessor.pairRevision !== terms.pairRevision) return false;
  const entry = predecessor.entry;
  if (entry.localDeviceId !== terms.localDeviceId || entry.peerProfileId !== terms.peerProfileId ||
      entry.peerDeviceId !== terms.peerDeviceId || entry.direct.pin !== terms.pin ||
      JSON.stringify(entry.route) !== JSON.stringify(terms.route) ||
      entry.direct.context.selectionRevision !== terms.selectionRevision ||
      entry.active.sendRevision !== terms.sendRevision || entry.active.receiveRevision !== terms.receiveRevision ||
      entry.direct.authority.grantId !== terms.localGrantId ||
      entry.direct.authority.localRosterHead !== terms.localRosterHead ||
      entry.direct.authority.peerRosterHead !== terms.peerRosterHead) return false;
  const pair = (await pairStore.readPairFromTransaction(tx, terms.localProfileId, terms.peerProfileId))?.pair;
  return pair?.revision === terms.pairRevision &&
    acceptedFriendsEpisode(pair, terms.localProfileId, terms.peerProfileId) === terms.episodeId;
}

// The caller must separately authenticate the canonical Relay offer, current
// grants/rosters, selection and predecessor fence before using this evidence.
async function stageFriendsReauthOperationFromTransaction(tx, { terms: input, relayOffer, nowMs, pairStore }) {
  const terms = normalizeTerms(input);
  if (!isTime(nowMs) || nowMs >= terms.challengeExpiresAtMs ||
      !relayReauthOfferMatchesLocalTerms(relayOffer, terms) ||
      !await currentPredecessor(tx, terms, nowMs, pairStore)) return false;
  const records = await readAll(tx, terms.localProfileId);
  const existing = records.find(record => record.terms.operationId === terms.operationId);
  if (existing) return existing.status === 'pending' && JSON.stringify(existing.terms) === JSON.stringify(terms);
  if (records.length >= maxEntries || records.some(record => record.status === 'pending' &&
      record.terms.localDeviceId === terms.localDeviceId && record.terms.peerProfileId === terms.peerProfileId &&
      record.terms.peerDeviceId === terms.peerDeviceId &&
      record.terms.route.relayId === terms.route.relayId &&
      record.terms.route.generationId === terms.route.generationId)) return false;
  records.push(normalizeRecord({ version: 1, terms, createdAtMs: nowMs, status: 'pending',
    approvedAtMs: null, closedAtMs: null, result: null }));
  records.sort((a, b) => a.terms.operationId < b.terms.operationId ? -1 : 1);
  await writeAll(tx, terms.localProfileId, records);
  return true;
}

async function readFriendsReauthOperationFromTransaction(tx, { localProfileId, operationId }) {
  if (!isId(operationId)) throw new TypeError('Invalid Friends reauthorization ID');
  const record = (await readAll(tx, localProfileId)).find(item => item.terms.operationId === operationId);
  return record ? structuredClone(record) : null;
}

// Approval is only a local durable intent; it never creates transport rights.
async function approveFriendsReauthOperationFromTransaction(tx, { localProfileId, operationId, offerDigest,
  nowMs, pairStore }) {
  if (![operationId, offerDigest].every(isId) || !isTime(nowMs)) throw new TypeError('Invalid Friends reauthorization approval');
  const records = await readAll(tx, localProfileId);
  const record = records.find(item => item.terms.operationId === operationId);
  if (!record || record.terms.offerDigest !== offerDigest || record.status !== 'pending' ||
      nowMs >= record.terms.challengeExpiresAtMs ||
      !await currentPredecessor(tx, record.terms, nowMs, pairStore)) return false;
  if (record.approvedAtMs !== null) return true;
  record.approvedAtMs = nowMs;
  await writeAll(tx, localProfileId, records);
  return true;
}

// Records a verified Relay outcome for later reconciliation. It does not
// activate a route; the final writer must independently recheck all authority.
async function noteFriendsReauthResultFromTransaction(tx, { localProfileId, operationId, offerDigest,
  result, nowMs, pairStore }) {
  if (![operationId, offerDigest].every(isId) || !isTime(nowMs)) throw new TypeError('Invalid Friends reauthorization result');
  const records = await readAll(tx, localProfileId);
  const record = records.find(item => item.terms.operationId === operationId);
  if (!record || record.terms.offerDigest !== offerDigest) return false;
  if (record.status === 'committed') return await currentPredecessor(tx, record.terms, nowMs, pairStore) &&
    JSON.stringify(record.result) === JSON.stringify(result);
  if (record.status !== 'pending' || record.approvedAtMs === null ||
      !await currentPredecessor(tx, record.terms, nowMs, pairStore)) return false;
  const candidate = normalizeRecord({ ...record, status: 'committed', closedAtMs: nowMs, result });
  Object.assign(record, candidate);
  await writeAll(tx, localProfileId, records);
  return true;
}

async function closeFriendsReauthOperationFromTransaction(tx, { localProfileId, operationId, status, nowMs }) {
  if (!isId(operationId) || !isTime(nowMs) || !['invalidated', 'expired'].includes(status)) throw new TypeError('Invalid Friends reauthorization closure');
  const records = await readAll(tx, localProfileId);
  const record = records.find(item => item.terms.operationId === operationId);
  if (!record) return false;
  if (record.status !== 'pending') return record.status === status;
  if (status === 'expired' && nowMs < record.terms.challengeExpiresAtMs) return false;
  record.status = status;
  record.closedAtMs = nowMs;
  await writeAll(tx, localProfileId, records);
  return true;
}

module.exports = { stageFriendsReauthOperationFromTransaction, readFriendsReauthOperationFromTransaction,
  approveFriendsReauthOperationFromTransaction, noteFriendsReauthResultFromTransaction,
  closeFriendsReauthOperationFromTransaction };
