'use strict';

const { isValidDMFriendshipState } = require('../../../../shared/dm-friendship.mjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');

const namespace = 'friends-relationship-proof';
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'];
const acceptanceFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected Friends relationship proof');

function scopeKey(localProfileId, peerProfileId) {
  if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId) throw invalid();
  return localProfileId + '.' + peerProfileId;
}

function snapshot(input, fields) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== fields.length || !fields.every(field => Object.hasOwn(input, field))) return null;
  const proof = Object.fromEntries(fields.map(field => [field, input[field]]));
  if (Object.values(proof).some(value => typeof value !== 'string' && !isTime(value)) ||
      !isId(proof.requestId) || typeof proof.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(proof.signature)) return null;
  return Object.freeze(proof);
}

function encode(entries) {
  return Buffer.from(JSON.stringify({ version: 1, entries }));
}

async function readEntries(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 4096) throw invalid();
    const record = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(record?.entries) || record.entries.length < 1 || record.entries.length > 2) throw invalid();
    const entries = record.entries.map(entry => {
      const request = snapshot(entry.request, requestFields);
      const acceptance = entry.acceptance === undefined ? undefined : snapshot(entry.acceptance, acceptanceFields);
      if (!request || acceptance === null || (acceptance &&
          (acceptance.kind !== 'accept' || acceptance.requestId !== request.requestId))) throw invalid();
      return Object.freeze({ request, ...(acceptance && { acceptance }) });
    });
    canonical = encode(entries);
    if (!raw.equals(canonical) || (entries.length === 2 && entries[0].request.requestId >= entries[1].request.requestId)) throw invalid();
    return entries;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeEntries(tx, key, entries) {
  const bytes = encode(entries);
  try { await tx.putState(namespace, key, bytes); }
  finally { bytes.fill(0); }
}

const equal = (left, right) => JSON.stringify(left) === JSON.stringify(right);

function liveRows(pair, localProfileId, peerProfileId, nowMs) {
  if (!isTime(nowMs) || !isValidDMFriendshipState(pair, localProfileId, peerProfileId) ||
      pair.blocked || nowMs < pair.changedAtMs) return null;
  return pair.requests.filter(row => row.status === 'accepted' || (row.status === 'pending' && row.expiresAtMs > nowMs));
}

async function matchesRequest(proof, row, at) {
  if (!proof || !row || proof.requestId !== row.requestId || proof.issuedAtMs !== row.issuedAtMs ||
      proof.expiresAtMs < row.expiresAtMs || at >= row.expiresAtMs) return false;
  const verified = await verifyPrivateFriendRequest({ proof, expectedSenderProfileId: row.senderProfileId,
    expectedRecipientProfileId: row.recipientProfileId, pinnedSenderRoot: proof.senderRoot, nowMs: at });
  return verified.status === 'verified' && verified.request.requestDigest === row.requestDigest;
}

async function matchesAcceptance(proof, row, nowMs) {
  if (proof?.kind !== 'accept' || !row || row.status !== 'accepted' || proof.issuedAtMs > nowMs) return false;
  const verified = await verifyPrivateFriendResolution({ proof, request: row, pinnedActorRoot: proof.actorRoot, nowMs: proof.issuedAtMs });
  return verified.status === 'verified';
}

// Keep only live request rows in this private, per-contact record. Recording
// proof does not authorize a new device or make an accepted episode current.
async function saveFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId, pair, proof, nowMs }) {
  const key = scopeKey(localProfileId, peerProfileId);
  const rows = liveRows(pair, localProfileId, peerProfileId, nowMs);
  const request = snapshot(proof, requestFields);
  if (!request || !rows || !await matchesRequest(request, rows.find(row => row.requestId === request.requestId), nowMs)) return false;
  const entries = (await readEntries(tx, key)).filter(entry => rows.some(row => row.requestId === entry.request.requestId));
  const existing = entries.find(entry => entry.request.requestId === request.requestId);
  if (existing) return equal(existing.request, request);
  entries.push({ request });
  entries.sort((left, right) => left.request.requestId < right.request.requestId ? -1 : 1);
  await writeEntries(tx, key, entries);
  return true;
}

async function saveFriendsRelationshipAcceptanceFromTransaction(tx, { localProfileId, peerProfileId, pair, proof, nowMs }) {
  const key = scopeKey(localProfileId, peerProfileId);
  const rows = liveRows(pair, localProfileId, peerProfileId, nowMs);
  const acceptance = snapshot(proof, acceptanceFields);
  const row = rows?.find(candidate => candidate.requestId === acceptance?.requestId);
  if (!acceptance || !await matchesAcceptance(acceptance, row, nowMs)) return false;
  const entries = (await readEntries(tx, key)).filter(entry => rows.some(row => row.requestId === entry.request.requestId));
  const index = entries.findIndex(entry => entry.request.requestId === acceptance.requestId);
  if (index < 0) return null;
  const existing = entries[index];
  if (!await matchesRequest(existing.request, row, pair.friendSinceMs)) return false;
  if (existing.acceptance) return equal(existing.acceptance, acceptance);
  entries[index] = { request: existing.request, acceptance };
  await writeEntries(tx, key, entries);
  return true;
}

async function readFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId, requestId }) {
  return (await readEntries(tx, scopeKey(localProfileId, peerProfileId)))
    .find(entry => entry.request.requestId === requestId)?.request ?? null;
}

async function readFriendsRelationshipEvidenceFromTransaction(tx, { localProfileId, peerProfileId, pair, nowMs }) {
  const episodeId = acceptedFriendsEpisode(pair, localProfileId, peerProfileId);
  const rows = liveRows(pair, localProfileId, peerProfileId, nowMs);
  if (!episodeId || !rows) return null;
  const entries = await readEntries(tx, scopeKey(localProfileId, peerProfileId));
  const requests = [];
  for (const row of rows) {
    const entry = entries.find(record => record.request.requestId === row.requestId);
    if (!entry || !await matchesRequest(entry.request, row, pair.friendSinceMs) ||
        (entry.acceptance && !await matchesAcceptance(entry.acceptance, row, nowMs))) return null;
    requests.push(entry);
  }
  if (requests.length === 1 && !requests[0].acceptance) return null;
  return Object.freeze({ episodeId, requests: Object.freeze(requests) });
}

const clearFriendsRelationshipProofFromTransaction = (tx, { localProfileId, peerProfileId }) =>
  tx.removeState(namespace, scopeKey(localProfileId, peerProfileId));

module.exports = { saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction,
  readFriendsRelationshipRequestFromTransaction, readFriendsRelationshipEvidenceFromTransaction, clearFriendsRelationshipProofFromTransaction };
