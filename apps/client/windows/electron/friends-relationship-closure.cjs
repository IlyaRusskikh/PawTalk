'use strict';

const { invalidateLifecycleFreshness } = require('./friends-lifecycle-freshness.cjs');

const { applyFriendshipEvent } = require('../../../../shared/dm-friendship.mjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const closureNamespace = 'friends-relationship-closure';
const outboundNamespace = 'friends-closure-outbound';
const unseenNamespace = 'friends-closure-unseen';
const maxOutbound = 256;
const maxUnseen = 1024;
const roomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];
const isId = (value, length = 64) => typeof value === 'string' && value.length === length && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const validAction = action => action === 'remove' || action === 'block';
const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;

class InvalidFriendsClosure extends Error {
  constructor() { super('Invalid protected Friends relationship closure'); }
}

function readRoom(room) {
  if (!isId(room?.serverId, 32) || !roomFields.slice(1).every(field => isId(room[field]))) return null;
  return Object.fromEntries(roomFields.map(field => [field, room[field]]));
}

function readClosure(closure, profileId) {
  const { peerProfileId, episodeId, action } = closure ?? {};
  return isId(peerProfileId) && peerProfileId !== profileId && isId(episodeId) && validAction(action)
    ? { peerProfileId, episodeId, action } : null;
}

function readClosedPair(row) {
  const { episodeId, revision } = row ?? {};
  return isId(episodeId) && positive(revision) ? { episodeId, revision } : null;
}

function outboundKey(entry) {
  return [...roomFields.map(field => entry.temporaryRoom[field]), entry.peerProfileId, entry.episodeId].join('.');
}

function readOutbound(rows, profileId) {
  if (!Array.isArray(rows) || rows.length > maxOutbound) return null;
  const entries = [];
  for (const row of rows) {
    const closure = readClosure(row, profileId);
    const temporaryRoom = readRoom(row?.temporaryRoom);
    if (!closure || !temporaryRoom || !positive(row.expiresAtMs)) return null;
    const entry = { ...closure, temporaryRoom, expiresAtMs: row.expiresAtMs };
    if (entries.length && outboundKey(entries.at(-1)) >= outboundKey(entry)) return null;
    entries.push(entry);
  }
  return entries;
}

function readUnseen(record) {
  if (record === 'saturated') return record;
  if (!Array.isArray(record) || record.length > maxUnseen || record.some((key, index) =>
    typeof key !== 'string' || key.length !== 129 || key[64] !== '.' ||
    !isId(key.slice(0, 64)) || !isId(key.slice(65)) || (index > 0 && record[index - 1] >= key))) return null;
  return record;
}

async function readRecord(tx, namespace, key, validate, maxBytes, missing) {
  const bytes = await tx.getState(namespace, key);
  if (bytes === null) return missing;
  let canonical;
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length > maxBytes) throw new InvalidFriendsClosure();
    let envelope;
    try { envelope = JSON.parse(bytes.toString('utf8')); }
    catch { throw new InvalidFriendsClosure(); }
    const data = validate(envelope?.data);
    if (data === null) throw new InvalidFriendsClosure();
    canonical = Buffer.from(JSON.stringify({ version: 1, data }));
    if (!bytes.equals(canonical)) throw new InvalidFriendsClosure();
    return data;
  } finally {
    if (Buffer.isBuffer(bytes)) bytes.fill(0);
    canonical?.fill(0);
  }
}

async function writeRecord(tx, namespace, key, data) {
  const bytes = Buffer.from(JSON.stringify({ version: 1, data }));
  try { await tx.putState(namespace, key, bytes); }
  finally { bytes.fill(0); }
}

const readOutboundRecord = (tx, profileId) => readRecord(tx, outboundNamespace, profileId,
  rows => readOutbound(rows, profileId), maxOutbound * 512, []);
const readUnseenRecord = (tx, profileId) => readRecord(tx, unseenNamespace, profileId, readUnseen, maxUnseen * 140, []);
const pairKey = (profileId, peerId) => `${profileId}.${peerId}`;
const unseenKey = (peerProfileId, episodeId) => `${peerProfileId}.${episodeId}`;

async function readLocalFriendsClosedPairFromTransaction(tx, { localProfileId, peerProfileId }) {
  if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId) return null;
  return readRecord(tx, closureNamespace, pairKey(localProfileId, peerProfileId), readClosedPair, 256, null);
}

async function readOutboundForLocalWrite(tx, profileId, nowMs) {
  try { return (await readOutboundRecord(tx, profileId)).filter(row => row.expiresAtMs > nowMs); }
  catch (error) {
    // Keep local relationship changes available and retain unreadable evidence.
    if (error instanceof InvalidFriendsClosure) return null;
    throw error;
  }
}

// Only otherwise absent pairs need these permanent replay blockers. On
// saturation, defer historical imports instead of forgetting an old closure.
async function readFriendsClosureImportGuardFromTransaction(tx, { localProfileId }) {
  if (!isId(localProfileId)) return () => false;
  const unseen = await readUnseenRecord(tx, localProfileId);
  if (unseen === 'saturated') return () => false;
  const denied = new Set(unseen);
  return ({ peerProfileId, episodeId }) => !denied.has(unseenKey(peerProfileId, episodeId));
}

// Call in the same writer as the exact local pair transition. Unblock itself
// is local: its newer pair revision fences an older remove-to-block upgrade.
async function recordLocalFriendsClosureFromTransaction(tx, { localProfileId, peerProfileId, previous, next, action,
  temporaryRooms = [], nowMs }) {
  if (!positive(nowMs)) throw new InvalidFriendsClosure();
  if (action === 'unblock') {
    if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId || previous?.blocked !== true ||
        next?.blocked !== false || next.revision !== previous.revision + 1 || next.friendSinceMs !== null ||
        next.changedAtMs !== nowMs) throw new InvalidFriendsClosure();
    const closed = await readRecord(tx, closureNamespace, pairKey(localProfileId, peerProfileId), readClosedPair, 256, null);
    if (closed?.revision !== previous.revision) return { queued: true };
    const existing = await readOutboundForLocalWrite(tx, localProfileId, nowMs);
    if (!existing) return { queued: false };
    const wasBlock = row => row.peerProfileId === peerProfileId && row.episodeId === closed.episodeId && row.action === 'block';
    if (existing.some(wasBlock)) await writeRecord(tx, outboundNamespace, localProfileId,
      existing.map(row => wasBlock(row) ? { ...row, action: 'remove' } : row));
    return { queued: true };
  }
  const episodeId = acceptedFriendsEpisode(previous, localProfileId, peerProfileId);
  const closure = readClosure({ peerProfileId, episodeId, action }, localProfileId);
  if (!closure || next?.revision !== previous.revision + 1 || next.friendSinceMs !== null ||
      next.blocked !== (action === 'block') || next.changedAtMs !== nowMs) throw new InvalidFriendsClosure();
  await writeRecord(tx, closureNamespace, pairKey(localProfileId, peerProfileId), { episodeId, revision: next.revision });
  if (!Array.isArray(temporaryRooms) || temporaryRooms.length > maxOutbound) return { queued: false };
  if (!temporaryRooms.length) return { queued: true };
  const existing = await readOutboundForLocalWrite(tx, localProfileId, nowMs);
  if (!existing) return { queued: false };
  const combined = new Map(existing.map(row => [outboundKey(row), row]));
  let queued = true;
  for (const scope of temporaryRooms) {
    const temporaryRoom = readRoom(scope);
    if (!temporaryRoom || !positive(scope.expiresAtMs)) { queued = false; continue; }
    if (scope.expiresAtMs <= nowMs) continue;
    const entry = { ...closure, temporaryRoom, expiresAtMs: scope.expiresAtMs };
    const key = outboundKey(entry);
    const prior = combined.get(key);
    if (prior) {
      combined.set(key, { ...entry, action: prior.action === 'block' ? 'block' : action,
        expiresAtMs: Math.max(prior.expiresAtMs, entry.expiresAtMs) });
    } else if (combined.size < maxOutbound) combined.set(key, entry);
    else queued = false;
  }
  await writeRecord(tx, outboundNamespace, localProfileId,
    [...combined.values()].sort((left, right) => compare(outboundKey(left), outboundKey(right))));
  return { queued };
}

async function listOutboundFriendsClosuresFromTransaction(tx, { localProfileId, temporaryRoom, nowMs }) {
  if (!isId(localProfileId) || !readRoom(temporaryRoom) || !positive(nowMs)) return [];
  const rows = await readOutboundRecord(tx, localProfileId);
  return rows.filter(row => row.expiresAtMs > nowMs && roomFields.every(field => row.temporaryRoom[field] === temporaryRoom[field]))
    .map(({ peerProfileId, episodeId, action, expiresAtMs }) => ({ peerProfileId, episodeId, action, expiresAtMs }));
}

// Trusted caller has already checked the authenticated own-device envelope.
// The received identity is an episode commitment, never another clock or a
// command to change preferences for a different incarnation of the contact.
async function applyFriendsClosureFromTransaction(tx, { storage, localProfileId, closure: input, nowMs, onClosing }) {
  const closure = isId(localProfileId) && readClosure(input, localProfileId);
  if (!closure || !positive(nowMs)) return { status: 'unavailable' };
  const { peerProfileId, episodeId, action } = closure;
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
  if (!snapshot) {
    const unseen = await readUnseenRecord(tx, localProfileId);
    const key = unseenKey(peerProfileId, episodeId);
    if (unseen === 'saturated' || unseen.includes(key)) return { status: 'duplicate' };
    await writeRecord(tx, unseenNamespace, localProfileId,
      unseen.length === maxUnseen ? 'saturated' : [...unseen, key].sort());
    return { status: 'tombstoned' };
  }

  const previous = snapshot.pair;
  const currentEpisode = acceptedFriendsEpisode(previous, localProfileId, peerProfileId);
  const key = pairKey(localProfileId, peerProfileId);
  if (currentEpisode !== episodeId) {
    if (currentEpisode || previous.blocked || action !== 'block') return { status: 'duplicate' };
    const closed = await readRecord(tx, closureNamespace, key, readClosedPair, 256, null);
    if (closed?.episodeId !== episodeId || closed.revision !== previous.revision) return { status: 'duplicate' };
  }
  const transition = applyFriendshipEvent({ localProfileId, peerProfileId, previous, nowMs, maximumRequests: 1,
    event: { kind: action, actorProfileId: localProfileId, expectedRevision: previous.revision } });
  if (!transition.nextState) return { status: 'unavailable' };
  if (currentEpisode && onClosing) await onClosing(tx, { peerProfileId, episodeId, snapshot });
  if (!await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, snapshot,
    { ...snapshot, pair: transition.nextState })) throw new InvalidFriendsClosure();
  invalidateLifecycleFreshness();
  await writeRecord(tx, closureNamespace, key, { episodeId, revision: transition.nextState.revision });
  return { status: 'applied' };
}

module.exports = { recordLocalFriendsClosureFromTransaction, listOutboundFriendsClosuresFromTransaction,
  applyFriendsClosureFromTransaction, readFriendsClosureImportGuardFromTransaction,
  readLocalFriendsClosedPairFromTransaction };
