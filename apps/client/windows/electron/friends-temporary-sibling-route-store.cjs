'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { isSignalPublicKey } = require('./friends-first-contact-return.cjs');

const namespace = 'friends-temporary-sibling-route';
const maxPeerDevices = 10;
const maxRoutes = 64;
const identifier = (value, size = 64) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected temporary sibling route');
const roomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];

function exact(value, fields) {
  return value && typeof value === 'object' && Reflect.ownKeys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field));
}

function readRoom(room) {
  if (!exact(room, roomFields) || !identifier(room.serverId, 32) || !roomFields.slice(1).every(field => identifier(room[field]))) return null;
  return Object.freeze(Object.fromEntries(roomFields.map(field => [field, room[field]])));
}

function readRoute(input, localProfileId, peerProfileId) {
  const { localDeviceId, peerDeviceId, peerRoot, episodeId, digest, pin, siblingRole, sendRevision, receiveRevision, expiresAtMs,
    friendSinceMs, pairRevision, rosterHeads } = input ?? {};
  const temporaryRoom = readRoom(input?.temporaryRoom);
  if (!temporaryRoom || ![localProfileId, peerProfileId, localDeviceId, peerDeviceId, episodeId, digest].every(id => identifier(id)) ||
      localProfileId === peerProfileId || localDeviceId === peerDeviceId || friendsProfileIdForRoot(peerRoot) !== peerProfileId ||
      ![sendRevision, receiveRevision, expiresAtMs, friendSinceMs, pairRevision].every(positive) || !isSignalPublicKey(pin) ||
      !['initiator', 'receiver'].includes(siblingRole) ||
      !exact(rosterHeads, ['localRosterHead', 'peerRosterHead']) ||
      ![rosterHeads.localRosterHead, rosterHeads.peerRosterHead].every(id => identifier(id))) return null;
  return Object.freeze({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, peerRoot, episodeId, temporaryRoom,
    rosterHeads: Object.freeze({ localRosterHead: rosterHeads.localRosterHead, peerRosterHead: rosterHeads.peerRosterHead }),
    digest, pin, siblingRole, sendRevision, receiveRevision, expiresAtMs, friendSinceMs, pairRevision });
}

const sortKey = route => `${route.peerProfileId}.${route.peerDeviceId}`;
const encode = routes => Buffer.from(JSON.stringify({ version: 1, routes }));

async function readRoutes(tx, localProfileId) {
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRoutes * 2048) throw invalid();
    const { routes } = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(routes) || routes.length > maxRoutes) throw invalid();
    const decoded = routes.map(route => readRoute(route, localProfileId, route?.peerProfileId));
    if (decoded.some((route, index) => !route || (index && sortKey(decoded[index - 1]) >= sortKey(route)))) throw invalid();
    canonical = encode(decoded);
    if (!raw.equals(canonical)) throw invalid();
    return decoded;
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

function matchesPair(route, snapshot, nowMs) {
  const pair = snapshot?.pair;
  return snapshot?.peerRoot === route.peerRoot && pair.changedAtMs <= nowMs && pair.revision === route.pairRevision &&
    pair.friendSinceMs === route.friendSinceMs && acceptedFriendsEpisode(pair, route.localProfileId, route.peerProfileId) === route.episodeId;
}

async function listCurrentTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId, localDeviceId, peerProfileId,
  temporaryRoom, nowMs }) {
  if (![localProfileId, localDeviceId].every(id => identifier(id)) ||
      (peerProfileId !== undefined && (!identifier(peerProfileId) || localProfileId === peerProfileId)) || !positive(nowMs)) return [];
  if (temporaryRoom !== undefined && !readRoom(temporaryRoom)) return [];
  const candidates = (await readRoutes(tx, localProfileId)).filter(route => route.expiresAtMs > nowMs &&
    route.localDeviceId === localDeviceId && (peerProfileId === undefined || route.peerProfileId === peerProfileId) &&
    (!temporaryRoom || roomFields.every(field => route.temporaryRoom[field] === temporaryRoom[field])));
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const snapshots = new Map();
  const live = [];
  for (const route of candidates) {
    if (!snapshots.has(route.peerProfileId)) {
      snapshots.set(route.peerProfileId, await pairs.readPairFromTransaction(tx, localProfileId, route.peerProfileId));
    }
    if (matchesPair(route, snapshots.get(route.peerProfileId), nowMs)) live.push(route);
  }
  return live;
}

// Used only inside the verified sibling consent writer. Reading this metadata
// still requires live pinned TLS, roster and exact bilateral consent checks.
async function saveTemporarySiblingRouteFromTransaction(tx, { storage, verified, pair, nowMs }) {
  const { localProfileId, peerProfileId } = verified;
  const candidate = readRoute({ ...verified, friendSinceMs: pair.friendSinceMs, pairRevision: pair.pairRevision }, localProfileId, peerProfileId);
  if (!candidate || !positive(nowMs) || candidate.expiresAtMs <= nowMs) return false;
  const snapshot = await new FriendsPairStore({ storage, localProfileId }).readPairFromTransaction(tx, localProfileId, peerProfileId);
  if (!matchesPair(candidate, snapshot, nowMs)) return false;
  const active = (await readRoutes(tx, localProfileId)).filter(route => route.expiresAtMs > nowMs &&
    (route.peerProfileId !== peerProfileId || matchesPair(route, snapshot, nowMs)));
  const previous = active.find(route => sortKey(route) === sortKey(candidate));
  if (previous) return JSON.stringify(previous) === JSON.stringify(candidate);
  if (active.length >= maxRoutes || active.filter(route => route.peerProfileId === peerProfileId).length >= maxPeerDevices) return false;
  active.push(candidate);
  active.sort((a, b) => sortKey(a) < sortKey(b) ? -1 : 1);
  const bytes = encode(active);
  try { await tx.putState(namespace, localProfileId, bytes); }
  finally { bytes.fill(0); }
  return true;
}

module.exports = { listCurrentTemporarySiblingRoutesFromTransaction, saveTemporarySiblingRouteFromTransaction };
