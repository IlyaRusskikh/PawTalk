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
const invalid = () => Object.assign(new Error('Invalid protected temporary sibling route'), { code: 'TEMPORARY_SIBLING_ROUTE_INVALID' });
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

const sortKey = route => `${route.peerProfileId}.${route.peerDeviceId}.${route.digest}`;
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
  } catch {
    throw invalid();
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

async function listHistoricalTemporarySiblingRoutesFromTransaction(tx, { localProfileId, peerProfileId, episodeId, nowMs }) {
  if (![localProfileId, peerProfileId, episodeId].every(value => identifier(value)) || !positive(nowMs)) return [];
  return (await readRoutes(tx, localProfileId)).filter(route => route.peerProfileId === peerProfileId &&
    route.episodeId === episodeId && route.expiresAtMs > nowMs);
}

// Recovery may use an expired binding as evidence of the exact old pair.
// This reader cannot acquire a route or change the prior delivery state.
async function readTemporarySiblingReactivationRouteFromTransaction(tx, { storage, localProfileId, localDeviceId,
  peerProfileId, peerDeviceId, temporaryRoom: requestedRoom, predecessor, nowMs }) {
  const room = readRoom(requestedRoom);
  if (!room || ![localProfileId, localDeviceId, peerProfileId, peerDeviceId, predecessor].every(value => identifier(value)) ||
      localProfileId === peerProfileId || localDeviceId === peerDeviceId || !positive(nowMs)) return null;
  const routes = await readRoutes(tx, localProfileId);
  const samePeer = routes.filter(route => route.localDeviceId === localDeviceId && route.peerProfileId === peerProfileId &&
    route.peerDeviceId === peerDeviceId && roomFields.every(field => route.temporaryRoom[field] === room[field]));
  const route = samePeer.find(candidate => candidate.digest === predecessor);
  if (!route || samePeer.some(candidate => candidate.digest !== predecessor && candidate.expiresAtMs > nowMs)) return null;
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
  return matchesPair(route, snapshot, nowMs) ? route : null;
}

async function listRetiredTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId, localDeviceId, nowMs }) {
  if (![localProfileId, localDeviceId].every(value => identifier(value)) || !positive(nowMs)) return [];
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const snapshots = new Map();
  const retired = [];
  for (const route of await readRoutes(tx, localProfileId)) {
    if (route.localDeviceId !== localDeviceId || route.expiresAtMs <= nowMs) continue;
    if (!snapshots.has(route.peerProfileId)) {
      snapshots.set(route.peerProfileId, await pairs.readPairFromTransaction(tx, localProfileId, route.peerProfileId));
    }
    const snapshot = snapshots.get(route.peerProfileId);
    if (snapshot?.peerRoot === route.peerRoot && snapshot.pair.changedAtMs <= nowMs &&
        acceptedFriendsEpisode(snapshot.pair, localProfileId, route.peerProfileId) !== route.episodeId) retired.push(route);
  }
  return retired;
}

async function writeRoutes(tx, localProfileId, routes) {
  if (!routes.length) { await tx.removeState(namespace, localProfileId); return; }
  const bytes = encode(routes);
  try { await tx.putState(namespace, localProfileId, bytes); }
  finally { bytes.fill(0); }
}

async function settleRetiredTemporarySiblingRouteFromTransaction(tx, { storage, route, nowMs }) {
  const { localProfileId, localDeviceId } = route;
  const retired = await listRetiredTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId, localDeviceId, nowMs });
  const encoded = JSON.stringify(route);
  if (!retired.some(candidate => JSON.stringify(candidate) === encoded)) return false;
  const entries = await readRoutes(tx, localProfileId);
  await writeRoutes(tx, localProfileId, entries.filter(candidate => JSON.stringify(candidate) !== encoded));
  return true;
}

// Used only inside the verified sibling consent writer. Reading this metadata
// still requires live pinned TLS, roster and exact bilateral consent checks.
async function saveTemporarySiblingRouteFromTransaction(tx, { storage, verified, pair, nowMs }) {
  const { localProfileId, peerProfileId } = verified;
  const candidate = readRoute({ ...verified, friendSinceMs: pair.friendSinceMs, pairRevision: pair.pairRevision }, localProfileId, peerProfileId);
  if (!candidate || !positive(nowMs) || candidate.expiresAtMs <= nowMs) return false;
  const snapshot = await new FriendsPairStore({ storage, localProfileId }).readPairFromTransaction(tx, localProfileId, peerProfileId);
  if (!matchesPair(candidate, snapshot, nowMs)) return false;
  const retained = (await readRoutes(tx, localProfileId)).filter(route => route.expiresAtMs > nowMs);
  const active = retained.filter(route => route.peerProfileId === peerProfileId && matchesPair(route, snapshot, nowMs));
  const previous = active.find(route => route.peerDeviceId === candidate.peerDeviceId);
  if (previous) return JSON.stringify(previous) === JSON.stringify(candidate);
  if (retained.length >= maxRoutes || active.length >= maxPeerDevices || retained.some(route => sortKey(route) === sortKey(candidate))) return false;
  retained.push(candidate);
  retained.sort((a, b) => sortKey(a) < sortKey(b) ? -1 : 1);
  await writeRoutes(tx, localProfileId, retained);
  return true;
}

module.exports = { listCurrentTemporarySiblingRoutesFromTransaction, listHistoricalTemporarySiblingRoutesFromTransaction,
  readTemporarySiblingReactivationRouteFromTransaction, listRetiredTemporarySiblingRoutesFromTransaction,
  settleRetiredTemporarySiblingRouteFromTransaction, saveTemporarySiblingRouteFromTransaction };
