'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelationshipEvidenceFromTransaction } = require('./friends-relationship-proof.cjs');
const { createLocalRelayEnrollmentAdmissions } = require('./friends-local-relay-admissions.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const namespace = 'friends-temp-postaccept-choice';
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isServer = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected temporary post-accept choice');
const keyFor = ({ profileId, deviceId, peerId, peerDeviceId }) =>
  [profileId, deviceId, peerId, peerDeviceId].join('.');

function readChoice(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      !['version', 'profileId', 'deviceId', 'peerId', 'peerDeviceId', 'peerRoot', 'episodeId', 'pairRevision',
        'friendSinceMs', 'serverId', 'authorityId', 'relayId', 'generationId', 'grantId', 'admissionRevision',
        'localRosterHead', 'peerRosterHead', 'expiresAtMs', 'revision', 'revoked'].every(field => Object.hasOwn(input, field)) ||
      Reflect.ownKeys(input).length !== 20 || input.version !== 1 ||
      ![input.profileId, input.deviceId, input.peerId, input.peerDeviceId, input.episodeId, input.authorityId,
        input.relayId, input.generationId, input.localRosterHead, input.peerRosterHead].every(isId) ||
      !validRelayPublicationGrant(input.grantId) ||
      !isServer(input.serverId) || input.profileId === input.peerId ||
      ![input.pairRevision, input.friendSinceMs, input.admissionRevision, input.expiresAtMs, input.revision].every(positive) ||
      input.expiresAtMs <= input.friendSinceMs || friendsProfileIdForRoot(input.peerRoot) !== input.peerId ||
      typeof input.revoked !== 'boolean') throw invalid();
  return Object.freeze({ ...input });
}

async function readStored(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 2048) throw invalid();
    const text = raw.toString('utf8');
    const record = readChoice(JSON.parse(text));
    if (keyFor(record) !== key || JSON.stringify(record) !== text) throw invalid();
    return record;
  } catch { throw invalid(); }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function writeStored(tx, key, record) {
  const bytes = Buffer.from(JSON.stringify(readChoice(record)));
  try {
    if (bytes.length > 2048) throw invalid();
    await tx.putState(namespace, key, bytes);
  } finally { bytes.fill(0); }
}

// Every selection is an explicit action on this exact device. The caller must
// confirm the user's choice before invoking select; the Relay never sees the
// episode or original friendship proofs stored in this record.
function createNativeTemporaryPostAcceptChoice({ identity, devices, rosters, membership, clock = Date.now,
  openTLS, acquireRoom = acquireTemporaryRoomRoute }) {
  async function scoped(input, work) {
    const { storage, profileId, deviceId, peerId, peerDeviceId, serverId, expected, signal, requireCurrent } = input ?? {};
    if (![profileId, deviceId, peerId, peerDeviceId].every(isId) || !isServer(serverId) || profileId === peerId ||
        typeof storage?.transaction !== 'function' || !(signal instanceof AbortSignal) ||
        typeof requireCurrent !== 'function' || typeof work !== 'function') return null;
    const live = () => !signal.aborted && requireCurrent() === true && positive(clock());
    if (!live()) return null;
    const [root, local, community] = await Promise.all([identity.get(), devices.get(profileId),
      membership.findJoinedFriendsLocalRelayCommunity(serverId)]);
    if (root?.profileId !== profileId || local?.profileId !== profileId || local.deviceId !== deviceId || !community || !live()) return null;
    const lease = await acquireRoom({ serverId, expected, profileId, deviceId, identity, devices, rosters,
      membership, storage, clock, openTLS, signal, requireCurrent: live });
    if (!lease || lease.authorityId !== expected?.authorityId || lease.route?.relayId !== expected.relayId ||
        lease.route.generationId !== expected.generationId || !isId(lease.rosterHead)) {
      lease?.release?.();
      return null;
    }
    try {
      const current = () => live() && lease.requireCurrent() === true && clock() < lease.expiresAtMs;
      const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
      const provisional = await pairs.readPair(profileId, peerId);
      if (!provisional?.peerRoot || !current()) return null;
      const peerRoot = provisional.peerRoot;
      const nowMs = clock();
      const proof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: peerRoot, nowMs });
      if (!proof || !current()) return null;
      const peerScope = { localProfileId: profileId, pinnedRoot: peerRoot, proof, deviceId: peerDeviceId, nowMs };
      const peer = await rosters.readCurrentDevice(peerScope);
      if (!peer || !isId(peer.rosterHead) || !positive(peer.expiresAtMs) || !current()) return null;
      const admissions = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId, community,
        route: lease.route, clock, withCurrentCommunity: action =>
          membership.withCurrentFriendsLocalRelayCommunity(community, action) });
      return await rosters.useCurrentDevice(peerScope, checked => {
        if (checked.rosterHead !== peer.rosterHead || checked.deviceKey !== peer.deviceKey || !current()) return null;
        return lease.withAuthority(requireAuthority => storage.transaction(async tx => {
          if (!current() || !requireAuthority()) return null;
          const pair = await pairs.readPairFromTransaction(tx, profileId, peerId);
          const evidence = pair?.peerRoot === peerRoot && await readFriendsRelationshipEvidenceFromTransaction(tx, {
            localProfileId: profileId, peerProfileId: peerId, pair: pair.pair, nowMs: clock() });
          const admission = await admissions.readCurrentFromTransaction(tx, { requireCurrent: current, signal });
          if (!evidence || !admission || admission.result.grantId !== lease.scope.grantId ||
              admission.result.expiresAtMs < clock() || admission.result.relayId !== lease.route.relayId ||
              admission.result.generationId !== lease.route.generationId || !current() || !requireAuthority()) return null;
          const key = keyFor(input);
          const saved = await readStored(tx, key);
          return work({ tx, key, saved, pair: pair.pair, evidence, admission, peer, lease, peerRoot, current: () => current() && requireAuthority() });
        }, () => { if (!current() || !requireAuthority()) throw invalid(); }));
      });
    } finally { lease.release(); }
  }

  async function select(input) {
    return scoped(input, async ({ tx, key, saved, pair, evidence, admission, peer, lease, peerRoot, current }) => {
      if ((!positive(input.expectedRevision) && input.expectedRevision !== 0) ||
          (saved?.revision ?? 0) !== input.expectedRevision || !current()) return null;
      const expiresAtMs = Math.min(lease.expiresAtMs, admission.result.expiresAtMs, peer.expiresAtMs);
      if (expiresAtMs <= clock()) return null;
      const record = readChoice({ version: 1, profileId: input.profileId, deviceId: input.deviceId, peerId: input.peerId,
        peerDeviceId: input.peerDeviceId, peerRoot, episodeId: evidence.episodeId, pairRevision: pair.revision,
        friendSinceMs: pair.friendSinceMs, serverId: input.serverId, authorityId: lease.authorityId,
        relayId: lease.route.relayId, generationId: lease.route.generationId, grantId: admission.result.grantId,
        admissionRevision: admission.revision, localRosterHead: lease.rosterHead, peerRosterHead: peer.rosterHead,
        expiresAtMs, revision: input.expectedRevision + 1, revoked: false });
      if (!current()) return null;
      await writeStored(tx, key, record);
      return current() ? record : null;
    });
  }

  function selectedCurrent(input, { saved, pair, evidence, admission, peer, lease, peerRoot, current }) {
    if (!saved || saved.revoked || saved.expiresAtMs <= clock() || saved.peerRoot !== peerRoot ||
        saved.episodeId !== evidence.episodeId || saved.pairRevision !== pair.revision ||
        saved.friendSinceMs !== pair.friendSinceMs || saved.serverId !== input.serverId ||
        saved.authorityId !== lease.authorityId || saved.relayId !== lease.route.relayId ||
        saved.generationId !== lease.route.generationId || saved.grantId !== admission.result.grantId ||
        saved.admissionRevision !== admission.revision || saved.localRosterHead !== lease.rosterHead ||
        saved.peerRosterHead !== peer.rosterHead || !current()) return null;
    return saved;
  }

  async function readCurrent(input) {
    return scoped(input, context => selectedCurrent(input, context));
  }

  // Used by the delivery writer while it already owns the protected
  // transaction. It must not open another transaction or start a request.
  async function matchesSelectedFromTransaction(tx, input, selected) {
    if (!selected || ![input?.profileId, input?.deviceId, input?.peerId, input?.peerDeviceId].every(isId)) return false;
    const stored = await readStored(tx, keyFor(input));
    return stored !== null && !stored.revoked && JSON.stringify(stored) === JSON.stringify(selected);
  }

  // The trusted sender can commit one exact Signal packet and its outbox row
  // under the same current friendship, room admission, roster and choice gate.
  // No network operation belongs in this callback.
  async function withCurrentTransaction(input, work) {
    if (typeof work !== 'function') return null;
    return scoped(input, context => {
      const selected = selectedCurrent(input, context);
      return selected ? work({ tx: context.tx, selected, current: context.current }) : null;
    });
  }

  // Only begin a previously prepared exact HTTPS request. This read-only
  // transaction does not commit new plaintext or cryptographic state. The
  // synchronous start happens while the protected writer and current room,
  // roster and grant gates are held; the network response is awaited later.
  // A local revoke racing the start is serialized by the protected writer.
  async function withCurrentHandoff(input, start) {
    if (typeof start !== 'function' || start.constructor?.name === 'AsyncFunction') return false;
    return await scoped(input, context => {
      if (!selectedCurrent(input, context) || !context.current()) return false;
      const result = start();
      if (result !== undefined) throw invalid();
      return context.current();
    }) === true;
  }

  async function revoke({ storage, profileId, deviceId, peerId, peerDeviceId, expectedRevision, requireCurrent }) {
    if (![profileId, deviceId, peerId, peerDeviceId].every(isId) || typeof storage?.transaction !== 'function' ||
        typeof requireCurrent !== 'function' || !positive(expectedRevision)) return null;
    return storage.transaction(async tx => {
      if (!requireCurrent()) return null;
      const key = keyFor({ profileId, deviceId, peerId, peerDeviceId });
      const saved = await readStored(tx, key);
      if (!saved || saved.revision !== expectedRevision || saved.revoked) return null;
      const closed = readChoice({ ...saved, revision: saved.revision + 1, revoked: true });
      await writeStored(tx, key, closed);
      return requireCurrent() ? closed : null;
    }, () => { if (!requireCurrent()) throw invalid(); });
  }

  return Object.freeze({ select, readCurrent, matchesSelectedFromTransaction,
    withCurrentTransaction, withCurrentHandoff, revoke });
}

module.exports = { createNativeTemporaryPostAcceptChoice };
