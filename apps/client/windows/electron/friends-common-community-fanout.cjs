'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { stageOutgoingDMSharedCommunity } = require('./dm-outgoing-text.cjs');
const { submitStagedRelayDMText } = require('./dm-relay-delivery.cjs');
const { validSharedCommunityConsentAction, canonicalSharedCommunityConsentAction } =
  require('./friends-common-community-action.cjs');
const { readAcceptedLocalSharedCommunityAction } = require('./friends-common-community-local-action.cjs');

const namespace = 'dm-common-community-fanout';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const lost = () => new Error('Shared Community fanout authority lost');
const maxRecipients = 10;

function readPin(api, encoded) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{44}$/.test(encoded)) return null;
  const raw = Buffer.from(encoded, 'base64url');
  if (raw.length !== 33 || raw[0] !== 5 || raw.toString('base64url') !== encoded) return null;
  try {
    const key = api.PublicKey.deserialize(raw);
    return key instanceof api.PublicKey && Buffer.from(key.serialize()).equals(raw) ? key : null;
  } catch { return null; }
}

function describeTargets(api, scope, action, episodeId, profileId, peerId) {
  if (!id(scope?.localDeviceId) || !id(scope?.localRosterHead) || !id(scope?.rosterHead) ||
      scope.localDeviceId !== action.friendsDeviceId ||
      scope.localRosterHead !== action.friendsRosterHead ||
      scope.route?.relayId !== action.relayId ||
      scope.route?.generationId !== action.generationId ||
      !Array.isArray(scope.targets) || !scope.targets.length ||
      scope.targets.length > maxRecipients || typeof scope.requireCurrent !== 'function' ||
      typeof scope.verifyTargets !== 'function') throw lost();
  const targets = scope.targets.map(value => {
    const { peerDeviceId, pin, routeBinding, expiresAtMs } = value;
    const key = readPin(api, pin);
    if (!id(peerDeviceId) || !key || !id(routeBinding?.digest) ||
        !positive(routeBinding.sendRevision) || !positive(routeBinding.receiveRevision) ||
        !positive(expiresAtMs) ||
        value.bootstrapRole !== undefined || value.bootstrapOriginDigest !== undefined ||
        value.temporaryRoom !== undefined || value.siblingRole !== undefined) throw lost();
    return { peerDeviceId, key, pin, routeBinding, expiresAtMs };
  }).sort((a, b) => a.peerDeviceId < b.peerDeviceId ? -1 : 1);
  if (new Set(targets.map(target => target.peerDeviceId)).size !== targets.length ||
      targets.some(target => target.peerDeviceId === scope.localDeviceId)) throw lost();
  const actionDigest = createHash('sha256').update(JSON.stringify(action)).digest('hex');
  const batchDigest = createHash('sha256').update(signatureFrame('pawtalk-shared-community-fanout-v1',
    actionDigest, episodeId, scope.rosterHead, JSON.stringify(targets.map(target => [
      target.peerDeviceId, target.pin, target.routeBinding.digest,
      target.routeBinding.sendRevision, target.routeBinding.receiveRevision,
    ])))).digest('hex');
  const slot = createHash('sha256').update(signatureFrame(namespace,
    profileId, peerId, scope.localDeviceId, episodeId, actionDigest)).digest('hex');
  return { targets, batchDigest, slot };
}

function addressFor(profileId, peerId, localDeviceId, batchDigest, peerDeviceId) {
  return { senderProfileId: profileId, senderDeviceId: localDeviceId,
    recipientProfileId: peerId, recipientDeviceId: peerDeviceId,
    envelopeId: createHash('sha256').update(signatureFrame(
      'pawtalk-shared-community-envelope-v1', batchDigest, peerDeviceId)).digest('hex') };
}

async function currentBatch(tx, { consent, action, episodeId, scope,
  batchDigest, slot, expiresAtMs, requireCurrent, currentEpisode, clock }) {
  const now = clock();
  if (!positive(now) || now >= expiresAtMs || requireCurrent() !== true ||
      scope.requireCurrent() !== true || await scope.verifyTargets(tx) !== true) return false;
  const local = await readAcceptedLocalSharedCommunityAction(tx,
    { consent, relayId: action.relayId, generationId: action.generationId,
      friendsDeviceId: scope.localDeviceId, currentEpisode });
  if (local?.episodeId !== episodeId || JSON.stringify(local.action) !== JSON.stringify(action)) return false;
  const saved = await tx.getState(namespace, slot);
  return Buffer.isBuffer(saved) && saved.length === 40 &&
    saved.toString('hex', 0, 32) === batchDigest &&
    Number(saved.readBigUInt64BE(32)) === expiresAtMs;
}

async function stageSharedCommunityFanout({ api, storage, withTextRecipients,
  consent, action, episodeId, profileId, peerId, expectedPairRevision,
  friendSinceMs, currentEpisode, requireCurrent, signal,
  clock = Date.now, packetTTL }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' ||
      typeof storage?.delivery !== 'function' || typeof storage?.transaction !== 'function' ||
      typeof withTextRecipients !== 'function' || typeof currentEpisode !== 'function' ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function' ||
      ![profileId, peerId, episodeId].every(id) || profileId === peerId ||
      !positive(expectedPairRevision) || !positive(friendSinceMs) || !positive(packetTTL) ||
      !validSharedCommunityConsentAction(action) || action.state !== 'active' ||
      action.ownerFriendsProfileId !== profileId || action.peerFriendsProfileId !== peerId ||
      signal?.aborted || requireCurrent() !== true) return unavailable;
  try {
    const fixedAction = canonicalSharedCommunityConsentAction(action);
    return await withTextRecipients({ storage, profileId, peerId, expectedPairRevision,
      friendSinceMs, signal, requireCurrent, reconcileMissing: false, requireMessageTTL: true },
    async scope => {
      const { targets, batchDigest, slot } = describeTargets(api, scope, fixedAction,
        episodeId, profileId, peerId);
      if (!scope.requireCurrent() || !requireCurrent()) throw lost();
      const byDevice = new Map(targets.map(target => [target.peerDeviceId, target]));
      const delivery = storage.delivery(tx => {
        let registration;
        return { async encryptMessage(address, plaintext, options) {
          const target = byDevice.get(address.recipientDeviceId);
          if (!target || options?.requireWhisper !== true) throw lost();
          registration ??= readDMLocalSignalRegistration(tx, { profileId, deviceId: scope.localDeviceId });
          const binding = createDMSignalBinding({ api,
            local: { profileId, deviceId: scope.localDeviceId, registrationId: await registration },
            peer: { profileId: peerId, deviceId: target.peerDeviceId, publicKey: target.key },
            continueExistingSession: false });
          return binding(tx).encryptMessage(address, plaintext, options);
        } };
      });
      return delivery.transaction(async tx => {
        const now = clock();
        if (!positive(now) || now < action.issuedAtMs || !requireCurrent() || !scope.requireCurrent() ||
            !await scope.verifyTargets(tx)) throw lost();
        async function authorized() {
          const local = await readAcceptedLocalSharedCommunityAction(tx,
            { consent, relayId: action.relayId, generationId: action.generationId,
              friendsDeviceId: scope.localDeviceId, currentEpisode });
          return local?.episodeId === episodeId &&
            JSON.stringify(local.action) === JSON.stringify(fixedAction) &&
            await scope.verifyTargets(tx) === true &&
            requireCurrent() === true && scope.requireCurrent() === true;
        }
        if (!await authorized()) throw lost();
        const saved = await tx.getState(namespace, slot);
        // The signed action deadline only limits its first Host-ledger commit.
        // The accepted consent remains live until a later explicit revocation.
        const ceiling = Math.min(now + packetTTL,
          ...targets.map(target => target.expiresAtMs));
        let expiresAtMs = ceiling;
        if (saved !== null) {
          if (!Buffer.isBuffer(saved) || saved.length !== 40 ||
              saved.toString('hex', 0, 32) !== batchDigest) throw lost();
          expiresAtMs = Number(saved.readBigUInt64BE(32));
        }
        if (!positive(expiresAtMs) || expiresAtMs <= now || expiresAtMs > ceiling && saved === null ||
            targets.some(target => expiresAtMs > target.expiresAtMs)) throw lost();
        const proxy = { transaction: work => work(tx) };
        for (const target of targets) {
          const address = addressFor(profileId, peerId, scope.localDeviceId, batchDigest, target.peerDeviceId);
          const result = await stageOutgoingDMSharedCommunity({ storage: proxy, address, action: fixedAction,
            episodeId, expiresAtMs, requireCurrent: () => requireCurrent() && scope.requireCurrent(),
            authorize: authorized, now: clock });
          if (result.status !== (saved === null ? 'staged' : 'already-staged')) throw lost();
        }
        if (saved === null) {
          const row = Buffer.alloc(40);
          Buffer.from(batchDigest, 'hex').copy(row);
          row.writeBigUInt64BE(BigInt(expiresAtMs), 32);
          await tx.insertState(namespace, slot, row);
          row.fill(0);
        }
        if (!await authorized()) throw lost();
        return { status: saved === null ? 'staged' : 'already-staged', devices: targets.length };
      });
    }) ?? unavailable;
  } catch { return unavailable; }
}

// Reopen the exact cohort and its stable packet IDs after a lost response or
// process restart. Each HTTPS submit rechecks current consent and target
// authority again in the protected writer at the network handoff.
async function sendSharedCommunityFanout({ api, storage, withTextRecipients, acquireRoute,
  consent, action, episodeId, profileId, peerId, expectedPairRevision,
  friendSinceMs, currentEpisode, requireCurrent, signal, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' ||
      typeof storage?.transaction !== 'function' || typeof withTextRecipients !== 'function' ||
      typeof acquireRoute !== 'function' || typeof currentEpisode !== 'function' ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function' ||
      ![profileId, peerId, episodeId].every(id) || !positive(expectedPairRevision) ||
      !positive(friendSinceMs) || !validSharedCommunityConsentAction(action) ||
      action.state !== 'active' || action.ownerFriendsProfileId !== profileId ||
      action.peerFriendsProfileId !== peerId || signal?.aborted || requireCurrent() !== true) return unavailable;
  try {
    const fixedAction = canonicalSharedCommunityConsentAction(action);
    // The full roster lease and each exact-device route use the same
    // checkpoint gate. Snapshot the verified batch before acquiring routes.
    const cohort = await withTextRecipients({ storage, profileId, peerId, expectedPairRevision,
      friendSinceMs, signal, requireCurrent, reconcileMissing: false, requireMessageTTL: true },
    async scope => {
      const { targets, batchDigest, slot } = describeTargets(api, scope, fixedAction,
        episodeId, profileId, peerId);
      const saved = await storage.transaction(async tx => {
        const row = await tx.getState(namespace, slot);
        if (!Buffer.isBuffer(row) || row.length !== 40 ||
            row.toString('hex', 0, 32) !== batchDigest) return null;
        const expiresAtMs = Number(row.readBigUInt64BE(32));
        return await currentBatch(tx, { consent, action: fixedAction, episodeId, scope,
          batchDigest, slot, expiresAtMs, requireCurrent, currentEpisode, clock }) ? expiresAtMs : null;
      });
      if (!positive(saved)) return null;
      return { targets, batchDigest, slot, saved, localDeviceId: scope.localDeviceId,
        localRosterHead: scope.localRosterHead, route: scope.route };
    });
    if (!cohort || !requireCurrent()) return unavailable;
    const routes = [];
    try {
      for (const target of cohort.targets) {
        const route = await acquireRoute({ storage, profileId, peerId,
          localDeviceId: cohort.localDeviceId, peerDeviceId: target.peerDeviceId,
          route: cohort.route, expectedPairRevision, friendSinceMs, signal, requireCurrent });
        if (route) routes.push({ target, route });
        if (!route || route.routeBinding?.digest !== target.routeBinding.digest ||
            route.routeBinding.sendRevision !== target.routeBinding.sendRevision ||
            route.routeBinding.receiveRevision !== target.routeBinding.receiveRevision ||
            route.context?.localProfileId !== profileId || route.context?.peerProfileId !== peerId ||
            route.context?.localDeviceId !== cohort.localDeviceId ||
            route.context?.peerDeviceId !== target.peerDeviceId ||
            route.context?.route?.relayId !== action.relayId ||
            route.context?.route?.generationId !== action.generationId ||
            route.context?.pairRevision !== expectedPairRevision ||
            route.context?.friendSinceMs !== friendSinceMs ||
            route.localRosterHead !== cohort.localRosterHead ||
            typeof route.withCurrent !== 'function' ||
            typeof route.requireCurrent !== 'function' ||
            typeof route.verifyPair !== 'function') return unavailable;
      }
      const allCurrent = () => requireCurrent() && routes.length === cohort.targets.length &&
        routes.every(({ route }) => route.requireCurrent());
      const scope = { localDeviceId: cohort.localDeviceId, requireCurrent: allCurrent,
        async verifyTargets(tx) {
          for (const { route } of routes) if (!await route.verifyPair(tx) || !allCurrent()) return false;
          return allCurrent();
        } };
      if (!allCurrent()) return unavailable;
      let accepted = 0;
      let deferred = 0;
      for (const { target, route } of routes) {
        if (!allCurrent()) throw lost();
        const address = addressFor(profileId, peerId, cohort.localDeviceId,
          cohort.batchDigest, target.peerDeviceId);
        const authorized = tx => currentBatch(tx, { consent, action: fixedAction,
          episodeId, scope, batchDigest: cohort.batchDigest, slot: cohort.slot,
          expiresAtMs: cohort.saved, requireCurrent: allCurrent, currentEpisode, clock });
        const result = await submitStagedRelayDMText({ storage, mailbox: route.mailbox,
          address, withCurrent: callback => route.withCurrent(callback),
          requireCurrent: allCurrent, sharedCommunityAuthorize: authorized,
          checkRouteBinding: authorized, routeRevision: target.routeBinding.sendRevision,
          signal, now: clock });
        if (['relay-accepted', 'delivered'].includes(result.status)) accepted++;
        else deferred++;
      }
      return { status: deferred ? 'waiting' : 'submitted', accepted, deferred };
    } finally { await Promise.all(routes.map(({ route }) => route.release?.())); }
  } catch { return unavailable; }
}

module.exports = { stageSharedCommunityFanout, sendSharedCommunityFanout };
