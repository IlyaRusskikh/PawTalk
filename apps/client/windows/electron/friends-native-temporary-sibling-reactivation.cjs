'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { readTemporarySiblingReactivationRouteFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');
const { readTemporarySiblingReactivationOffer, readTemporarySiblingReactivationVote } = require('./friends-temporary-sibling-reactivation.cjs');

const directScopes = 4 | 8;
const routeFields = ['origin', 'tlsFingerprint', 'relayId', 'generationId'];
const time = value => Number.isSafeInteger(value) && value > 0;
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

// Explicit private control only. The previous packet, ratchet and route
// records are never written here. A returned observation grants no route.
function createNativeTemporarySiblingReactivation({ identity, devices, rosters, membership, clock = Date.now, openTLS,
  acquireRoom = acquireTemporaryRoomRoute, openMailbox = openRelayMailbox }) {
  const preparedOffers = new WeakMap();

  async function withScope(input, expected, work) {
    const { storage, signal, requireCurrent } = input;
    let observedAt = 0;
    function readTime() {
      const now = clock();
      if (signal.aborted || requireCurrent() !== true || !time(now) || now < observedAt) return null;
      observedAt = now;
      return now;
    }
    const readSource = (tx, nowMs) => readTemporarySiblingReactivationRouteFromTransaction(tx, { ...input, nowMs });
    const started = readTime();
    if (started === null) return null;
    let lease, mailbox;
    try {
      const row = await storage.transaction(tx => readSource(tx, started));
      if (!row || (expected && !same(expected, row)) || readTime() === null) return null;
      const { localProfileId: profileId, localDeviceId: deviceId, peerDeviceId, peerRoot, rosterHeads, temporaryRoom } = row;
      const nowMs = readTime();
      if (nowMs === null) return null;
      const peerScope = { localProfileId: profileId, pinnedRoot: peerRoot, deviceId: peerDeviceId };
      const proof = await rosters.readStoredProof({ ...peerScope, nowMs });
      const peer = proof && await rosters.readCurrentDevice({ ...peerScope, proof, nowMs });
      if (peer?.rosterHead !== rosterHeads.peerRosterHead || !time(peer.expiresAtMs) || readTime() === null) return null;
      let deadline = peer.expiresAtMs;
      const live = () => {
        const now = readTime();
        return now !== null && now < deadline;
      };
      lease = await acquireRoom({ serverId: temporaryRoom.serverId, expected: temporaryRoom, expectedRosterHead: rosterHeads.localRosterHead,
        profileId, deviceId, identity, devices, rosters, membership, storage, clock, openTLS, signal, requireCurrent: live });
      const route = lease?.route;
      if (!route || route.relayId !== temporaryRoom.relayId || route.generationId !== temporaryRoom.generationId ||
          lease.authorityId !== temporaryRoom.authorityId || lease.rosterHead !== rosterHeads.localRosterHead ||
          lease.scope?.profileId !== profileId || lease.scope.deviceId !== deviceId ||
          lease.scope.origin !== route.origin || lease.scope.fingerprint !== route.tlsFingerprint ||
          !time(lease.expiresAtMs) || !(lease.signal instanceof AbortSignal)) return null;
      deadline = Math.min(deadline, lease.expiresAtMs);
      const current = () => live() && !lease.signal.aborted && lease.requireCurrent() === true;
      const withCurrent = action => current() ? lease.withAuthority(local => {
        const now = readTime();
        if (now === null || !local()) return null;
        return rosters.useCurrentDevice({ ...peerScope, proof, nowMs: now }, async checked => {
          const held = () => local() && current();
          if (checked.rosterHead !== peer.rosterHead || checked.deviceKey !== peer.deviceKey || !held() ||
              !same(row, await storage.transaction(tx => readSource(tx, readTime()))) || !held()) return null;
          return action(held);
        });
      }) : null;
      if (await withCurrent(held => held()) !== true) return null;
      const guard = Object.freeze({ signal: lease.signal, withSend: start => withCurrent(held => { if (held()) start(); }) });
      mailbox = await openMailbox({ origin: route.origin, signal: lease.signal, openTLS: lease.openTLS,
        expected: { profileId, deviceId, relayId: route.relayId, generationId: route.generationId,
          fingerprint: route.tlsFingerprint, rosterHead: rosterHeads.localRosterHead, scopes: directScopes },
        signChallenge: lease.signChallenge, withHandshakeSend: guard.withSend });
      if (!mailbox.supportsTemporarySiblingReactivation || readAuthenticatedDirectMailboxStorage(mailbox, profileId, deviceId) !== 'volatile' ||
          !['send', 'receive'].every(op => {
            const authenticated = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, op);
            return routeFields.every(field => route[field] === authenticated[field]);
          }) || !current()) return null;
      return await work({ mailbox, row, readTime, current, withCurrent, guard, expiresAtMs: deadline });
    } catch {
      return null;
    } finally {
      try { mailbox?.close(); } finally { lease?.release(); }
    }
  }

  async function prepare(input) {
    const temporaryRoom = readTemporaryIncomingRoom(input?.temporaryRoom);
    if (!temporaryRoom || typeof input.storage?.transaction !== 'function' ||
        !(input.signal instanceof AbortSignal) || typeof input.requireCurrent !== 'function') return null;
    const request = Object.freeze({ ...input, temporaryRoom });
    return withScope(request, undefined, async ({ mailbox, row, readTime, current, guard, expiresAtMs }) => {
      const old = { digest: row.digest };
      const eligibility = await mailbox.getTemporarySiblingReactivationEligibility(old, guard);
      if (eligibility.eligible !== true || !current()) return null;
      const offer = readTemporarySiblingReactivationOffer(await mailbox.issueTemporarySiblingReactivation(old, guard), row, readTime());
      if (!offer || offer.routeExpiresAtMs > expiresAtMs || !current()) return null;
      const prepared = Object.freeze({ status: 'offered', temporaryRoom, predecessor: row.digest, digest: offer.digest,
        localProfileId: row.localProfileId, localDeviceId: row.localDeviceId, peerProfileId: row.peerProfileId,
        peerDeviceId: row.peerDeviceId, rosterHeads: row.rosterHeads,
        challengeExpiresAtMs: offer.challengeExpiresAtMs, routeExpiresAtMs: offer.routeExpiresAtMs });
      preparedOffers.set(prepared, Object.freeze({ request, row, offer }));
      return prepared;
    });
  }

  async function confirm(prepared, approve) {
    const saved = preparedOffers.get(prepared);
    if (!saved || typeof approve !== 'function' || typeof devices?.signTemporarySiblingReactivation !== 'function') return null;
    const { request, row, offer } = saved;
    const now = clock();
    if (request.signal.aborted || request.requireCurrent() !== true || !time(now) || now >= offer.challengeExpiresAtMs) return null;
    try {
      const current = await request.storage.transaction(tx => readTemporarySiblingReactivationRouteFromTransaction(tx, { ...request, nowMs: now }));
      if (!same(row, current) || request.signal.aborted || request.requireCurrent() !== true ||
          await approve(prepared) !== true || request.signal.aborted || request.requireCurrent() !== true) return null;
    } catch {
      return null;
    }
    return withScope(request, row, async ({ mailbox, readTime, current, withCurrent, guard, expiresAtMs }) => {
      const renewedAt = readTime();
      if (renewedAt === null || renewedAt < now || !current() || offer.routeExpiresAtMs > expiresAtMs ||
          !readTemporarySiblingReactivationOffer(offer, row, renewedAt)) return null;
      const signingCurrent = action => withCurrent(held => action(() => {
        const at = readTime();
        return at !== null && at < offer.challengeExpiresAtMs && held();
      }));
      const signature = await devices.signTemporarySiblingReactivation({ offer, expected: row, reviewedDigest: prepared.digest,
        signal: guard.signal, clock: readTime, withCurrent: signingCurrent });
      const vote = readTemporarySiblingReactivationVote({ anchorDigest: row.digest, digest: offer.digest, signature });
      if (!vote || !current()) return null;
      const voted = await mailbox.confirmTemporarySiblingReactivation(vote, { signal: guard.signal,
        withSend: start => signingCurrent(held => { if (held()) start(); }) });
      if (!current()) return null;
      if (voted.committed === false) return Object.freeze({ status: 'waiting' });
      if (voted.committed !== true) return null;
      const found = await mailbox.lookupDirectConsent({ digest: offer.digest }, guard);
      if (!current() || found.active !== true || found.expiresAtMs !== offer.routeExpiresAtMs ||
          found.sendRevision !== row.sendRevision + 1 || found.receiveRevision !== row.receiveRevision + 1) return null;
      return Object.freeze({ status: 'committed', predecessor: row.digest, digest: offer.digest, sendRevision: found.sendRevision,
        receiveRevision: found.receiveRevision, expiresAtMs: found.expiresAtMs });
    });
  }

  return Object.freeze({ prepare, confirm });
}

module.exports = { createNativeTemporarySiblingReactivation };
