'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { DMRosterCheckpointStore } = require('./dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('./dm-roster-reader.cjs');
const { FriendsDeviceIdentity } = require('./friends-device-identity.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { readFriendsConsentRevocationFromTransaction, settleFriendsConsentRevocationFromTransaction } =
  require('./friends-consent-revocations.cjs');

const directScopes = 4 | 8;
const isRevision = value => Number.isSafeInteger(value) && value > 0;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

function sameRoute(left, right) {
  return left.relayId === right.relayId && left.generationId === right.generationId &&
    left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint;
}

function sameAuthority(expected, actual) {
  const fields = Object.keys(actual);
  return expected !== null && typeof expected === 'object' && Reflect.ownKeys(expected).length === fields.length &&
    fields.every(field => Object.hasOwn(expected, field) && expected[field] === actual[field]);
}

function mailboxMatches(mailbox, local, route) {
  try {
    return mailbox.supportsDirectConsentIssue &&
      sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'send'), route) &&
      sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'receive'), route);
  } catch (error) {
    if (error?.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
    return false;
  }
}

// This provider handles the Relay consent control plane. E2EE session keys
// and authority to use an observed active route are separate concerns.
function createFriendsNativeConsentProvider({ credentials, friendsIdentity, trackRevocations = false, now = Date.now, openTLS }) {
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity });
  const sessionPools = new WeakMap();

  // This is only a local address set. Every address still needs its own
  // durable direct-consent observation and guarded transport authorization.
  async function resolveTextRoster({ storage, profileId, peerId, signal, requireCurrent }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!isId(profileId) || !isId(peerId) || profileId === peerId || !live()) return null;
    const identity = await friendsIdentity.get();
    const local = identity?.profileId === profileId ? await devices.get(profileId) : null;
    if (local?.profileId !== profileId || !isId(local.deviceId) || !live()) return null;
    const picks = new FriendsRelaySelections({ storage, localProfileId: profileId });
    const selected = await picks.read({ localDeviceId: local.deviceId, peerProfileId: peerId });
    if (!selected.route || !live()) return null;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = selected.route;
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock: now });
    const { result: saved } = await admissions.read({ relayId, deviceId: local.deviceId });
    if (!saved || !live()) return null;
    const grant = { origin, relayId, generationId, fingerprint, grantId: saved.grantId, profileId, deviceId: local.deviceId };
    const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
    if (!admission) return null;
    const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
    return picks.withCurrent(selected, () => admission.withCurrentGrant(grant, async requireGrant => {
      const pair = await pairs.readPair(profileId, peerId);
      const at = now();
      if (!pair || pair.pair.blocked || !isRevision(pair.pair.friendSinceMs) || !isRevision(at) ||
          pair.pair.changedAtMs > at || !live()) return null;
      const localScope = { localProfileId: profileId, pinnedRoot: identity.profileKey, deviceId: local.deviceId, nowMs: at };
      const proof = await rosters.readStoredProof(localScope);
      const [ownRoster, roster] = await Promise.all([
        proof && rosters.readCurrentDevice({ ...localScope, proof }),
        rosters.readCurrentDeviceSet({ localProfileId: profileId, pinnedRoot: pair.peerRoot, nowMs: at }),
      ]);
      if (!roster || !ownRoster || ownRoster.deviceKey !== local.deviceKey || !requireGrant()) return null;
      const expiresAtMs = Math.min(ownRoster.expiresAtMs, roster.expiresAtMs, admission.admission.result.expiresAtMs);
      const current = now();
      if (!isRevision(current) || current < at || current >= expiresAtMs || !live()) return null;
      const authority = Object.freeze({ grantId: grant.grantId, grantRevision: admission.admission.revision,
        localRosterHead: ownRoster.rosterHead, peerRosterHead: roster.rosterHead });
      return Object.freeze({ ...roster, expiresAtMs, authority, route: selected.route, localDeviceId: local.deviceId,
        selectionRevision: selected.revision, pairRevision: pair.pair.revision, friendSinceMs: pair.pair.friendSinceMs });
    }), live);
  }

  async function authorize({ context, binding, storage, signal, requireCurrent, expectedAuthority, localOnly = false }) {
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, pairRevision, friendSinceMs, selectionRevision, route } = context;
    if (!isRevision(selectionRevision) || localProfileId === peerProfileId || typeof localOnly !== 'boolean' ||
        (localOnly && expectedAuthority === undefined)) return null;
    let observedAt = 0;
    function readTime() {
      const time = now();
      if (!Number.isSafeInteger(time) || time <= 0 || time < observedAt) return null;
      observedAt = time;
      return time;
    }
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return null;
    const identity = await friendsIdentity.get();
    if (!live() || identity?.profileId !== localProfileId) return null;
    const local = await devices.get(localProfileId);
    if (!live() || local?.deviceId !== localDeviceId) return null;
    const picks = new FriendsRelaySelections({ storage, localProfileId });
    const picked = await picks.acquire({ localDeviceId, peerProfileId, route, requireCurrent: live });
    if (!picked || picked.selection.revision !== selectionRevision) return null;
    const admissions = new FriendsRelayAdmissions({ storage, profileId: localProfileId, clock: now });
    const { result: saved } = await admissions.read({ relayId: route.relayId, deviceId: localDeviceId });
    if (!saved || !live()) return null;
    const grant = { origin: route.origin, relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint,
      grantId: saved.grantId, profileId: localProfileId, deviceId: localDeviceId };
    const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
    if (!admission) return null;
    const pairs = new FriendsPairStore({ storage, localProfileId });
    const peer = await pairs.readPair(localProfileId, peerProfileId);
    const at = readTime();
    if (!live() || at === null || !peer || peer.pair.blocked || peer.pair.friendSinceMs !== friendSinceMs ||
        peer.pair.revision !== pairRevision || peer.pair.changedAtMs > at) return null;

    const localInput = { localProfileId, pinnedRoot: identity.profileKey, deviceId: localDeviceId };
    const peerInput = { localProfileId, pinnedRoot: peer.peerRoot, deviceId: peerDeviceId };
    const proofs = await Promise.all([localInput, peerInput].map(input => rosters.readStoredProof({ ...input, nowMs: at })));
    if (proofs.some(proof => !proof) || !live()) return null;
    const [localScope, peerScope] = [localInput, peerInput].map((input, index) => ({ ...input, proof: proofs[index] }));
    const [localRoster, peerRoster] = await Promise.all([localScope, peerScope].map(input => rosters.readCurrentDevice({ ...input, nowMs: at })));
    if (!localRoster || !peerRoster || localRoster.deviceKey !== local.deviceKey || !live()) return null;
    const authority = Object.freeze({ grantId: grant.grantId, grantRevision: admission.admission.revision,
      localRosterHead: localRoster.rosterHead, peerRosterHead: peerRoster.rosterHead });
    if (expectedAuthority !== undefined && !sameAuthority(expectedAuthority, authority)) return null;
    const expiresAtMs = Math.min(admission.admission.result.expiresAtMs, localRoster.expiresAtMs,
      peerRoster.expiresAtMs, context.expiresAtMs);
    function current() {
      const time = readTime();
      return time !== null && time < expiresAtMs && live();
    }

    function pairCurrent(latest) {
      return latest?.peerRoot === peer.peerRoot && !latest.pair.blocked && latest.pair.revision === pairRevision &&
        latest.pair.friendSinceMs === friendSinceMs && current();
    }

    function withLocalAuthority(work) {
      return admission.withCurrentGrant(grant, requireGrant => {
        const checkedAt = readTime();
        if (checkedAt === null || !current() || !requireGrant()) return null;
        return rosters.useCurrentDevice({ ...localScope, nowMs: checkedAt }, left => {
          const localCurrent = () => current() && requireGrant();
          if (left.rosterHead !== localRoster.rosterHead || left.deviceKey !== localRoster.deviceKey || !localCurrent()) return null;
          return work(localCurrent);
        });
      });
    }

    function withCurrent(work) {
      if (!current()) return null;
      return picked.withCurrent(() => withLocalAuthority(requireLocal => {
        const checkedAt = readTime();
        if (checkedAt === null || !requireLocal()) return null;
        return rosters.useCurrentDevice({ ...peerScope, nowMs: checkedAt }, async right => {
          if (right.rosterHead !== peerRoster.rosterHead || right.deviceKey !== peerRoster.deviceKey || !requireLocal()) return null;
          const latest = await pairs.readPair(localProfileId, peerProfileId);
          if (!pairCurrent(latest) || !requireLocal()) return null;
          return work();
        });
      }));
    }

    if (!current()) return null;
    const scoped = { authority, binding, expiresAtMs, requireCurrent: current, withCurrent };
    // An offline stage receives only the guarded local authority. The
    // authenticated positive Relay observation belongs to its caller.
    if (localOnly) return withCurrent(() => Object.freeze(scoped));
    const transferOptions = Object.freeze({ origin: route.origin, signal, ...(openTLS && { openTLS }),
      withHandshakeSend: start => withCurrent(() => storage.transaction(async tx => {
        if (pairCurrent(await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId))) start();
      })),
      expected: Object.freeze({ fingerprint: route.tlsFingerprint, relayId: route.relayId, generationId: route.generationId,
        profileId: localProfileId, deviceId: localDeviceId, rosterHead: localRoster.rosterHead, scopes: directScopes }),
      async signChallenge(challenge) {
        // The signer already holds the device credential gate. The begin
        // and finish writes take the outer selection and peer gates.
        const proof = await devices.signRelayChallenge({ ...challenge, clock: now,
          withCurrent: work => withLocalAuthority(currentLocal => currentLocal() ? work() : null) });
        if (!proof || !current()) throw new Error('Friends Relay authority expired before challenge');
        return proof;
      },
    });
    let pool = sessionPools.get(signal);
    if (!pool) {
      pool = new Map();
      sessionPools.set(signal, pool);
    }
    const key = JSON.stringify([route.origin, route.tlsFingerprint, route.relayId, route.generationId,
      localProfileId, localDeviceId, localRoster.rosterHead, grant.grantId, admission.admission.revision]);
    let mailbox = pool.get(key);
    if (mailbox && !mailboxMatches(mailbox, local, route)) {
      mailbox.close();
      pool.delete(key);
      mailbox = undefined;
    }
    if (!mailbox) {
      mailbox = await openRelayMailbox(transferOptions);
      if (!current() || !mailboxMatches(mailbox, local, route)) {
        mailbox.close();
        return null;
      }
      pool.set(key, mailbox);
    }
    return current() ? Object.freeze({ ...scoped, mailbox, transferOptions }) : null;
  }

  async function revoke({ context, storage, signal, requireCurrent }) {
    const { localProfileId, localDeviceId, digest, requestId, route } = context;
    const lease = await acquireNativeFriendsRequestRoute({ identity: friendsIdentity, devices, rosters, storage,
      route, profileId: localProfileId, localDeviceId, receive: true, requireCurrent, signal, clock: now });
    if (!lease) return false;
    let mailbox;
    try {
      const exact = { localProfileId, digest, requestId };
      const withSend = start => lease.withCurrent(current => storage.transaction(async tx => {
        const nowMs = lease.readTime();
        if (nowMs === null || !current()) return;
        const queued = await readFriendsConsentRevocationFromTransaction(tx, { ...exact, nowMs });
        const at = lease.readTime();
        if (queued?.requestId === requestId && queued.localDeviceId === localDeviceId &&
            sameRoute(queued.route, route) && at !== null && at < queued.routeExpiresAtMs && current()) start();
      }));
      mailbox = await openRelayMailbox({ origin: route.origin, signal, ...(openTLS && { openTLS }),
        expected: { fingerprint: route.tlsFingerprint, relayId: route.relayId, generationId: route.generationId,
          profileId: localProfileId, deviceId: localDeviceId, rosterHead: lease.rosterHead, scopes: directScopes },
        signChallenge: lease.signChallenge, withHandshakeSend: withSend,
      });
      if (!lease.requireCurrent() || !mailboxMatches(mailbox, { profileId: localProfileId, deviceId: localDeviceId }, route)) return false;
      await mailbox.invalidateDirectConsent({ digest, requestId }, { signal, withSend });
      // Successful invalidation is historical, even if the admission expired
      // while the reply was in flight. Only the same queued operation settles.
      return storage.transaction(tx => settleFriendsConsentRevocationFromTransaction(tx, { ...exact, nowMs: now() }));
    } finally {
      try { mailbox?.close(); } finally { lease.release(); }
    }
  }

  return Object.freeze({ authorize, resolveTextRoster, ...(trackRevocations && { revoke, trackRevocations: true }) });
}

module.exports = { createFriendsNativeConsentProvider };
