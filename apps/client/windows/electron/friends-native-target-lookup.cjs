'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');

const requestSubmitScope = 1;

async function readFriendsTarget({ mailbox, rosters, localProfileId, pinnedRoot, previous, peerProfileId, peerDeviceId = '',
  requestId, friendCode, signal, withSend }) {
  if (!mailbox.supportsFriendTarget || signal?.aborted) return null;
  if (previous === undefined) previous = await rosters.readCheckpoint({ localProfileId, pinnedRoot });
  if (previous?.quarantined || signal?.aborted) return null;
  const target = await mailbox.lookupFriendTarget({ recipientId: peerProfileId, recipientDeviceId: peerDeviceId,
    requestId, friendCode, knownRevision: previous?.head.revision ?? 0, knownHead: previous?.head.digest ?? '' },
  { signal, withSend });
  return !signal?.aborted && target.roster.root === pinnedRoot ? target : null;
}

// Only a confirmed first-contact dispatch may call this provider. The mailbox
// authenticates the selected Relay and local device before the code is sent.
function createNativeFriendsTargetLookup({ identity, devices, rosters, membership, clock = Date.now, openTLS }) {
  return async function resolveAdmission({ route, temporaryRoom, peerProfileId, peerRoot, profileId, localDeviceId, requestId, friendCode,
    storage, signal, requireCurrent, requireQueueCurrent, withCurrent }) {
    let readyForQueue = false;
    const live = () => !signal?.aborted && (readyForQueue ? requireQueueCurrent() : requireCurrent()) === true;
    const temporary = temporaryRoom !== undefined;
    if (temporary && (!membership || !temporaryRoom || !route || peerProfileId === profileId)) return null;
    const lease = temporary ? await acquireTemporaryRoomRoute({ serverId: temporaryRoom.serverId, expected: {
      endpointId: temporaryRoom.endpointId, authorityId: temporaryRoom.authorityId,
      relayId: route.relayId, generationId: route.generationId,
    }, identity, devices, rosters, membership, storage, profileId, deviceId: localDeviceId,
    requireCurrent: live, signal, clock, openTLS }) : await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage,
      route, profileId, localDeviceId, peerProfileId, requireCurrent: live, signal, clock });
    if (!lease) return null;
    const selected = temporary ? lease.route : route;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = selected;
    const relaySignal = temporary ? lease.signal : lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal;
    const relayTLS = temporary ? lease.openTLS : openTLS;
    const readTime = temporary ? () => {
      const now = clock();
      return Number.isSafeInteger(now) && now > 0 && lease.requireCurrent() ? now : null;
    } : lease.readTime;
    const withLocal = temporary ? lease.withAuthority : lease.withCurrent;
    const remoteScope = { localProfileId: profileId, pinnedRoot: peerRoot };
    let mailbox;
    try {
      if (temporary && (route.origin !== origin || route.tlsFingerprint !== fingerprint)) return null;
      const previous = await rosters.readCheckpoint(remoteScope);
      if (previous?.quarantined || !lease.requireCurrent()) return null;
      mailbox = await openRelayMailbox({ origin, signal: relaySignal,
        ...(relayTLS && { openTLS: relayTLS }),
        expected: { profileId, deviceId: localDeviceId, rosterHead: lease.rosterHead,
          relayId, generationId, fingerprint, scopes: requestSubmitScope },
        signChallenge: lease.signChallenge,
        withHandshakeSend: start => lease.withCurrent(current => { if (current()) start(); }),
      });
      const target = await readFriendsTarget({ mailbox, rosters, ...remoteScope, previous, peerProfileId, requestId, friendCode,
        signal: temporary ? relaySignal : signal, withSend: start => withCurrent(start, lease.withAuthority) });
      if (!target || !await lease.withCurrent(current => current())) return null;
      const receivedAt = readTime();
      if (receivedAt === null) return null;
      const remote = { ...remoteScope, proof: target.roster, nowMs: receivedAt };
      const observe = (nowMs, withCommit) => target.chain.length
        ? rosters.observeChain({ ...remote, nowMs, chain: target.chain, ...(withCommit && { withCommit }) })
        : rosters.observe({ ...remote, nowMs, headProof: target.roster, ...(withCommit && { withCommit }) });
      const observed = temporary ? await withLocal(current => {
        const nowMs = readTime();
        return nowMs !== null && nowMs < target.expiresAtMs && current()
          ? observe(nowMs, commit => current() ? commit() : false) : null;
      }) : await observe(receivedAt);
      if (!['accepted', 'unchanged'].includes(observed?.decision)) return null;
      function withPeer(requireAuthority, work) {
        const nowMs = readTime();
        if (nowMs === null) return null;
        return rosters.useCurrentDevice({ ...remote, deviceId: target.peerDeviceId, nowMs }, device => {
          const expiresAtMs = Math.min(target.expiresAtMs, lease.expiresAtMs, device.expiresAtMs);
          const current = () => {
            const observed = readTime();
            return observed !== null && observed < expiresAtMs && requireAuthority();
          };
          return current() ? work(current, expiresAtMs) : null;
        });
      }
      const result = await withLocal(requireAuthority => withPeer(requireAuthority, (_current, expiresAtMs) => ({
        peerDeviceId: target.peerDeviceId, issuedNotBeforeMs: target.issuedNotBeforeMs, expiresAtMs,
      })));
      if (!result || typeof requireQueueCurrent !== 'function') return result;
      readyForQueue = true;
      // The dispatcher already holds selection when re-acquiring this lease.
      return { ...result, holdQueue: work => lease.withAuthority(requireAuthority => withPeer(requireAuthority, work)),
        ...(temporary && { release: lease.release }) };
    } finally {
      mailbox?.close();
      if (!readyForQueue) lease.release();
    }
  };
}

module.exports = { createNativeFriendsTargetLookup, readFriendsTarget };
