'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');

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
function createNativeFriendsTargetLookup({ identity, devices, rosters, clock = Date.now, openTLS }) {
  return async function resolveAdmission({ route, peerProfileId, peerRoot, profileId, localDeviceId, requestId, friendCode,
    storage, signal, requireCurrent, requireQueueCurrent, withCurrent }) {
    let readyForQueue = false;
    const live = () => !signal?.aborted && (readyForQueue ? requireQueueCurrent() : requireCurrent()) === true;
    const lease = await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage, route, profileId,
      localDeviceId, peerProfileId, requireCurrent: live, signal, clock });
    if (!lease) return null;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
    const remoteScope = { localProfileId: profileId, pinnedRoot: peerRoot };
    let mailbox;
    try {
      const previous = await rosters.readCheckpoint(remoteScope);
      if (previous?.quarantined || !lease.requireCurrent()) return null;
      mailbox = await openRelayMailbox({ origin, signal: lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal,
        ...(openTLS && { openTLS }),
        expected: { profileId, deviceId: localDeviceId, rosterHead: lease.rosterHead,
          relayId, generationId, fingerprint, scopes: requestSubmitScope },
        signChallenge: lease.signChallenge,
        withHandshakeSend: start => lease.withCurrent(current => { if (current()) start(); }),
      });
      const target = await readFriendsTarget({ mailbox, rosters, ...remoteScope, previous, peerProfileId, requestId, friendCode,
        signal, withSend: start => withCurrent(start, lease.withAuthority) });
      if (!target || !await lease.withCurrent(current => current())) return null;
      const receivedAt = lease.readTime();
      if (receivedAt === null) return null;
      const remote = { ...remoteScope, proof: target.roster, nowMs: receivedAt };
      const observed = target.chain.length
        ? await rosters.observeChain({ ...remote, chain: target.chain })
        : await rosters.observe({ ...remote, headProof: target.roster });
      if (!['accepted', 'unchanged'].includes(observed.decision)) return null;
      function withPeer(requireAuthority, work) {
        const nowMs = lease.readTime();
        if (nowMs === null) return null;
        return rosters.useCurrentDevice({ ...remote, deviceId: target.peerDeviceId, nowMs }, device => {
          const expiresAtMs = Math.min(target.expiresAtMs, lease.expiresAtMs, device.expiresAtMs);
          const current = () => {
            const observed = lease.readTime();
            return observed !== null && observed < expiresAtMs && requireAuthority();
          };
          return current() ? work(current, expiresAtMs) : null;
        });
      }
      const result = await lease.withCurrent(requireAuthority => withPeer(requireAuthority, (_current, expiresAtMs) => ({
        peerDeviceId: target.peerDeviceId, issuedNotBeforeMs: target.issuedNotBeforeMs, expiresAtMs,
      })));
      if (!result || typeof requireQueueCurrent !== 'function') return result;
      readyForQueue = true;
      // The dispatcher already holds selection when re-acquiring this lease.
      return { ...result, holdQueue: work => lease.withAuthority(requireAuthority => withPeer(requireAuthority, work)) };
    } finally {
      mailbox?.close();
      if (!readyForQueue) lease.release();
    }
  };
}

module.exports = { createNativeFriendsTargetLookup, readFriendsTarget };
