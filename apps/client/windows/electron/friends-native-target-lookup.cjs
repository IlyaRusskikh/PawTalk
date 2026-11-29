'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');

const requestSubmitScope = 1;

// Only a confirmed first-contact dispatch may call this provider. The mailbox
// authenticates the selected Relay and local device before the code is sent.
function createNativeFriendsTargetLookup({ identity, devices, rosters, clock = Date.now, openTLS }) {
  return async function resolveAdmission({ route, peerProfileId, peerRoot, profileId, localDeviceId, requestId, friendCode,
    storage, signal, requireCurrent, requireQueueCurrent, withCurrent }) {
    let lastTime = 0;
    let readyForQueue = false;
    function readTime() {
      if (signal?.aborted || (readyForQueue ? requireQueueCurrent() : requireCurrent()) !== true) return null;
      const at = clock();
      if (!Number.isSafeInteger(at) || at <= 0 || at < lastTime) return null;
      lastTime = at;
      return at;
    }
    const live = () => readTime() !== null;
    if (!live()) return null;
    const root = await identity.get();
    if (root?.profileId !== profileId || !live()) return null;
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || local.deviceId !== localDeviceId || !live()) return null;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
    const selections = new FriendsRelaySelections({ storage, localProfileId: profileId });
    const selected = await selections.acquire({ route, localDeviceId, peerProfileId, requireCurrent: live });
    if (!selected) return null;
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const { result: saved } = await admissions.read({ relayId, deviceId: localDeviceId });
    if (!saved) return null;
    const grant = { origin, relayId, generationId, fingerprint, grantId: saved.grantId, profileId, deviceId: localDeviceId };
    const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
    const at = readTime();
    if (!admission || at === null) return null;
    const localScope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: localDeviceId };
    const proof = await rosters.readStoredProof({ ...localScope, nowMs: at });
    if (!proof) return null;
    const roster = await rosters.readCurrentDevice({ ...localScope, proof, nowMs: at });
    const beforeOpen = readTime();
    if (!roster || roster.deviceKey !== local.deviceKey || beforeOpen === null || roster.expiresAtMs <= beforeOpen) return null;

    function withAuthority(work) {
      return admission.withCurrentGrant(grant, requireGrant => {
        const nowMs = readTime();
        if (nowMs === null || !requireGrant()) return null;
        return rosters.useCurrentDevice({ ...localScope, proof, nowMs }, current => {
          if (current.rosterHead !== roster.rosterHead || current.deviceKey !== local.deviceKey) return null;
          const requireAuthority = () => {
            const observed = readTime();
            return observed !== null && observed < current.expiresAtMs && requireGrant();
          };
          return requireAuthority() ? work(requireAuthority) : null;
        });
      });
    }
    const withRoute = work => selected.withCurrent(() => withAuthority(work));
    const remoteScope = { localProfileId: profileId, pinnedRoot: peerRoot };
    const previous = await rosters.readCheckpoint(remoteScope);
    if (previous?.quarantined || !live()) return null;
    const mailbox = await openRelayMailbox({ origin, signal, ...(openTLS && { openTLS }),
      expected: { profileId, deviceId: localDeviceId, rosterHead: roster.rosterHead,
        relayId, generationId, fingerprint, scopes: requestSubmitScope },
      async signChallenge(input) {
        const result = await devices.signRelayChallenge({ ...input, clock,
          // Device signing owns the device credential gate. The guarded begin
          // and finish writes recheck selection without holding that gate.
          withCurrent: work => withAuthority(requireAuthority => requireAuthority() ? work() : null) });
        if (!result) throw new Error('Friends target authority changed before challenge');
        return result;
      },
      withHandshakeSend: start => withRoute(requireAuthority => { if (requireAuthority()) start(); }),
    });
    try {
      if (!mailbox.supportsFriendTarget || !live()) return null;
      const target = await mailbox.lookupFriendTarget({ recipientId: peerProfileId, recipientDeviceId: '', requestId, friendCode,
        knownRevision: previous?.head.revision ?? 0, knownHead: previous?.head.digest ?? '' },
      { signal, withSend: start => withCurrent(start, withAuthority) });
      const receivedAt = readTime();
      if (receivedAt === null || target.roster.root !== peerRoot) return null;
      if (!await withRoute(requireAuthority => requireAuthority())) return null;
      const remote = { ...remoteScope, proof: target.roster, nowMs: receivedAt };
      const observed = target.chain.length
        ? await rosters.observeChain({ ...remote, chain: target.chain })
        : await rosters.observe({ ...remote, headProof: target.roster });
      if (!['accepted', 'unchanged'].includes(observed.decision)) return null;
      function withPeer(requireAuthority, work) {
        const nowMs = readTime();
        if (nowMs === null) return null;
        return rosters.useCurrentDevice({ ...remote, deviceId: target.peerDeviceId, nowMs }, device => {
          const expiresAtMs = Math.min(target.expiresAtMs, admission.admission.result.expiresAtMs,
            roster.expiresAtMs, device.expiresAtMs);
          const current = () => {
            const observed = readTime();
            return observed !== null && observed < expiresAtMs && requireAuthority();
          };
          return current() ? work(current, expiresAtMs) : null;
        });
      }
      const result = await withRoute(requireAuthority => withPeer(requireAuthority, (_current, expiresAtMs) => ({
        peerDeviceId: target.peerDeviceId, issuedNotBeforeMs: target.issuedNotBeforeMs, expiresAtMs,
      })));
      if (!result || typeof requireQueueCurrent !== 'function') return result;
      readyForQueue = true;
      // The dispatcher already holds selection when re-acquiring this lease.
      return { ...result, holdQueue: work => withAuthority(requireAuthority => withPeer(requireAuthority, work)) };
    } finally {
      mailbox.close();
    }
  };
}

module.exports = { createNativeFriendsTargetLookup };
