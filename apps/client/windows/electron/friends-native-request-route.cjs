'use strict';

const { createHash } = require('node:crypto');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');

// Selection is the outer gate for transport. Signing owns the device key
// gate and may only take the inner admission and roster gates.
async function acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage, route, profileId,
  localDeviceId, peerProfileId, receive = false, requireCurrent, signal, clock }) {
  let lastTime = 0;
  let released = false;
  let relayAllowed = () => true;
  function readTime() {
    if (released || signal?.aborted || requireCurrent() !== true || !relayAllowed()) return null;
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
  let selection;
  if (!receive) {
    const selections = new FriendsRelaySelections({ storage, localProfileId: profileId });
    selection = await selections.acquire({ route, localDeviceId, peerProfileId, requireCurrent: live });
    if (!selection) return null;
  }
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const { result: saved } = await admissions.read({ relayId, deviceId: localDeviceId });
  if (!saved) return null;
  const grant = { origin, relayId, generationId, fingerprint, grantId: saved.grantId, profileId, deviceId: localDeviceId };
  const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
  // Avoid a recursive dependency: the admission's live closure calls live().
  const relaySignal = admission?.policySignal;
  relayAllowed = () => (!relaySignal || !relaySignal.aborted) && (!selection || !selection.policySignal?.aborted);
  const at = readTime();
  if (!admission || at === null) return null;
  const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: localDeviceId };
  const proof = await rosters.readStoredProof({ ...scope, nowMs: at });
  if (!proof) return null;
  const input = { ...scope, proof };
  const roster = await rosters.readCurrentDevice({ ...input, nowMs: at });
  if (!roster || roster.deviceKey !== local.deviceKey) return null;
  const expiresAtMs = Math.min(admission.admission.result.expiresAtMs, roster.expiresAtMs);
  const authorityId = createHash('sha256').update(JSON.stringify([
    'pawtalk-friends-local-relay-admission-v1', grant.grantId, admission.admission.revision,
  ])).digest('hex');
  const requireLive = () => {
    const nowMs = readTime();
    return nowMs !== null && nowMs < expiresAtMs;
  };
  if (!requireLive()) return null;

  function withAuthority(work) {
    return admission.withCurrentGrant(grant, requireGrant => {
      const nowMs = readTime();
      if (nowMs === null || nowMs >= expiresAtMs || !requireGrant()) return null;
      return rosters.useCurrentDevice({ ...input, nowMs }, current => {
        if (current.rosterHead !== roster.rosterHead || current.deviceKey !== local.deviceKey) return null;
        const currentAuthority = () => requireLive() && requireGrant();
        return currentAuthority() ? work(currentAuthority) : null;
      });
    });
  }

  return Object.freeze({
    rosterHead: roster.rosterHead,
    authorityId,
    expiresAtMs,
    requireCurrent: requireLive,
    readTime,
    policySignal: relaySignal,
    withAuthority,
    withCurrent: work => selection ? selection.withCurrent(() => withAuthority(work)) : withAuthority(work),
    signChallenge: challenge => devices.signRelayChallenge({ ...challenge, clock,
      withCurrent: work => withAuthority(current => current() ? work() : null) }),
    release() { released = true; },
  });
}

module.exports = { acquireNativeFriendsRequestRoute };
