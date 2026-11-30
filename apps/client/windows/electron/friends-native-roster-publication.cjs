'use strict';

const { publishRelayRoster } = require('./dm-relay-mailbox.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

// The trusted caller supplies the approved route and protected admission
// store. Both the grant and signed roster must come from protected state.
async function publishCurrentFriendsRoster({ identity, devices, rosters, admissions, profileId, route,
  expectedRosterHead, requireCurrent, withCurrentRoute = work => work(), withCurrentCommunity = work => work(),
  clock = Date.now, signal, openTLS }) {
  if (typeof requireCurrent !== 'function' || typeof withCurrentRoute !== 'function' || typeof withCurrentCommunity !== 'function' ||
      typeof admissions?.read !== 'function' ||
      typeof admissions?.acquire !== 'function') throw new TypeError('Current Friends Relay admission is required');
  if (requireCurrent() !== true) return null;
  const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
  signal?.throwIfAborted();
  const root = await identity.get();
  if (root?.profileId !== profileId) return null;
  const local = await devices.get(profileId);
  if (!local) return null;
  const { result } = await admissions.read({ relayId, deviceId: local.deviceId });
  if (!result) return null;
  const grant = Object.freeze({ origin, relayId, generationId, fingerprint, grantId: result.grantId,
    profileId, deviceId: local.deviceId });
  const admission = await admissions.acquire({ scope: grant, requireCurrent, signal });
  if (!admission) return null;
  const relaySignal = admission.policySignal ? (signal ? AbortSignal.any([signal, admission.policySignal]) : admission.policySignal) : signal;
  const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
  const at = clock();
  const roster = await rosters.readStoredProof({ ...scope, nowMs: at });
  const signed = readSignedRosterDevice({ ...scope, proof: roster, nowMs: at });
  if (!signed || roster.approval.writerDevice !== local.deviceId || signed.deviceKey !== local.deviceKey ||
      (expectedRosterHead !== undefined && expectedRosterHead !== signed.rosterHead)) return null;

  const expected = Object.freeze({ profileId, deviceId: local.deviceId, rosterHead: signed.rosterHead,
    relayId, generationId, fingerprint });
  const publication = {
    origin, expected, grantId: grant.grantId, roster, clock, signal: relaySignal, openTLS,
    signPublication: input => devices.signRosterPublication({ ...input, rosters, clock }),
    withSend: handoff => withCurrentRoute(() => admission.withCurrentGrant(grant, requireGrant => {
      const nowMs = clock();
      if (typeof requireGrant !== 'function' || requireGrant() !== true || !Number.isSafeInteger(nowMs) || nowMs < at) return null;
      return rosters.useCurrentDevice({ ...scope, proof: roster, nowMs }, current => withCurrentCommunity(() => {
        const handoffAt = clock();
        if (!signal?.aborted && current.rosterHead === signed.rosterHead && current.deviceKey === local.deviceKey &&
            Number.isSafeInteger(handoffAt) && handoffAt >= nowMs && handoffAt < current.expiresAtMs &&
            requireGrant() === true) handoff();
      }));
    })),
  };
  const response = await publishRelayRoster(publication);
  if (response.decision !== 'ancestry-required') return response;
  if (signal?.aborted || requireCurrent() !== true) return null;
  const ancestors = await rosters.readPublicationAncestors({ ...scope, rosterHead: expected.rosterHead,
    knownHead: response.rosterHead, knownRevision: response.revision, nowMs: clock() });
  if (!ancestors || signal?.aborted || requireCurrent() !== true) return null;
  return publishRelayRoster({ ...publication, ancestors });
}

module.exports = { publishCurrentFriendsRoster };
