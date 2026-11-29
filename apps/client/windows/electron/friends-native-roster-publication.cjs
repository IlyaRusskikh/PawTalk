'use strict';

const { publishRelayRoster } = require('./dm-relay-mailbox.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

// The trusted caller supplies the locally authorized grant and a fence for
// that exact route and grant. Only the locally stored proof can be published.
async function publishCurrentFriendsRoster({ identity, devices, rosters, profileId, route, grantId,
  withCurrentGrant, clock = Date.now, signal, openTLS }) {
  if (typeof withCurrentGrant !== 'function') throw new TypeError('Current Friends Relay grant fence is required');
  const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
  signal?.throwIfAborted();
  const root = await identity.get();
  if (root?.profileId !== profileId) return null;
  const local = await devices.get(profileId);
  if (!local) return null;
  const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
  const at = clock();
  const roster = await rosters.readStoredProof({ ...scope, nowMs: at });
  const signed = readSignedRosterDevice({ ...scope, proof: roster, nowMs: at });
  if (!signed || roster.approval.writerDevice !== local.deviceId || signed.deviceKey !== local.deviceKey) return null;

  const expected = Object.freeze({ profileId, deviceId: local.deviceId, rosterHead: signed.rosterHead,
    relayId, generationId, fingerprint });
  const grant = Object.freeze({ origin, relayId, generationId, fingerprint, grantId, profileId, deviceId: local.deviceId });
  return publishRelayRoster({
    origin, expected, grantId, roster, clock, signal, openTLS,
    signPublication: input => devices.signRosterPublication({ ...input, rosters, clock }),
    withSend: handoff => withCurrentGrant(grant, () => {
      const nowMs = clock();
      if (!Number.isSafeInteger(nowMs) || nowMs < at) return null;
      return rosters.useCurrentDevice({ ...scope, proof: roster, nowMs }, current => {
        const handoffAt = clock();
        if (!signal?.aborted && current.rosterHead === signed.rosterHead && current.deviceKey === local.deviceKey &&
            Number.isSafeInteger(handoffAt) && handoffAt >= nowMs && handoffAt < current.expiresAtMs) handoff();
      });
    }),
  });
}

module.exports = { publishCurrentFriendsRoster };
