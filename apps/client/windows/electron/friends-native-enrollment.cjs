'use strict';

const { readSignedRosterDevice, rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const isTime = value => Number.isSafeInteger(value) && value > 0;

// The main caller has already explicitly approved this exact local route and
// obtains a branded pinned Community connection from this MembershipClient.
// This operation creates neither an identity nor a new roster or trust pin.
async function enrollCurrentFriendsDevice({ membership, connection, identity, devices, rosters, admissions, profileId, route,
  maxIntentMs, maxGrantMs, expectedRosterHead, requireCurrent, withCurrentRoute = work => work(),
  withCurrentCommunity = work => work(), clock = Date.now, signal }) {
  if (!route || typeof requireCurrent !== 'function' || typeof withCurrentRoute !== 'function' ||
      typeof withCurrentCommunity !== 'function' || typeof clock !== 'function' || ![maxIntentMs, maxGrantMs].every(isTime)) return null;
  const selected = Object.freeze({ ...route });
  if (selected.origin !== connection?.base || selected.tlsFingerprint !== connection?.fingerprint) return null;
  let observedAt = 0;
  function readTime() {
    const time = clock();
    if (!isTime(time) || time < observedAt) return null;
    observedAt = time;
    return time;
  }
  const live = () => !signal?.aborted && requireCurrent() === true && readTime() !== null;
  if (!live()) return null;
  const root = await identity.get();
  if (!root || root.profileId !== profileId || !live()) return null;
  const local = await devices.get(profileId);
  if (!local || local.profileId !== profileId || !live()) return null;
  const rosterScope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
  const at = readTime();
  if (at === null) return null;
  const proof = rosterPublicationWire(await rosters.readStoredProof({ ...rosterScope, nowMs: at }));
  const signedDevice = proof && readSignedRosterDevice({ ...rosterScope, proof, nowMs: at });
  if (!signedDevice || signedDevice.deviceKey !== local.deviceKey ||
      (expectedRosterHead !== undefined && expectedRosterHead !== signedDevice.rosterHead) || !live()) return null;
  const { revision } = await admissions.read({ relayId: selected.relayId, deviceId: local.deviceId });
  if (!live()) return null;

  function mayUseRoster() {
    return live() && observedAt < signedDevice.expiresAtMs;
  }

  function withSend(work) {
    return withCurrentRoute(() => withRoster(work));
  }

  async function withRoster(work) {
    if (!mayUseRoster()) return null;
    const currentRoot = await identity.get();
    if (currentRoot?.profileId !== profileId || currentRoot.profileKey !== root.profileKey || !mayUseRoster()) return null;
    const currentDevice = await devices.get(profileId);
    if (currentDevice?.deviceId !== local.deviceId || currentDevice.deviceKey !== local.deviceKey || !mayUseRoster()) return null;
    return rosters.useCurrentDevice({ ...rosterScope, proof, nowMs: observedAt }, current => withCurrentCommunity(() => {
      if (!mayUseRoster() || current.rosterHead !== signedDevice.rosterHead || current.deviceKey !== local.deviceKey) return null;
      // The transport starts the guarded request synchronously and waits for
      // its reply only once this roster gate has been released.
      return work();
    }));
  }

  const request = { relayAudience: selected.relayId, relayGeneration: selected.generationId, friendsProfileId: profileId,
    friendsDeviceId: local.deviceId, friendsRosterHead: signedDevice.rosterHead };
  const expected = { communityApi: 3, serverId: connection.serverId, cutoverDigest: connection.cutoverDigest,
    communityProfileId: connection.profileId, communityDeviceId: connection.deviceId, communitySessionId: connection.sessionId, ...request };
  const transport = { connection, route: selected, maxIntentMs, maxGrantMs, requireCurrent: mayUseRoster,
    clock, signal, withSend };
  const intent = await membership.prepareFriendsRelayEnrollment({ ...transport, request });
  if (!intent || !mayUseRoster()) return null;
  const signing = { expected, intent, maxIntentMs, maxGrantMs, requireCurrent: mayUseRoster, clock, signal };
  const [communitySignature, friendsSignature] = await Promise.all([
    membership.signFriendsRelayEnrollment({ ...signing, connection }),
    devices.signCommunityRelayEnrollment({ ...signing, rosters }),
  ]);
  if (!communitySignature || !friendsSignature || !mayUseRoster()) return null;
  const receipt = await membership.commitFriendsRelayEnrollment({ ...transport, intent, communitySignature, friendsSignature, roster: proof });
  if (!receipt || !validRelayPublicationGrant(receipt.grantId) || typeof receipt.reused !== 'boolean' ||
      !isTime(receipt.expiresAtMs) || !await withSend(() => true) || receipt.expiresAtMs <= observedAt ||
      receipt.expiresAtMs - observedAt > maxGrantMs) return null;

  // Do not take the admission gate while holding a roster gate. Publication
  // takes those two gates in the opposite order and revalidates both live.
  const result = { origin: selected.origin, relayId: selected.relayId, generationId: selected.generationId,
    fingerprint: selected.tlsFingerprint, grantId: receipt.grantId, profileId, deviceId: local.deviceId, expiresAtMs: receipt.expiresAtMs };
  const saved = await withCurrentRoute(async () => {
    if (await withCurrentCommunity(mayUseRoster) !== true) return null;
    return admissions.save({ result, expectedRevision: revision,
      requireCurrent: () => mayUseRoster() && observedAt < receipt.expiresAtMs, signal });
  });
  return saved?.status === 'saved' || saved?.status === 'unchanged' ? receipt : null;
}

module.exports = { enrollCurrentFriendsDevice };
