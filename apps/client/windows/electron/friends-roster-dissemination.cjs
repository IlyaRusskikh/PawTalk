'use strict';

const { publishCurrentFriendsRoster } = require('./friends-native-roster-publication.cjs');

// A page uses only this device's saved admissions. Each write still needs the
// current grant, pinned connection and exact local writer proof at handoff.
async function publishFriendsRosterToAdmittedRelays({ identity, devices, rosters, admissions,
  profileId, localDeviceId, expectedRosterHead, cursor = null, requireCurrent,
  withCurrentRoute = (_route, work) => work(), clock = Date.now, signal, openTLS,
  publish = publishCurrentFriendsRoster }) {
  if (![profileId, localDeviceId, expectedRosterHead].every(value =>
    typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value)) ||
      typeof requireCurrent !== 'function' || typeof withCurrentRoute !== 'function') {
    throw new TypeError('Current Friends roster and publication scope are required');
  }
  const live = () => !signal?.aborted && requireCurrent() === true;
  if (!live()) return null;
  const root = await identity.get();
  const local = await devices.get(profileId);
  if (root?.profileId !== profileId || local?.deviceId !== localDeviceId || !live()) return null;
  const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: localDeviceId };
  const startedAt = clock();
  const proof = await rosters.readStoredProof({ ...scope, nowMs: startedAt });
  if (!proof || proof.approval.writerDevice !== localDeviceId || !live()) return null;
  const nowMs = clock();
  const current = nowMs >= startedAt && await rosters.useCurrentDevice({ ...scope, proof, nowMs }, writer =>
    writer.rosterHead === expectedRosterHead && writer.deviceKey === local.deviceKey);
  if (current !== true || !live()) return null;
  const page = await admissions.listCurrentRoutes({ deviceId: localDeviceId, cursor, requireCurrent: live, signal });
  if (!page || !live()) return null;

  let accepted = 0;
  let pending = 0;
  let quarantined = 0;
  for (const candidate of page.routes) {
    if (!live()) return null;
    const route = Object.freeze({ ...candidate });
    let result;
    try {
      result = await publish({ identity, devices, rosters, admissions, profileId, route,
        expectedRosterHead, requireCurrent: live, withCurrentRoute: work => withCurrentRoute(route, work),
        clock, signal, openTLS });
    } catch {
      // A lost reply is indeterminate. The exact same head can be retried
      // through the publication protocol without changing its authority.
    }
    if (!live()) return null;
    if (result?.rosterHead === expectedRosterHead && ['accepted', 'unchanged'].includes(result.decision)) accepted++;
    else if (result?.decision === 'quarantined') quarantined++;
    else pending++;
  }
  return { accepted, pending, quarantined, nextCursor: page.nextCursor };
}

module.exports = { publishFriendsRosterToAdmittedRelays };
