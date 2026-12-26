'use strict';

const { queryOwnDeviceRelayPermission } = require('./dm-own-device-relay-mailbox.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { issueTemporaryOwnDeviceSyncCapability } = require('./friends-own-device-sync-authority.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

async function acquireNativeTemporaryOwnDeviceRelay({ peerDeviceId, ...options } = {}) {
  const { serverId, profileId, deviceId, expected, expectedRosterHead, identity, rosters, clock = Date.now } = options;
  if (!expected || !expectedRosterHead || !peerDeviceId) return null;
  const lease = await acquireTemporaryRoomRoute({ ...options, localOnly: false, ownDevicePeerId: peerDeviceId });
  if (!lease) return null;
  const { authorityId, expiresAtMs, rosterHead, requireCurrent, withAuthority, release, signal } = lease;
  const { relayId, generationId } = lease.route;
  let root;
  let proof;
  try {
    root = await identity.get();
    proof = root?.profileId === profileId && await rosters.readStoredProof({
      localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: clock() });
  } catch {
    release();
    return null;
  }
  const decisionOwnerDeviceId = proof?.approval?.writerDevice;
  const owner = readSignedRosterDevice({ pinnedRoot: root?.profileKey, proof,
    deviceId: decisionOwnerDeviceId, nowMs: clock() });
  if (!owner || owner.rosterHead !== rosterHead || proof.approval.writerKey !== owner.deviceKey) {
    release();
    return null;
  }
  const temporaryRoom = Object.freeze({ serverId, authorityId, relayId, generationId });
  const authority = Object.freeze({ current: requireCurrent, withCurrent: withAuthority });
  const devices = Object.freeze({ signRelayOwnDeviceChallenge: lease.signOwnDeviceChallenge });

  // Only observations from this device's own admitted room. The caller still
  // verifies the peer Signal proof and bilateral approval before authorizing sync.
  async function queryPermission(role, { localSignalProof, signal: operation } = {}, permissionAuthority = authority,
    permissionDevices = devices) {
    if (!permissionAuthority.current() || (role !== 'sender' && role !== 'recipient') ||
        (operation !== undefined && (!(operation instanceof AbortSignal) || operation.aborted))) return null;
    return queryOwnDeviceRelayPermission({
      route: lease.route, profileId, deviceId, role, rosterHead, authority: permissionAuthority, devices: permissionDevices, clock,
      senderDeviceId: role === 'sender' ? deviceId : peerDeviceId,
      recipientDeviceId: role === 'recipient' ? deviceId : peerDeviceId,
      openTLS: lease.openTLS, signal: operation ? AbortSignal.any([signal, operation]) : signal,
      localSignalProof, publishIdentity: localSignalProof !== undefined, terminalLookup: true,
    });
  }

  // The protected approval lease owns the local choice gate. The room lease is
  // solely responsible for the joined Community, admission, and roster gates.
  async function acquireCapability(role, { approval, api, localSignalProof, signal: operation } = {}) {
    if (!approval || (role !== 'sender' && role !== 'recipient') ||
        typeof api?.PublicKey?.deserialize !== 'function' ||
        typeof approval.requireCurrent !== 'function' || typeof approval.withCurrent !== 'function' ||
        approval.profileId !== profileId || approval.deviceId !== deviceId ||
        approval.peerDeviceId !== peerDeviceId || approval.rosterHead !== rosterHead ||
        Object.entries(temporaryRoom).some(([field, value]) => approval.temporaryRoom?.[field] !== value) ||
        (operation !== undefined && !(operation instanceof AbortSignal))) return null;
    const { permissionRevisions, permissionExpiresAtMs } = approval;
    if (!Array.isArray(permissionRevisions) || permissionRevisions.length !== 2 ||
        ![permissionRevisions[0], permissionRevisions[1]].every(revision =>
          Number.isSafeInteger(revision) && revision >= 0 && revision < Number.MAX_SAFE_INTEGER) ||
        !Number.isSafeInteger(permissionExpiresAtMs) || permissionExpiresAtMs <= 0 ||
        permissionExpiresAtMs > expiresAtMs) return null;
    // The committed direction increments the offer counter for its sender.
    const senderIndex = (role === 'sender' ? deviceId < peerDeviceId : peerDeviceId < deviceId) ? 0 : 1;
    const expectedRevision = permissionRevisions[senderIndex] + 1;
    const activeSignal = operation ? AbortSignal.any([signal, operation]) : signal;
    const current = () => !activeSignal.aborted && approval.requireCurrent() === true && requireCurrent() && clock() < permissionExpiresAtMs;
    const withCurrent = work => current() ? approval.withCurrent(() =>
      withAuthority(guard => current() && guard() ? work(() => current() && guard()) : null)) : null;
    const approvedDevices = Object.freeze({ signRelayOwnDeviceChallenge: input => current()
      ? lease.signOwnDeviceChallenge(input, work => approval.withCurrent(() => current() ? work() : null)) : null });
    if (await withCurrent(() => true) !== true) return null;
    const permission = await queryPermission(role, { localSignalProof, signal: activeSignal }, { current, withCurrent }, approvedDevices);
    if (permission?.routeRevision !== expectedRevision || permission.expiresAtMs !== permissionExpiresAtMs ||
        await withCurrent(() => true) !== true) return null;
    const preKeyScope = Object.freeze({ authorityId,
      temporaryRoom: Object.freeze({ endpointId: lease.endpointId, relayId, generationId }) });
    const transport = Object.freeze({ route: lease.route, preKeyScope, devices: approvedDevices, openTLS: lease.openTLS, signal: activeSignal, clock });
    return issueTemporaryOwnDeviceSyncCapability({ profileId, deviceId, peerDevice: lease.ownDevicePeer,
      role, transport, permission, requireCurrent: current, withCurrent, api, clock,
      decisionOwnerDeviceId, friendshipCategoryApproved: approval.category === 'friendship',
      nicknameCategoryApproved: approval.category === 'nickname', category: approval.category, approvalDigest: approval.digest });
  }

  return Object.freeze({ profileId, deviceId, peerDeviceId, peerDeviceKey: lease.ownDevicePeer.deviceKey,
    temporaryRoom, expiresAtMs, rosterHead, requireCurrent, withAuthority, signal, release,
    queryPermission: (role, options) => queryPermission(role, options), acquireCapability });
}

module.exports = { acquireNativeTemporaryOwnDeviceRelay };
