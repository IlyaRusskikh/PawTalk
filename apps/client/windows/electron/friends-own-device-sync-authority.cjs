'use strict';

const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const authorities = new WeakMap();
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && identifier.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const contextFields = ['profileId', 'senderDeviceId', 'recipientDeviceId', 'rosterHead', 'route', 'routeRevision', 'expiresAtMs'];
const routeFields = ['relayId', 'generationId', 'origin', 'tlsFingerprint'];

function readOwnDeviceSyncContext(value) {
  if (!value || typeof value !== 'object' || Reflect.ownKeys(value).length !== contextFields.length ||
      contextFields.some(key => !Object.hasOwn(value, key))) return null;
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead, routeRevision, expiresAtMs } = value;
  const route = readPrivateContactCardRoutes([value.route])?.[0];
  if (![profileId, senderDeviceId, recipientDeviceId, rosterHead, route?.generationId].every(isId) ||
      senderDeviceId === recipientDeviceId || !positive(routeRevision) || !positive(expiresAtMs)) return null;
  return Object.freeze({ profileId, senderDeviceId, recipientDeviceId, rosterHead, route, routeRevision, expiresAtMs });
}

function sameOwnDeviceSyncContext(left, right) {
  return !!right?.route && contextFields.every(field => field === 'route' || left[field] === right[field]) &&
    routeFields.every(field => left.route[field] === right.route[field]);
}

// readPermission is a trusted provider for one explicitly approved direction.
// This module verifies both distinct devices on the same local Friends root
// and checkpoint. Neither a roster alone nor a matching public ID grants sync.
function createFriendsOwnDeviceSyncAuthority({ identity, devices, rosters, api, readPermission, clock = Date.now }) {
  if (typeof identity?.get !== 'function' || typeof devices?.get !== 'function' ||
      typeof rosters?.readStoredProof !== 'function' || typeof rosters?.useCurrentDevice !== 'function' ||
      typeof api?.PublicKey?.deserialize !== 'function' || typeof readPermission !== 'function' || typeof clock !== 'function') {
    throw new TypeError('Trusted own-device sync authority is required');
  }

  async function acquire({ profileId, role, signal, requireCurrent }) {
    if (!isId(profileId) || !['sender', 'recipient'].includes(role) || !signal || typeof requireCurrent !== 'function') return null;
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return null;
    const root = await identity.get();
    const local = await devices.get(profileId);
    if (!live() || root?.profileId !== profileId || friendsProfileIdForRoot(root.profileKey) !== profileId ||
        local?.profileId !== profileId || !isId(local.deviceId)) return null;
    const approval = await readPermission({ profileId, deviceId: local.deviceId, role, signal, requireCurrent: live });
    const context = readOwnDeviceSyncContext(approval?.context);
    if (!context || context.profileId !== profileId || local.deviceId !== (role === 'sender' ? context.senderDeviceId : context.recipientDeviceId) ||
        typeof approval.requireCurrent !== 'function' || typeof approval.withCurrent !== 'function') return null;
    const peerDeviceId = role === 'sender' ? context.recipientDeviceId : context.senderDeviceId;
    let observedAt = 0;
    function current() {
      const now = clock();
      if (!live() || approval.requireCurrent() !== true || !positive(now) || now < observedAt || now >= context.expiresAtMs) return false;
      observedAt = now;
      return true;
    }
    if (!current()) return null;
    const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
    const proof = await rosters.readStoredProof({ ...scope, nowMs: observedAt });
    if (!proof || !current()) return null;
    const localRosterDevice = readSignedRosterDevice({ ...scope, proof, nowMs: observedAt, deviceId: local.deviceId });
    const peerRosterDevice = readSignedRosterDevice({ ...scope, proof, nowMs: observedAt, deviceId: peerDeviceId });
    if (localRosterDevice?.deviceKey !== local.deviceKey || localRosterDevice?.rosterHead !== context.rosterHead ||
        peerRosterDevice?.rosterHead !== context.rosterHead || Math.min(localRosterDevice.expiresAtMs,
          peerRosterDevice.expiresAtMs, proof.approval.validUntilMs) < context.expiresAtMs) return null;
    const peer = verifyFriendsSignalIdentityProof({ api, proof: approval.peerSignalProof, peerProfileId: profileId,
      device: { ...peerRosterDevice, peerProfileId: profileId }, nowMs: observedAt });
    if (!peer || !current()) return null;

    const capability = Object.freeze({ context, role, deviceId: local.deviceId });
    authorities.set(capability, Object.freeze({ peerDeviceId, publicKey: peer.publicKey, current,
      verifyPreKey(proof) {
        if (role !== 'sender' || !current()) return null;
        const result = createFriendsSignalPreKeyBundle({ api, route: context.route,
          device: { ...peerRosterDevice, peerProfileId: profileId }, identityProof: approval.peerSignalProof,
          preKeyProof: proof, nowMs: observedAt });
        return result?.publicKey.equals(peer.publicKey) && current() ? result : null;
      },
      async withCurrent(work) {
        if (!current()) return null;
        const liveRoot = await identity.get();
        const liveLocal = await devices.get(profileId);
        if (!current() || liveRoot?.profileId !== profileId || liveRoot.profileKey !== root.profileKey ||
            liveLocal?.profileId !== profileId || liveLocal.deviceId !== local.deviceId || liveLocal.deviceKey !== local.deviceKey) return null;
        return approval.withCurrent(() => rosters.useCurrentDevice({ ...scope, proof, deviceId: local.deviceId, nowMs: observedAt },
          device => current() && device.rosterHead === context.rosterHead && device.deviceKey === local.deviceKey ? work() : null));
      },
    }));
    return capability;
  }

  return Object.freeze({ acquire });
}

function readOwnDeviceSyncAuthority(capability) { return authorities.get(capability); }

module.exports = { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority, readOwnDeviceSyncContext,
  sameOwnDeviceSyncContext };
