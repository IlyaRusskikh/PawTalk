'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { isOwnDeviceCategory } = require('./friends-own-device-categories.cjs');

const authorities = new WeakMap();
const temporaryContexts = new WeakSet();
const contentContexts = new WeakSet();
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && identifier.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const contentRevisionFloor = 2 ** 50;
const contextFields = ['profileId', 'senderDeviceId', 'recipientDeviceId', 'rosterHead', 'route', 'routeRevision', 'expiresAtMs'];
const routeFields = ['relayId', 'generationId', 'origin', 'tlsFingerprint'];

function readOwnDeviceSyncContext(value) {
  if (temporaryContexts.has(value) || contentContexts.has(value)) return value;
  if (!value || typeof value !== 'object' || Reflect.ownKeys(value).length !== contextFields.length ||
      contextFields.some(key => !Object.hasOwn(value, key))) return null;
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead, routeRevision, expiresAtMs } = value;
  const route = readPrivateContactCardRoutes([value.route])?.[0];
  if (![profileId, senderDeviceId, recipientDeviceId, rosterHead, route?.generationId].every(isId) ||
      senderDeviceId === recipientDeviceId || !positive(routeRevision) || !positive(expiresAtMs)) return null;
  return Object.freeze({ profileId, senderDeviceId, recipientDeviceId, rosterHead, route, routeRevision, expiresAtMs });
}

function sameOwnDeviceSyncContext(left, right) {
  if (temporaryContexts.has(left) || temporaryContexts.has(right)) {
    return temporaryContexts.has(left) && temporaryContexts.has(right) &&
      contextFields.every(field => field === 'route' || left[field] === right[field]) &&
      left.temporaryRoom.relayId === right.temporaryRoom.relayId &&
      left.temporaryRoom.generationId === right.temporaryRoom.generationId;
  }
  if (contentContexts.has(left) !== contentContexts.has(right)) return false;
  return !!right?.route && contextFields.every(field => field === 'route' || left[field] === right[field]) &&
    routeFields.every(field => left.route[field] === right.route[field]);
}

function isPersistentOwnDeviceContentContext(value) { return contentContexts.has(value); }

// readPermission is a trusted provider for one explicitly approved direction.
// This module verifies both distinct devices on the same local Friends root
// and checkpoint. Neither a roster alone nor a matching public ID grants sync.
function createFriendsOwnDeviceSyncAuthority({ identity, devices, rosters, api, readPermission, clock = Date.now,
  content = false }) {
  if (typeof identity?.get !== 'function' || typeof devices?.get !== 'function' ||
      typeof rosters?.readStoredProof !== 'function' || typeof rosters?.useCurrentDevice !== 'function' ||
      typeof api?.PublicKey?.deserialize !== 'function' || typeof readPermission !== 'function' ||
      typeof clock !== 'function' || typeof content !== 'boolean') {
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
        (content ? context.routeRevision <= contentRevisionFloor : context.routeRevision >= contentRevisionFloor) ||
        typeof approval.requireCurrent !== 'function' || typeof approval.withCurrent !== 'function') return null;
    if (content) contentContexts.add(context);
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
      contentTransport: content,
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

// Internal mint used by the admitted temporary-room provider after an exact
// directional permission lookup. Only the authority retains the LAN transport.
function issueTemporaryOwnDeviceSyncCapability({ profileId, deviceId, peerDevice, role, transport, permission,
  requireCurrent, withCurrent, api, clock, decisionOwnerDeviceId, friendshipCategoryApproved = false,
  nicknameCategoryApproved = false, category, approvalDigest }) {
  const { relayId, generationId } = transport.route;
  const { rosterHead, routeRevision, expiresAtMs } = permission;
  if (![profileId, deviceId, peerDevice?.deviceId, rosterHead, relayId, generationId].every(isId) ||
      !['sender', 'recipient'].includes(role) || peerDevice.deviceId === deviceId || peerDevice.rosterHead !== rosterHead ||
      (friendshipCategoryApproved && !isId(decisionOwnerDeviceId)) ||
      (friendshipCategoryApproved && nicknameCategoryApproved) ||
      (category !== undefined && (!isOwnDeviceCategory(category) ||
        friendshipCategoryApproved !== (category === 'friendship') || nicknameCategoryApproved !== (category === 'nickname'))) ||
      ((category !== undefined || friendshipCategoryApproved || nicknameCategoryApproved) && !isId(approvalDigest)) ||
      !positive(routeRevision) || !positive(expiresAtMs) || expiresAtMs > peerDevice.expiresAtMs) return null;
  let observedAt = 0;
  function current() {
    const now = clock();
    if (requireCurrent() !== true || !positive(now) || now < observedAt || now >= expiresAtMs) return false;
    observedAt = now;
    return true;
  }
  if (!current()) return null;
  const device = Object.freeze({ ...peerDevice, peerProfileId: profileId });
  const identityProof = Object.freeze({ ...permission.peerSignalProof });
  const peer = verifyFriendsSignalIdentityProof({ api, proof: identityProof, peerProfileId: profileId, device, nowMs: observedAt });
  if (!peer || !current()) return null;
  const context = Object.freeze({ profileId, rosterHead, routeRevision, expiresAtMs,
    senderDeviceId: role === 'sender' ? deviceId : device.deviceId,
    recipientDeviceId: role === 'recipient' ? deviceId : device.deviceId,
    temporaryRoom: Object.freeze({ relayId, generationId }) });
  temporaryContexts.add(context);
  const capability = Object.freeze({ context, role, deviceId });
  // Prove the actual HTTP handoff runs inside this capability's existing
  // approval/roster gates without trying to acquire them again.
  const handoff = new AsyncLocalStorage();
  const selectedCategory = category ?? (friendshipCategoryApproved ? 'friendship' : nicknameCategoryApproved ? 'nickname' : null);
  const consentBinding = isId(approvalDigest) && selectedCategory
    ? createHash('sha256').update(signatureFrame('pawtalk-own-device-e2ee-category-v1',
      selectedCategory, approvalDigest)).digest('hex') : null;
  authorities.set(capability, Object.freeze({ peerDeviceId: device.deviceId, publicKey: peer.publicKey, current,
    decisionOwnerDeviceId, friendshipCategoryApproved, nicknameCategoryApproved, category: selectedCategory, consentBinding,
    temporaryTransport: transport,
    holdsCurrent: () => handoff.getStore()?.() === true,
    verifyPreKey(proof) {
      if (role !== 'sender' || !current()) return null;
      const verified = createFriendsSignalPreKeyBundle({ api, route: context.temporaryRoom,
        device, identityProof, preKeyProof: proof, nowMs: observedAt });
      return verified?.publicKey.equals(peer.publicKey) && current() ? verified : null;
    },
    withCurrent(work) {
      if (!current()) return null;
      return withCurrent(async guard => {
        let open = true;
        const held = () => open && guard() && current();
        try {
          if (!held()) return null;
          const result = await handoff.run(held, work);
          return held() ? result : null;
        } finally {
          open = false;
        }
      });
    },
  }));
  return capability;
}

module.exports = { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority, readOwnDeviceSyncContext,
  sameOwnDeviceSyncContext, isPersistentOwnDeviceContentContext, issueTemporaryOwnDeviceSyncCapability };
