'use strict';

const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { queryOwnDeviceRelayPermission } = require('./dm-own-device-relay-mailbox.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { observePinnedPersistentOwnDeviceContentLookup } =
  require('./friends-persistent-own-device-content-transport.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const contentRevisionFloor = 2 ** 50;

// A trusted caller selects an exact pair and an existing admitted route. The
// Relay checks the independent permission; a signed roster alone never opens it.
async function readAdmittedOwnDeviceSyncPermission({ identity, devices, rosters, admissions, storage, api,
  profileId, deviceId, senderDeviceId, recipientDeviceId, role, route: selected, signal, requireCurrent,
  withCurrentRoute = work => work(), openTLS, clock = Date.now, publishIdentity = true, content = false,
  query = queryOwnDeviceRelayPermission }) {
  const route = readPrivateContactCardRoutes([selected])?.[0];
  if (!route || !isId(route.generationId) || ![profileId, senderDeviceId, recipientDeviceId].every(isId) ||
      senderDeviceId === recipientDeviceId || !['sender', 'recipient'].includes(role) ||
      deviceId !== (role === 'sender' ? senderDeviceId : recipientDeviceId) ||
      !(signal instanceof AbortSignal) || typeof requireCurrent !== 'function' ||
      typeof withCurrentRoute !== 'function' || typeof publishIdentity !== 'boolean') return null;
  const live = () => !signal.aborted && requireCurrent() === true;
  if (!live()) return null;
  const root = await identity.get();
  const local = await devices.get(profileId);
  if (!live() || root?.profileId !== profileId || local?.profileId !== profileId || local.deviceId !== deviceId) return null;
  const { result } = await admissions.read({ relayId: route.relayId, deviceId });
  if (!result || !live()) return null;
  const grant = Object.freeze({ origin: route.origin, relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, grantId: result.grantId, profileId, deviceId });
  const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
  if (!admission || !live()) return null;
  const rosterScope = { localProfileId: profileId, pinnedRoot: root.profileKey };
  const now = clock();
  const proof = await rosters.readStoredProof({ ...rosterScope, nowMs: now });
  const rosterDevice = readSignedRosterDevice({ ...rosterScope, proof, deviceId, nowMs: now });
  const peerId = role === 'sender' ? recipientDeviceId : senderDeviceId;
  const peer = readSignedRosterDevice({ ...rosterScope, proof, deviceId: peerId, nowMs: now });
  if (!rosterDevice || rosterDevice.deviceKey !== local.deviceKey || !peer || !live()) return null;
  const { rosterHead } = rosterDevice;
  const localSignalProof = publishIdentity && await devices.issueSignalIdentityProof({ profileId, deviceId, rosterProof: proof,
    rosters, storage, api, clock, signal });
  if ((publishIdentity && !localSignalProof) || !live()) return null;

  let observedAt = now;
  let expiresAtMs = Math.min(rosterDevice.expiresAtMs, proof.approval.validUntilMs, result.expiresAtMs);
  function current() {
    const at = clock();
    if (!live() || admission.policyCurrent?.() === false || !Number.isSafeInteger(at) || at < observedAt || at >= expiresAtMs) return false;
    observedAt = at;
    return true;
  }
  const withCurrentGrant = work => withCurrentRoute(() => admission.withCurrentGrant(grant, isGrantCurrent => {
    if (!current() || !isGrantCurrent()) return null;
    return work(isGrantCurrent);
  }));
  const authority = {
    current,
    withCurrent: work => withCurrentGrant(isGrantCurrent => rosters.useCurrentDevice({
      ...rosterScope, proof, deviceId, nowMs: observedAt,
    }, checked => checked.rosterHead === rosterHead && checked.deviceKey === local.deviceKey &&
      current() && isGrantCurrent() ? work() : null)),
  };
  let response;
  try {
    response = await query({ route, profileId, deviceId, role, senderDeviceId, recipientDeviceId, rosterHead,
      localSignalProof, devices, authority, publishIdentity, content,
      signal: admission.policySignal ? AbortSignal.any([signal, admission.policySignal].filter(Boolean)) : signal, clock, openTLS });
  } catch (error) {
    if (!live() || error?.code?.startsWith('DM_RELAY_MAILBOX_')) return null;
    throw error;
  }
  if (!current() || response?.rosterHead !== rosterHead || !Number.isSafeInteger(response.routeRevision) ||
      response.routeRevision < 1 || (content ? response.routeRevision <= contentRevisionFloor :
        response.routeRevision >= contentRevisionFloor) ||
      !Number.isSafeInteger(response.expiresAtMs) || response.expiresAtMs > expiresAtMs ||
      !verifyFriendsSignalIdentityProof({ api, proof: response.peerSignalProof, peerProfileId: profileId,
        device: { ...peer, peerProfileId: profileId }, nowMs: observedAt })) return null;
  if (content && await authority.withCurrent(() => observePinnedPersistentOwnDeviceContentLookup({
    storage, profileId, deviceId, peerDeviceId: peerId, route, rosterHead, grantId: result.grantId,
    response, nowMs: observedAt, requireCurrent: current })) !== true) return null;
  expiresAtMs = response.expiresAtMs;
  if (await authority.withCurrent(() => true) !== true) return null;
  return Object.freeze({
    context: Object.freeze({ profileId, senderDeviceId, recipientDeviceId, rosterHead,
      route, routeRevision: response.routeRevision, expiresAtMs }),
    peerSignalProof: Object.freeze({ ...response.peerSignalProof }),
    requireCurrent: current,
    revalidate: () => authority.withCurrent(() => true),
    withCurrent: work => withCurrentGrant(isGrantCurrent => current() && isGrantCurrent() ? work() : null),
  });
}

// One reader belongs to one protected store lease and one approved pair.
// Reuse its verified directory proof without minting a new session for every
// packet. The recipient, head and local grant are rechecked on each reuse.
function createAdmittedOwnDeviceSyncPermissionReader(scope) {
  let cached;
  let queue = Promise.resolve();
  return function readPermission({ profileId, deviceId, role, signal, requireCurrent }) {
    if (profileId !== scope.profileId || deviceId !== scope.deviceId || role !== scope.role ||
        !(signal instanceof AbortSignal) || typeof requireCurrent !== 'function') return Promise.resolve(null);
    const live = () => !signal.aborted && scope.requireCurrent() === true && requireCurrent() === true;
    const work = queue.catch(() => {}).then(async () => {
      if (!live()) return null;
      if (!cached || await cached.revalidate() !== true) {
        cached = await readAdmittedOwnDeviceSyncPermission({ ...scope, signal, requireCurrent: live });
      }
      if (!cached || !live()) return null;
      const approved = cached;
      return Object.freeze({
        context: approved.context,
        peerSignalProof: approved.peerSignalProof,
        requireCurrent: () => live() && approved.requireCurrent(),
        withCurrent: action => approved.withCurrent(() => live() ? action() : null),
      });
    });
    queue = work;
    return work;
  };
}

module.exports = { readAdmittedOwnDeviceSyncPermission, createAdmittedOwnDeviceSyncPermissionReader };
