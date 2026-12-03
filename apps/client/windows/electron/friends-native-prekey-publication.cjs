'use strict';

const { readAuthenticatedFriendRequestRoute } = require('./dm-relay-mailbox.cjs');
const { prepareFriendsSignalPreKey, markFriendsSignalPreKeyPublished } = require('./friends-signal-prekey-pool.cjs');

async function publishNativeFriendsPreKey({ api, devices, storage, local, route, mailbox, lease, signal, temporaryRoom,
  lifetimeMs, slot, clock }) {
  const authenticated = readAuthenticatedFriendRequestRoute(mailbox, local);
  if (!authenticated || !['origin', 'relayId', 'generationId', 'tlsFingerprint'].every(field => authenticated[field] === route[field])) {
    return false;
  }
  if (temporaryRoom && (temporaryRoom.endpointId !== lease.endpointId || temporaryRoom.relayId !== route.relayId ||
      temporaryRoom.generationId !== route.generationId)) return false;
  const pool = temporaryRoom ? { temporaryRoom } : { route };
  const withLocal = temporaryRoom ? lease.withAuthority : lease.withCurrent;
  const pending = await withLocal(requireCurrent => {
    const nowMs = clock();
    return prepareFriendsSignalPreKey({ api, storage, profileId: local.profileId, deviceId: local.deviceId,
      ...pool, authorityId: lease.authorityId, rosterHead: lease.rosterHead, expiresAtMs: Math.min(lease.expiresAtMs, nowMs + lifetimeMs),
      nowMs, requireCurrent, slot });
  });
  if (!pending) return false;
  if (pending.published) return true;
  const { fields } = pending;
  const beforeExpiry = current => current() && clock() < fields.expiresAtMs;
  const proof = await devices.signSignalPreKeyPublication(fields, work =>
    lease.withAuthority(current => beforeExpiry(current) ? work(current) : null));
  if (!proof) return false;
  await mailbox.publishSignalPreKey(proof, { signal, withSend: start => lease.withCurrent(current => {
    if (beforeExpiry(current)) start();
  }) });
  return await withLocal(current => markFriendsSignalPreKeyPublished({
    storage, ...pool, authorityId: lease.authorityId, fields, slot, requireCurrent: () => beforeExpiry(current),
  })) === true;
}

module.exports = { publishNativeFriendsPreKey };
