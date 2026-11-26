'use strict';

const { readTrustedFriendsDevice } = require('./friends-trusted-device.cjs');
const { createVerifiedFriendsSignalDelivery } = require('./dm-signal-binding.cjs');

function revoked() {
  return Object.assign(new Error('Friends device authority is no longer current'), { code: 'FRIENDS_DEVICE_STALE' });
}

// Private owner contract: pairs uses the same protected storage connection as
// delivery. The signed roster provider and the receipt route selector belong
// to main. Roster scope is acquired before the protected database transaction.
function createFriendsRelayPeerResolver({
  api, local, storage, pairs, rosters, readRosterProof, selectReceiptRoute, nowMs = Date.now,
}) {
  const receivingDevice = Object.freeze({
    profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId,
  });
  const { profileId: localProfileId } = receivingDevice;
  return async function resolvePeer(pair, signal, readSignalProof) {
    signal?.throwIfAborted();
    if (pair?.recipientProfileId !== localProfileId || pair.recipientDeviceId !== receivingDevice.deviceId ||
        pair.senderProfileId === localProfileId || typeof readSignalProof !== 'function') return null;

    const { senderProfileId: peerProfileId, senderDeviceId: deviceId } = pair;
    let pinnedRoot;
    let proof;
    let lastObserved = 0;
    function observeTime() {
      signal?.throwIfAborted();
      const time = nowMs();
      if (!Number.isSafeInteger(time) || time <= 0 || time < lastObserved) throw revoked();
      lastObserved = time;
      return time;
    }
    const expected = await readTrustedFriendsDevice({
      pairs, rosters, localProfileId, peerProfileId, deviceId, nowMs: observeTime, signal,
      async readRosterProof(scope) {
        pinnedRoot = scope.pinnedRoot;
        proof = await readRosterProof(scope);
        return proof;
      },
    });
    if (!expected) return null;

    function currentTime() {
      const now = observeTime();
      if (now >= expected.expiresAtMs) throw revoked();
      return now;
    }

    function requirePair(snapshot) {
      const now = currentTime();
      if (!snapshot || snapshot.peerRoot !== pinnedRoot || snapshot.pair.revision !== expected.pairRevision ||
          snapshot.pair.blocked || snapshot.pair.friendSinceMs === null || snapshot.pair.changedAtMs > now) throw revoked();
    }

    async function withRoster(action) {
      const current = await rosters.useCurrentDevice({
        localProfileId, pinnedRoot, proof, deviceId, nowMs: currentTime(),
      }, async device => {
        currentTime();
        if (device.rosterHead !== expected.rosterHead || device.deviceKey !== expected.deviceKey) throw revoked();
        return { result: await action() };
      });
      if (!current) throw revoked();
      return current.result;
    }

    async function requireCurrent() {
      await withRoster(async () => requirePair(await pairs.readPair(localProfileId, peerProfileId)));
    }

    await requireCurrent();
    const signalProof = await readSignalProof(requireCurrent);
    await requireCurrent();
    const delivery = await createVerifiedFriendsSignalDelivery({
      api, local: receivingDevice, storage, device: expected, proof: signalProof, nowMs: currentTime(), signal,
    });
    if (!delivery) return null;
    await requireCurrent();
    const receiptRoute = await selectReceiptRoute?.(pair, signal);
    await requireCurrent();

    return Object.freeze({ requireCurrent, receiptRoute, storage: Object.freeze({
      transaction: callback => withRoster(() => delivery.transaction(async tx => {
        requirePair(await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId));
        const result = await callback(tx);
        currentTime();
        return result;
      })),
    }) });
  };
}

module.exports = { createFriendsRelayPeerResolver };
