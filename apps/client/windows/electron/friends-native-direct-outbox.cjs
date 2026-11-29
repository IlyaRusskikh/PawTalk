'use strict';

const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readStagedOutgoingDMTextFromTransaction, stageOutgoingDMText } = require('./dm-outgoing-text.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });

class DirectOutboxAuthorityLost extends Error {}

function readPin(api, pin) {
  if (typeof pin !== 'string' || !/^[A-Za-z0-9_-]{44}$/.test(pin)) return null;
  const raw = Buffer.from(pin, 'base64url');
  if (raw.length !== 33 || raw[0] !== 5 || raw.toString('base64url') !== pin) return null;
  try {
    const key = api.PublicKey.deserialize(raw);
    return key instanceof api.PublicKey && Buffer.from(key.serialize()).equals(raw) ? key : null;
  } catch {
    return null;
  }
}

function createNativeFriendsDirectOutbox({ api, devices, acquireRoute, textTTL, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || !isTime(textTTL) || typeof clock !== 'function') {
    throw new TypeError('Invalid native Friends direct outbox provider');
  }

  async function acquire({ storage, profileId, peerId, localDeviceId, peerDeviceId, expectedPairRevision, friendSinceMs, signal,
    requireCurrent }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    const lease = await acquireRoute({ storage, profileId, peerId, ...(peerDeviceId !== undefined && { peerDeviceId }), signal,
      requireCurrent: live });
    if (!lease) return null;
    let transferred = false;
    try {
      const { context, expiresAtMs, mailbox, pin } = lease;
      const nowMs = clock();
      if (!live() || !mailbox || !context || context.localProfileId !== profileId || context.peerProfileId !== peerId ||
          !isId(context.localDeviceId) || !isId(context.peerDeviceId) ||
          (localDeviceId !== undefined && context.localDeviceId !== localDeviceId) ||
          (peerDeviceId !== undefined && context.peerDeviceId !== peerDeviceId) ||
          !isTime(context.pairRevision) || !isTime(context.friendSinceMs) ||
          (expectedPairRevision !== undefined && context.pairRevision !== expectedPairRevision) ||
          (friendSinceMs !== undefined && context.friendSinceMs !== friendSinceMs) ||
          !isTime(expiresAtMs) || !isTime(nowMs) || nowMs >= expiresAtMs ||
          typeof lease.requireCurrent !== 'function' || typeof lease.withCurrent !== 'function' || lease.requireCurrent() !== true) return null;
      let lastObserved = nowMs;
      const current = () => {
        const at = clock();
        if (!isTime(at) || at < lastObserved) return false;
        lastObserved = at;
        return at < expiresAtMs && live() && lease.requireCurrent() === true;
      };
      transferred = true;
      return { context, mailbox, pin, expiresAtMs, requireCurrent: current,
        withCurrent: work => lease.withCurrent(() => current() ? work() : null), release: () => lease.release?.() };
    } finally {
      if (!transferred) await lease.release?.();
    }
  }

  async function stage({ store, profileId, peerId, friendSinceMs, expectedPairRevision, messageId, text, replyTo, signal,
    requireCurrent } = {}) {
    if (![profileId, peerId, messageId].every(isId) || profileId === peerId || !isTime(expectedPairRevision) ||
        !isTime(friendSinceMs) || typeof text !== 'string' || !text.length || replyTo !== undefined || typeof requireCurrent !== 'function' ||
        typeof store?.transaction !== 'function' || typeof store.delivery !== 'function') return unavailable;
    const route = await acquire({ storage: store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent });
    if (!route) return unavailable;
    try {
      const publicKey = readPin(api, route.pin);
      if (!publicKey) return unavailable;
      return await route.withCurrent(async () => {
        const { localDeviceId, peerDeviceId } = route.context;
        const local = { profileId, deviceId: localDeviceId };
        const address = { senderProfileId: profileId, senderDeviceId: localDeviceId,
          recipientProfileId: peerId, recipientDeviceId: peerDeviceId, envelopeId: messageId };
        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        const { registrationId, stagedExpiry } = await store.transaction(async tx => {
          const at = clock();
          const prior = await readStagedOutgoingDMTextFromTransaction(tx, { storage: store, address, nowMs: at });
          return { registrationId: await readDMLocalSignalRegistration(tx, local), stagedExpiry: prior?.expiresAtMs };
        });
        if (!route.requireCurrent()) return unavailable;
        const expiresAtMs = stagedExpiry ?? Math.min(route.expiresAtMs, clock() + textTTL);
        const bind = createDMSignalBinding({ api, local: { ...local, registrationId },
          peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } });
        const delivery = store.delivery(bind);
        const storage = { transaction: work => delivery.transaction(async tx => {
          const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
          if (!snapshot || snapshot.pair.blocked || snapshot.pair.revision !== expectedPairRevision ||
              snapshot.pair.friendSinceMs !== friendSinceMs) throw new DirectOutboxAuthorityLost();
          return work(tx);
        }, () => {
          if (!route.requireCurrent()) throw new DirectOutboxAuthorityLost();
        }) };
        return stageOutgoingDMText({ storage, address, messageId, text, expiresAtMs, requireCurrent: route.requireCurrent, now: clock });
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost) return unavailable;
      throw error;
    } finally {
      await route.release();
    }
  }

  const outbox = Object.freeze({
    async getDeviceId({ profileId, signal }) {
      if (!isId(profileId) || signal?.aborted) return null;
      const device = await devices.get(profileId);
      return !signal?.aborted && device?.profileId === profileId && isId(device.deviceId) ? device.deviceId : null;
    },
    async resolveRoute(address, signal, { storage, requireCurrent } = {}) {
      const { senderProfileId: profileId, senderDeviceId: localDeviceId, recipientProfileId: peerId,
        recipientDeviceId: peerDeviceId, envelopeId } = address ?? {};
      if (![profileId, localDeviceId, peerId, peerDeviceId, envelopeId].every(isId) || profileId === peerId ||
          typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') return null;
      const route = await acquire({ storage, profileId, peerId, localDeviceId, peerDeviceId, signal, requireCurrent });
      if (!route) return null;
      const { mailbox, requireCurrent: current, withCurrent, release } = route;
      return Object.freeze({ mailbox, requireCurrent: current, withCurrent, release });
    },
  });
  return Object.freeze({ stage, outbox });
}

module.exports = { createNativeFriendsDirectOutbox };
