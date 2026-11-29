'use strict';

const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readStagedOutgoingDMTextFromTransaction, stageOutgoingDMText } = require('./dm-outgoing-text.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const bindingNamespace = 'dm-native-text-consent';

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

function readRouteBinding(input) {
  if (!input || typeof input !== 'object' || Reflect.ownKeys(input).length !== 3 ||
      !['digest', 'sendRevision', 'receiveRevision'].every(field => Object.hasOwn(input, field))) return null;
  const { digest, sendRevision, receiveRevision } = input;
  return isId(digest) && isTime(sendRevision) && isTime(receiveRevision)
    ? Object.freeze({ digest, sendRevision, receiveRevision }) : null;
}

function bindingKey(address) {
  return [address.senderProfileId, address.recipientProfileId, address.envelopeId].join('.');
}

function encodeRouteBinding({ senderDeviceId, recipientDeviceId }, { digest, sendRevision, receiveRevision }) {
  const bytes = Buffer.alloc(113);
  bytes[0] = 1;
  bytes.write(senderDeviceId + recipientDeviceId + digest, 1, 96, 'hex');
  bytes.writeBigUInt64BE(BigInt(sendRevision), 97);
  bytes.writeBigUInt64BE(BigInt(receiveRevision), 105);
  return bytes;
}

function createNativeFriendsDirectOutbox({ api, devices, acquireRoute, resolveTextRecipients, textTTL,
  requireCompleteTextRoster = false, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || !isTime(textTTL) || typeof clock !== 'function' ||
      typeof requireCompleteTextRoster !== 'boolean' ||
      ((requireCompleteTextRoster || resolveTextRecipients !== undefined) && typeof resolveTextRecipients !== 'function')) {
    throw new TypeError('Invalid native Friends direct outbox provider');
  }

  async function acquire({ storage, profileId, peerId, localDeviceId, peerDeviceId, expectedPairRevision, friendSinceMs, signal,
    requireCurrent, localOnly = false }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    const lease = await acquireRoute({ storage, profileId, peerId, ...(peerDeviceId !== undefined && { peerDeviceId }), signal,
      requireCurrent: live, localOnly });
    if (!lease) return null;
    let transferred = false;
    try {
      const { context, expiresAtMs, mailbox, pin } = lease;
      const routeBinding = readRouteBinding(lease.routeBinding);
      const nowMs = clock();
      if (!live() || (!localOnly && !mailbox) || !routeBinding || !context ||
          context.localProfileId !== profileId || context.peerProfileId !== peerId ||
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
      return { context, mailbox, pin, routeBinding, expiresAtMs, requireCurrent: current,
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
    const resolution = requireCompleteTextRoster
      ? await resolveTextRecipients({ storage: store, profileId, peerId, signal, requireCurrent }) : null;
    // The single-packet writer cannot represent a successful send to an
    // incomplete roster or an atomic write to several independent ratchets.
    if (requireCompleteTextRoster && (resolution?.status !== 'ready' || resolution.targets.length !== 1)) return unavailable;
    const target = resolution?.targets[0];
    const route = await acquire({ storage: store, profileId, peerId, peerDeviceId: target?.peerDeviceId,
      expectedPairRevision, friendSinceMs, signal, requireCurrent,
      localOnly: true });
    if (!route) return unavailable;
    try {
      if (target && route.routeBinding.digest !== target.digest) return unavailable;
      const publicKey = readPin(api, route.pin);
      if (!publicKey) return unavailable;
      return await route.withCurrent(async () => {
        const { localDeviceId, peerDeviceId } = route.context;
        const local = { profileId, deviceId: localDeviceId };
        const address = { senderProfileId: profileId, senderDeviceId: localDeviceId,
          recipientProfileId: peerId, recipientDeviceId: peerDeviceId, envelopeId: messageId };
        const key = bindingKey(address);
        const expectedBinding = encodeRouteBinding(address, route.routeBinding);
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
          const previousBinding = await tx.getState(bindingNamespace, key);
          const previousPacket = await tx.getOutgoing(address);
          if (previousBinding !== null) {
            if (!Buffer.isBuffer(previousBinding) || !previousBinding.equals(expectedBinding) || !previousPacket) {
              throw new DirectOutboxAuthorityLost();
            }
          } else if (previousPacket) {
            // A pre-upgrade packet has no proof of which Relay terms it used.
            throw new DirectOutboxAuthorityLost();
          }
          const result = await work(tx);
          if (result?.status === 'staged' && previousBinding === null) await tx.insertState(bindingNamespace, key, expectedBinding);
          return result;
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
    ...(resolveTextRecipients && { resolveRecipients: resolveTextRecipients }),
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
      const expected = encodeRouteBinding(address, route.routeBinding);
      const key = bindingKey(address);
      return Object.freeze({ mailbox, requireCurrent: current, withCurrent, release, routeRevision: route.routeBinding.sendRevision,
        async checkRouteBinding(tx) {
          const marker = await tx.getState(bindingNamespace, key);
          return Buffer.isBuffer(marker) && marker.equals(expected) && current();
        },
      });
    },
  });
  return Object.freeze({ stage, outbox });
}

module.exports = { createNativeFriendsDirectOutbox };
