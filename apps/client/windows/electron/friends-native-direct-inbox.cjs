'use strict';

const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { DMSignalPacketRejected, createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const stale = () => new Error('Friends direct inbox authority is no longer current');

function sameRoute(left, right) {
  return left?.origin === right.origin && left.relayId === right.relayId &&
    left.generationId === right.generationId && left.tlsFingerprint === right.tlsFingerprint;
}

function readPinnedSignalKey(api, pin) {
  if (typeof pin !== 'string' || pin.length !== 44) return null;
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 0x05 || bytes.toString('base64url') !== pin) return null;
  try {
    const key = api.PublicKey.deserialize(bytes);
    return Buffer.from(key.serialize()).equals(bytes) ? key : null;
  } catch {
    return null;
  }
}

// Main provides the previously authenticated exact peer pin and current route
// gates. Mailbox data alone never grants a device access to protected delivery.
function createNativeFriendsDirectInbox({ api, devices, acquireRoute, subscribeRoutes, attachments, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || !Number.isSafeInteger(api.CiphertextMessageType?.Whisper) ||
      typeof devices?.get !== 'function' || typeof acquireRoute !== 'function' ||
      typeof subscribeRoutes !== 'function' || (attachments !== undefined && typeof attachments !== 'function') || typeof clock !== 'function') {
    throw new TypeError('Trusted Friends direct inbox configuration is required');
  }

  async function getDeviceId({ profileId, signal }) {
    if (!isId(profileId)) return null;
    signal?.throwIfAborted();
    const local = await devices.get(profileId);
    signal?.throwIfAborted();
    return local?.profileId === profileId && isId(local.deviceId) ? local.deviceId : null;
  }

  async function resolvePeer({ address, route: input, store, signal, requireCurrent }) {
    const { recipientProfileId: profileId, recipientDeviceId: deviceId,
      senderProfileId: peerProfileId, senderDeviceId: peerDeviceId } = address ?? {};
    const route = readPrivateContactCardRoutes([input])?.[0];
    if (!route || ![profileId, deviceId, peerProfileId, peerDeviceId].every(isId) || profileId === peerProfileId ||
        typeof requireCurrent !== 'function' || typeof store?.transaction !== 'function' ||
        typeof store.delivery !== 'function') return null;

    const mayRead = () => !signal?.aborted && requireCurrent() === true;
    if (!mayRead() || await getDeviceId({ profileId, signal }) !== deviceId || !mayRead()) return null;
    const lease = await acquireRoute({ profileId, peerId: peerProfileId, peerDeviceId, route, storage: store, signal, requireCurrent: mayRead });
    if (!lease) return null;
    let released = false;
    let transferred = false;
    let lastTime = 0;
    function release() {
      if (released) return;
      released = true;
      lease.release?.();
    }
    function current() {
      if (released || !mayRead() || lease.requireCurrent() !== true) return false;
      const now = clock();
      if (!isTime(now) || now < lastTime) return false;
      lastTime = now;
      return now < lease.expiresAtMs;
    }
    async function withCurrent(work) {
      if (!current()) throw stale();
      let entered = false;
      const result = await lease.withCurrent(() => {
        if (!current()) throw stale();
        entered = true;
        return work();
      });
      if (!entered) throw stale();
      return result;
    }

    try {
      const { context, mailbox, pin, expiresAtMs } = lease;
      if (context?.localProfileId !== profileId || context.localDeviceId !== deviceId ||
          context.peerProfileId !== peerProfileId || context.peerDeviceId !== peerDeviceId ||
          !sameRoute(context.route, route) || !isTime(expiresAtMs) ||
          typeof lease.requireCurrent !== 'function' || typeof lease.withCurrent !== 'function' || !current()) return null;
      let receiptRoute;
      try {
        receiptRoute = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send');
      } catch {
        return null;
      }
      const publicKey = readPinnedSignalKey(api, pin);
      if (!sameRoute(receiptRoute, route) || !publicKey) return null;
      const local = await withCurrent(() => store.transaction(tx => readFriendsSignalIdentity(api, tx, { profileId, deviceId })));
      if (!local || !current()) return null;
      const bind = createDMSignalBinding({ api, local: { profileId, deviceId, registrationId: local.registrationId },
        peer: { profileId: peerProfileId, deviceId: peerDeviceId, publicKey } });
      const storage = store.delivery(tx => {
        const binding = bind(tx);
        return Object.freeze({ ...binding, decryptMessage(target, packet) {
          if (!Buffer.isBuffer(packet) || packet[0] !== api.CiphertextMessageType.Whisper) {
            throw new DMSignalPacketRejected('Friends direct inbox requires an established Signal session');
          }
          return binding.decryptMessage(target, packet);
        } });
      });
      const attachment = attachments?.({ lease, profileId, peerId: peerProfileId, deviceId, peerDeviceId, signal,
        requireCurrent: current });
      transferred = true;
      return Object.freeze({ storage, receiptRoute: mailbox, receiptRouteRevision: lease.routeBinding?.sendRevision,
        ...(attachment && { attachment }),
        requireCurrent: current, withCurrent, release,
        beforeCommit() { if (!current()) throw stale(); } });
    } finally {
      if (!transferred) release();
    }
  }

  return Object.freeze({ getDeviceId, resolvePeer, subscribeRoutes });
}

module.exports = { createNativeFriendsDirectInbox };
