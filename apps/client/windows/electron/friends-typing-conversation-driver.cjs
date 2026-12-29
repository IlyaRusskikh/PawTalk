'use strict';

const { readDMLocalSignalIdentity } = require('./dm-signal-binding.cjs');
const { readActiveInitiationFromTransaction } = require('./dm-typing-initiation.cjs');
const { readTypingControlProgressFromTransaction } = require('./dm-typing-mutual-writer.cjs');
const { startTypingStockInitiation, createTypingStockSender } = require('./dm-typing-stock-sender.cjs');
const { openQualifiedTypingPair } = require('./dm-typing-qualified-provider.cjs');
const { openTypingCompositePair } = require('./dm-typing-composite-provider.cjs');

// The caller supplies a real ordinary-delivery idle predicate. A false or
// missing predicate never permits typing control traffic to compete with DM.
function createFriendsTypingConversationDriver({ api, direct, ordinaryIdle, qualifyOrdinaryIdle, now = Date.now,
  start = startTypingStockInitiation, stock = createTypingStockSender,
  openQualified = openQualifiedTypingPair,
  readLocal = readDMLocalSignalIdentity, readInitiation = readActiveInitiationFromTransaction,
  readProgress = readTypingControlProgressFromTransaction, compose = openTypingCompositePair }) {
  if (!api?.PublicKey || typeof direct?.typingRoutes?.list !== 'function' ||
      typeof direct.typingRoutes.acquire !== 'function' || typeof ordinaryIdle !== 'function' ||
      typeof qualifyOrdinaryIdle !== 'function' ||
      typeof now !== 'function' || ![start, stock, openQualified, readLocal, readInitiation,
        readProgress, compose].every(value => typeof value === 'function')) {
    throw new Error('Typing driver prerequisites unavailable');
  }
  return Object.freeze({ async openCurrent({ audience, signal, requested }) {
    if (!audience?.requireCurrent?.() || signal?.aborted ||
        await qualifyOrdinaryIdle() !== true || ordinaryIdle() !== true ||
        !audience.requireCurrent() || signal.aborted) return null;
    const routes = direct.typingRoutes.list(audience);
    // Until fanout has a qualified bounded schedule, never silently select
    // one of several recipient devices for a conversation-wide indicator.
    if (routes.length !== 1) return null;
    const selected = routes[0];
    const lease = await direct.typingRoutes.acquire(audience, selected, signal);
    if (!lease || !audience.requireCurrent() || !lease.requireCurrent() || ordinaryIdle() !== true) return null;
    const route = lease.context?.route;
    const local = { profileId: audience.profileId, deviceId: selected.localDeviceId };
    const peer = { profileId: audience.peerId, deviceId: selected.peerDeviceId };
    if (route?.relayId !== selected.route.relayId || route.generationId !== selected.route.generationId ||
        typeof lease.pin !== 'string') return null;
    const pinnedIdentity = api.PublicKey.deserialize(Buffer.from(lease.pin, 'base64url'));
    if (Buffer.from(pinnedIdentity.serialize()).toString('base64url') !== lease.pin) return null;
    const identity = await audience.storage.transaction(tx => readLocal(api, tx, local));
    if (!identity || !audience.requireCurrent() || !lease.requireCurrent()) return null;
    local.registrationId = identity.registrationId;
    const common = { api, storage: audience.storage, audience, lease, local, peer, pinnedIdentity,
      signal, ordinaryIdle, clock: now };
    const fields = { conversationId: audience.episodeId, relayId: route.relayId,
      generationId: route.generationId };
    const sendBase = { ...fields, senderProfileId: local.profileId, senderDeviceId: local.deviceId,
      recipientProfileId: peer.profileId, recipientDeviceId: peer.deviceId };
    const receiveBase = { ...fields, senderProfileId: peer.profileId, senderDeviceId: peer.deviceId,
      recipientProfileId: local.profileId, recipientDeviceId: local.deviceId };
    async function read(base) {
      return audience.storage.transaction(async tx => {
        const scope = await readInitiation(tx, base, now());
        return scope ? { scope, progress: await readProgress(tx, scope, now()) } : null;
      });
    }
    let sendState = await read(sendBase);
    const receiveState = await read(receiveBase);
    if (!sendState && requested === true) {
      await start({ ...common, baseScope: sendBase });
      return null;
    }
    if (ordinaryIdle() !== true || !audience.requireCurrent() || !lease.requireCurrent()) return null;
    let advance;
    if (receiveState && !receiveState.progress.mutualDigest) {
      advance = { scope: receiveState.scope, phase: receiveState.progress.response ? 'response' : 'offer' };
    } else if (sendState && !sendState.progress.mutualDigest && sendState.progress.offerIn) {
      advance = { scope: sendState.scope, phase: sendState.progress.confirm ? 'confirm' : 'setup' };
    }
    if (advance) {
      await stock({ ...common, scope: advance.scope }).advance(advance.phase);
      return null;
    }
    sendState = sendState?.progress.mutualDigest ? sendState : null;
    const receiveReady = receiveState?.progress.mutualDigest ? receiveState : null;
    // The foreground lane owns one typing socket. A local typing request
    // temporarily selects its send direction; otherwise it only waits for
    // the peer. Never keep both qualified HTTPS sockets open together.
    const activeSend = requested === true ? sendState : null;
    const activeReceive = requested === true ? null : receiveReady;
    if (!activeSend && !activeReceive) return null;
    return compose({ expectedSendBase: sendBase, expectedReceiveBase: receiveBase,
      requireCurrent: () => !signal.aborted && audience.requireCurrent() === true &&
        lease.requireCurrent() === true && ordinaryIdle() === true,
      openSend: () => activeSend ? openQualified({ ...common, scope: activeSend.scope,
        qualificationDigest: activeSend.progress.mutualDigest, now }) : null,
      openReceive: () => activeReceive ? openQualified({ ...common, scope: activeReceive.scope,
        qualificationDigest: activeReceive.progress.mutualDigest, now }) : null });
  } });
}

module.exports = { createFriendsTypingConversationDriver };
