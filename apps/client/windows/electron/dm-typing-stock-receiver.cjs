'use strict';

const control = require('./dm-typing-mutual-control.cjs');
const initiation = require('./dm-typing-initiation.cjs');
const writer = require('./dm-typing-mutual-writer.cjs');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');

const hex = /^[a-f0-9]{64}$/;
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

// The episode is established by the protected friendship record on both
// devices. The Relay never receives this identifier as a typing field.
function createStockTypingReceiver({ api, storage, local, peer, pinnedIdentity, episodeId, route,
  expiresAtMs, verifyPair, requireCurrent, clock = Date.now }) {
  if (!hex.test(episodeId) || !hex.test(route?.relayId) || !hex.test(route?.generationId) ||
      !Number.isSafeInteger(expiresAtMs) || typeof verifyPair !== 'function' ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function' ||
      !Number.isSafeInteger(api?.CiphertextMessageType?.Whisper) ||
      typeof storage?.transaction !== 'function') {
    throw new Error('Unverified typing stock scope');
  }
  const pair = { localProfileId: local.profileId, localDeviceId: local.deviceId,
    peerProfileId: peer.profileId, peerDeviceId: peer.deviceId };
  if (!Object.values(pair).every(value => hex.test(value)) ||
      !(pinnedIdentity instanceof api.PublicKey)) throw new Error('Unverified typing stock pair');
  const bindOrdinary = createDMSignalBinding({ api, local, peer: { ...peer, publicKey: pinnedIdentity } });
  function base(scope) {
    const exact = control.exactScope(scope);
    if (exact.conversationId !== episodeId || exact.relayId !== route.relayId ||
        exact.generationId !== route.generationId) throw new Error('Typing control episode or Relay changed');
    const forward = exact.senderProfileId === pair.localProfileId && exact.senderDeviceId === pair.localDeviceId &&
      exact.recipientProfileId === pair.peerProfileId && exact.recipientDeviceId === pair.peerDeviceId;
    const backward = exact.senderProfileId === pair.peerProfileId && exact.senderDeviceId === pair.peerDeviceId &&
      exact.recipientProfileId === pair.localProfileId && exact.recipientDeviceId === pair.localDeviceId;
    if (!forward && !backward) throw new Error('Typing control device pair changed');
    const { sessionId: _sessionId, ...selected } = exact;
    return selected;
  }
  function direction(scope, type) {
    const backward = type === 'offer' || type === 'response';
    return backward ? { senderProfileId: scope.recipientProfileId, senderDeviceId: scope.recipientDeviceId,
      recipientProfileId: scope.senderProfileId, recipientDeviceId: scope.senderDeviceId }
      : { senderProfileId: scope.senderProfileId, senderDeviceId: scope.senderDeviceId,
        recipientProfileId: scope.recipientProfileId, recipientDeviceId: scope.recipientDeviceId };
  }
  async function authorized(tx) {
    if (requireCurrent() !== true || await verifyPair(tx) !== true || requireCurrent() !== true) {
      throw new Error('Typing stock authority expired');
    }
  }
  function input(scope, nowMs) {
    const bindTyping = createDMSignalBinding({ api, local, peer: { ...peer, publicKey: pinnedIdentity },
      isolatedTyping: { sessionId: scope.sessionId, conversationId: scope.conversationId,
        phase: 'setup', relayId: scope.relayId, generationId: scope.generationId,
        qualificationDigest: '0'.repeat(64) } });
    return { api, storage, scope, bindOrdinary, bindTyping, pinnedIdentity, nowMs,
      controlExpiresAtMs: expiresAtMs, requireCurrent };
  }
  async function currentScope(tx, claimed, nowMs) {
    const selected = base(claimed);
    const active = await initiation.readActiveInitiationFromTransaction(tx, selected, nowMs);
    if (!active || !same(active, claimed)) throw new Error('Typing initiation not active for this episode');
    return selected;
  }
  return Object.freeze({
    isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === api.CiphertextMessageType.Whisper,
    async stage(tx, address, plaintext, packet, digest, envelopeExpiresAtMs) {
      await authorized(tx);
      const nowMs = clock();
      if (!Number.isSafeInteger(nowMs) || nowMs >= expiresAtMs ||
          !Number.isSafeInteger(envelopeExpiresAtMs) || envelopeExpiresAtMs <= nowMs ||
          envelopeExpiresAtMs > expiresAtMs) throw new Error('Typing stock envelope expired');
      const value = JSON.parse(plaintext.toString('utf8'));
      const scope = control.exactScope(value?.scope);
      const selected = base(scope);
      const type = value.type;
      if (!['initiation', 'offer', 'setup', 'response', 'confirm'].includes(type) ||
          !same(direction(scope, type), { senderProfileId: address.senderProfileId,
            senderDeviceId: address.senderDeviceId, recipientProfileId: address.recipientProfileId,
            recipientDeviceId: address.recipientDeviceId })) throw new Error('Typing control direction changed');
      if (type !== 'initiation') await currentScope(tx, scope, nowMs);
      if (type !== 'initiation' && type !== 'offer') {
        const role = type === 'response' ? 'offer-inbox' : 'offer-outbox';
        if (await writer.readOfferExpiryFromTransaction(tx, scope, role) !== envelopeExpiresAtMs) {
          throw new Error('Typing control envelope expiry changed');
        }
      }
      let outcome;
      if (type === 'initiation') {
        outcome = await initiation.stageDecryptedInitiationFromTransaction(tx,
          { api, storage, baseScope: selected, bindOrdinary, controlExpiresAtMs: expiresAtMs, requireCurrent },
          address, packet, plaintext, envelopeExpiresAtMs, nowMs);
      } else {
        const secured = input(scope, nowMs);
        if (type === 'offer') outcome = await writer.stageDecryptedOfferFromTransaction(tx, secured,
          address, packet, plaintext, pinnedIdentity, nowMs, envelopeExpiresAtMs);
        else if (type === 'setup') outcome = await writer.stageDecryptedSetupFromTransaction(tx, secured,
          address, packet, plaintext);
        else if (type === 'response') outcome = await writer.stageDecryptedResponseFromTransaction(tx, secured,
          address, packet, plaintext);
        else outcome = await writer.stageDecryptedConfirmationFromTransaction(tx, secured,
          address, packet, plaintext);
      }
      await authorized(tx);
      if (!outcome) throw new Error('Typing control was not staged');
      return { kind: 'friends-typing-control', duplicate: false };
    },
    async retry(tx, address, digest, packet) {
      await authorized(tx);
      const nowMs = clock();
      if (!Number.isSafeInteger(nowMs) || nowMs >= expiresAtMs) throw new Error('Typing stock route expired');
      const directions = [
        { senderProfileId: pair.peerProfileId, senderDeviceId: pair.peerDeviceId,
          recipientProfileId: pair.localProfileId, recipientDeviceId: pair.localDeviceId },
        { senderProfileId: pair.localProfileId, senderDeviceId: pair.localDeviceId,
          recipientProfileId: pair.peerProfileId, recipientDeviceId: pair.peerDeviceId },
      ];
      let found = null;
      let foundType = null;
      for (const candidate of directions) {
        const selected = { conversationId: episodeId, relayId: route.relayId,
          generationId: route.generationId, ...candidate };
        const scope = await initiation.readActiveInitiationFromTransaction(tx, selected, nowMs);
        if (!scope) continue;
        const incomingForward = same(direction(scope, 'initiation'), {
          senderProfileId: address.senderProfileId, senderDeviceId: address.senderDeviceId,
          recipientProfileId: address.recipientProfileId, recipientDeviceId: address.recipientDeviceId });
        const initiationRecord = incomingForward
          ? await initiation.readInitiationEnvelopeFromTransaction(tx, selected, address) : null;
        const offer = !incomingForward
          ? await writer.readOfferEnvelopeFromTransaction(tx, scope, address) : null;
        const subsequent = await writer.readReceivedControlEnvelopeFromTransaction(tx, scope, address, packet);
        const matches = [
          initiationRecord?.packetDigest === digest && 'initiation',
          offer?.packetDigest === digest && 'offer',
          subsequent?.incomingDigest === digest && subsequent.phase,
        ].filter(Boolean);
        if (matches.length) {
          if (found || matches.length !== 1) throw new Error('Ambiguous typing stock receipt');
          found = scope;
          foundType = matches[0];
        }
      }
      if (!found || !await bindOrdinary(tx).hasCurrentSession()) {
        throw new Error('Typing stock receipt no longer qualified');
      }
      if (foundType !== 'initiation' && foundType !== 'offer' &&
          !await input(found, nowMs).bindTyping(tx).hasCurrentSession()) {
        throw new Error('Typing stock isolated session retired');
      }
      await authorized(tx);
      return { kind: 'friends-typing-control', duplicate: true };
    },
  });
}

module.exports = { createStockTypingReceiver };
