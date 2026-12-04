'use strict';

const { isDeepStrictEqual } = require('node:util');
const { acceptDMReceipt } = require('./dm-message-delivery.cjs');
const { readOutgoingDMTextEvidenceFromTransaction } = require('./dm-outgoing-text.cjs');
const { readIncomingTemporaryTextScope, temporaryTextScopeDigest } = require('./dm-temporary-text-packet.cjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');
const { readStagedSiblingBootstrap } = require('./friends-sibling-bootstrap-state.cjs');
const { readSavedReceipt } = require('./friends-sibling-receipt-publication.cjs');
const { listCurrentTemporarySiblingRoutesFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');
const { temporarySiblingSignalState } = require('./friends-temporary-sibling-signal.cjs');

function createTemporarySiblingReceiptReconciler({ api, acquireRoute, clock = Date.now }) {
  return async function reconcile({ storage, route, signal, requireCurrent }) {
    const { localProfileId: profileId, localDeviceId, peerProfileId: peerId, peerDeviceId, digest, pin, temporaryRoom,
      siblingRole, sendRevision, receiveRevision } = route;
    const receiver = siblingRole === 'receiver';
    const local = { profileId, deviceId: localDeviceId };
    const routeBinding = { digest, sendRevision, receiveRevision };
    const temporary = { temporaryRoom, routeBinding };
    const endpoints = receiver
      ? { senderProfileId: peerId, senderDeviceId: peerDeviceId, recipientProfileId: profileId, recipientDeviceId: localDeviceId }
      : { senderProfileId: profileId, senderDeviceId: localDeviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId };
    const address = { ...endpoints, envelopeId: siblingBootstrapEnvelopeId({
      ...endpoints, digest, generationId: temporaryRoom.generationId,
    }) };
    const current = () => !signal.aborted && requireCurrent() === true && clock() < route.expiresAtMs;
    const receipt = async tx => await readIncomingTemporaryTextScope(tx, address) === temporaryTextScopeDigest(temporary)
      ? readSavedReceipt(tx, digest, address) : null;
    const evidence = async tx => {
      const saved = await readOutgoingDMTextEvidenceFromTransaction(tx, address);
      if (!saved || saved.acknowledged || clock() < saved.expiresAtMs) return null;
      const staged = await readStagedSiblingBootstrap(tx, profileId, digest);
      return staged?.messageId === saved.messageId && staged.expiresAtMs === saved.expiresAtMs ? saved : null;
    };
    if (!current()) return false;
    const material = await storage.transaction(receiver ? receipt : evidence);
    if (Buffer.isBuffer(material)) material.fill(0);
    if (!material || !current()) return false;

    const lease = await acquireRoute({ storage, profileId, peerId, peerDeviceId, temporaryRoom,
      expectedRouteBinding: routeBinding, signal, requireCurrent: current });
    if (!lease) return false;
    try {
      if (lease.context?.kind !== 'temporary-sibling' || lease.context.siblingRole !== siblingRole ||
          lease.context.localProfileId !== profileId || lease.context.localDeviceId !== localDeviceId ||
          lease.context.peerProfileId !== peerId || lease.context.peerDeviceId !== peerDeviceId ||
          !isDeepStrictEqual(lease.temporaryRoom, temporaryRoom) || !isDeepStrictEqual(lease.routeBinding, routeBinding) ||
          lease.pin !== pin || lease.mailbox?.supportsTemporarySiblingReceipt !== true) return false;
      const live = allowed => allowed() === true && current() && lease.requireCurrent() === true && clock() < lease.expiresAtMs;
      const withWriter = (store, run) => lease.withCurrent(allowed => store.transaction(async tx => {
        const routes = await listCurrentTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId: profileId,
          localDeviceId, peerProfileId: peerId, temporaryRoom, nowMs: clock() });
        if (!live(allowed) || !routes.some(candidate => isDeepStrictEqual(candidate, route))) return null;
        return run(tx, () => live(allowed));
      }, () => {
        if (!live(allowed)) throw new Error('Temporary receipt authority expired');
      }));
      if (receiver) {
        const ciphertext = await withWriter(storage, receipt);
        if (!ciphertext) return false;
        let submitted = false;
        try {
          await lease.mailbox.publishConsentReceipt({ digest, ciphertext }, { signal: lease.signal,
            withSend: start => withWriter(storage, async (tx, isCurrent) => {
              const saved = await receipt(tx);
              try {
                if (saved?.equals(ciphertext) && isCurrent()) {
                  start();
                  submitted = true;
                }
              } finally { saved?.fill(0); }
            }) });
          return submitted ? 'published' : false;
        } finally { ciphertext.fill(0); }
      }

      const exactEvidence = async tx => isDeepStrictEqual(await evidence(tx), material);
      const ciphertext = await lease.mailbox.getConsentReceipt({ digest }, { signal: lease.signal,
        withSend: start => withWriter(storage, async (tx, isCurrent) => {
          if (await exactEvidence(tx) && isCurrent()) start();
        }) });
      if (!Buffer.isBuffer(ciphertext)) return false;
      try {
        if (ciphertext[0] !== api.CiphertextMessageType.Whisper) return false;
        const registrationId = await withWriter(storage, tx => readDMLocalSignalRegistration(tx, local));
        if (registrationId === null) return false;
        const bind = createDMSignalBinding({ api, local: { ...local, registrationId },
          peer: { profileId: peerId, deviceId: peerDeviceId, publicKey: api.PublicKey.deserialize(Buffer.from(pin, 'base64url')) } });
        const delivery = storage.delivery(tx => bind(temporarySiblingSignalState(tx, temporaryRoom, digest)));
        const result = await acceptDMReceipt({ address, ciphertext, temporary, storage: {
          transaction: run => withWriter(delivery, async tx => {
            if (!await exactEvidence(tx) || await readDMLocalSignalRegistration(tx, local) !== registrationId) return null;
            return run(tx);
          }),
        } });
        return result ? 'recovered' : false;
      } finally { ciphertext.fill(0); }
    } finally { lease.release(); }
  };
}

module.exports = { createTemporarySiblingReceiptReconciler };
