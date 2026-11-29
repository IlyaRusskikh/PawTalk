'use strict';

const { acceptDMReceipt } = require('./dm-message-delivery.cjs');
const { readOutgoingDMTextEvidenceFromTransaction } = require('./dm-outgoing-text.cjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readFriendsDirectRouteFromTransaction } = require('./friends-consent-revocations.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');
const { readSiblingBootstrapProgress, readStagedSiblingBootstrap } = require('./friends-sibling-bootstrap-state.cjs');

class SiblingReceiptAuthorityLost extends Error {}

async function recoverSavedSiblingReceipt({ api, record, authority, storage, signal, requireCurrent, clock = Date.now }) {
  const { context, binding, pin, bootstrapRole } = record?.direct ?? {};
  const { digest, active } = record ?? {};
  if (bootstrapRole !== 'initiator' || context?.kind !== 'sibling' || !active || authority?.binding !== binding ||
      !authority.mailbox?.supportsConsentReceiptRecovery || typeof storage?.delivery !== 'function') return 'unavailable';
  const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = context;
  const target = { senderProfileId: localProfileId, senderDeviceId: localDeviceId,
    recipientProfileId: peerProfileId, recipientDeviceId: peerDeviceId };
  const envelopeId = siblingBootstrapEnvelopeId({ ...target, digest, generationId: route.generationId });
  const address = { ...target, envelopeId };
  let deadline = Math.min(active.expiresAtMs, authority.expiresAtMs);
  let lastTime = 0;
  function current() {
    const at = clock();
    if (!Number.isSafeInteger(at) || at <= 0 || at < active.observedAtMs || at < lastTime || at >= deadline || signal.aborted ||
        requireCurrent() !== true || authority.requireCurrent() !== true) throw new SiblingReceiptAuthorityLost();
    lastTime = at;
    return at;
  }
  async function verifyRoute(tx) {
    const exact = await readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, nowMs: current() });
    if (!exact?.active || exact.direct.binding !== binding || exact.direct.pin !== pin || exact.active.sendRevision !== active.sendRevision ||
        exact.active.receiveRevision !== active.receiveRevision) throw new SiblingReceiptAuthorityLost();
    deadline = Math.min(deadline, exact.active.expiresAtMs);
    current();
  }
  const readEvidence = tx => readOutgoingDMTextEvidenceFromTransaction(tx, address);
  function withWriter(store, work) {
    return authority.withCurrent(() => store.transaction(async tx => {
      await verifyRoute(tx);
      const result = await work(tx);
      current();
      return result;
    }, () => current()));
  }
  try {
    current();
    const decision = await withWriter(storage, async tx => {
      const evidence = await readEvidence(tx);
      if (!evidence) return { state: 'waiting' };
      const staged = await readStagedSiblingBootstrap(tx, localProfileId, digest);
      if (!staged || staged.messageId !== evidence.messageId ||
          (staged.expiresAtMs !== undefined && staged.expiresAtMs !== evidence.expiresAtMs)) return { state: 'unavailable' };
      if (evidence.acknowledged) return { state: 'confirmed' };
      const progress = await readSiblingBootstrapProgress(tx, { profileId: localProfileId, deviceId: localDeviceId,
        peerProfileId, peerDeviceId, digest, generationId: route.generationId, nowMs: current() });
      if (progress !== 'signal-recovery-required') return { state: 'waiting' };
      const registrationId = await readDMLocalSignalRegistration(tx, { profileId: localProfileId, deviceId: localDeviceId });
      return { state: 'fetch', evidence, registrationId };
    });
    if (decision?.state !== 'fetch') return decision?.state ?? 'unavailable';

    async function sameOriginal(tx) {
      const evidence = await readEvidence(tx);
      return evidence?.messageId === decision.evidence.messageId && evidence.expiresAtMs === decision.evidence.expiresAtMs &&
        evidence.ciphertextDigest === decision.evidence.ciphertextDigest;
    }
    const ciphertext = await authority.mailbox.getConsentReceipt({ digest }, { signal, async withSend(start) {
      const sent = await withWriter(storage, async tx => {
        if (!await sameOriginal(tx)) return false;
        current();
        start();
        return true;
      });
      if (sent !== true) throw new SiblingReceiptAuthorityLost();
    } });
    current();
    if (ciphertext === null) return 'waiting';
    if (!Buffer.isBuffer(ciphertext) || ciphertext[0] !== api.CiphertextMessageType.Whisper) return 'unavailable';
    const serialized = Buffer.from(pin, 'base64url');
    const publicKey = api.PublicKey.deserialize(serialized);
    if (!Buffer.from(publicKey.serialize()).equals(serialized)) return 'unavailable';
    const writer = storage.delivery(createDMSignalBinding({ api,
      local: { profileId: localProfileId, deviceId: localDeviceId, registrationId: decision.registrationId },
      peer: { profileId: peerProfileId, deviceId: peerDeviceId, publicKey },
    }));
    const result = await acceptDMReceipt({ address, ciphertext, storage: { transaction: work => withWriter(writer, async tx => {
      if (!await sameOriginal(tx)) throw new SiblingReceiptAuthorityLost();
      return work(tx);
    }) } });
    return result ? (result.duplicate ? 'confirmed' : 'recovered') : 'unavailable';
  } catch (error) {
    if (error instanceof SiblingReceiptAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED' ||
        error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return 'unavailable';
    throw error;
  }
}

module.exports = { recoverSavedSiblingReceipt };
