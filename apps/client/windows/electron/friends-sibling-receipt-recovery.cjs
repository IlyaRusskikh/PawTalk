'use strict';

const { isDeepStrictEqual } = require('node:util');
const { acceptDMReceipt } = require('./dm-message-delivery.cjs');
const { readOutgoingDMTextEvidenceFromTransaction } = require('./dm-outgoing-text.cjs');
const { DMSignalPacketRejected, createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readFriendsDirectRouteFromTransaction, readFriendsConsentReceiptOriginFromTransaction } = require('./friends-consent-revocations.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');
const { readSiblingBootstrapProgress, readStagedSiblingBootstrap } = require('./friends-sibling-bootstrap-state.cjs');

class SiblingReceiptAuthorityLost extends Error {}

function permitsRefreshedReceipt(current, original) {
  const { context, pin, binding, authority } = current?.direct ?? {};
  const old = original?.direct;
  return !!current?.active && !!original?.active && current.digest !== original.digest &&
    old?.bootstrapRole === 'initiator' && old.pin === pin && old.binding === binding &&
    isDeepStrictEqual(old.context, context) && old.authority?.grantId === authority?.grantId &&
    old.authority?.grantRevision === authority?.grantRevision &&
    current.active.sendRevision > original.active.sendRevision && current.active.receiveRevision > original.active.receiveRevision;
}

async function recoverSavedSiblingReceipt({ api, record, originalRecord, authority, storage, signal, requireCurrent, clock = Date.now }) {
  const { context, binding, bootstrapRole } = record?.direct ?? {};
  const { digest, active } = record ?? {};
  const refreshed = originalRecord !== undefined;
  const original = refreshed ? originalRecord : record;
  const mailbox = authority?.mailbox;
  if (bootstrapRole !== 'initiator' || context?.kind !== 'sibling' || !active || authority?.binding !== binding ||
      typeof storage?.delivery !== 'function' || (refreshed
        ? !mailbox?.supportsRefreshedConsentReceipt || !permitsRefreshedReceipt(record, original)
        : !mailbox?.supportsConsentReceiptRecovery)) return 'unavailable';
  const { digest: originalDigest, active: originalActive, direct: { pin } } = original;
  const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = context;
  const local = { profileId: localProfileId, deviceId: localDeviceId };
  const target = { senderProfileId: localProfileId, senderDeviceId: localDeviceId,
    recipientProfileId: peerProfileId, recipientDeviceId: peerDeviceId };
  const envelopeId = siblingBootstrapEnvelopeId({ ...target, digest: originalDigest, generationId: route.generationId });
  const address = { ...target, envelopeId };
  let deadline = Math.min(active.expiresAtMs, originalActive.expiresAtMs, authority.expiresAtMs);
  let lastTime = 0;
  function current() {
    const at = clock();
    if (!Number.isSafeInteger(at) || at <= 0 || at < active.observedAtMs || at < originalActive.observedAtMs ||
        at < lastTime || at >= deadline || signal.aborted ||
        requireCurrent() !== true || authority.requireCurrent() !== true) throw new SiblingReceiptAuthorityLost();
    lastTime = at;
    return at;
  }
  function verifyRecord(exact, expected) {
    if (!exact?.active || exact.digest !== expected.digest ||
        exact.direct.binding !== expected.direct.binding || exact.direct.pin !== expected.direct.pin ||
        (refreshed && !isDeepStrictEqual(exact.direct.authority, expected.direct.authority)) ||
        exact.active.sendRevision !== expected.active.sendRevision ||
        exact.active.receiveRevision !== expected.active.receiveRevision) throw new SiblingReceiptAuthorityLost();
    deadline = Math.min(deadline, exact.active.expiresAtMs);
  }
  async function verifyRoute(tx) {
    const scope = { localProfileId, digest, nowMs: current() };
    verifyRecord(await readFriendsDirectRouteFromTransaction(tx, scope), record);
    if (refreshed) {
      const matched = await readFriendsConsentReceiptOriginFromTransaction(tx, scope);
      verifyRecord(matched, original);
    }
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
      const staged = await readStagedSiblingBootstrap(tx, localProfileId, originalDigest);
      if (!staged || staged.messageId !== evidence.messageId ||
          (staged.expiresAtMs !== undefined && staged.expiresAtMs !== evidence.expiresAtMs)) return { state: 'unavailable' };
      if (evidence.acknowledged) return { state: 'confirmed' };
      const progress = await readSiblingBootstrapProgress(tx, { profileId: localProfileId, deviceId: localDeviceId,
        peerProfileId, peerDeviceId, digest: originalDigest, generationId: route.generationId, nowMs: current() });
      if (progress !== 'signal-recovery-required') return { state: 'waiting' };
      const registrationId = await readDMLocalSignalRegistration(tx, local);
      return { state: 'fetch', evidence, registrationId };
    });
    if (decision?.state !== 'fetch') return decision?.state ?? 'unavailable';

    async function sameOriginal(tx) {
      const evidence = await readEvidence(tx);
      return evidence?.messageId === decision.evidence.messageId && evidence.expiresAtMs === decision.evidence.expiresAtMs &&
        evidence.ciphertextDigest === decision.evidence.ciphertextDigest &&
        (!refreshed || await readDMLocalSignalRegistration(tx, local) === decision.registrationId);
    }
    const guard = { signal, async withSend(start) {
      const sent = await withWriter(storage, async tx => {
        if (!await sameOriginal(tx)) return false;
        current();
        start();
        return true;
      });
      if (sent !== true) throw new SiblingReceiptAuthorityLost();
    } };
    const ciphertext = refreshed
      ? await mailbox.getRefreshedConsentReceipt({ digest, anchorDigest: originalDigest }, guard)
      : await mailbox.getConsentReceipt({ digest }, guard);
    current();
    if (ciphertext === null) return 'waiting';
    if (!Buffer.isBuffer(ciphertext) || ciphertext[0] !== api.CiphertextMessageType.Whisper) return 'unavailable';
    const serialized = Buffer.from(pin, 'base64url');
    const publicKey = api.PublicKey.deserialize(serialized);
    if (!Buffer.from(publicKey.serialize()).equals(serialized)) return 'unavailable';
    const writer = storage.delivery(createDMSignalBinding({ api,
      local: { ...local, registrationId: decision.registrationId },
      peer: { profileId: peerProfileId, deviceId: peerDeviceId, publicKey },
    }));
    const result = await acceptDMReceipt({ address, ciphertext, storage: { transaction: work => withWriter(writer, async tx => {
      if (!await sameOriginal(tx)) throw new SiblingReceiptAuthorityLost();
      return work(tx);
    }) } });
    return result ? (result.duplicate ? 'confirmed' : 'recovered') : 'unavailable';
  } catch (error) {
    if (error instanceof SiblingReceiptAuthorityLost || error instanceof DMSignalPacketRejected || error?.code === 'DM_RELAY_MAILBOX_DENIED' ||
        error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return 'unavailable';
    throw error;
  }
}

module.exports = { recoverSavedSiblingReceipt };
