'use strict';

const { createDMSignalBinding, readDMLocalSignalPublicKey, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { dmReadReceiptAddress } = require('./dm-read-receipt.cjs');
const { stageDMReadReceipt, submitStagedDMReadReceipt } = require('./dm-read-receipt-outbox.cjs');
const { verifyFriendsReadReceiptCapability } = require('./friends-read-receipt-capability.cjs');

const recheckMs = 30_000;
const quickPageMs = 5_000;

async function processNativeReadReceiptRoute({ api, lease, storage, progress, publication = progress, signal, clock }) {
  const { context, mailbox, pin, peerDevice, routeBinding } = lease;
  if (mailbox?.supportsReadReceiptCapability !== true || typeof lease.issueReadReceiptCapability !== 'function' ||
      typeof lease.verifyPair !== 'function' || typeof storage.delivery !== 'function') return undefined;
  const { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId,
    friendSinceMs, route } = context;
  const live = () => !signal.aborted && lease.requireCurrent() === true;
  const now = clock();
  if (!live() || peerDevice?.deviceId !== peerDeviceId || peerDevice.peerProfileId !== peerId || typeof pin !== 'string') return undefined;
  const local = { profileId, deviceId };

  function guardedSend(start, extra = () => true) {
    return lease.withCurrent(() => storage.transaction(async tx => {
      if (live() && await lease.verifyPair(tx) === true && await extra(tx) === true && live()) start();
    }));
  }

  if ((publication.publishedUntil ?? 0) - recheckMs <= now) {
    // Device signing enters its own credential/roster gates before the
    // separate network handoff rechecks the current route and local pin.
    const proof = await lease.issueReadReceiptCapability({ api, signal, routeExpiresAtMs: lease.expiresAtMs, requireRoute: live });
    if (!proof || !live()) return now + recheckMs;
    await mailbox.publishReadReceiptCapability({ proof }, { signal, withSend: start => guardedSend(start, async tx =>
      clock() < proof.expiresAtMs && await readDMLocalSignalPublicKey(api, tx, local) === proof.signalPublicKey) });
    publication.publishedUntil = proof.expiresAtMs;
  }

  const page = await lease.withCurrent(() => storage.transaction(async tx => {
    if (!live() || await lease.verifyPair(tx) !== true) return null;
    return tx.readIncomingTextReadCandidates({ profileId, peerId, friendSinceMs, nowMs: clock(), after: progress.after ?? 0 });
  }));
  if (!page || !live()) return now + recheckMs;
  const candidates = page.candidates.filter(({ address }) => address.senderDeviceId === peerDeviceId && address.recipientDeviceId === deviceId);
  if (candidates.length) {
    const proof = await mailbox.getReadReceiptCapability({ digest: routeBinding.digest }, { signal, withSend: guardedSend });
    const verify = () => verifyFriendsReadReceiptCapability({ proof, device: peerDevice, peerProfileId: peerId,
      signalPublicKey: pin, relayId: route.relayId, generationId: route.generationId, nowMs: clock() });
    if (!verify() || !live()) return now + recheckMs;
    const publicKey = api.PublicKey.deserialize(Buffer.from(pin, 'base64url'));
    if (Buffer.from(publicKey.serialize()).toString('base64url') !== pin) return now + recheckMs;
    const registrationId = await lease.withCurrent(() => storage.transaction(tx => readDMLocalSignalRegistration(tx, local)));
    if (!registrationId || !live()) return now + recheckMs;
    const delivery = storage.delivery(createDMSignalBinding({ api, local: { ...local, registrationId },
      peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } }));
    for (const candidate of candidates) {
      if (!live() || !verify()) break;
      const { address: original, messageId, ciphertextDigest, privacyEpoch } = candidate;
      const evidence = { messageId, ciphertextDigest };
      const address = dmReadReceiptAddress(original, evidence);
      const expiresAtMs = Math.min(candidate.expiresAtMs, lease.expiresAtMs, proof.expiresAtMs);
      if (expiresAtMs <= clock()) continue;
      const authority = { route, routeBinding, mailbox, friendSinceMs, privacyEpoch,
        expiresAtMs: Math.min(lease.expiresAtMs, proof.expiresAtMs), requireCurrent: live, withCurrent: lease.withCurrent,
        async verifyCapability(tx, scope) {
          return scope.address.recipientProfileId === peerId && scope.address.recipientDeviceId === peerDeviceId &&
            await lease.verifyPair(tx) === true && live() && (verify()?.expiresAtMs ?? 0) >= scope.expiresAtMs;
        } };
      const submit = () => submitStagedDMReadReceipt({ storage, address, authority, signal, now: clock });
      try {
        const prior = await submit();
        if (prior.status !== 'unavailable') continue;
        const staged = await stageDMReadReceipt({ storage: delivery, original, evidence, expiresAtMs, authority, signal, now: clock,
          isEstablishedPacket: packet => packet[0] === api.CiphertextMessageType.Whisper });
        if (staged.status === 'staged' || staged.status === 'already-staged') await submit();
      } catch {
        // A missing established session or one failed send leaves other copies runnable.
      }
    }
  }
  progress.after = page.nextAfter ?? 0;
  return now + (page.nextAfter === null ? recheckMs : quickPageMs);
}

module.exports = { processNativeReadReceiptRoute };
