'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readDMFileGallery, dmFileGalleryDigest } = require('./dm-file-envelope.cjs');
const { maxDMFilePreviewJPEGBytes } = require('./dm-file-preview-envelope.cjs');
const { readStagedOutgoingDMFileFromTransaction, stageOutgoingDMFile } = require('./dm-outgoing-file.cjs');
const { uploadResumableRelayAttachment } = require('./dm-relay-attachment-upload.cjs');
const { observeRelayTransmit } = require('./dm-relay-delivery.cjs');
const { openRelayMailbox, requireDirectMailbox, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsSealedManifestFromTransaction, verifyFriendsSealedFile,
  withFriendsSealedUploadSource } = require('./friends-sealed-file-store.cjs');

class FileSendUnavailable extends Error {}
class FileAlreadyDelivered extends Error {}

const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value) && /[1-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;

// Trusted main holds the exact roster, recipient-capability and route lease.
// The callback fences every state-changing network handoff and must release
// its lock before awaiting the Relay response, like the text outbox.
async function deliverRelayDMFile({ storage, directory, address: input, fileId, originAuthorization, recipientAuthorization,
  expiresAtMs, relay, routeRevision: expectedRouteRevision, withCurrent, requireCurrent, supportsRecipient,
  trackHistory = false, group: rawGroup, preview, onTransmit, pairRevision, signal, now = Date.now, diagnose }) {
  const address = copyDMAddress(input);
  const expected = Object.freeze({ ...relay?.expected });
  const { relayId, generationId } = expected;
  if (![fileId, originAuthorization, recipientAuthorization, relayId, generationId, address.envelopeId].every(isId) || !positive(expiresAtMs) ||
      (expectedRouteRevision !== undefined && !positive(expectedRouteRevision)) ||
      expected.profileId !== address.senderProfileId || expected.deviceId !== address.senderDeviceId ||
      address.senderProfileId === address.recipientProfileId ||
      [withCurrent, requireCurrent, supportsRecipient, relay?.signChallenge, now].some(fn => typeof fn !== 'function') ||
      (preview !== undefined && [preview?.readJPEG, preview?.supportsPreview, preview?.allowPreviewReplay].some(fn => typeof fn !== 'function'))) {
    throw new TypeError('Trusted DM file delivery scope is required');
  }
  const scope = Object.freeze({ address, fileId, originAuthorization, recipientAuthorization, relayId, generationId, expiresAtMs });
  const group = rawGroup === undefined ? undefined : readDMFileGallery(rawGroup);
  const groupDigest = group && dmFileGalleryDigest(group);
  const signals = [signal, relay.signal].filter(Boolean);
  const lifetime = signals.length ? AbortSignal.any(signals) : undefined;
  let observedAt = 0;
  function liveTime() {
    lifetime?.throwIfAborted();
    const at = now();
    if (!positive(at) || at < observedAt || at >= expiresAtMs ||
        requireCurrent(scope) !== true || supportsRecipient(scope) !== true) throw new FileSendUnavailable();
    observedAt = at;
    return at;
  }
  const mailboxOptions = { ...relay, expected, signal: lifetime, async signChallenge(challenge) {
    liveTime();
    const proof = await relay.signChallenge(challenge);
    liveTime();
    return proof;
  } };
  const pairs = new FriendsPairStore({ storage, localProfileId: address.senderProfileId });
  async function requirePair(tx) {
    const { pair } = await pairs.readPairFromTransaction(tx, address.senderProfileId, address.recipientProfileId) ?? {};
    if (!pair || pair.blocked || pair.friendSinceMs === null || pair.changedAtMs > liveTime()) throw new FileSendUnavailable();
  }
  const supportsPreview = preview && (value => preview.supportsPreview(value) === true);
  const allowPreviewReplay = preview && (value => preview.allowPreviewReplay(value) === true);
  const readPacket = tx => readStagedOutgoingDMFileFromTransaction(tx, { storage, address, nowMs: liveTime(), allowPreviewReplay });
  function checkPacket(packet, manifest, objectId) {
    const { descriptor, receiptDigest } = packet ?? {};
    const ref = descriptor?.reference;
    if (!ref || descriptor.fileId !== fileId || descriptor.messageId !== manifest.file.messageId ||
        descriptor.ciphertextDigest !== manifest.ciphertextDigest || descriptor.ciphertextBytes !== manifest.ciphertextBytes ||
        descriptor.originAuthorization !== manifest.file.originAuthorization || descriptor.recipientAuthorization !== recipientAuthorization ||
        descriptor.groupDigest !== groupDigest ||
        ref.relayId !== relayId || ref.generationId !== generationId || ref.expiresAtMs !== expiresAtMs ||
        (expectedRouteRevision !== undefined && ref.routeRevision !== expectedRouteRevision) ||
        (objectId !== undefined && ref.objectId !== objectId)) throw new FileSendUnavailable();
    if (receiptDigest !== null) throw new FileAlreadyDelivered();
    return packet;
  }
  function sendGuard(check, afterStart) {
    return { signal: lifetime, async withSend(start) {
      const started = await withCurrent(() => storage.transaction(async tx => {
        await check(tx);
        liveTime();
        start();
        afterStart?.();
        return true;
      }));
      if (started !== true) throw new FileSendUnavailable();
    } };
  }
  let mailbox;
  let finishTransmit;
  let phase = 'initial';
  async function openFileMailbox() {
    mailbox = await openRelayMailbox(mailboxOptions);
    requireDirectMailbox(mailbox, address.senderProfileId, address.senderDeviceId, 'send');
    if (!mailbox.supportsAttachmentReferences || !mailbox.supportsAttachmentResume) throw new FileSendUnavailable();
  }
  try {
    const initial = await withCurrent(() => storage.transaction(async tx => {
      liveTime();
      await requirePair(tx);
      const manifest = await readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: address.senderProfileId, fileId });
      if (!manifest || manifest.file.originDeviceId !== address.senderDeviceId || manifest.file.originAuthorization !== originAuthorization ||
          manifest.file.peerProfileId !== address.recipientProfileId) throw new FileSendUnavailable();
      if (group) readDMFileGallery(group, manifest);
      const packet = await readPacket(tx);
      if (packet) checkPacket(packet, manifest);
      else if (await tx.getOutgoing(address)) throw new FileSendUnavailable();
      return { manifest, packet };
    }));
    if (!initial) throw new FileSendUnavailable();
    const { manifest } = initial;
    const target = { recipientId: address.recipientProfileId, recipientDeviceId: address.recipientDeviceId,
      envelopeId: address.envelopeId, expiresAtMs };
    return await withFriendsSealedUploadSource({ directory, storage, manifest, signal: lifetime,
      requireCurrent: () => !!liveTime() }, async openSource => {
      phase = 'source';
      let packet = initial.packet;
      if (!packet) {
        phase = 'reserve';
        await openFileMailbox();
        const { objectId, routeRevision } = await mailbox.reserveAttachmentV2({ ...target, requestId: address.envelopeId,
          ciphertextBytes: manifest.ciphertextBytes, digest: manifest.ciphertextDigest,
          ...(expectedRouteRevision !== undefined && { routeRevision: expectedRouteRevision }) }, sendGuard(async tx => {
          await requirePair(tx);
          if (await tx.getOutgoing(address)) throw new FileSendUnavailable();
        }));
        mailbox.close();
        mailbox = undefined;
        const reference = { relayId, generationId, objectId, routeRevision, expiresAtMs };
        let jpeg;
        if (supportsPreview?.({ address, reference, recipientAuthorization }) && ['image', 'video'].includes(manifest.file.kind)) {
          try {
            const candidate = await preview.readJPEG({ address, directory, manifest, signal: lifetime,
              requireCurrent: () => !!liveTime() && supportsPreview({ address, reference, recipientAuthorization }) });
            if (Buffer.isBuffer(candidate)) {
              if (candidate.length <= maxDMFilePreviewJPEGBytes) jpeg = candidate;
              else candidate.fill(0);
            }
          } catch {
            liveTime();
          }
        }
        let staged;
        phase = 'stage';
        try {
          staged = await withCurrent(() => stageOutgoingDMFile({ storage, address, manifest,
            binding: { recipientAuthorization, reference, ...(group && { group }) }, requireCurrent: () => !!liveTime(),
            supportsRecipient: () => supportsRecipient(scope), supportsPreview, allowPreviewReplay, previewJPEG: jpeg, trackHistory, now,
            verifySealed: (_scope, tx) => verifyFriendsSealedFile({ directory, tx, manifest, signal: lifetime }) }));
        } finally {
          jpeg?.fill(0);
        }
        if (staged?.status !== 'staged' && staged?.status !== 'already-staged') throw new FileSendUnavailable();
        packet = checkPacket(await withCurrent(() => storage.transaction(readPacket)), manifest, objectId);
        if (process.env.PAWTALK_FRIENDS_STOCK_QA === 'qualified-native-candidate') {
          console.error(`FRIENDS_STOCK_QA_PREVIEW staged=${packet.preview === true} negotiated=${Boolean(preview)}`);
        }
        if (packet.descriptor.reference.routeRevision !== routeRevision) throw new FileSendUnavailable();
      }
      const { objectId, routeRevision } = packet.descriptor.reference;
      const checkExact = async tx => {
        const current = checkPacket(await readPacket(tx), manifest, objectId);
        if (current.descriptor.reference.routeRevision !== routeRevision || !current.ciphertext.equals(packet.ciphertext)) {
          throw new FileSendUnavailable();
        }
      };
      const guard = sendGuard(checkExact);
      const transmitGuard = trackHistory && typeof onTransmit === 'function' && positive(pairRevision) ? sendGuard(checkExact, () => {
        finishTransmit ??= observeRelayTransmit(onTransmit, {
          peerId: address.recipientProfileId, messageId: manifest.file.messageId, pairRevision,
        }, () => {
          const at = now();
          return !lifetime?.aborted && positive(at) && at >= observedAt && at < expiresAtMs &&
            requireCurrent(scope) === true && supportsRecipient(scope) === true;
        });
      }) : guard;
      phase = 'upload';
      return uploadResumableRelayAttachment({ relay: mailboxOptions, objectId,
        ciphertextBytes: manifest.ciphertextBytes, openSource, guard, transmitGuard,
        async submitPublished(uploadMailbox, sendGuard) {
          const storageClass = readAuthenticatedDirectMailboxStorage(uploadMailbox, address.senderProfileId, address.senderDeviceId);
          if (packet.preview && (storageClass !== 'persistent' || uploadMailbox.supportsFilePreviewCapability !== true)) {
            throw new FileSendUnavailable();
          }
          const sequence = await uploadMailbox.submitWithAttachments({ ...target,
            ciphertext: packet.ciphertext, attachmentIds: [objectId] }, sendGuard);
          return { status: 'relay-accepted', sequence, ...(storageClass && { storageClass }) };
        } });
    });
  } catch (error) {
    try { diagnose?.(phase, error?.code ?? error?.name ?? 'unknown'); } catch { /* QA observation cannot affect delivery. */ }
    if (error instanceof FileAlreadyDelivered) return { status: 'delivered' };
    if (error instanceof FileSendUnavailable || error?.code === 'DM_RELAY_MAILBOX_DENIED') return { status: 'unavailable' };
    if (!lifetime?.aborted) {
      // The mailbox normalizes local challenge/body failures as transfer
      // errors. Re-evaluate the held lease before scheduling any retry.
      try { liveTime(); } catch (authorityError) {
        if (authorityError instanceof FileSendUnavailable) return { status: 'unavailable' };
        throw authorityError;
      }
      if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' || error?.code === 'DM_RELAY_MAILBOX_BUSY') return { status: 'retry' };
    }
    throw error;
  } finally {
    finishTransmit?.();
    mailbox?.close();
  }
}

module.exports = { deliverRelayDMFile };
