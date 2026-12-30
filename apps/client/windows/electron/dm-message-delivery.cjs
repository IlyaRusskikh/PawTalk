'use strict';

const { readTypingStockReceipt, stageTypingStockReceipt } = require('./dm-typing-stock-receive.cjs');

const { createHash } = require('node:crypto');
const { readDMReplyReference } = require('./dm-reply-reference.cjs');
const { readStandbyPacketDigest, bindStandbyPacket, validStandbyDigest } = require('./dm-standby-packet.cjs');
const { temporaryTextScopeDigest, temporaryTextWireDigest, readIncomingTemporaryTextScope, bindIncomingTemporaryText } = require('./dm-temporary-text-packet.cjs');

const maxPlaintextBytes = 64 * 1024;
const maxCiphertextBytes = 256 * 1024;
const addressFields = ['envelopeId', 'senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId'];
const idPattern = /^[a-f0-9]{64}$/;
const interactiveReceiptNamespace = 'dm-incoming-interactive-receipt';
const interactiveReceiptHeaderBytes = 33;

function requireId(value) {
  if (typeof value !== 'string' || !idPattern.test(value)) throw new Error('Invalid DM identifier or digest');
  return value;
}

function copyAddress(address) {
  return Object.freeze(Object.fromEntries(addressFields.map(field => [field, requireId(address?.[field])])));
}

function checkBytes(value, max = maxCiphertextBytes) {
  if (!Buffer.isBuffer(value) || value.length === 0 || value.length > max) throw new Error('Invalid DM packet size');
  return value;
}

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const encode = payload => checkBytes(Buffer.from(JSON.stringify(payload)), maxPlaintextBytes);

function encodeDMText(address, messageId, text, replyTo, standbyDigest, temporaryWireDigest) {
  if (typeof text !== 'string' || text.length === 0 || Buffer.byteLength(text) > maxPlaintextBytes) {
    throw new Error('Invalid DM text');
  }
  const reply = replyTo === undefined ? undefined : readDMReplyReference(replyTo, messageId);
  if (standbyDigest !== undefined && (!validStandbyDigest(standbyDigest) || reply !== undefined)) {
    throw new Error('Invalid standby text consent');
  }
  if (temporaryWireDigest !== undefined && (!validStandbyDigest(temporaryWireDigest) || standbyDigest !== undefined || reply !== undefined)) {
    throw new Error('Invalid temporary text consent');
  }
  const content = { version: temporaryWireDigest ? 4 : standbyDigest ? 3 : reply ? 2 : 1, kind: 'text',
    ...copyAddress(address), messageId: requireId(messageId), text };
  if (temporaryWireDigest !== undefined) return encode({ ...content, temporaryWireDigest });
  if (standbyDigest !== undefined) return encode({ ...content, standbyDigest });
  return encode(reply ? { ...content, replyTo: reply } : content);
}

function encodeDMReceipt(address, digestOfMessage) {
  return encode({ version: 1, kind: 'saved', ...copyAddress(address), digest: requireId(digestOfMessage) });
}

function decodeDMText(address, plaintext, standbyDigest, temporaryWireDigest) {
  const bytes = checkBytes(plaintext, maxPlaintextBytes);
  const { version, messageId, text, replyTo } = JSON.parse(bytes.toString('utf8'));
  const reply = version === 2 ? readDMReplyReference(replyTo, messageId) : undefined;
  if (!bytes.equals(encodeDMText(address, messageId, text, reply, standbyDigest, temporaryWireDigest))) {
    throw new Error('DM text address or format mismatch');
  }
  return reply ? { messageId, text, replyTo: reply } : { messageId, text };
}

async function saveDMText(tx, target, plaintext, digestOfMessage, readReceiptContext, standbyDigest, temporaryWireDigest) {
  const message = decodeDMText(target, plaintext, standbyDigest, temporaryWireDigest);
  const receipt = Buffer.from(checkBytes(await tx.encryptReceipt(target, encodeDMReceipt(target, digestOfMessage))));
  const firstIndexedText = await tx.saveIncoming(target, { ...message, digest: digestOfMessage, receipt: Buffer.from(receipt),
    ...(readReceiptContext && { readReceiptContext }) });
  if (standbyDigest !== undefined) await bindStandbyPacket(tx, target, standbyDigest);
  return { receipt, messageId: message.messageId, ...(firstIndexedText === true && { newTextMessageId: message.messageId }) };
}

async function saveDMReceipt(tx, target, plaintext, receiptDigest, pending) {
  const expected = encodeDMReceipt(target, digest(checkBytes(pending.ciphertext)));
  if (!checkBytes(plaintext, maxPlaintextBytes).equals(expected)) throw new Error('DM receipt address or digest mismatch');
  await tx.markDelivered(target, receiptDigest);
}

function reverseAddress(target) {
  return {
    envelopeId: target.envelopeId,
    senderProfileId: target.recipientProfileId, senderDeviceId: target.recipientDeviceId,
    recipientProfileId: target.senderProfileId, recipientDeviceId: target.senderDeviceId,
  };
}

async function rejectInteractiveReservation(tx, target) {
  const marker = await tx.getIncomingInteractive?.(target);
  if (marker == null) return;
  marker.fill(0);
  throw new Error('DM envelope reserved for an interactive event');
}

async function interactiveReceipt(tx, target, packetDigest, retry, admitted) {
  const key = addressFields.map(field => target[field]).join('.');
  const packetHash = Buffer.from(packetDigest, 'hex');
  const saved = await tx.getState(interactiveReceiptNamespace, key);
  if (saved !== null) {
    try {
      if (!retry || !Buffer.isBuffer(saved) || saved.length <= interactiveReceiptHeaderBytes ||
          saved.length > interactiveReceiptHeaderBytes + maxCiphertextBytes || saved[0] !== 1 ||
          !saved.subarray(1, interactiveReceiptHeaderBytes).equals(packetHash)) {
        throw new Error('Invalid protected interactive DM receipt');
      }
      return Buffer.from(saved.subarray(interactiveReceiptHeaderBytes));
    } finally {
      if (Buffer.isBuffer(saved)) saved.fill(0);
    }
  }

  // A durable rejection or incomplete journal does not save the event.
  if (!admitted) return null;
  const plaintext = encodeDMReceipt(target, packetDigest);
  try {
    const ciphertext = Buffer.from(checkBytes(await tx.encryptReceipt(target, plaintext)));
    const record = Buffer.concat([Buffer.of(1), packetHash, ciphertext]);
    try {
      await tx.insertState(interactiveReceiptNamespace, key, record);
    } finally {
      record.fill(0);
    }
    return ciphertext;
  } finally {
    plaintext.fill(0);
  }
}

async function finishInteractiveEnvelope(tx, target, packetDigest, result, receiptEnabled, retry, requireCurrent) {
  requireCurrent();
  if (!receiptEnabled) return { ...result, kind: 'friends-interactive' };
  if (result?.duplicate !== retry) throw new Error('Interactive DM envelope was not admitted');
  if (!retry) {
    const marker = await tx.getIncomingInteractive?.(target);
    try {
      if (!Buffer.isBuffer(marker) || marker.length === 0) throw new Error('Missing protected interactive DM admission');
    } finally {
      if (Buffer.isBuffer(marker)) marker.fill(0);
    }
  }
  requireCurrent();
  const failedProjection = result.projection?.status;
  const admitted = failedProjection !== 'capacity-incomplete' && failedProjection !== 'history-conflict';
  const receipt = await interactiveReceipt(tx, target, packetDigest, retry, admitted);
  requireCurrent();
  return { ...result, kind: 'friends-interactive', ...(receipt ? { receipt } : { receiptWithheld: true }) };
}

// The trusted main process supplies an address derived from its own receiving
// device and the verified sender/session. All ratchet and prekey callbacks
// participate in storage.transaction. Its promise resolves after durable commit.
// saveIncoming commits the inbox, exact-envelope dedup and a pending receipt
// together. For a repeated logical message from the same sender profile,
// it must preserve both envelope receipts, keep one inbox row, and reject
// conflicting text. encryptReceipt uses the reverse device direction.
async function receiveDMText({ address, ciphertext, storage, relay }) {
  const target = copyAddress(address);
  const packet = Buffer.from(checkBytes(ciphertext));
  const digestOfMessage = digest(packet);
  const { duplicate, receipt } = await storage.transaction(async tx => {
    await rejectInteractiveReservation(tx, target);
    const previous = await tx.getIncoming(target);
    if (previous !== null) {
      if (await readStandbyPacketDigest(tx, target) !== null || await readIncomingTemporaryTextScope(tx, target) !== null) {
        throw new Error('DM envelope is bound to another Relay');
      }
      if (previous.digest !== digestOfMessage) throw new Error('DM envelope ciphertext conflict');
      return { duplicate: true, receipt: Buffer.from(checkBytes(previous.receipt)) };
    }

    const plaintext = await tx.decryptMessage(target, packet);
    try {
      const { receipt } = await saveDMText(tx, target, plaintext, digestOfMessage);
      return { duplicate: false, receipt };
    } finally {
      if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
    }
  });

  // A lost receipt submission leaves this copy available for an exact retry.
  // A successful submission does not prove that the sender received the receipt.
  await relay.publishReceipt(target, receipt);
  await relay.acknowledge(target, digestOfMessage);
  return { duplicate };
}

// A receipt outbox can retry independently of the original message's relay
// copy. The caller selects a currently authorized route for the reverse pair.
async function retryDMReceipt({ address, storage, relay }) {
  const target = copyAddress(address);
  const receipt = await storage.transaction(async tx => {
    await rejectInteractiveReservation(tx, target);
    const saved = await tx.getIncoming(target);
    if (saved === null) throw new Error('DM receipt has no matching inbox envelope');
    if (await readStandbyPacketDigest(tx, target) !== null || await readIncomingTemporaryTextScope(tx, target) !== null) {
      throw new Error('DM envelope is bound to another Relay');
    }
    return Buffer.from(checkBytes(saved.receipt));
  });
  await relay.publishReceipt(target, receipt);
}

async function readOutgoingTemporaryTextBinding(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const { readTemporaryTextPacketBindingFromTransaction } = require('./friends-native-direct-outbox.cjs');
  return readTemporaryTextPacketBindingFromTransaction(tx, address);
}

// address is the original message direction. decryptReceipt must authenticate
// the reverse device pair using the same trusted ratchet session and transaction.
async function acceptDMReceipt({ address, ciphertext, storage, temporary }) {
  const target = copyAddress(address);
  const receipt = Buffer.from(checkBytes(ciphertext));
  const receiptDigest = digest(receipt);
  return storage.transaction(async tx => {
    await rejectInteractiveReservation(tx, reverseAddress(target));
    const pending = await tx.getOutgoing(target);
    if (pending === null) throw new Error('DM receipt has no matching outbox envelope');
    const binding = await readOutgoingTemporaryTextBinding(tx, target);
    if (await readStandbyPacketDigest(tx, target) !== null ||
        (binding ? temporaryTextScopeDigest(binding) : null) !== (temporary ? temporaryTextScopeDigest(temporary) : null)) {
      throw new Error('DM envelope is bound to another Relay');
    }
    if (pending.receiptDigest !== null) {
      if (pending.receiptDigest !== receiptDigest) throw new Error('DM receipt ciphertext conflict');
      return { duplicate: true };
    }

    const plaintext = await tx.decryptReceipt(target, receipt);
    try {
      await saveDMReceipt(tx, target, plaintext, receiptDigest, pending);
      return { duplicate: false };
    } finally {
      if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
    }
  });
}

// Discovery supplies a physical address but no trusted message type. A
// pair-bound decrypt authenticates that direction once, in the same transaction
// that records the text or the receipt for the reverse outgoing address.
async function acceptDiscoveredDMEnvelope({ address, ciphertext, storage, attachment, interactive, recovery, readReceipt, readReceiptContext, profile,
  textMutation, sharedPin, sharedCommunity, routeProposal, temporaryRendezvous, lifecycleOrigin, lifecycleChallenge, lifecycleResponse, lifecycleEvidence, typing, standby, temporary,
  authorizeRoute,
  reportNewText = false, reportNewInteractive = false,
  signal, requireExistingAttachment = false,
  requireCurrent = () => signal?.throwIfAborted() }) {
  const target = copyAddress(address);
  const original = reverseAddress(target);
  const packet = Buffer.from(checkBytes(ciphertext));
  const packetDigest = digest(packet);
  const temporaryDigest = temporary === undefined ? null : temporaryTextScopeDigest(temporary);
  if (temporaryDigest !== null && standby) throw new Error('Conflicting DM transport scopes');
  const interactiveReceipts = interactive?.receipts === true;
  return storage.transaction(async tx => {
    requireCurrent();
    if (authorizeRoute && await authorizeRoute(tx) !== true) throw new Error('DM route authority expired');
    if (standby && (!validStandbyDigest(standby.digest) || await standby.verify(tx) !== true)) throw new Error('Standby text authority expired');
    const previous = await tx.getIncoming(target);
    const pending = await tx.getOutgoing(original);
    const standbyDigest = standby?.digest;
    if ((previous && await readStandbyPacketDigest(tx, target) !== (standbyDigest ?? null)) ||
        (pending && await readStandbyPacketDigest(tx, original) !== (standbyDigest ?? null))) {
      throw new Error('DM envelope is bound to another Relay');
    }
    if (previous && await readIncomingTemporaryTextScope(tx, target) !== temporaryDigest) {
      throw new Error('DM text is bound to another Relay');
    }
    if (pending && typeof tx.getState === 'function') {
      const binding = await readOutgoingTemporaryTextBinding(tx, original);
      if ((binding ? temporaryTextScopeDigest(binding) : null) !== temporaryDigest) throw new Error('DM receipt is bound to another Relay');
    } else if (pending && temporaryDigest !== null) throw new Error('Protected temporary receipt scope unavailable');
    let file;
    let interactiveRecord;
    let recoveryRecord;
    let readReceiptRecord;
    let profileRecord;
    let textMutationRecord;
    let sharedPinRecord;
    let sharedCommunityRecord;
    try {
      file = await tx.getIncomingFile?.(target) ?? null;
      interactiveRecord = await tx.getIncomingInteractive?.(target) ?? null;
      // Even a disabled receiver must recognize a previously reserved recovery
      // address. Its packet may never be reclassified under another lane.
      recoveryRecord = await require('./dm-file-recovery-control.cjs').readDMFileRecoveryRecord(tx, target);
      readReceiptRecord = await require('./dm-read-receipt.cjs').readDMReadReceiptRecord(tx, target);
      profileRecord = await require('./dm-profile-receive.cjs').readDMProfileEnvelopeRecord(tx, target);
      textMutationRecord = await require('./dm-text-mutation-receive.cjs').readDMTextMutationReceipt(tx, target);
      sharedPinRecord = await require('./dm-shared-pin-receive.cjs').readDMSharedPinReceipt(tx, target);
      sharedCommunityRecord = await require('./friends-common-community-peer-event.cjs')
        .readSharedCommunityPeerReceipt(tx, target);
      const proposalReceipt = await require('./friends-relay-route-proposals.cjs').readRelayRouteProposalReceipt(tx, target);
      const temporaryRendezvousReceipt = await require('./friends-temporary-route-rendezvous-receive.cjs')
        .readTemporaryRouteRendezvousReceipt(tx, target);
      const originReceipt = await require('./friends-lifecycle-origin-receive.cjs').readLifecycleOriginEnvelopeReceipt(tx, target);
      const { readChallengeReceipt, readLifecycleResponseReceipt } = require('./friends-lifecycle-challenge-receive.cjs');
      const challengeReceipt = await readChallengeReceipt(tx, target);
      const responseReceipt = await readLifecycleResponseReceipt(tx, target);
      const evidenceReceipt = await require('./friends-lifecycle-evidence-receive.cjs').readLifecycleEvidenceReceipt(tx, target);
      if (typing && typeof tx.getState !== 'function') throw new Error('Protected typing inbox state unavailable');
      const typingReceipt = typeof tx.getState === 'function' ? await readTypingStockReceipt(tx, target) : null;
      if (sharedCommunityRecord !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            textMutationRecord || sharedPinRecord || proposalReceipt || temporaryRendezvousReceipt ||
            originReceipt || challengeReceipt || responseReceipt || evidenceReceipt || typingReceipt ||
            standby || temporaryDigest !== null || requireExistingAttachment ||
            sharedCommunity?.isEstablishedPacket(packet) !== true) {
          throw new Error('Conflicting or unavailable shared Community consent envelope');
        }
        const result = await sharedCommunity.retry(tx, target, sharedCommunityRecord, packetDigest);
        requireCurrent();
        return result;
      }
      if (typingReceipt !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            textMutationRecord || sharedPinRecord || proposalReceipt || temporaryRendezvousReceipt ||
            originReceipt || challengeReceipt || responseReceipt || evidenceReceipt || requireExistingAttachment ||
            temporaryDigest !== null || standby || typing?.isEstablishedPacket(packet) !== true ||
            typingReceipt !== packetDigest) throw new Error('Conflicting or unavailable typing control');
        const result = await typing.retry(tx, target, packetDigest, packet);
        requireCurrent();
        return result;
      }
      if (temporaryDigest !== null && (file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
          textMutationRecord || sharedPinRecord || proposalReceipt || temporaryRendezvousReceipt ||
          originReceipt || challengeReceipt || responseReceipt || evidenceReceipt))
        throw new Error('Temporary text conflicts with another DM envelope');
      if (temporaryRendezvousReceipt !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            textMutationRecord || sharedPinRecord || proposalReceipt || originReceipt || challengeReceipt ||
            responseReceipt || evidenceReceipt || requireExistingAttachment ||
            !temporaryRendezvous?.isEstablishedPacket(packet)) throw new Error('Conflicting temporary rendezvous envelope');
        const result = await temporaryRendezvous.retry(tx, target, temporaryRendezvousReceipt, packetDigest,
          temporaryRendezvousReceipt.expiresAtMs);
        requireCurrent();
        return result;
      }
      if (evidenceReceipt !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            textMutationRecord || sharedPinRecord || proposalReceipt || originReceipt || challengeReceipt || responseReceipt ||
            requireExistingAttachment || !lifecycleEvidence?.isEstablishedPacket(packet))
          throw new Error('Conflicting or unavailable lifecycle evidence');
        const result = await lifecycleEvidence.retry(tx, target, evidenceReceipt, packetDigest);
        requireCurrent();
        return result;
      }
      if (challengeReceipt !== null || responseReceipt !== null) {
        const selected = challengeReceipt ? lifecycleChallenge : lifecycleResponse;
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            textMutationRecord || sharedPinRecord || proposalReceipt || originReceipt ||
            (challengeReceipt && responseReceipt) || evidenceReceipt || requireExistingAttachment ||
            !selected?.isEstablishedPacket(packet)) throw new Error('Conflicting or unavailable lifecycle control envelope');
        const result = await selected.retry(tx, target, challengeReceipt ?? responseReceipt, packetDigest);
        requireCurrent();
        return result;
      }
      if (originReceipt !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            textMutationRecord || sharedPinRecord || proposalReceipt || challengeReceipt || responseReceipt || evidenceReceipt || requireExistingAttachment ||
            !lifecycleOrigin?.isEstablishedPacket(packet)) throw new Error('Conflicting or unavailable lifecycle origin');
        const result = await lifecycleOrigin.retry(tx, target, originReceipt, packetDigest);
        requireCurrent();
        return result;
      }
      if (proposalReceipt !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord || textMutationRecord ||
            sharedPinRecord || originReceipt || challengeReceipt || responseReceipt || evidenceReceipt || requireExistingAttachment || !routeProposal?.isEstablishedPacket(packet)) {
          throw new Error('Conflicting or unavailable incoming Friends Relay proposal');
        }
        const result = await routeProposal.retry(tx, target, proposalReceipt, packetDigest);
        requireCurrent();
        return result;
      }
      if (requireExistingAttachment && (file === null || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord || textMutationRecord || sharedPinRecord)) {
        throw new Error('No matching incoming DM file reservation');
      }
      if (sharedPinRecord !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord || textMutationRecord ||
            !sharedPin?.isEstablishedPacket(packet)) throw new Error('Conflicting or unavailable incoming Friends shared pin');
        const result = await sharedPin.receiver.retry(tx, sharedPinRecord, packetDigest);
        requireCurrent();
        return result;
      }
      if (textMutationRecord !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord || profileRecord ||
            !textMutation?.isEstablishedPacket(packet)) throw new Error('Conflicting or unavailable incoming DM text mutation');
        const result = await textMutation.receiver.retry(tx, textMutationRecord, packetDigest);
        requireCurrent();
        return result;
      }
      if (profileRecord !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || readReceiptRecord ||
            !profile?.isEstablishedPacket(packet)) throw new Error('Conflicting or unavailable incoming DM profile');
        const result = await profile.retry(tx, target, profileRecord, packetDigest);
        requireCurrent();
        return result;
      }
      if (readReceiptRecord !== null) {
        if (previous || pending || file || interactiveRecord || recoveryRecord || !readReceipt?.isEstablishedPacket(packet)) {
          throw new Error('Conflicting or unavailable incoming DM read receipt');
        }
        const result = await readReceipt.receiver.retry(tx, target, readReceiptRecord, packetDigest);
        requireCurrent();
        return result;
      }
      if (recoveryRecord !== null) {
        if (previous || pending || file || interactiveRecord || !recovery ||
            (recovery.isEstablishedPacket && recovery.isEstablishedPacket(packet) !== true)) {
          throw new Error('Conflicting or unavailable incoming DM file recovery');
        }
        const result = await recovery.retry(tx, target, recoveryRecord, packetDigest);
        requireCurrent();
        return result;
      }
      if (interactiveRecord !== null) {
        if (previous || pending || file || !interactive) throw new Error('Conflicting or unavailable incoming DM interactive envelope');
        const result = await interactive.retry(tx, target, interactiveRecord, packetDigest);
        return await finishInteractiveEnvelope(tx, target, packetDigest, result, interactiveReceipts, true, requireCurrent);
      }
      if (file !== null) {
        if (previous || pending || !attachment) throw new Error('Conflicting incoming DM file envelope');
        const result = attachment.retry(target, file, packetDigest);
        requireCurrent();
        return result;
      }
    } finally {
      file?.fill(0);
      interactiveRecord?.fill(0);
      recoveryRecord?.fill(0);
      readReceiptRecord?.fill(0);
      profileRecord?.fill(0);
      textMutationRecord?.fill(0);
      sharedPinRecord?.fill(0);
      sharedCommunityRecord?.fill(0);
    }
    if (previous !== null) {
      if (previous.digest !== packetDigest || (pending && pending.receiptDigest !== null)) {
        throw new Error('DM envelope ciphertext conflict');
      }
      return { kind: 'text', duplicate: true, receipt: Buffer.from(checkBytes(previous.receipt)) };
    }
    if (pending && pending.receiptDigest !== null) {
      if (pending.receiptDigest !== packetDigest) throw new Error('DM receipt ciphertext conflict');
      return { kind: 'receipt', duplicate: true };
    }
    requireCurrent();
    const plaintext = await tx.decryptMessage(target, packet);
    try {
      requireCurrent();
      checkBytes(plaintext, maxPlaintextBytes);
      const kind = JSON.parse(plaintext.toString('utf8'))?.kind;
      if (standby && kind !== 'text' && kind !== 'saved') throw new Error('Standby Relay supports only text and device receipts');
      if (temporaryDigest !== null && kind !== 'text' && kind !== 'saved') {
        throw new Error('Temporary Relay delivery supports only text and device receipts');
      }
      if (kind === 'text' && pending === null) {
        const { receipt, messageId, newTextMessageId } = await saveDMText(tx, target, plaintext, packetDigest, readReceiptContext,
          standbyDigest, temporary && temporaryTextWireDigest(temporary));
        if (temporaryDigest !== null) await bindIncomingTemporaryText(tx, target, temporaryDigest);
        const applied = textMutation ? await textMutation.receiver.applyAfterOriginal(tx, target, messageId, packetDigest) : {};
        if (sharedPin && newTextMessageId && !applied.suppressNotification) await sharedPin.receiver.observeText(tx, target, messageId);
        requireCurrent();
        return { kind, duplicate: false, receipt, ...(applied.historyChanged && { historyChanged: true }),
          ...(reportNewText && newTextMessageId && !applied.suppressNotification && { newTextMessageId }) };
      }
      if (kind === 'saved' && pending) {
        await saveDMReceipt(tx, original, plaintext, packetDigest, pending);
        requireCurrent();
        return { kind: 'receipt', duplicate: false };
      }
      if (kind === 'attachment' && pending === null && attachment) {
        const result = await attachment.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-interactive' && pending === null && interactive) {
        const result = await interactive.stage(tx, target, plaintext, packetDigest, reportNewInteractive);
        return await finishInteractiveEnvelope(tx, target, packetDigest, result, interactiveReceipts, false, requireCurrent);
      }
      if (kind === 'friends-file-recovery' && pending === null && recovery &&
          (!recovery.isEstablishedPacket || recovery.isEstablishedPacket(packet) === true)) {
        const result = await recovery.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-read-receipt' && pending === null && readReceipt?.isEstablishedPacket(packet)) {
        const result = await readReceipt.receiver.accept(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-profile' && pending === null && profile?.isEstablishedPacket(packet)) {
        const result = await profile.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-text-mutation' && pending === null && textMutation?.isEstablishedPacket(packet)) {
        const result = await textMutation.receiver.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-shared-pin' && pending === null && sharedPin?.isEstablishedPacket(packet)) {
        const result = await sharedPin.receiver.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-shared-community-consent' && pending === null &&
          !standby && temporaryDigest === null && sharedCommunity?.isEstablishedPacket(packet)) {
        const result = await sharedCommunity.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-relay-route-proposal' && pending === null && routeProposal?.isEstablishedPacket(packet)) {
        const result = await routeProposal.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-temporary-route-rendezvous' && pending === null &&
          temporaryRendezvous?.isEstablishedPacket(packet)) {
        const result = await temporaryRendezvous.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-lifecycle-origin' && pending === null && lifecycleOrigin?.isEstablishedPacket(packet)) {
        const result = await lifecycleOrigin.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-lifecycle-challenge' && pending === null && lifecycleChallenge?.isEstablishedPacket(packet)) {
        const result = await lifecycleChallenge.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-lifecycle-response' && pending === null && lifecycleResponse?.isEstablishedPacket(packet)) {
        const result = await lifecycleResponse.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-lifecycle-evidence' && pending === null && lifecycleEvidence?.isEstablishedPacket(packet)) {
        const result = await lifecycleEvidence.stage(tx, target, plaintext, packetDigest);
        requireCurrent();
        return result;
      }
      if (kind === 'friends-typing-control' && pending === null && !requireExistingAttachment &&
          typing?.isEstablishedPacket(packet) === true) {
        const result = await typing.stage(tx, target, plaintext, packet, packetDigest);
        if (result?.kind !== 'friends-typing-control' || result.duplicate !== false) {
          throw new Error('Invalid typing control stage');
        }
        await stageTypingStockReceipt(tx, target, packetDigest);
        requireCurrent();
        return result;
      }
      throw new Error('DM envelope has no matching message or outgoing receipt');
    } finally {
      if (Buffer.isBuffer(plaintext)) plaintext.fill(0);
    }
  }, () => requireCurrent());
}

module.exports = { copyDMAddress: copyAddress, encodeDMText, encodeDMReceipt, receiveDMText,
  retryDMReceipt, acceptDMReceipt, acceptDiscoveredDMEnvelope };
