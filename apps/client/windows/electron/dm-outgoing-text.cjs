'use strict';
const { withOrdinaryPriority } = require('./friends-typing-priority-scheduler.cjs');

const { createHash } = require('node:crypto');
const { copyDMAddress, encodeDMText } = require('./dm-message-delivery.cjs');
const { encodeDMFileRecoveryRequest } = require('./dm-file-recovery-control.cjs');
const { encodeDMTextMutation } = require('./dm-text-mutation.cjs');
const { encodeDMSharedPin } = require('./dm-shared-pin.cjs');
const { encodeSharedCommunityPeerEvent } = require('./friends-common-community-peer-event.cjs');
const { readDMReplyReference } = require('./dm-reply-reference.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readTextDispatch, recordTextPrepared } = require('./dm-outgoing-history.cjs');
const { isOutgoingTemporaryTextRetired } = require('./dm-temporary-text-packet.cjs');

const namespace = 'dm-outgoing-text';
const markerVersion = 1;
const fileRecoveryMarkerVersion = 2;
const textMutationMarkerVersion = 3;
const sharedPinMarkerVersion = 4;
const sharedCommunityMarkerVersion = 5;
const digestOffset = 33;
const expiryOffset = 65;
const revisionOffset = 73;
const markerBytes = 81;
const queueNamespace = 'dm-outgoing-text-queue';
const queueVersion = 1;
const queueEntryBytes = 3 * 32;
const maxQueueEntries = 128;
const maxQueuePage = 40;
const isHexId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isPositiveInteger = value => Number.isSafeInteger(value) && value > 0;

class OutgoingAuthorizationLost extends Error {}

function addressScope(input) {
  const address = copyDMAddress(input);
  if (address.senderProfileId === address.recipientProfileId) throw new Error('Invalid outgoing DM address');
  // This matches the exact physical direction of the encrypted outbox packet.
  const key = [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
    address.recipientDeviceId, address.envelopeId].join('.');
  return { address, key };
}

async function currentRevision(tx, storage, { senderProfileId, recipientProfileId }, nowMs) {
  const pairs = new FriendsPairStore({ storage, localProfileId: senderProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, senderProfileId, recipientProfileId);
  const pair = snapshot?.pair;
  if (!pair || pair.blocked || pair.friendSinceMs === null || pair.changedAtMs > nowMs) return null;
  return pair.revision;
}

async function readMarker(tx, key) {
  const marker = await tx.getState(namespace, key);
  if (marker === null) return null;
  if (!Buffer.isBuffer(marker) || marker.length !== markerBytes ||
      ![markerVersion, fileRecoveryMarkerVersion, textMutationMarkerVersion, sharedPinMarkerVersion,
        sharedCommunityMarkerVersion].includes(marker[0])) {
    throw new Error('Invalid outgoing DM text marker');
  }
  const expiresAtMs = Number(marker.readBigUInt64BE(expiryOffset));
  const revision = Number(marker.readBigUInt64BE(revisionOffset));
  if (!isPositiveInteger(expiresAtMs) || !isPositiveInteger(revision)) throw new Error('Invalid outgoing DM text marker');
  return { marker, expiresAtMs, revision, fileRecovery: marker[0] === fileRecoveryMarkerVersion,
    textMutation: marker[0] === textMutationMarkerVersion, sharedPin: marker[0] === sharedPinMarkerVersion,
    sharedCommunity: marker[0] === sharedCommunityMarkerVersion };
}

function encodeMarker(messageId, digest, expiresAtMs, revision, type) {
  const record = Buffer.alloc(markerBytes);
  record[0] = type;
  record.write(messageId, 1, 32, 'hex');
  digest.copy(record, digestOffset);
  record.writeBigUInt64BE(BigInt(expiresAtMs), expiryOffset);
  record.writeBigUInt64BE(BigInt(revision), revisionOffset);
  return record;
}

function queueKey({ senderProfileId, senderDeviceId }) {
  return senderProfileId + '.' + senderDeviceId;
}

function queueEntry({ recipientProfileId, recipientDeviceId, envelopeId }) {
  return recipientProfileId + recipientDeviceId + envelopeId;
}

function queueAddress(owner, entry) {
  return { ...owner, recipientProfileId: entry.slice(0, 64), recipientDeviceId: entry.slice(64, 128),
    envelopeId: entry.slice(128) };
}

function invalidQueue() {
  return new Error('Invalid outgoing DM text queue');
}

async function currentFileRecovery(tx, address, messageId, nowMs) {
  return await tx.isIncomingFileRecoveryCurrent?.({ profileId: address.senderProfileId, peerId: address.recipientProfileId,
    messageId, requestEnvelopeId: address.envelopeId, sourceDeviceId: address.recipientDeviceId, nowMs }) === true;
}

async function readQueue(tx, owner) {
  const record = await tx.getState(queueNamespace, queueKey(owner));
  if (record === null) return [];
  if (!Buffer.isBuffer(record)) throw invalidQueue();
  const count = (record.length - 1) / queueEntryBytes;
  if (record[0] !== queueVersion || !Number.isInteger(count) ||
      count < 1 || count > maxQueueEntries) throw invalidQueue();
  const entries = [];
  let previous = '';
  for (let offset = 1; offset < record.length; offset += queueEntryBytes) {
    const entry = record.toString('hex', offset, offset + queueEntryBytes);
    if (entry <= previous || entry.startsWith(owner.senderProfileId)) throw invalidQueue();
    entries.push(entry);
    previous = entry;
  }
  return entries;
}

async function readPrepared(tx, storage, address, key, nowMs, allowSharedCommunity = false) {
  const staged = await readMarker(tx, key);
  if (!staged || staged.expiresAtMs <= nowMs || staged.revision !== await currentRevision(tx, storage, address, nowMs)) return null;
  // This control carries an independently revocable consent. The ordinary
  // queue cannot recheck that authority at the final network handoff.
  if (staged.sharedCommunity && !allowSharedCommunity) return null;
  if (staged.fileRecovery && !await currentFileRecovery(tx, address, staged.marker.toString('hex', 1, digestOffset), nowMs)) return null;
  if (!staged.fileRecovery && !staged.textMutation && !staged.sharedPin && !staged.sharedCommunity &&
      (await readTextDispatch(tx, address) === 'retired' || await isOutgoingTemporaryTextRetired(tx, address))) return null;
  const packet = await tx.getOutgoing(address);
  return packet ? { packet, staged } : null;
}

async function pendingDescriptor(tx, storage, owner, entry, nowMs, allowSharedCommunity = false) {
  const { address, key } = addressScope(queueAddress(owner, entry));
  const prepared = await readPrepared(tx, storage, address, key, nowMs, allowSharedCommunity);
  if (!prepared || prepared.packet.receiptDigest !== null) return null;
  return { address, messageId: prepared.staged.marker.toString('hex', 1, digestOffset),
    expiresAtMs: prepared.staged.expiresAtMs };
}

async function ensureQueued(tx, storage, address, nowMs) {
  let entries = await readQueue(tx, address);
  const entry = queueEntry(address);
  if (entries.includes(entry)) return true;
  if (entries.length === maxQueueEntries) {
    const pending = [];
    const owner = { senderProfileId: address.senderProfileId, senderDeviceId: address.senderDeviceId };
    for (const existing of entries) {
      if (await pendingDescriptor(tx, storage, owner, existing, nowMs, true)) pending.push(existing);
    }
    entries = pending;
    if (entries.length === maxQueueEntries) return false;
  }
  entries.push(entry);
  entries.sort();
  await tx.putState(queueNamespace, queueKey(address), Buffer.concat([Buffer.of(queueVersion), Buffer.from(entries.join(''), 'hex')]));
  return true;
}

// The trusted caller holds its device/route authorization outside this writer.
// requireCurrent only checks that held authorization and never opens a transaction.
async function stageOutgoingDMText({ storage, address: input, messageId, text, replyTo, allowReplyV2, expiresAtMs, requireCurrent,
  allowInitialPreKey = false, standbyDigest, temporaryWireDigest, now = Date.now, ordinaryPriority }) {
  if (!isPositiveInteger(expiresAtMs) || typeof requireCurrent !== 'function' || typeof now !== 'function' ||
      typeof allowInitialPreKey !== 'boolean') {
    throw new Error('Invalid outgoing DM text authorization');
  }
  if (replyTo !== undefined && allowReplyV2 !== true) return { status: 'unavailable' };
  const { address, key } = addressScope(input);
  const reply = replyTo === undefined ? undefined : readDMReplyReference(replyTo, messageId);
  const plaintext = encodeDMText(address, messageId, text, reply, standbyDigest, temporaryWireDigest);
  return stageOutgoingDMPacket({ storage, address, key, messageId, plaintext, expiresAtMs, requireCurrent, allowInitialPreKey, now,
    history: { text, reply }, ordinaryPriority });
}

async function stageOutgoingDMFileRecovery({ storage, address: input, recovery, requireCurrent, now = Date.now, ordinaryPriority }) {
  if (typeof requireCurrent !== 'function' || typeof now !== 'function') throw new Error('Invalid outgoing DM recovery authorization');
  const { address, key } = addressScope(input);
  const plaintext = encodeDMFileRecoveryRequest(address, recovery);
  return stageOutgoingDMPacket({ storage, address, key, messageId: recovery.messageId, plaintext,
    expiresAtMs: recovery.expiresAtMs, requireCurrent, allowInitialPreKey: false, now, type: fileRecoveryMarkerVersion,
    ordinaryPriority });
}

async function stageOutgoingDMTextMutation({ storage, address: input, mutation, binding, requireCurrent, now = Date.now,
  ordinaryPriority }) {
  if (typeof requireCurrent !== 'function' || typeof now !== 'function') throw new Error('Invalid outgoing DM text mutation');
  const { address, key } = addressScope(input);
  const plaintext = encodeDMTextMutation(address, mutation, binding);
  return stageOutgoingDMPacket({ storage, address, key, messageId: mutation.messageId, plaintext,
    expiresAtMs: mutation.expiresAtMs, requireCurrent, allowInitialPreKey: false, now, type: textMutationMarkerVersion,
    ordinaryPriority });
}

async function stageOutgoingDMSharedPin({ storage, address: input, sharedPin, binding, requireCurrent, now = Date.now,
  ordinaryPriority }) {
  if (typeof requireCurrent !== 'function' || typeof now !== 'function') throw new Error('Invalid outgoing Friends shared pin');
  const { address, key } = addressScope(input);
  const plaintext = encodeDMSharedPin(address, sharedPin, binding);
  return stageOutgoingDMPacket({ storage, address, key, messageId: sharedPin.messageId, plaintext,
    expiresAtMs: sharedPin.expiresAtMs, requireCurrent, allowInitialPreKey: false, now, type: sharedPinMarkerVersion,
    ordinaryPriority });
}

async function stageOutgoingDMSharedCommunity({ storage, address: input, action, episodeId,
  expiresAtMs, requireCurrent, authorize, now = Date.now, ordinaryPriority }) {
  if (typeof requireCurrent !== 'function' || typeof authorize !== 'function' ||
      typeof now !== 'function' || !isPositiveInteger(expiresAtMs)) {
    throw new Error('Invalid outgoing shared Community consent');
  }
  const { address, key } = addressScope(input);
  const plaintext = encodeSharedCommunityPeerEvent(address, { action, episodeId });
  const messageId = createHash('sha256').update(plaintext).digest('hex');
  return stageOutgoingDMPacket({ storage, address, key, messageId, plaintext,
    expiresAtMs, requireCurrent, authorize, allowInitialPreKey: false, now,
    type: sharedCommunityMarkerVersion, ordinaryPriority });
}

async function stageOutgoingDMPacket({ storage, address, key, messageId, plaintext, expiresAtMs, requireCurrent,
  allowInitialPreKey, now, history, type = markerVersion, ordinaryPriority, authorize }) {
  const digest = createHash('sha256').update(plaintext).digest();
  let observedAt = 0;
  function authorizedTime() {
    const at = now();
    if (!isPositiveInteger(at) || at < observedAt || at >= expiresAtMs || requireCurrent() !== true) {
      throw new OutgoingAuthorizationLost();
    }
    observedAt = at;
    return at;
  }

  try {
    return await withOrdinaryPriority(ordinaryPriority, () => storage.transaction(async tx => {
      const nowMs = authorizedTime();
      const revision = await currentRevision(tx, storage, address, nowMs);
      if (revision === null) return { status: 'unavailable' };
      if (authorize && await authorize(tx) !== true) return { status: 'unavailable' };
      if (type === fileRecoveryMarkerVersion && !await currentFileRecovery(tx, address, messageId, nowMs)) return { status: 'unavailable' };
      const expected = encodeMarker(messageId, digest, expiresAtMs, revision, type);
      const previous = await readMarker(tx, key);
      const packet = await tx.getOutgoing(address);
      if (previous || packet) {
        const at = authorizedTime();
        if (!previous?.marker.equals(expected) || !packet) return { status: 'unavailable' };
        // Backfill older packets when there is room. A full discovery index
        // leaves the original keyed retry valid.
        if (packet.receiptDigest === null) await ensureQueued(tx, storage, address, at);
        if (authorize && await authorize(tx) !== true) throw new OutgoingAuthorizationLost();
        authorizedTime();
        return { status: 'already-staged' };
      }
      if (typeof tx.encryptMessage !== 'function') return { status: 'unavailable' };
      if (history?.reply !== undefined && (typeof tx.hasOutgoingReplyTarget !== 'function' ||
          !await tx.hasOutgoingReplyTarget(address, messageId, history.reply))) return { status: 'unavailable' };
      if (!await ensureQueued(tx, storage, address, authorizedTime())) return { status: 'unavailable' };
      const sentAtMs = authorizedTime();
      const ciphertext = await tx.encryptMessage(address, plaintext, { requireWhisper: !allowInitialPreKey });
      await tx.saveOutgoing(address, ciphertext);
      await tx.insertState(namespace, key, expected);
      if (history) await recordTextPrepared(tx, address);
      if (history && tx.saveOutgoingHistory) {
        await tx.saveOutgoingHistory(address, { messageId, text: history.text, sentAtMs, expiresAtMs, replyTo: history.reply });
      }
      if (authorize && await authorize(tx) !== true) throw new OutgoingAuthorizationLost();
      authorizedTime();
      return { status: 'staged' };
    }));
  } catch (error) {
    if (error instanceof OutgoingAuthorizationLost) return { status: 'unavailable' };
    throw error;
  } finally {
    plaintext.fill(0);
  }
}

async function readStagedOutgoingDMTextFromTransaction(tx, { storage, address: input, nowMs, includeLogicalText = false }) {
  if (!isPositiveInteger(nowMs)) return null;
  const { address, key } = addressScope(input);
  const prepared = await readPrepared(tx, storage, address, key, nowMs);
  if (!prepared) return null;
  const { staged } = prepared;
  const logicalText = includeLogicalText && staged.marker[0] === markerVersion
    ? { messageId: staged.marker.toString('hex', 1, digestOffset), pairRevision: staged.revision } : undefined;
  return { ...prepared.packet, expiresAtMs: staged.expiresAtMs, ...(logicalText && { logicalText }) };
}

// Only the dedicated consent sender may read this marker. It supplies the
// current protected consent check again at every network handoff and retry.
async function readStagedOutgoingDMSharedCommunityFromTransaction(tx,
  { storage, address: input, nowMs, authorize }) {
  if (!isPositiveInteger(nowMs) || typeof authorize !== 'function') return null;
  const { address, key } = addressScope(input);
  const prepared = await readPrepared(tx, storage, address, key, nowMs, true);
  if (!prepared?.staged.sharedCommunity || await authorize(tx) !== true) return null;
  return { ...prepared.packet, expiresAtMs: prepared.staged.expiresAtMs };
}

// The index carries exact addresses. Ciphertext and authorization are resolved
// again by the existing submit path so a discovered page cannot authorize a send.
async function listStagedOutgoingDMText({ storage, senderProfileId, senderDeviceId, nowMs, limit = maxQueuePage, cursor = null }) {
  if (!isHexId(senderProfileId) || !isHexId(senderDeviceId) || !isPositiveInteger(nowMs) ||
      !Number.isInteger(limit) || limit < 1 || limit > maxQueuePage ||
      (cursor !== null && (typeof cursor !== 'string' || !/^[a-f0-9]{192}$/.test(cursor)))) throw invalidQueue();
  const owner = { senderProfileId, senderDeviceId };
  return storage.transaction(async tx => {
    const remaining = (await readQueue(tx, owner)).filter(entry => cursor === null || entry > cursor);
    const page = remaining.slice(0, limit);
    const items = [];
    for (const entry of page) {
      const descriptor = await pendingDescriptor(tx, storage, owner, entry, nowMs);
      if (descriptor !== null) items.push(descriptor);
    }
    return { items, nextCursor: remaining.length > limit ? page.at(-1) : null };
  });
}

// Read-only priority probe inside the caller's existing SQLCipher transaction.
// Every queued address is checked: a first page with no eligible row does not
// prove that a later page has no ordinary work.
async function hasPendingOutgoingDMTextFromTransaction(tx, { storage, senderProfileId, senderDeviceId, nowMs }) {
  if (!isHexId(senderProfileId) || !isHexId(senderDeviceId) || !isPositiveInteger(nowMs) ||
      typeof tx?.getState !== 'function' || typeof tx?.getOutgoing !== 'function') throw invalidQueue();
  const owner = { senderProfileId, senderDeviceId };
  for (const entry of await readQueue(tx, owner)) {
    if (await pendingDescriptor(tx, storage, owner, entry, nowMs)) return true;
  }
  return false;
}

async function countPendingOutgoingDMTextFromTransaction(tx, { storage, senderProfileId, senderDeviceId, recipientProfileId, nowMs }) {
  if (![senderProfileId, senderDeviceId, recipientProfileId].every(isHexId) ||
      recipientProfileId === senderProfileId || !isPositiveInteger(nowMs)) throw invalidQueue();
  const owner = { senderProfileId, senderDeviceId };
  let count = 0;
  for (const entry of await readQueue(tx, owner)) {
    if (!entry.startsWith(recipientProfileId)) continue;
    const { address, key } = addressScope(queueAddress(owner, entry));
    const prepared = await readPrepared(tx, storage, address, key, nowMs);
    if (prepared && !prepared.staged.fileRecovery && !prepared.staged.textMutation && !prepared.staged.sharedPin &&
        !prepared.staged.sharedCommunity && prepared.packet.receiptDigest === null) count++;
  }
  return count;
}

// This is historical evidence. It does not authorize sending an expired
// ciphertext or advancing its ratchet.
async function readOutgoingDMTextEvidenceFromTransaction(tx, input) {
  const { address, key } = addressScope(input);
  const stored = await readMarker(tx, key);
  const packet = stored && !stored.fileRecovery && !stored.textMutation && !stored.sharedPin &&
    !stored.sharedCommunity && await tx.getOutgoing(address);
  if (!packet) return null;
  return { messageId: stored.marker.toString('hex', 1, digestOffset), expiresAtMs: stored.expiresAtMs,
    ciphertextDigest: createHash('sha256').update(packet.ciphertext).digest('hex'), acknowledged: isHexId(packet.receiptDigest) };
}

module.exports = { stageOutgoingDMText, stageOutgoingDMFileRecovery, stageOutgoingDMTextMutation,
  stageOutgoingDMSharedPin, stageOutgoingDMSharedCommunity, readStagedOutgoingDMTextFromTransaction,
  readStagedOutgoingDMSharedCommunityFromTransaction, listStagedOutgoingDMText,
  hasPendingOutgoingDMTextFromTransaction,
  countPendingOutgoingDMTextFromTransaction, readOutgoingDMTextEvidenceFromTransaction };
