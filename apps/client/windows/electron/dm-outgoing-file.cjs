'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { encodeDMFileEnvelope, readDMFileGallery, dmFileGalleryDigest } = require('./dm-file-envelope.cjs');
const { encodeDMFilePreviewEnvelope, maxDMFilePreviewJPEGBytes } = require('./dm-file-preview-envelope.cjs');
const { readFriendsFileManifest } = require('./friends-file-manifest.cjs');
const { maxFileBytes, fileTagBytes } = require('./friends-file-crypto.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const markerNamespace = 'dm-outgoing-file';
const fileNamespace = 'dm-outgoing-file-core';
const indexNamespace = 'dm-outgoing-file-queue';
const recordVersion = 1;
const maxEntries = 128;
const maxPage = 40;
const maxPreviewCiphertextBytes = 40 * 1024;
const idPattern = /^[a-f0-9]{64}$/;
const entryPattern = /^[a-f0-9]{192}$/;
const isId = value => typeof value === 'string' && idPattern.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

class FileAuthorizationLost extends Error {}

function invalidIndex() {
  return new Error('Invalid outgoing Friends attachment index');
}

function ownerKey({ senderProfileId, senderDeviceId }) {
  return `${senderProfileId}.${senderDeviceId}`;
}

function entryKey({ recipientProfileId, recipientDeviceId, envelopeId }) {
  return recipientProfileId + recipientDeviceId + envelopeId;
}

function physicalKey(address) {
  return `${ownerKey(address)}.${address.recipientProfileId}.${address.recipientDeviceId}.${address.envelopeId}`;
}

function addressFromEntry(owner, entry) {
  return { ...owner, recipientProfileId: entry.slice(0, 64), recipientDeviceId: entry.slice(64, 128), envelopeId: entry.slice(128) };
}

function validEntry(owner, value) {
  return typeof value === 'string' && entryPattern.test(value) && !value.startsWith(owner.senderProfileId);
}

async function readIndex(tx, owner) {
  const encoded = await tx.getState(indexNamespace, ownerKey(owner));
  if (encoded === null) return [];
  if (!Buffer.isBuffer(encoded) || encoded.length > 2 + maxEntries * 195) throw invalidIndex();
  let entries;
  try { entries = JSON.parse(encoded.toString('utf8')); } catch { throw invalidIndex(); }
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > maxEntries ||
      entries.some((entry, index) => !validEntry(owner, entry) || index > 0 && entry <= entries[index - 1])) throw invalidIndex();
  return entries;
}

async function currentRevision(tx, storage, address, nowMs) {
  const pairs = new FriendsPairStore({ storage, localProfileId: address.senderProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, address.senderProfileId, address.recipientProfileId);
  const pair = snapshot?.pair;
  return pair && !pair.blocked && pair.friendSinceMs !== null && pair.changedAtMs <= nowMs ? pair.revision : null;
}

function queueDescriptor({ manifest, binding }) {
  return { fileId: manifest.file.fileId, messageId: manifest.file.messageId, originAuthorization: manifest.file.originAuthorization,
    ciphertextBytes: manifest.ciphertextBytes, ciphertextDigest: manifest.ciphertextDigest,
    recipientAuthorization: binding.recipientAuthorization, reference: binding.reference,
    ...(binding.group && { groupDigest: dmFileGalleryDigest(binding.group) }) };
}

async function readMarker(tx, address) {
  const encoded = await tx.getState(markerNamespace, physicalKey(address));
  if (encoded === null) return null;
  if (!Buffer.isBuffer(encoded) || encoded.length > 2048) throw invalidIndex();
  let marker;
  try { marker = JSON.parse(encoded.toString('utf8')); } catch { throw invalidIndex(); }
  if (marker?.version !== recordVersion || !positive(marker.revision) || !isId(marker.intentDigest) || !isId(marker.packetDigest)) {
    throw invalidIndex();
  }
  if (Object.hasOwn(marker, 'preview') && marker.preview !== true) throw invalidIndex();
  const { descriptor } = marker;
  const { fileId, messageId, originAuthorization, ciphertextBytes, ciphertextDigest, recipientAuthorization, reference, groupDigest } = descriptor ?? {};
  const { relayId, generationId, objectId, routeRevision, expiresAtMs } = reference ?? {};
  if (![fileId, messageId, originAuthorization, ciphertextDigest, recipientAuthorization, relayId, generationId, objectId].every(isId) ||
      !Number.isSafeInteger(ciphertextBytes) || ciphertextBytes < fileTagBytes || ciphertextBytes > maxFileBytes + fileTagBytes ||
      !positive(routeRevision) || !positive(expiresAtMs) || (groupDigest !== undefined && !isId(groupDigest))) throw invalidIndex();
  const canonical = { version: recordVersion, revision: marker.revision, intentDigest: marker.intentDigest, packetDigest: marker.packetDigest,
    descriptor: { fileId, messageId, originAuthorization, ciphertextBytes, ciphertextDigest, recipientAuthorization,
      reference: { relayId, generationId, objectId, routeRevision, expiresAtMs }, ...(groupDigest && { groupDigest }) },
    ...(marker.preview && { preview: true }) };
  if (!encoded.equals(Buffer.from(JSON.stringify(canonical)))) throw invalidIndex();
  return canonical;
}

async function readPrepared(tx, storage, address, nowMs) {
  const marker = await readMarker(tx, address);
  if (marker === null || marker.descriptor.reference.expiresAtMs <= nowMs ||
      marker.revision !== await currentRevision(tx, storage, address, nowMs)) return null;
  const packet = await tx.getOutgoing(address);
  if (!packet || digest(packet.ciphertext) !== marker.packetDigest) throw invalidIndex();
  return { ...packet, descriptor: marker.descriptor, ...(marker.preview && { preview: true }) };
}

async function pendingDescriptor(tx, storage, owner, entry, nowMs) {
  const address = addressFromEntry(owner, entry);
  const prepared = await readPrepared(tx, storage, address, nowMs);
  return prepared?.receiptDigest === null ? { address, ...prepared.descriptor, ...(prepared.preview && { preview: true }) } : null;
}

async function includePending(tx, storage, address, nowMs) {
  let entries = await readIndex(tx, address);
  const entry = entryKey(address);
  if (entries.includes(entry)) throw invalidIndex();
  if (entries.length === maxEntries) {
    const owner = { senderProfileId: address.senderProfileId, senderDeviceId: address.senderDeviceId };
    const active = [];
    for (const existing of entries) {
      if (await pendingDescriptor(tx, storage, owner, existing, nowMs)) active.push(existing);
    }
    entries = active;
    if (entries.length === maxEntries) return false;
  }
  entries.push(entry);
  entries.sort();
  await tx.putState(indexNamespace, ownerKey(address), Buffer.from(JSON.stringify(entries)));
  return true;
}

// Trusted main supplies exact live route/device authority and positive v3
// recipient support. The read-only sealed verifier checks the persisted file
// in this writer transaction. Callers independently verify bytes at egress.
async function stageOutgoingDMFile({ storage, address: input, manifest: rawManifest, binding: rawBinding,
  requireCurrent, supportsRecipient, verifySealed, previewJPEG, supportsPreview, allowPreviewReplay, trackHistory = false, now = Date.now }) {
  if ([requireCurrent, supportsRecipient, verifySealed, now].some(callback => typeof callback !== 'function') ||
      [supportsPreview, allowPreviewReplay].some(callback => callback !== undefined && typeof callback !== 'function')) {
    throw new Error('Invalid outgoing Friends attachment authorization');
  }
  const address = copyDMAddress(input);
  const manifest = readFriendsFileManifest(rawManifest);
  const plaintext = encodeDMFileEnvelope(address, manifest, rawBinding);
  const jpeg = supportsPreview && Buffer.isBuffer(previewJPEG) && previewJPEG.length <= maxDMFilePreviewJPEGBytes
    ? Buffer.from(previewJPEG) : null;
  let previewEnvelope;
  try {
    // Encoding validates the exact fields. Copy the route before awaiting any
    // authorization, file read or storage operation.
    const { relayId, generationId, objectId, routeRevision, expiresAtMs } = rawBinding.reference;
    const binding = Object.freeze({ recipientAuthorization: rawBinding.recipientAuthorization,
      reference: Object.freeze({ relayId, generationId, objectId, routeRevision, expiresAtMs }),
      ...(rawBinding.group && { group: readDMFileGallery(rawBinding.group, manifest) }) });
    const scope = Object.freeze({ address, manifest, binding });
    const descriptor = queueDescriptor(scope);
    const previewScope = Object.freeze({ address, reference: binding.reference, recipientAuthorization: binding.recipientAuthorization });
    const canPreview = () => supportsPreview?.(previewScope) === true;
    const intentDigest = digest(plaintext);
    const coreBytes = Buffer.from(JSON.stringify(manifest));
    const coreDigest = Buffer.from(digest(coreBytes), 'hex');
    coreBytes.fill(0);
    const fileKey = `${address.senderProfileId}.${manifest.file.fileId}`;
    let observed = 0;
    function authorizedTime() {
      const at = now();
      if (!positive(at) || at < observed || at >= binding.reference.expiresAtMs ||
          requireCurrent(scope) !== true || supportsRecipient(scope) !== true) throw new FileAuthorizationLost();
      observed = at;
      return at;
    }

    authorizedTime();
    return await storage.transaction(async tx => {
      const revision = await currentRevision(tx, storage, address, authorizedTime());
      if (revision === null) return { status: 'unavailable' };
      const key = physicalKey(address);
      const previous = await readMarker(tx, address);
      const packet = await tx.getOutgoing(address);
      const storedCore = await tx.getState(fileNamespace, fileKey);
      if (storedCore !== null && (!Buffer.isBuffer(storedCore) || !storedCore.equals(coreDigest))) return { status: 'unavailable' };
      const retry = previous !== null || packet !== null;
      if (retry && (!storedCore || !previous || !packet || previous.revision !== revision ||
          previous.intentDigest !== intentDigest || previous.packetDigest !== digest(packet.ciphertext) ||
          JSON.stringify(previous.descriptor) !== JSON.stringify(descriptor))) return { status: 'unavailable' };

      authorizedTime();
      if (await verifySealed(scope, tx) !== true) return { status: 'unavailable' };
      const at = authorizedTime();
      if (retry) return { status: !previous.preview || allowPreviewReplay?.(previewScope) === true ? 'already-staged' : 'unavailable' };
      if (jpeg && canPreview()) {
        try {
          previewEnvelope = encodeDMFilePreviewEnvelope(address, plaintext, { originAuthorization: manifest.file.originAuthorization,
            recipientAuthorization: binding.recipientAuthorization, reference: binding.reference }, jpeg);
        } catch (error) {
          if (error?.code !== 'DM_FILE_PREVIEW_ENVELOPE_INVALID') throw error;
        }
      }
      if (typeof tx.encryptMessage !== 'function' || !await includePending(tx, storage, address, at)) return { status: 'unavailable' };
      authorizedTime();
      const ciphertext = await tx.encryptMessage(address, previewEnvelope ?? plaintext, { requireWhisper: true });
      authorizedTime();
      if (previewEnvelope && (!canPreview() || !Buffer.isBuffer(ciphertext) || !ciphertext.length ||
          ciphertext.length > maxPreviewCiphertextBytes)) throw new FileAuthorizationLost();
      await tx.saveOutgoing(address, ciphertext);
      if (trackHistory) await tx.linkOutgoingFileHistoryTransfer(address, { messageId: manifest.file.messageId,
        expiresAtMs: binding.reference.expiresAtMs });
      if (storedCore === null) await tx.insertState(fileNamespace, fileKey, coreDigest);
      await tx.insertState(markerNamespace, key, Buffer.from(JSON.stringify({ version: recordVersion,
        revision, intentDigest, packetDigest: digest(ciphertext), descriptor, ...(previewEnvelope && { preview: true }) })));
      authorizedTime();
      if (previewEnvelope && !canPreview()) throw new FileAuthorizationLost();
      return { status: 'staged' };
    });
  } catch (error) {
    if (error instanceof FileAuthorizationLost) return { status: 'unavailable' };
    throw error;
  } finally {
    jpeg?.fill(0);
    previewEnvelope?.fill(0);
    plaintext.fill(0);
  }
}

// Discovery and keyed reads are internal queue operations. They carry no
// attachment key and confer no network authority on the caller.
async function readStagedOutgoingDMFileFromTransaction(tx, { storage, address: input, nowMs, allowPreviewReplay }) {
  if (!positive(nowMs)) return null;
  const address = copyDMAddress(input);
  if (address.senderProfileId === address.recipientProfileId) return null;
  const prepared = await readPrepared(tx, storage, address, nowMs);
  if (prepared?.preview) {
    const { reference, recipientAuthorization } = prepared.descriptor;
    if (allowPreviewReplay?.(Object.freeze({ address, reference: Object.freeze(reference), recipientAuthorization })) !== true) {
      prepared.ciphertext.fill(0);
      return null;
    }
  }
  return prepared;
}

// Recovery uses the archived addressed packet as evidence of the original
// offer. Current route and friendship checks belong to the recovery caller.
async function readExpiredOutgoingDMFileFromTransaction(tx, { address: input, nowMs }) {
  if (!positive(nowMs)) return null;
  const address = copyDMAddress(input);
  if (address.senderProfileId === address.recipientProfileId) return null;
  const marker = await readMarker(tx, address);
  if (marker === null || marker.descriptor.reference.expiresAtMs > nowMs) return null;
  const packet = await tx.getOutgoing(address);
  try {
    if (!packet || digest(packet.ciphertext) !== marker.packetDigest) throw invalidIndex();
    if (packet.receiptDigest !== null) return null;
    const core = await tx.getState(fileNamespace, `${address.senderProfileId}.${marker.descriptor.fileId}`);
    if (!Buffer.isBuffer(core) || core.length !== 32) throw invalidIndex();
    return { ...marker.descriptor, manifestDigest: core.toString('hex'), pairRevision: marker.revision };
  } finally {
    packet?.ciphertext.fill(0);
  }
}

async function listStagedOutgoingDMFiles({ storage, senderProfileId, senderDeviceId, nowMs, limit = maxPage, cursor = null }) {
  const owner = { senderProfileId, senderDeviceId };
  if (![senderProfileId, senderDeviceId].every(isId) || !positive(nowMs) || !Number.isInteger(limit) || limit < 1 || limit > maxPage ||
      (cursor !== null && !validEntry(owner, cursor))) throw invalidIndex();
  return storage.transaction(async tx => {
    const entries = (await readIndex(tx, owner)).filter(entry => cursor === null || entry > cursor);
    const page = entries.slice(0, limit);
    const items = [];
    for (const entry of page) {
      const item = await pendingDescriptor(tx, storage, owner, entry, nowMs);
      if (item !== null) items.push(item);
    }
    return { items, nextCursor: entries.length > limit ? page.at(-1) : null };
  });
}

module.exports = { stageOutgoingDMFile, readStagedOutgoingDMFileFromTransaction, readExpiredOutgoingDMFileFromTransaction,
  listStagedOutgoingDMFiles };
