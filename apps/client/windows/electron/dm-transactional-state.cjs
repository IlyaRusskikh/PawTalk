'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { createHash } = require('node:crypto');
const { messageQuotePreview } = require('../../../../shared/chat-format.mjs');
const { setImmediate: yieldToEventLoop } = require('node:timers/promises');
const { readOutgoingHistoryRecord, addOutgoingHistoryTransfer, outgoingAcceptanceKey, projectOutgoingDelivery, outgoingRelayStorageNamespace, readOutgoingRelayStorage,
  createOutgoingFileHistoryRecord, addOutgoingFileHistoryTransfer, outgoingFileHistoryHasRetryCapacity, outgoingHistoryBody,
  createRetryTextHistoryRecord, createPendingTextHistoryRecord, rewriteOutgoingTextHistory, readTextDispatch, retireTextDispatch, matchesTextRetryOrigin,
  textRetryOriginKey, retryOriginNamespace, outgoingTextHistoryHasRetryCapacity,
  maxOutgoingHistoryRecordBytes } = require('./dm-outgoing-history.cjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { isOutgoingTemporaryTextRetired } = require('./dm-temporary-text-packet.cjs');
const { readTextChange, readTextMutation, maxTextMutationRevision } = require('./dm-text-mutation.cjs');
const { readDMReadReceiptEvidenceFromTransaction } = require('./dm-read-receipt.cjs');
const { readFriendsReadReceiptAuthorization } = require('./friends-read-receipt-preferences.cjs');
const { encodeStoredReplyReference, decodeStoredReplyReference } = require('./dm-reply-reference.cjs');
const { projectHistoryAttachment } = require('./dm-history-attachment.cjs');
const { maxFileBytes, fileTagBytes } = require('./friends-file-crypto.cjs');
const { readFriendsHistoryTransferRows, isFriendsChronologicalCursor } = require('./friends-history-transfer.cjs');
const { readArchivedFriendsAttachment, useArchivedFriendsAttachment, maxArchivedAttachmentBytes,
  projectArchivedFriendsGallery, projectFriendsGalleryDescriptor } =
  require('./friends-history-attachment-transfer.cjs');
const { hasDMIncomingFileGroupMember, stageArchivedFriendsFileGroup, verifyArchivedFriendsFileGroup,
  stageArchivedFriendsPreviewGallery } = require('./dm-incoming-file-group.cjs');
const { readOwnPreviewTransfer } = require('./friends-own-preview-transfer.cjs');
const { dmFileManifestDigest } = require('./dm-file-envelope.cjs');

const previewHistoryLimit = 8;

const activeStore = new AsyncLocalStorage();
const ownedConnections = new WeakSet();
const maxTextBytes = 64 * 1024;
const maxImportedHistoryBytes = maxTextBytes + 512;
const maxImportedAttachmentBytes = Math.ceil(maxArchivedAttachmentBytes * 4 / 3) + 8192;
const maxImportedGalleryMetadataBytes = 8192;
const maxImportedPreviewBytes = 20 * 1024;
const maxEnvelopeBytes = 256 * 1024;
const maxStateBytes = 1024 * 1024;
const historyPageLimit = 40;
const historyClearBatchSize = 25;
const incomingTextCopyBytes = 144;
const maxIncomingTextCopies = 10;
const maxManagedMedia = 4096;
const maxMediaPerMessage = 100;
const maxMediaDescriptorBytes = 512;
const maxDateMs = 8_640_000_000_000_000;
const hexId = /^[a-f0-9]{64}$/;
const bookmarkMarker = Buffer.from([1]);
const interactiveEnvelopeNamespace = 'friends-interactive-envelope';
const interactiveHistoryNamespace = 'friends-interactive-history-row';

function identifier(value) {
  if (typeof value !== 'string' || !hexId.test(value)) throw new Error('Invalid DM storage identifier');
  return value;
}

function blob(value, maximum, minimum = 1) {
  if (!Buffer.isBuffer(value) || value.length < minimum || value.length > maximum) {
    throw new Error('Invalid DM storage record');
  }
  return value;
}

function addressKey(address) {
  return [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
    address.recipientDeviceId, address.envelopeId].map(identifier).join('.');
}

function reverseAddress(address) {
  return {
    envelopeId: address.envelopeId,
    senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
    recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId,
  };
}

function reverseAddressKey(address) {
  return addressKey(reverseAddress(address));
}

function interactiveEnvelopeKey(address) {
  // Preserve the addressed record's existing local key layout.
  const key = [address.envelopeId, address.senderProfileId, address.senderDeviceId,
    address.recipientProfileId, address.recipientDeviceId].map(identifier).join('.');
  if (key.length !== 324) throw new Error('Invalid DM interactive address');
  return stateKey(interactiveEnvelopeNamespace, key);
}

function logicalMessageKey(address, messageId) {
  return 'message.' + [address.senderProfileId, address.recipientProfileId, messageId].map(identifier).join('.');
}

function incomingFileDownloadKeys(logical) {
  return { awaiting: 'file-pending.' + logical, expiry: 'file-pending-expiry.' + logical, request: 'file-download.' + logical,
    recovery: 'file-recovery.' + logical };
}

function validHistoryTime(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= maxDateMs;
}

function validDownloadPair(pair) {
  return Number.isSafeInteger(pair?.pairRevision) && pair.pairRevision > 0 && validHistoryTime(pair.friendSinceMs);
}

function replyKey(address, messageId) {
  return stateKey('dm-text-reply', logicalMessageKey(address, messageId));
}

function activityHeadKey(profileId) {
  return 'history-activity-head.' + profileId;
}

function inboxKeys({ recipientProfileId, senderProfileId }) {
  const pair = recipientProfileId + '.' + senderProfileId;
  return { head: 'history-head.' + pair, recent: 'history.' + pair + '.', order: 'history-order.' + pair + '.',
    legacy: 'message.' + senderProfileId + '.' + recipientProfileId + '.', readThrough: 'history-read.' + pair,
    activityHead: activityHeadKey(recipientProfileId), activity: 'history-activity.' + pair,
    receivedAt: 'history-received-at.' + pair + '.', deleted: 'history-deleted.' + pair + '.',
    indexedDeletion: 'history-deleted-index.' + pair, bookmark: 'bookmark.' + pair + '.',
    readReceiptWindow: 'read-receipt-window.' + pair, readReceiptCopies: 'read-receipt-copies.' + pair + '.',
    media: 'friends-media-locator.' + pair + '.incoming.' };
}

function mediaDescriptor({ name, ciphertextBytes, ciphertextDigest }) {
  if (typeof name !== 'string' || !/^(?:received-)?[a-f0-9]{64}\.sealed$/.test(name) ||
      !name.endsWith('.sealed') || typeof ciphertextDigest !== 'string' || ciphertextDigest.length !== 64 ||
      !Number.isSafeInteger(ciphertextBytes) || ciphertextBytes < fileTagBytes ||
      ciphertextBytes > maxFileBytes + fileTagBytes) throw new Error('Invalid Friends media descriptor');
  return { name, ciphertextBytes, ciphertextDigest: identifier(ciphertextDigest) };
}

function encodeMediaRecord(value) {
  return Buffer.from(JSON.stringify(value));
}

function exactMediaDescriptor(left, right) {
  return left.name === right.name && left.ciphertextBytes === right.ciphertextBytes &&
    left.ciphertextDigest === right.ciphertextDigest;
}

function contentDigest(content) {
  return createHash('sha256').update(content).digest();
}

function sequenceNumber(value) {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number <= 0) throw new Error('Invalid DM history sequence');
  return number;
}

function sequenceSuffix(sequence) {
  return String(sequence).padStart(16, '0');
}

function historyBody(content) {
  const value = JSON.parse(content.toString('utf8'));
  if (typeof value === 'string' && value.length > 0 && Buffer.from(JSON.stringify(value)).equals(content)) {
    return { text: value };
  }
  const attachment = projectHistoryAttachment(value?.attachment);
  if (!Buffer.from(JSON.stringify({ attachment })).equals(content)) {
    throw new Error('Invalid DM history text');
  }
  return { text: attachment.name, attachment };
}

function historyCursor(cursor) {
  if (cursor === null) return { phase: 'recent', before: '' };
  if (cursor?.phase === 'recent') {
    if (typeof cursor.before !== 'string' || !/^\d{16}$/.test(cursor.before)) throw new Error('Invalid DM history cursor');
    sequenceNumber(cursor.before);
  } else if (cursor?.phase === 'legacy') {
    if (cursor.before !== '') identifier(cursor.before);
  } else throw new Error('Invalid DM history cursor');
  return { phase: cursor.phase, before: cursor.before };
}

function stateKey(namespace, key) {
  if (typeof namespace !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(namespace) ||
    typeof key !== 'string' || !/^[A-Za-z0-9._:-]{1,400}$/.test(key)) {
    throw new Error('Invalid DM cryptographic state key');
  }
  return 'state.' + namespace + '.' + key;
}

// A native connection owns the encrypted database and exposes fixed record
// operations. Every request is queued within one SQLite writer transaction.
function openTransaction(connection, profileId) {
  let accepting = true;
  let commands = Promise.resolve();
  const hasInboxHistory = profileId !== null && typeof connection.listInbox === 'function';
  const hasTimeline = hasInboxHistory && typeof connection.listConversationTimeline === 'function';
  const media = profileId === null ? null : {
    owner: 'friends-media-owner.' + profileId + '.',
    queue: 'friends-media-delete.' + profileId + '.',
    count: 'friends-media-count.' + profileId,
    head: 'friends-media-head.' + profileId,
    through: 'friends-media-through.' + profileId,
  };

  function run(operation, cleanup) {
    let result = commands.then(operation);
    if (cleanup) result = result.finally(cleanup);
    // Keep the failure in the command chain even if the caller catches it.
    // The store cannot commit a later operation after a failed one.
    commands = result;
    commands.catch(() => {});
    return result;
  }

  async function read(key, maximum, minimum = 1) {
    const value = await connection.get(key);
    return value === null ? null : Buffer.from(blob(value, maximum, minimum));
  }

  async function hasIncomingFile(key) {
    const value = await connection.get('in-file.' + key);
    if (value === null) return false;
    blob(value, maxStateBytes).fill(0);
    return true;
  }

  async function hasInteractiveEnvelope(key) {
    const value = await connection.get(key);
    if (value === null) return false;
    blob(value, maxStateBytes).fill(0);
    return true;
  }

  function unreadKeys(owner, peerId) {
    if (profileId === null || identifier(owner) !== profileId || peerId === owner) {
      throw new Error('Wrong DM unread profile or peer');
    }
    return inboxKeys({ recipientProfileId: owner, senderProfileId: identifier(peerId) });
  }

  function timelineKeys(owner, peerId) {
    const incoming = unreadKeys(owner, peerId);
    const pair = owner + '.' + peerId;
    return { incoming, head: 'timeline-head.' + pair, base: 'timeline-base.' + pair,
      inboxHead: 'timeline-inbox-head.' + pair, cleared: 'timeline-cleared.' + pair,
      outgoingDeleted: 'outgoing-history-deleted.' + pair + '.',
      outgoingUnstagedRetired: 'outgoing-unstaged-retired.' + pair + '.',
      outgoingExpiredDraft: 'outgoing-expired-draft.' + pair + '.',
      outgoingBookmark: 'outmarks.' + pair + '.',
      outgoingFileExpired: 'outgoing-file-expired.' + pair + '.',
      outgoingFileRetried: 'outgoing-file-retried.' + pair + '.',
      outgoingMedia: 'friends-media-locator.' + pair + '.outgoing.',
      interactiveRevision: 'interactive-history-revision.' + pair,
      interactiveChanges: 'interactive-history-change.' + pair + '.',
      readReceiptRevision: 'read-receipt-history-revision.' + pair,
      readReceiptChanges: 'read-receipt-history-change.' + pair + '.',
      textMutationRevision: 'text-mutation-history-revision.' + pair,
      textMutationChanges: 'text-mutation-history-change.' + pair + '.',
      imported: 'imported-history.' + pair + '.', importedDeleted: 'imported-history-deleted.' + pair + '.',
      importedPeer: 'imported-history-peer.' + owner + '.' + peerId, owner, peerId,
      index: 'timeline.' + pair + '.', outgoing: 'outgoing-history.' + pair + '.' };
  }

  function interactiveHistoryKey(owner, peerId, direction, messageId) {
    if (direction !== 'incoming' && direction !== 'outgoing') throw new Error('Invalid interactive DM history direction');
    return stateKey(interactiveHistoryNamespace, [identifier(owner), identifier(peerId), direction, identifier(messageId)].join('.'));
  }

  function textMutationKey(owner, peerId, direction, messageId) {
    return stateKey('dm-text-mutation-history', [identifier(owner), identifier(peerId), direction, identifier(messageId)].join('.'));
  }

  function incomingTextAuthorKey(owner, peerId, messageId) {
    return stateKey('dm-incoming-text-author', [identifier(owner), identifier(peerId), identifier(messageId)].join('.'));
  }

  function outgoingTextMutationOrigin(owner, peerId, messageId) {
    return stateKey('dm-text-mutation-origin', [identifier(owner), identifier(peerId), identifier(messageId)].join('.'));
  }

  function sharedPinTextKey(owner, peerId, authorProfileId, messageId) {
    if (authorProfileId !== owner && authorProfileId !== peerId) throw new Error('Invalid Friends shared pin author');
    return stateKey('dm-shared-pin-text', [identifier(owner), identifier(peerId), identifier(authorProfileId), identifier(messageId)].join('.'));
  }

  async function readTextMutationFact(key) {
    const record = await read(key, 98, 98);
    if (record === null) return null;
    if (record[0] > 1 || record[1] < 1 || record[1] > maxTextMutationRevision) throw new Error('Invalid DM text mutation history');
    return { deleted: record[0] === 1, revision: record[1], authorDeviceId: record.toString('hex', 2, 34),
      originalDigest: record.subarray(34, 66), fingerprint: record.subarray(66) };
  }

  async function recordTextMutation(timeline, key, previous, authorDeviceId, originalDigest, change, messageId, direction) {
    const fingerprint = contentDigest(Buffer.from(JSON.stringify(change)));
    if (previous?.authorDeviceId !== undefined && previous.authorDeviceId !== authorDeviceId) throw new Error('Conflicting DM text author');
    if (previous?.revision === change.revision) {
      if (!previous.fingerprint.equals(fingerprint)) throw new Error('Conflicting authenticated DM text revision');
      return false;
    }
    if (previous?.deleted || (previous && change.action !== 'delete' && change.revision < previous.revision)) return false;
    const record = Buffer.concat([Buffer.of(change.action === 'delete' ? 1 : 0, change.revision),
      Buffer.from(authorDeviceId, 'hex'), previous?.originalDigest ?? originalDigest, fingerprint]);
    await connection.put(key, record, previous === null);
    await appendTimelineChange(timeline, timeline.textMutationRevision, timeline.textMutationChanges,
      Buffer.concat([Buffer.of(direction === 'outgoing' ? 1 : 0), Buffer.from(messageId, 'hex')]));
    return true;
  }

  async function hasInteractiveHistory(key) {
    const marker = await read(key, 1, 1);
    if (marker !== null && !marker.equals(bookmarkMarker)) throw new Error('Invalid interactive DM history marker');
    return marker !== null;
  }

  async function retainReplyReference(address, messageId, reply, logicalExists) {
    const key = replyKey(address, messageId);
    const saved = await read(key, 33, 33);
    if (logicalExists) {
      if (saved === null ? reply !== null : reply === null || !saved.equals(reply)) throw new Error('Conflicting DM logical reply');
    } else {
      if (saved !== null) throw new Error('Orphaned DM logical reply');
      if (reply !== null) await connection.put(key, reply, true);
    }
  }

  async function replyTargetBody(timeline, owner, peerId, { direction, messageId }) {
    if (direction === 'outgoing') {
      const raw = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
      if (raw === null || await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) return null;
      const { text, attachment, pendingText } = readOutgoingHistoryRecord(raw, owner, peerId);
      return pendingText ? null : { text, ...(attachment && { attachment }) };
    }
    const raw = await read(timeline.incoming.legacy + messageId, maxTextBytes);
    if (raw === null || await read(timeline.incoming.deleted + messageId, 32, 32) !== null) return null;
    return historyBody(raw);
  }

  async function projectReply(timeline, owner, peerId, item) {
    const outgoing = item.direction === 'outgoing';
    const scope = outgoing ? { senderProfileId: owner, recipientProfileId: peerId }
      : { senderProfileId: peerId, recipientProfileId: owner };
    const raw = await read(replyKey(scope, item.messageId), 33, 33);
    if (raw === null) return item;
    const reference = decodeStoredReplyReference(raw, item.messageId, outgoing);
    const body = await replyTargetBody(timeline ?? timelineKeys(owner, peerId), owner, peerId, reference);
    const replyTo = body === null ? { ...reference, status: 'unavailable' }
      : { ...reference, status: 'available', preview: messageQuotePreview(body.text, Boolean(body.attachment)),
        ...(body.attachment && { attachment: true }) };
    return { ...item, replyTo };
  }

  function importedHistoryKeys(timeline, direction, messageId) {
    const outgoing = direction === 'outgoing';
    const importedId = direction + '.' + messageId;
    return {
      local: (outgoing ? timeline.outgoing : timeline.incoming.legacy) + messageId,
      localDeleted: (outgoing ? timeline.outgoingDeleted : timeline.incoming.deleted) + messageId,
      imported: timeline.imported + importedId,
      attachment: timeline.imported + 'attachment.' + importedId,
      attachmentMetadata: timeline.imported + 'attachment-meta.' + importedId,
      attachmentGallery: timeline.imported + 'attachment-gallery.' + importedId,
      attachmentPreview: timeline.imported + 'attachment-preview.' + importedId,
      importedDeleted: timeline.importedDeleted + importedId,
    };
  }

  // These calls are already in the imported-history transaction's guarded
  // writer. An own-device history copy must not reserve IDs for live delivery.
  const archivedGalleryState = {
    getState: (namespace, key) => read(stateKey(`archive-${namespace}`, key), maxStateBytes),
    putState: (namespace, key, bytes) => connection.put(stateKey(`archive-${namespace}`, key), blob(bytes, maxStateBytes), false),
    insertState: (namespace, key, bytes) => connection.put(stateKey(`archive-${namespace}`, key), blob(bytes, maxStateBytes), true),
  };

  function hasLiveGalleryMember(address, messageId) {
    return hasDMIncomingFileGroupMember({ getState: (namespace, key) => read(stateKey(namespace, key), 32, 32) }, address, messageId);
  }

  async function readVisibleImportedHistory(timeline, direction, messageId) {
    const keys = importedHistoryKeys(timeline, direction, messageId);
    const data = await read(keys.imported, maxImportedHistoryBytes);
    const deleted = await read(keys.importedDeleted, 1, 1);
    if (deleted !== null) {
      if (data !== null || !deleted.equals(bookmarkMarker)) throw new Error('Invalid imported DM history tombstone');
      return null;
    }
    if (data === null) return undefined;
    if (await connection.get(keys.local) !== null || await read(keys.localDeleted, 32, 32) !== null) return null;
    const [record] = readFriendsHistoryTransferRows([JSON.parse(data.toString('utf8'))]);
    if (record.direction !== direction || record.messageId !== messageId || !Buffer.from(JSON.stringify(record)).equals(data)) {
      throw new Error('Invalid imported DM history row');
    }
    const metadata = await read(keys.attachmentMetadata, 1024);
    const galleryBytes = await read(keys.attachmentGallery, maxImportedGalleryMetadataBytes);
    const previewBytes = await read(keys.attachmentPreview, maxImportedPreviewBytes);
    if (metadata === null) {
      if (galleryBytes !== null || previewBytes !== null) throw new Error('Missing archived Friends attachment metadata');
      return record;
    }
    const attachment = projectHistoryAttachment(JSON.parse(metadata.toString('utf8')));
    if (record.text !== attachment.name || !Buffer.from(JSON.stringify(attachment)).equals(metadata)) {
      throw new Error('Invalid imported DM attachment metadata');
    }
    if (previewBytes !== null) {
      const preview = readOwnPreviewTransfer(JSON.parse(previewBytes.toString('utf8')),
        { profileId: timeline.owner, peerId: timeline.peerId, direction, messageId });
      if (!Buffer.from(JSON.stringify(preview)).equals(previewBytes) ||
          JSON.stringify(preview.row) !== JSON.stringify(record) ||
          JSON.stringify(preview.metadata) !== JSON.stringify(attachment)) {
        throw new Error('Diverged imported Friends preview');
      }
      const projectedGroup = galleryBytes === null ? null : projectArchivedFriendsGallery(JSON.parse(galleryBytes.toString('utf8')));
      if (JSON.stringify(preview.group ?? null) !== JSON.stringify(projectedGroup)) {
        throw new Error('Diverged imported Friends preview gallery');
      }
    }
    if (galleryBytes === null) return { ...record, attachment, ...(previewBytes !== null && { attachmentThumbnailAvailable: true }) };
    const attachmentGroup = projectArchivedFriendsGallery(JSON.parse(galleryBytes.toString('utf8')));
    if (!['image', 'video'].includes(attachment.kind) || !Buffer.from(JSON.stringify(attachmentGroup)).equals(galleryBytes)) {
      throw new Error('Invalid imported DM gallery metadata');
    }
    return { ...record, attachment, attachmentGroup, ...(previewBytes !== null && { attachmentThumbnailAvailable: true }) };
  }

  async function projectImportedHistory(timeline, owner, peerId, direction, messageId) {
    const record = await readVisibleImportedHistory(timeline, direction, messageId);
    if (record === undefined) throw new Error('Missing imported DM timeline reference');
    if (record === null) return null;
    const item = { messageId, text: record.text, sequence: null, historyImported: true };
    if (record.attachment) item.attachment = record.attachment;
    if (record.attachmentGroup) item.attachmentGroup = record.attachmentGroup;
    if (record.attachmentThumbnailAvailable) item.attachmentThumbnailAvailable = true;
    if (record.attachment && await read(importedHistoryKeys(timeline, direction, messageId).attachment, maxImportedAttachmentBytes) === null) {
      item.attachmentPreviewOnly = true;
    }
    if (direction === 'outgoing') {
      item.direction = direction;
      item.sentAtMs = record.timeMs;
    } else if (record.timeMs !== null) item.receivedAtMs = record.timeMs;
    if (record.replyTo) {
      const { direction: parentDirection, messageId: parentId } = record.replyTo;
      const parent = await replyTargetBody(timeline, owner, peerId, record.replyTo) ??
        await readVisibleImportedHistory(timeline, parentDirection, parentId);
      item.replyTo = parent ? { ...record.replyTo, status: 'available', preview: messageQuotePreview(parent.text, Boolean(parent.attachment)),
        ...(parent.attachment && { attachment: true }) } : { ...record.replyTo, status: 'unavailable' };
    }
    return direction === 'outgoing' ? projectOutgoingBookmark(timeline, messageId, item)
      : projectBookmark(timeline.incoming.bookmark, messageId, item);
  }

  async function deleteImportedBody(timeline, direction, messageId) {
    const keys = importedHistoryKeys(timeline, direction, messageId);
    if (await read(keys.imported, maxImportedHistoryBytes) === null) return false;
    await connection.put(keys.importedDeleted, Buffer.from(bookmarkMarker), true);
    await connection.remove(keys.imported);
    await connection.remove(keys.attachment);
    await connection.remove(keys.attachmentMetadata);
    await connection.remove(keys.attachmentGallery);
    await connection.remove(keys.attachmentPreview);
    await connection.remove(interactiveHistoryKey(timeline.owner, timeline.peerId, direction, messageId));
    await connection.remove((direction === 'outgoing' ? timeline.outgoingBookmark : timeline.incoming.bookmark) + messageId);
    return true;
  }

  function importedReference(direction, messageId) {
    return (direction === 'outgoing' ? '1' : '0') + messageId;
  }

  function importedDirection(reference) { return reference[0] === '1' ? 'outgoing' : 'incoming'; }

  async function importedHistoryIndex(timeline) {
    const raw = await read(timeline.importedPeer, maxStateBytes);
    if (raw === null) return [];
    const references = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(references) || !references.length || references.some((ref, index) =>
      typeof ref !== 'string' || ref.length !== 65 || !/^[01][a-f0-9]{64}$/.test(ref) ||
      (index > 0 && ref <= references[index - 1])) || !Buffer.from(JSON.stringify(references)).equals(raw)) {
      throw new Error('Invalid imported DM history index');
    }
    return references;
  }

  async function removeImportedHistory(timeline, direction, messageId) {
    if (!await deleteImportedBody(timeline, direction, messageId)) return false;
    const previous = await importedHistoryIndex(timeline);
    const reference = importedReference(direction, messageId);
    const retained = previous.filter(item => item !== reference);
    if (retained.length === previous.length) throw new Error('Missing imported DM history index reference');
    await writeImportedHistoryIndex(timeline, previous, retained);
    return true;
  }

  async function writeImportedHistoryIndex(timeline, previous, references) {
    if (!references.length) await connection.remove(timeline.importedPeer);
    else await connection.put(timeline.importedPeer, blob(Buffer.from(JSON.stringify(references)), maxStateBytes), false);
    if ((!previous.length) !== (!references.length)) {
      const { recordKey, peers } = await importedHistoryPeers();
      const found = peers.indexOf(timeline.peerId);
      if (!references.length) {
        if (found === -1) throw new Error('Missing imported DM history peer');
        peers.splice(found, 1);
      } else {
        if (found !== -1) throw new Error('Duplicate imported DM history peer');
        peers.push(timeline.peerId);
        peers.sort().reverse();
      }
      if (!peers.length) await connection.remove(recordKey);
      else await connection.put(recordKey, blob(Buffer.from(JSON.stringify(peers)), maxStateBytes), false);
    }
  }

  async function importedHistoryPeers() {
    const recordKey = 'imported-history-peers.' + profileId;
    const raw = await read(recordKey, maxStateBytes);
    if (raw === null) return { recordKey, peers: [] };
    const peers = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(peers) || !peers.length || peers.some((peer, index) => identifier(peer) === profileId ||
        (index > 0 && peer >= peers[index - 1])) || !Buffer.from(JSON.stringify(peers)).equals(raw)) {
      throw new Error('Invalid imported DM history directory');
    }
    return { recordKey, peers };
  }

  async function appendTimeline(timeline, direction, messageId, inboxHead) {
    const head = await readSequence(timeline.head);
    const nextInboxHead = Buffer.alloc(8);
    nextInboxHead.writeBigUInt64BE(BigInt(inboxHead + (direction === 0 ? 1 : 0)));
    if (head === 0) {
      const base = Buffer.alloc(8);
      base.writeBigUInt64BE(BigInt(inboxHead));
      await connection.put(timeline.base, base, true);
    } else if (!await readTimelineInboxHead(timeline, inboxHead)) {
      throw new Error('Invalid DM timeline inbox head');
    }
    const sequence = sequenceNumber(head + 1);
    const index = Buffer.concat([Buffer.of(direction), Buffer.from(messageId, 'hex')]);
    const order = Buffer.alloc(8);
    order.writeBigUInt64BE(BigInt(sequence));
    await connection.put(timeline.index + sequenceSuffix(sequence), index, true);
    await connection.put(timeline.head, order, false);
    await connection.put(timeline.inboxHead, nextInboxHead, false);
  }

  async function insertIncomingBody(address, messageId, content) {
    await connection.put(logicalMessageKey(address, messageId), content, true);
    if (!hasInboxHistory) return;
    const history = inboxKeys(address);
    const head = await read(history.head, 8, 8);
    const previous = head === null ? 0 : sequenceNumber(head.readBigUInt64BE());
    const newest = await list(history.recent, '', 1, true);
    if (newest.length && sequenceNumber(newest[0][0]) > previous) throw new Error('Invalid DM history head');
    const sequence = sequenceNumber(previous + 1);
    if (hasTimeline) {
      const timeline = timelineKeys(address.recipientProfileId, address.senderProfileId);
      await appendTimeline(timeline, 0, messageId, previous);
    }
    const order = Buffer.alloc(8);
    order.writeBigUInt64BE(BigInt(sequence));
    await connection.put(history.recent + sequenceSuffix(sequence), Buffer.from(messageId, 'hex'), true);
    await connection.put(history.order + messageId, order, true);
    await connection.put(history.head, order, false);
    await advanceActivity(history);
    const receivedAtMs = Date.now();
    if (Number.isSafeInteger(receivedAtMs) && receivedAtMs > 0 && receivedAtMs <= maxDateMs) {
      const timestamp = Buffer.alloc(8);
      timestamp.writeBigUInt64BE(BigInt(receivedAtMs));
      await connection.put(history.receivedAt + messageId, timestamp, true);
    }
  }

  async function readTimelineInboxHead(timeline, expected) {
    const record = await read(timeline.inboxHead, 8, 8);
    return record !== null && record.readBigUInt64BE() === BigInt(expected);
  }

  async function listTimelineRows(owner, peerId, before, highest, limit) {
    const rows = await connection.listConversationTimeline(owner, peerId, before, limit);
    if (!Array.isArray(rows) || rows.length !== limit) throw new Error('Incomplete DM timeline page');
    for (const [index, row] of rows.entries()) {
      if (!Array.isArray(row) || row.length !== 2 || row[0] !== sequenceSuffix(highest - index) ||
          blob(row[1], 33, 33)[0] > 1) throw new Error('Invalid DM timeline row');
    }
    return rows;
  }

  async function readTimelineBounds(timeline) {
    const head = await readSequence(timeline.head);
    const inboxHead = await readSequence(timeline.incoming.head);
    const cleared = await readSequence(timeline.cleared);
    const baseRecord = await read(timeline.base, 8, 8);
    if (head === 0 && cleared === 0 && baseRecord === null) return { head, inboxHead, cleared, base: null };
    if (head === 0 || baseRecord === null || cleared > head) throw new Error('Invalid DM timeline head');
    const base = Number(baseRecord.readBigUInt64BE());
    if (!Number.isSafeInteger(base) || base > inboxHead || !await readTimelineInboxHead(timeline, inboxHead)) {
      throw new Error('Invalid DM timeline boundary');
    }
    return { head, inboxHead, cleared, base };
  }

  async function readOrdinaryTimelineIndex({ head, cleared, base }, owner, peerId, cursor, limit) {
    const before = cursor?.before ?? '';
    if (base === null) {
      if (before === '') return null;
      throw new Error('Invalid DM timeline head');
    }
    const highest = before === '' ? head : sequenceNumber(before) - 1;
    if (highest < cleared || highest > head) throw new Error('Invalid DM timeline range');
    const count = Math.min(limit + 1, highest - cleared);
    const rows = count > 0 ? await listTimelineRows(owner, peerId, before, highest, count) : [];
    const nextCursor = rows.length > limit ? { phase: 'timeline', before: rows[limit - 1][0] }
      : cleared > 0 ? null : base === 0 ? { phase: 'legacy', before: '' }
      : { phase: 'recent', before: sequenceSuffix(sequenceNumber(base + 1)) };
    return { rows: rows.slice(0, limit), nextCursor };
  }

  function readOrdinaryTimeline(timeline, owner, peerId, options) {
    const { cursor, limit } = options;
    return run(async () => {
      const bounds = await readTimelineBounds(timeline);
      const page = await readOrdinaryTimelineIndex(bounds, owner, peerId, cursor, limit);
      if (page === null) return null;
      const { items, coverage } = await projectTimelineRows(page.rows, timeline, owner, peerId, { ...options, ...bounds });
      return { items, coverage, nextCursor: page.nextCursor };
    });
  }

  function chronologicalKey(item) {
    const outgoing = item.direction === 'outgoing';
    const time = (outgoing ? item.sentAtMs : item.receivedAtMs) ?? 0;
    if (time !== 0 && !validHistoryTime(time)) throw new Error('Invalid DM chronological timestamp');
    return sequenceSuffix(time) + importedReference(outgoing ? 'outgoing' : 'incoming', item.messageId);
  }

  // The archive uses the ordinary history index to choose by original time.
  // Read canonical bodies for ordering and visibility, then project delivery,
  // replies, bookmarks and attachments only for the chosen ordinary rows.
  async function readChronologicalTimeline(timeline, owner, peerId, imported, options) {
    const { cursor, limit, includeReceivedAt, mayRead } = options;
    const before = cursor?.before;
    const candidates = [];
    function collect(key, source) {
      if ((before !== undefined && key >= before) || (candidates.length > limit && key <= candidates.at(-1).key)) return;
      candidates.push({ key, ...source });
      candidates.sort((left, right) => left.key < right.key ? 1 : left.key > right.key ? -1 : 0);
      if (candidates.length > limit + 1) candidates.pop();
    }
    function requireLive() {
      if (mayRead && mayRead() !== true) throw new Error('DM chronological history scope retired');
    }
    async function checkpoint() {
      await yieldToEventLoop();
      requireLive();
    }

    requireLive();
    const bounds = await run(() => readTimelineBounds(timeline));
    const incomingAddress = { senderProfileId: peerId, recipientProfileId: owner };
    let ordinaryCursor = null;
    do {
      requireLive();
      const indexed = ordinaryCursor === null || ordinaryCursor.phase === 'timeline'
        ? await run(async () => {
          const page = await readOrdinaryTimelineIndex(bounds, owner, peerId, ordinaryCursor, historyPageLimit);
          if (page === null) return null;
          for (const row of page.rows) {
            const messageId = row[1].toString('hex', 1);
            if (row[1][0] === 1) {
              const record = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
              if (record === null) {
                if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) continue;
                throw new Error('Missing outgoing DM timeline reference');
              }
              const { sentAtMs } = readOutgoingHistoryRecord(record, owner, peerId);
              collect(chronologicalKey({ messageId, direction: 'outgoing', sentAtMs }), { row });
            } else {
              await readTimelineIncomingSequence(timeline, messageId, bounds);
              if (await read(timeline.incoming.deleted + messageId, 32, 32)) continue;
              const content = await read(logicalMessageKey(incomingAddress, messageId), maxTextBytes);
              if (content === null) throw new Error('Missing incoming DM timeline reference');
              historyBody(content);
              const item = { messageId };
              await readHistoryReceivedAt(timeline.incoming, messageId, item);
              collect(chronologicalKey(item), { row });
            }
          }
          return page;
        }) : null;
      if (indexed) {
        ordinaryCursor = indexed.nextCursor;
      } else {
        const page = await operations.readIncomingHistory({ ...options, profileId: owner, peerId,
          cursor: ordinaryCursor, limit: historyPageLimit, includeReceivedAt: true });
        for (const item of page.items) collect(chronologicalKey(item), { item });
        ordinaryCursor = page.nextCursor;
      }
      await checkpoint();
    } while (ordinaryCursor !== null);

    for (let offset = 0; offset < imported.length; offset += historyPageLimit) {
      await run(async () => {
        for (const ref of imported.slice(offset, offset + historyPageLimit)) {
          const item = await projectImportedHistory(timeline, owner, peerId, importedDirection(ref), ref.slice(1));
          if (item !== null) collect(chronologicalKey(item), { item });
        }
      });
      await checkpoint();
    }

    const selected = candidates.slice(0, limit);
    const rows = selected.flatMap(candidate => candidate.row ? [candidate.row] : []);
    const projected = rows.length ? await run(async () => {
      requireLive();
      return (await projectTimelineRows(rows, timeline, owner, peerId, { ...options, ...bounds })).items;
    }) : [];
    requireLive();
    if (projected.length !== rows.length) throw new Error('Incomplete DM chronological timeline page');
    let position = 0;
    const items = selected.map(({ item }) => {
      const row = item ?? projected[position++];
      if (!includeReceivedAt) delete row.receivedAtMs;
      return row;
    });
    const coverage = items.filter(item => item.sequence !== null).map(item => item.sequence).sort((a, b) => b - a);
    const nextCursor = candidates.length > limit ? { phase: 'chronological', before: selected.at(-1).key } : null;
    return { items, coverage, nextCursor };
  }

  async function readTimelineIncomingSequence(timeline, messageId, { base, inboxHead }) {
    const sequence = await readSequence(timeline.incoming.order + messageId);
    if (sequence <= base || sequence > inboxHead) throw new Error('Invalid incoming DM timeline sequence');
    return sequence;
  }

  async function projectTimelineRows(rows, timeline, owner, peerId, { base, inboxHead, nowMs, includeReceivedAt, localOnly, downloadPair }) {
    const items = [];
    const coverage = [];
    const incomingAddress = { senderProfileId: peerId, recipientProfileId: owner };
    for (const [, row] of rows) {
      const messageId = row.toString('hex', 1);
      if (row[0] === 1) {
        const outgoing = await readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs, true, localOnly, downloadPair);
        if (outgoing === null && await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) continue;
        if (outgoing === null) throw new Error('Missing outgoing DM timeline reference');
        items.push(outgoing);
        continue;
      }
      const sequence = await readTimelineIncomingSequence(timeline, messageId, { base, inboxHead });
      coverage.push(sequence);
      if (await read(timeline.incoming.deleted + messageId, 32, 32)) continue;
      const content = await read(logicalMessageKey(incomingAddress, messageId), maxTextBytes);
      if (content === null) throw new Error('Missing incoming DM timeline reference');
      const item = await projectBookmark(timeline.incoming.bookmark, messageId, { messageId, ...historyBody(content), sequence });
      if (await readTextMutationFact(textMutationKey(owner, peerId, 'incoming', messageId))) item.edited = true;
      if (includeReceivedAt) await readHistoryReceivedAt(timeline.incoming, messageId, item);
      if (!localOnly) await projectIncomingFileDownload(timeline.incoming, item, nowMs, downloadPair);
      items.push(await projectReply(timeline, owner, peerId, item));
    }
    return { items, coverage };
  }

  function outgoingTextDigest(text) {
    return contentDigest(Buffer.from(JSON.stringify(text)));
  }

  async function readInteractiveTimelineItem(timeline, owner, peerId, messageId, direction, nowMs) {
    const outgoing = direction === 'outgoing';
    const deleted = outgoing ? timeline.outgoingDeleted : timeline.incoming.deleted;
    if (!await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, direction, messageId))) {
      throw new Error('Missing interactive DM history marker');
    }
    if (await read(deleted + messageId, 32, 32) !== null) return null;
    if (outgoing) {
      const item = await readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs);
      if (item) {
        if (item.attachment) throw new Error('Invalid outgoing interactive history');
        return item;
      }
      const imported = await readVisibleImportedHistory(timeline, 'outgoing', messageId);
      if (imported === null) return null;
      if (!imported || imported.attachment) throw new Error('Missing outgoing interactive history');
      return projectImportedHistory(timeline, owner, peerId, 'outgoing', messageId);
    }
    const address = { senderProfileId: peerId, recipientProfileId: owner };
    const content = await read(logicalMessageKey(address, messageId), maxTextBytes);
    if (content === null) throw new Error('Missing incoming interactive history');
    const body = historyBody(content);
    if (body.attachment) throw new Error('Invalid incoming interactive history');
    const sequence = await readSequence(timeline.incoming.order + messageId);
    const item = await projectBookmark(timeline.incoming.bookmark, messageId, { messageId, ...body, sequence: sequence || null });
    return projectReply(timeline, owner, peerId, item);
  }

  function saveOutgoingTextHistory(address, { messageId, text, sentAtMs, expiresAtMs, replyTo }, interactive) {
    const owner = address.senderProfileId;
    const peerId = address.recipientProfileId;
    const timeline = timelineKeys(owner, peerId);
    const key = timeline.outgoing + identifier(messageId);
    const packet = addressKey(address);
    const marker = interactiveHistoryKey(owner, peerId, 'outgoing', messageId);
    const reply = encodeStoredReplyReference(replyTo, messageId);
    return run(async () => {
      if (await read('out.' + packet, maxEnvelopeBytes) === null) throw new Error('Missing outgoing DM history packet');
      const raw = await read(key, maxOutgoingHistoryRecordBytes);
      const deleted = await read(timeline.outgoingDeleted + messageId, 32, 32);
      const marked = await hasInteractiveHistory(marker);
      if ((marked || raw !== null || deleted !== null) && interactive !== marked) throw new Error('Conflicting interactive DM history kind');
      await retainReplyReference(address, messageId, reply, raw !== null || deleted !== null);
      if (deleted !== null) {
        if (raw !== null || !deleted.equals(outgoingTextDigest(text))) throw new Error('Conflicting outgoing DM history');
        return interactive ? false : undefined;
      }
      const current = raw === null ? null : readOutgoingHistoryRecord(raw, owner, peerId);
      if (marked && current === null) throw new Error('Missing outgoing interactive history');
      const record = addOutgoingHistoryTransfer(current, { address, text, sentAtMs, expiresAtMs });
      if (record !== null) {
        await connection.put(key, record, current === null);
        if (current === null) {
          if (interactive) await connection.put(marker, Buffer.from(bookmarkMarker), true);
          await appendTimeline(timeline, 1, messageId, await readSequence(timeline.incoming.head));
          await advanceActivity(timeline.incoming);
        }
      }
      if (interactive) return current === null;
    });
  }

  async function removeOutgoingHistoryBody(timeline, owner, peerId, messageId) {
    const key = timeline.outgoing + messageId;
    const deletedKey = timeline.outgoingDeleted + messageId;
    const raw = await read(key, maxOutgoingHistoryRecordBytes);
    const deleted = await read(deletedKey, 32, 32);
    if (raw === null) return deleted !== null;
    if (deleted !== null) throw new Error('Conflicting outgoing DM history');
    const outgoing = readOutgoingHistoryRecord(raw, owner, peerId);
    await connection.put(deletedKey, contentDigest(outgoingHistoryBody(outgoing)), true);
    if (outgoing.attachment) {
      await queueMediaDeletion(timeline.outgoingMedia + messageId, outgoing.attachment.bytes);
      await connection.remove(timeline.outgoingFileExpired + messageId);
      await connection.remove(timeline.outgoingFileRetried + messageId);
    }
    await connection.remove(key);
    await connection.remove(timeline.outgoingBookmark + messageId);
    await connection.remove(timeline.outgoingExpiredDraft + messageId);
    return true;
  }

  function expiredDraftProof({ localDeviceId, friendSinceMs, pairRevision }, history) {
    if (!validHistoryTime(friendSinceMs) || !validHistoryTime(pairRevision)) throw new Error('Invalid DM draft origin');
    const proof = Buffer.alloc(80);
    proof.write(identifier(localDeviceId), 0, 32, 'hex');
    proof.writeBigUInt64BE(BigInt(friendSinceMs), 32);
    proof.writeBigUInt64BE(BigInt(pairRevision), 40);
    contentDigest(history).copy(proof, 48);
    return proof;
  }

  async function matchesExpiredDraftProof(timeline, messageId, origin, history) {
    const proof = await read(timeline.outgoingExpiredDraft + messageId, 80, 80);
    return proof !== null && proof.equals(expiredDraftProof(origin, history));
  }

  function checkHistoryClear(mayContinue) {
    if (typeof mayContinue !== 'function') throw new TypeError('DM history clear permission check required');
    return () => {
      if (mayContinue() !== true) {
        throw Object.assign(new Error('DM history clear revoked'), { code: 'DM_HISTORY_CLEAR_REVOKED' });
      }
    };
  }

  async function clearIncomingHistoryRows(history, ensurePermission) {
    let before = '';
    let indexedDeletion = false;
    for (;;) {
      ensurePermission();
      const rows = await list(history.legacy, before, historyClearBatchSize, false);
      ensurePermission();
      if (!rows.length) break;
      for (const [messageId, content] of rows) {
        const { indexed } = await removeHistoryBody(history, messageId, content);
        if (indexed) indexedDeletion = true;
      }
      before = rows.at(-1)[0];
      await yieldToEventLoop();
    }
    if (indexedDeletion) await connection.put(history.indexedDeletion, Buffer.from([1]), false);
    if (typeof connection.countIncomingUnread === 'function') {
      const { head, readThrough } = await readInboxProgress(history);
      if (head > readThrough) await writeReadThrough(history, head);
    }
    ensurePermission();
  }

  async function readOutgoingFileControl(timeline, messageId) {
    const expired = await read(timeline.outgoingFileExpired + messageId, 1, 1);
    if (expired !== null && !expired.equals(bookmarkMarker)) throw new Error('Invalid outgoing DM file expiry');
    return { expired: expired !== null, retryFloor: await readSequence(timeline.outgoingFileRetried + messageId) };
  }

  async function readOutgoingTransferFacts(outgoing, nowMs, retryFloor, includeText, readMessageId) {
    const transfers = [];
    let delivered = false;
    let wasRead = false;
    for (const { address, expiresAtMs } of outgoing.transfers) {
      const key = addressKey(address);
      // Old file attempts keep their receipt proof without loading their
      // durable packets into every timeline or status reader.
      const current = expiresAtMs > retryFloor;
      if (includeText && current && await read('out.' + key, maxEnvelopeBytes) === null) {
        throw new Error('Missing outgoing DM history packet');
      }
      const receipt = await read('delivered.' + key, 32, 32);
      if (receipt !== null) delivered = true;
      if (readMessageId) {
        const evidence = await readDMReadReceiptEvidenceFromTransaction({
          getState: (namespace, key) => read(stateKey(namespace, key), maxStateBytes),
        }, address);
        if (evidence) {
          if (evidence.messageId !== readMessageId) throw new Error('Mismatched outgoing DM read receipt');
          wasRead = true;
        }
      }
      if (!current) continue;
      const acceptanceKey = outgoingAcceptanceKey(address);
      const accepted = await read(stateKey('dm-outgoing-relay-accepted', acceptanceKey), 1, 1);
      if (accepted !== null && !accepted.equals(bookmarkMarker)) throw new Error('Invalid outgoing DM acceptance');
      const storageClass = accepted !== null && readOutgoingRelayStorage(await read(stateKey(outgoingRelayStorageNamespace, acceptanceKey), 1));
      const state = {
        getState: (namespace, key) => read(stateKey(namespace, key), maxStateBytes),
      };
      const dispatch = readMessageId && await readTextDispatch(state, address);
      const retiredScope = Boolean(readMessageId && await isOutgoingTemporaryTextRetired(state, address));
      transfers.push({ expiresAtMs, delivered: receipt !== null, accepted: accepted !== null, storageClass, dispatch, retiredScope });
    }
    const active = transfers.filter(item => !item.retiredScope);
    const live = active.some(item => item.dispatch !== 'retired' && nowMs < item.expiresAtMs);
    const retiredScope = active.length !== transfers.length;
    const safeTextExpiry = Boolean(readMessageId) && !live && transfers.every(item => !item.accepted &&
      !item.retiredScope && (item.dispatch === 'prepared' || item.dispatch === 'retired'));
    const projected = wasRead ? 'read' : delivered ? 'device-delivered' : readMessageId && !live
      ? safeTextExpiry ? 'expired' : !retiredScope && active.some(item => item.accepted) ? 'relay-accepted' : 'delivery-uncertain'
      : projectOutgoingDelivery(active, nowMs);
    const classes = new Set(transfers.filter(item => item.accepted).map(item => item.storageClass));
    const storageClass = classes.size === 1 ? classes.values().next().value : undefined;
    return { delivered, projected, live, storageClass, relayWasAccepted: classes.size !== 0,
      safeTextExpiry: safeTextExpiry && !wasRead && !delivered };
  }

  async function readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs, includeText = true, localOnly = false, currentPair) {
    const record = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
    if (record === null) return null;
    const outgoing = readOutgoingHistoryRecord(record, owner, peerId, includeText);
    let textItem = { messageId, text: outgoing.text, sequence: null, direction: 'outgoing', sentAtMs: outgoing.sentAtMs,
      ...(outgoing.attachment && { attachment: outgoing.attachment }) };
    if (!outgoing.attachment && !outgoing.isAttachment && await readTextMutationFact(textMutationKey(owner, peerId, 'outgoing', messageId))) {
      textItem.edited = true;
    }
    if (includeText) textItem = await projectOutgoingBookmark(timeline, messageId, textItem);
    if (localOnly) return projectReply(timeline, owner, peerId, textItem);
    if (outgoing.pendingText) {
      const delivery = outgoing.authorizationRequired ? { deliveryStatus: 'authorization-required' }
        : { deliveryStatus: 'queued', waitingForDevices: true };
      return includeText ? { ...textItem, ...delivery } : { messageId, ...delivery };
    }
    const file = outgoing.attachment || outgoing.isAttachment ? await readOutgoingFileControl(timeline, messageId) : null;
    const legacyInteractive = !file && await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'outgoing', messageId));
    const { delivered, projected, storageClass, relayWasAccepted, safeTextExpiry } = await readOutgoingTransferFacts(outgoing, nowMs, file?.retryFloor ?? 0,
      includeText, file || legacyInteractive ? undefined : messageId);
    const deliveryStatus = !delivered && file?.expired ? 'expired' : projected;
    const canRetryText = safeTextExpiry && nowMs >= outgoing.sentAtMs && outgoingTextHistoryHasRetryCapacity(outgoing.transfers) &&
      await read(stateKey(retryOriginNamespace, textRetryOriginKey({ profileId: owner, peerId, messageId })), 40, 40) !== null;
    let draftRestoreDeviceId;
    if (currentPair && deliveryStatus === 'expired' && outgoing.retryHistory &&
        !outgoing.transfers.length && !canRetryText && nowMs >= outgoing.sentAtMs) {
      const proof = await read(timeline.outgoingExpiredDraft + messageId, 80, 80);
      if (proof !== null) {
        const localDeviceId = proof.toString('hex', 0, 32);
        if (proof.equals(expiredDraftProof({ localDeviceId, ...currentPair }, record))) draftRestoreDeviceId = localDeviceId;
      }
    }
    const retainsAcceptance = deliveryStatus === 'delivery-uncertain' && relayWasAccepted;
    const showsRelayStorage = storageClass && (retainsAcceptance || ['relay-accepted', 'device-delivered', 'read'].includes(deliveryStatus));
    const facts = { messageId, deliveryStatus, ...(showsRelayStorage && { relayStorage: storageClass }), ...(canRetryText && { canRetryText: true }),
      ...(draftRestoreDeviceId && { draftRestoreDeviceId }),
      ...(retainsAcceptance && { relayWasAccepted: true }) };
    if (includeText && !file && !legacyInteractive && outgoing.transfers.length &&
        (await read(outgoingTextMutationOrigin(owner, peerId, messageId), 1, 1))?.equals(bookmarkMarker)) {
      textItem.canMutateText = true;
    }
    return includeText ? projectReply(timeline, owner, peerId, { ...textItem, ...facts }) : facts;
  }

  async function appendTimelineChange(timeline, headKey, prefix, record) {
    const revision = sequenceNumber((await readSequence(headKey)) + 1);
    const head = Buffer.alloc(8);
    head.writeBigUInt64BE(BigInt(revision));
    await connection.put(prefix + sequenceSuffix(revision), record, true);
    await connection.put(headKey, head, false);
    await advanceActivity(timeline.incoming);
  }

  async function readInboxProgress(history) {
    const head = await readSequence(history.head);
    const readThrough = await readSequence(history.readThrough);
    if (readThrough > head) throw new Error('Invalid DM read progress');
    return { head, readThrough };
  }

  async function readUnreadMessageProgress(history, address, messageId, kind = 'text') {
    if (!hasInboxHistory) return null;
    const order = await readSequence(history.order + messageId);
    const { head, readThrough } = await readInboxProgress(history);
    if (!order || order <= readThrough || order > head) return null;
    const indexed = await read(history.recent + sequenceSuffix(order), 32, 32);
    if (indexed?.toString('hex') !== messageId || await read(history.deleted + messageId, 32, 32) !== null) return null;
    const logical = logicalMessageKey(address, messageId);
    if (await read(logical, maxTextBytes) === null) return null;
    const file = await read('file.' + logical, 32, 32) !== null;
    const { senderProfileId: peerId, recipientProfileId: owner } = address;
    const interactive = await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'incoming', messageId));
    if (file && interactive || kind !== (file ? 'attachment' : interactive ? 'interactive' : 'text')) return null;
    return { order, readThrough };
  }

  async function writeReadThrough(history, through) {
    const record = Buffer.alloc(8);
    record.writeBigUInt64BE(BigInt(through));
    await connection.put(history.readThrough, record, false);
  }

  async function readTextCopyRecords(history, messageId) {
    const rows = await read(history.readReceiptCopies + messageId, maxIncomingTextCopies * incomingTextCopyBytes, incomingTextCopyBytes);
    if (rows === null) return Buffer.alloc(0);
    if (rows.length % incomingTextCopyBytes !== 0) throw new Error('Invalid DM text read receipt copies');
    return rows;
  }

  async function rememberIncomingTextCopy(history, address, messageId, digest, context) {
    const sequence = await readSequence(history.order + messageId);
    if (sequence === 0 || sequence <= await readSequence(history.readThrough)) return;
    const copies = await readTextCopyRecords(history, messageId);
    if (copies.length === maxIncomingTextCopies * incomingTextCopyBytes) return;
    const exact = Buffer.from(address.senderDeviceId + address.recipientDeviceId + address.envelopeId + digest, 'hex');
    const record = Buffer.alloc(incomingTextCopyBytes);
    record.writeBigUInt64BE(BigInt(context.friendSinceMs));
    record.writeBigUInt64BE(BigInt(context.expiresAtMs), 8);
    exact.copy(record, 16);
    await connection.put(history.readReceiptCopies + messageId, Buffer.concat([copies, record]), false);
  }

  async function getReadReceiptWindow(history) {
    const record = await read(history.readReceiptWindow, 56, 56);
    if (record === null) return null;
    const friendSinceMs = Number(record.readBigUInt64BE());
    const after = Number(record.readBigUInt64BE(8));
    const through = Number(record.readBigUInt64BE(16));
    const privacyEpoch = record.toString('hex', 24);
    if (!validHistoryTime(friendSinceMs) || !Number.isSafeInteger(after) || !Number.isSafeInteger(through) || through <= after) {
      throw new Error('Invalid DM read receipt window');
    }
    return { friendSinceMs, after, through, privacyEpoch };
  }

  function readReceiptPolicy(owner, peerId) {
    return readFriendsReadReceiptAuthorization({ getState: (namespace, key) => read(stateKey(namespace, key), maxStateBytes) },
      { profileId: owner, peerId });
  }

  async function activeReadReceiptWindow(history, owner, peerId, friendSinceMs, privacyEpoch) {
    const window = await getReadReceiptWindow(history);
    if (window?.friendSinceMs !== friendSinceMs || (privacyEpoch !== undefined && window.privacyEpoch !== privacyEpoch) ||
        await readReceiptPolicy(owner, peerId) !== window.privacyEpoch) return null;
    const { readThrough } = await readInboxProgress(history);
    if (window.through > readThrough) throw new Error('Invalid DM read receipt progress');
    return window;
  }

  async function readPhysicalTextCopy(row, owner, peerId, messageId, window, nowMs) {
    if (row.readBigUInt64BE() !== BigInt(window.friendSinceMs)) return null;
    const expiresAtMs = Number(row.readBigUInt64BE(8));
    if (!validHistoryTime(expiresAtMs) || nowMs >= expiresAtMs) return null;
    const address = { senderProfileId: peerId, recipientProfileId: owner, senderDeviceId: row.toString('hex', 16, 48),
      recipientDeviceId: row.toString('hex', 48, 80), envelopeId: row.toString('hex', 80, 112) };
    const physical = await read('in.' + addressKey(address), 64 + maxEnvelopeBytes, 65);
    const ciphertextDigest = row.toString('hex', 112);
    if (physical?.toString('hex', 0, 64) !== messageId + ciphertextDigest) throw new Error('Invalid incoming DM read receipt proof');
    return { address, messageId, ciphertextDigest, expiresAtMs, privacyEpoch: window.privacyEpoch };
  }

  async function authorizeReadReceiptWindow(history, profileId, peerId, friendSinceMs, readThrough, through) {
    let privacyEpoch;
    try {
      privacyEpoch = await readReceiptPolicy(profileId, peerId);
    } catch {
      // An unavailable preference can never authorize a disclosure. The local read still succeeds.
      return;
    }
    if (privacyEpoch === null) return;
    const prior = await getReadReceiptWindow(history);
    const after = prior?.privacyEpoch === privacyEpoch && prior.friendSinceMs === friendSinceMs && prior.through === readThrough
      ? prior.after : readThrough;
    const record = Buffer.alloc(56);
    record.writeBigUInt64BE(BigInt(friendSinceMs));
    record.writeBigUInt64BE(BigInt(after), 8);
    record.writeBigUInt64BE(BigInt(through), 16);
    record.write(privacyEpoch, 24, 32, 'hex');
    await connection.put(history.readReceiptWindow, record, false);
  }

  async function readSequence(key) {
    const record = await read(key, 8, 8);
    return record === null ? 0 : sequenceNumber(record.readBigUInt64BE());
  }

  async function readIncomingFileDownload(keys) {
    const marker = await read(keys.awaiting, 1, 1);
    if (marker === null) return null;
    if (!marker.equals(bookmarkMarker)) throw new Error('Invalid pending DM file marker');
    const expiresAtMs = await readSequence(keys.expiry);
    if (expiresAtMs > maxDateMs) throw new Error('Invalid pending DM file expiry');
    return { expiresAtMs };
  }

  async function readIncomingFileRequest(key) {
    const record = await read(key, 56, 56);
    if (record === null) return null;
    const pairRevision = sequenceNumber(record.readBigUInt64BE(32));
    const friendSinceMs = sequenceNumber(record.readBigUInt64BE(40));
    const expiresAtMs = sequenceNumber(record.readBigUInt64BE(48));
    if (!validHistoryTime(friendSinceMs) || !validHistoryTime(expiresAtMs)) throw new Error('Invalid DM file download request');
    return { manifestDigest: record.toString('hex', 0, 32), pairRevision, friendSinceMs, expiresAtMs };
  }

  async function readIncomingFileRecovery(key) {
    // The original and requesting physical envelopes remain distinct. Store
    // both device IDs so a new device cannot inherit the old device's grant.
    const record = await read(key, 184, 184);
    if (record === null) return null;
    const pairRevision = sequenceNumber(record.readBigUInt64BE(32));
    const friendSinceMs = sequenceNumber(record.readBigUInt64BE(40));
    const expiresAtMs = sequenceNumber(record.readBigUInt64BE(48));
    if (!validDownloadPair({ pairRevision, friendSinceMs }) || !validHistoryTime(expiresAtMs)) {
      throw new Error('Invalid DM file recovery request');
    }
    return { manifestDigest: record.toString('hex', 0, 32), pairRevision, friendSinceMs, expiresAtMs,
      sourceDeviceId: record.toString('hex', 56, 88), recipientDeviceId: record.toString('hex', 88, 120),
      originalEnvelopeId: record.toString('hex', 120, 152), requestEnvelopeId: record.toString('hex', 152, 184) };
  }

  async function readIncomingFileAddress(owner, peerId, logical) {
    const stored = await read('file-source.' + logical, 324, 324);
    if (!stored) throw new Error('Missing DM attachment locator');
    const [senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId] = stored.toString('ascii').split('.');
    const address = { senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId };
    if (senderProfileId !== peerId || recipientProfileId !== owner || !stored.equals(Buffer.from(addressKey(address), 'ascii'))) {
      throw new Error('Invalid DM attachment locator');
    }
    return address;
  }

  async function projectIncomingFileDownload(history, item, nowMs, downloadPair) {
    if (!item.attachment) return;
    const keys = incomingFileDownloadKeys(history.legacy + item.messageId);
    const pending = await readIncomingFileDownload(keys);
    if (!pending) return;
    const { expiresAtMs } = pending;
    const request = expiresAtMs > nowMs ? await readIncomingFileRequest(keys.request) : null;
    const recovery = downloadPair && await readIncomingFileRecovery(keys.recovery);
    const recovering = recovery?.expiresAtMs > nowMs && recovery.pairRevision === downloadPair.pairRevision &&
      recovery.friendSinceMs === downloadPair.friendSinceMs;
    const queued = request?.expiresAtMs > nowMs && request.expiresAtMs <= expiresAtMs && (!downloadPair ||
      (request.pairRevision === downloadPair.pairRevision && request.friendSinceMs === downloadPair.friendSinceMs));
    if (expiresAtMs > 0) item.attachmentExpiresAtMs = expiresAtMs;
    if (recovering) item.attachmentRequestExpiresAtMs = recovery.expiresAtMs;
    else if (queued) item.attachmentRequestExpiresAtMs = request.expiresAtMs;
    item.attachmentDownload = recovering ? 'recovering' : expiresAtMs > 0 && expiresAtMs <= nowMs ? 'expired' : queued ? 'queued' : 'remote';
  }

  async function clearIncomingFileDownload(keys) {
    if (!await readIncomingFileDownload(keys)) return;
    await connection.remove(keys.awaiting);
    await connection.remove(keys.expiry);
    await connection.remove(keys.request);
    await connection.remove(keys.recovery);
  }

  function requireMediaProfile(owner) {
    if (media === null || identifier(owner) !== profileId) throw new Error('Wrong Friends media profile');
  }

  function mediaSequenceBytes(value) {
    const number = Buffer.alloc(8);
    number.writeBigUInt64BE(BigInt(sequenceNumber(value)));
    return number;
  }

  async function readMediaJournal() {
    const tracked = await readSequence(media.count);
    const head = await readSequence(media.head);
    const through = await readSequence(media.through);
    if (through > head || head - through > tracked || tracked > maxManagedMedia) {
      throw new Error('Invalid Friends media journal');
    }
    return { tracked, head, through };
  }

  async function readMediaLocator(key) {
    const raw = await read(key, maxMediaPerMessage * maxMediaDescriptorBytes);
    if (raw === null) return [];
    const decoded = JSON.parse(raw.toString());
    if (!Array.isArray(decoded) || decoded.length < 1 || decoded.length > maxMediaPerMessage) {
      throw new Error('Invalid Friends media locator');
    }
    const descriptors = decoded.map(mediaDescriptor);
    if (new Set(descriptors.map(value => value.name)).size !== descriptors.length ||
        !raw.equals(encodeMediaRecord(descriptors))) throw new Error('Invalid Friends media locator');
    return descriptors;
  }

  async function queueMediaDeletion(key, plaintextBytes) {
    const descriptors = await readMediaLocator(key);
    if (descriptors.length === 0) return;
    const { tracked, head, through } = await readMediaJournal();
    // Publication accounts for both live and pending files. Moving a live
    // descriptor to the journal leaves the total unchanged, even on Clear.
    if (tracked - (head - through) < descriptors.length) throw new Error('Invalid Friends media journal capacity');
    const owner = Buffer.from(key, 'ascii');
    let sequence = head;
    for (const descriptor of descriptors) {
      const claim = media.owner + descriptor.name;
      if (descriptor.ciphertextBytes !== plaintextBytes + fileTagBytes ||
          !(await read(claim, maxMediaDescriptorBytes))?.equals(owner)) throw new Error('Conflicting Friends media owner');
      sequence = sequenceNumber(sequence + 1);
      await connection.put(media.queue + sequenceSuffix(sequence), encodeMediaRecord(descriptor), true);
      await connection.put(claim, mediaSequenceBytes(sequence), false);
    }
    await connection.put(media.head, mediaSequenceBytes(sequence), false);
    await connection.remove(key);
  }

  async function mediaDeletionHead({ head, through }) {
    if (head === through) return null;
    const sequence = through + 1;
    const raw = await read(media.queue + sequenceSuffix(sequence), maxMediaDescriptorBytes);
    if (raw === null) throw new Error('Missing Friends media deletion entry');
    const descriptor = mediaDescriptor(JSON.parse(raw.toString()));
    const owner = await read(media.owner + descriptor.name, 8, 8);
    if (!raw.equals(encodeMediaRecord(descriptor)) || !owner?.equals(mediaSequenceBytes(sequence))) {
      throw new Error('Invalid Friends media deletion entry');
    }
    return { sequence, ...descriptor };
  }

  async function readHistoryReceivedAt(history, messageId, item) {
    const receivedAtMs = await readSequence(history.receivedAt + messageId);
    if (receivedAtMs > maxDateMs) throw new Error('Invalid DM history date');
    if (receivedAtMs > 0) item.receivedAtMs = receivedAtMs;
  }

  async function advanceActivity(history) {
    const previous = await readSequence(history.activityHead);
    const activity = await readSequence(history.activity);
    if (activity > previous) throw new Error('Invalid DM conversation activity');
    const record = Buffer.alloc(8);
    record.writeBigUInt64BE(BigInt(sequenceNumber(previous + 1)));
    await connection.put(history.activity, record, false);
    await connection.put(history.activityHead, record, false);
  }

  async function list(prefix, before, limit, recent) {
    const rows = await connection.listInbox(prefix, before, limit);
    if (!Array.isArray(rows) || rows.length > limit) throw new Error('Invalid DM history page');
    let previous = before;
    for (const row of rows) {
      if (!Array.isArray(row) || row.length !== 2) throw new Error('Invalid DM history row');
      const [key, value] = row;
      historyCursor({ phase: recent ? 'recent' : 'legacy', before: key });
      if (key === '' || (previous && key >= previous)) throw new Error('Invalid DM history row order');
      blob(value, recent ? 32 : maxTextBytes, recent ? 32 : 1);
      previous = key;
    }
    return rows;
  }

  async function removeHistoryBody(history, messageId, content) {
    const deletedKey = history.deleted + messageId;
    const deleted = await read(deletedKey, 32, 32);
    if (content === null) return { removed: deleted !== null, indexed: false };
    if (deleted !== null) throw new Error('Conflicting DM logical message');
    const order = await readSequence(history.order + messageId);
    if (order > 0) {
      if (typeof connection.countIncomingUnread !== 'function') {
        throw Object.assign(new Error('DM indexed deletion unavailable'), { code: 'DM_HISTORY_REMOVE_UNAVAILABLE' });
      }
      const indexed = await read(history.recent + sequenceSuffix(order), 32, 32);
      if (indexed?.toString('hex') !== messageId) throw new Error('Invalid DM history reference');
    }
    await connection.put(deletedKey, contentDigest(content), true);
    const { attachment } = historyBody(content);
    if (attachment) {
      await queueMediaDeletion(history.media + messageId, attachment.bytes);
      await connection.remove('file-source.' + history.legacy + messageId);
      await clearIncomingFileDownload(incomingFileDownloadKeys(history.legacy + messageId));
      await connection.remove('file-pending.' + history.legacy + messageId);
    }
    await connection.remove(history.legacy + messageId);
    await connection.remove(history.readReceiptCopies + messageId);
    await connection.remove(history.receivedAt + messageId);
    await connection.remove(history.bookmark + messageId);
    return { removed: true, indexed: order > 0 };
  }

  async function projectBookmark(prefix, messageId, item) {
    const marker = await read(prefix + messageId, 1, 1);
    if (marker === null) return item;
    if (!marker.equals(bookmarkMarker)) throw new Error('Invalid DM bookmark');
    return { ...item, bookmarked: true };
  }

  function projectOutgoingBookmark(timeline, messageId, item) {
    if (typeof connection.listOutboxBookmarks !== 'function') return item;
    return projectBookmark(timeline.outgoingBookmark, messageId, { ...item, canBookmark: true });
  }

  function requireBookmarkListing() {
    if (typeof connection.listInboxBookmarks !== 'function') {
      throw Object.assign(new Error('DM bookmarks unavailable'), { code: 'DM_BOOKMARKS_UNAVAILABLE' });
    }
  }

  const operations = {
    getIncomingInteractive(address) {
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      const key = interactiveEnvelopeKey(address);
      return run(async () => {
        const value = await connection.get(key);
        return value === null ? null : blob(value, maxStateBytes);
      });
    },
    reserveIncomingInteractive(address, record) {
      if (profileId === null || address.recipientProfileId !== profileId) throw new Error('Wrong DM interactive profile');
      const key = interactiveEnvelopeKey(address);
      const physical = addressKey(address);
      const reverse = reverseAddressKey(address);
      const bytes = Buffer.from(blob(record, maxStateBytes));
      return run(async () => {
        if (await connection.get('in.' + physical) !== null || await hasIncomingFile(physical) ||
            await connection.get('out.' + reverse) !== null) throw new Error('Conflicting incoming DM interactive envelope');
        await connection.put(key, bytes, true);
      }, () => bytes.fill(0));
    },
    publishIncomingInteractiveHistory(input, { messageId, text }) {
      const address = copyDMAddress(input);
      const { recipientProfileId: owner, senderProfileId: peerId } = address;
      if (!hasInboxHistory || profileId === null || owner !== profileId) throw new Error('Incoming interactive DM history unavailable');
      const history = unreadKeys(owner, peerId);
      const logical = logicalMessageKey(address, messageId);
      const physical = interactiveEnvelopeKey(address);
      const marker = interactiveHistoryKey(owner, peerId, 'incoming', messageId);
      if (typeof text !== 'string' || !text.length || Buffer.byteLength(text) > maxTextBytes) throw new Error('Invalid interactive DM caption');
      const content = blob(Buffer.from(JSON.stringify(text)), maxTextBytes);
      return run(async () => {
        const assigned = await read(physical, maxStateBytes);
        if (assigned === null) throw new Error('Missing incoming interactive DM root envelope');
        const reserved = JSON.parse(assigned.toString('utf8'));
        if (reserved?.historyRoot !== true || reserved.scope?.profileId !== owner || reserved.scope?.peerId !== peerId ||
            reserved.scope?.authorProfileId !== peerId || reserved.scope?.rootMessageId !== messageId) {
          throw new Error('Wrong incoming interactive DM root envelope');
        }
        const existing = await read(logical, maxTextBytes);
        const deleted = await read(history.deleted + messageId, 32, 32);
        const marked = await hasInteractiveHistory(marker);
        if (await read('file.' + logical, 32, 32) !== null || await hasLiveGalleryMember(address, messageId) ||
            (!marked && (existing || deleted)) ||
            (marked && (existing === null) === (deleted === null))) throw new Error('Conflicting interactive DM history kind');
        if (marked) {
          if (existing ? !existing.equals(content) : !deleted.equals(contentDigest(content))) throw new Error('Conflicting interactive DM caption');
          return false;
        }
        await retainReplyReference(address, messageId, null, false);
        await insertIncomingBody(address, messageId, content);
        await connection.put(marker, Buffer.from(bookmarkMarker), true);
        return true;
      });
    },
    getIncomingFile(address) {
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      const key = 'in-file.' + addressKey(address);
      return run(async () => {
        const value = await connection.get(key);
        return value === null ? null : blob(value, maxStateBytes);
      });
    },
    reserveIncomingFile(address, { messageId, manifestDigest, record }) {
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      const key = addressKey(address);
      const reverse = reverseAddressKey(address);
      const interactive = interactiveEnvelopeKey(address);
      const logical = logicalMessageKey(address, messageId);
      const interactiveHistory = interactiveHistoryKey(address.recipientProfileId, address.senderProfileId, 'incoming', messageId);
      const manifest = Buffer.from(identifier(manifestDigest), 'hex');
      const bytes = Buffer.from(blob(record, maxStateBytes));
      return run(async () => {
        if (await connection.get('in.' + key) !== null || await connection.get('out.' + reverse) !== null ||
            await hasInteractiveEnvelope(interactive) || await hasInteractiveHistory(interactiveHistory) ||
            await connection.get(inboxKeys(address).deleted + messageId) !== null) {
          throw new Error('Conflicting incoming DM file');
        }
        const prior = await read('file.' + logical, 32, 32);
        if (prior === null) {
          if (await connection.get(logical) !== null) throw new Error('Conflicting incoming DM file');
          await connection.put('file.' + logical, manifest, true);
        } else if (!prior.equals(manifest)) {
          throw new Error('Conflicting incoming DM file manifest');
        }
        await connection.put('in-file.' + key, bytes, true);
      }, () => bytes.fill(0));
    },
    updateIncomingFile(address, expected, record) {
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      const key = 'in-file.' + addressKey(address);
      const interactive = interactiveEnvelopeKey(address);
      const previous = Buffer.from(blob(expected, maxStateBytes));
      const bytes = Buffer.from(blob(record, maxStateBytes));
      return run(async () => {
        const current = await connection.get(key);
        try {
          if (current === null || !blob(current, maxStateBytes).equals(previous) || await hasInteractiveEnvelope(interactive)) {
            throw new Error('Incoming DM file state changed');
          }
          await connection.put(key, bytes, false);
        } finally {
          current?.fill(0);
        }
      }, () => { previous.fill(0); bytes.fill(0); });
    },
    isIncomingFileDeleted(address, messageId) {
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      const key = inboxKeys(address).deleted + identifier(messageId);
      return run(async () => (await read(key, 32, 32)) !== null);
    },
    publishIncomingFileHistory(address, { messageId, metadata, manifestDigest, pending = false, expiresAtMs }) {
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      if (typeof pending !== 'boolean' || (expiresAtMs !== undefined && (!pending || !validHistoryTime(expiresAtMs)))) {
        throw new Error('Invalid DM file publication phase');
      }
      const logical = logicalMessageKey(address, messageId);
      const physical = addressKey(address);
      const locator = 'file-source.' + logical;
      const keys = incomingFileDownloadKeys(logical);
      const history = inboxKeys(address);
      const interactive = interactiveEnvelopeKey(address);
      const manifest = Buffer.from(identifier(manifestDigest), 'hex');
      const content = Buffer.from(JSON.stringify({ attachment: projectHistoryAttachment(metadata) }));
      async function extendExpiry(previousExpiry) {
        if (!(expiresAtMs > previousExpiry)) return;
        const record = Buffer.alloc(8);
        record.writeBigUInt64BE(BigInt(expiresAtMs));
        await connection.put(keys.expiry, record, false);
      }
      return run(async () => {
        if (!(await read('file.' + logical, 32, 32))?.equals(manifest) || !await hasIncomingFile(physical) ||
            await hasInteractiveEnvelope(interactive) ||
            await read(history.deleted + messageId, 32, 32) !== null) throw new Error('Incoming DM file unavailable');
        const previous = await read(logical, maxTextBytes);
        if (previous !== null) {
          if (!previous.equals(content) || await read(locator, 324, 324) === null) {
            throw new Error('Conflicting incoming DM file history');
          }
          const awaiting = await readIncomingFileDownload(keys);
          // Preserve the first completed source, including legacy records
          // without a media journal entry. Only an announced row can move.
          if (awaiting && pending) await extendExpiry(awaiting.expiresAtMs);
          if (awaiting && !pending) {
            await connection.put(locator, Buffer.from(physical, 'ascii'), false);
            await clearIncomingFileDownload(keys);
          }
          return false;
        }
        await insertIncomingBody(address, messageId, content);
        await connection.put(locator, Buffer.from(physical, 'ascii'), true);
        if (pending) {
          await connection.put(keys.awaiting, Buffer.from(bookmarkMarker), true);
          await extendExpiry(0);
        }
        return true;
      });
    },
    requestIncomingFileDownload({ profileId: owner, peerId, messageId, pairRevision, friendSinceMs, nowMs }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      const keys = incomingFileDownloadKeys(logical);
      if (!validDownloadPair({ pairRevision, friendSinceMs }) || !validHistoryTime(nowMs)) {
        throw new Error('Invalid DM file download request');
      }
      return run(async () => {
        if (await read(history.deleted + messageId, 32, 32) !== null) return 'none';
        const pending = await readIncomingFileDownload(keys);
        if (!pending) return 'none';
        if (pending.expiresAtMs === 0) return 'unavailable';
        if (pending.expiresAtMs <= nowMs) return 'expired';
        const content = await read(logical, maxTextBytes);
        const digest = await read('file.' + logical, 32, 32);
        if (!content || !historyBody(content).attachment || !digest || !await read('file-source.' + logical, 324, 324)) {
          throw new Error('Invalid pending DM file');
        }
        const saved = await readIncomingFileRequest(keys.request);
        if (saved?.manifestDigest === digest.toString('hex') && saved.pairRevision === pairRevision &&
            saved.friendSinceMs === friendSinceMs && saved.expiresAtMs > nowMs) return 'queued';
        const record = Buffer.alloc(56);
        digest.copy(record);
        record.writeBigUInt64BE(BigInt(pairRevision), 32);
        record.writeBigUInt64BE(BigInt(friendSinceMs), 40);
        record.writeBigUInt64BE(BigInt(pending.expiresAtMs), 48);
        await connection.put(keys.request, record, false);
        return 'queued';
      });
    },
    reserveIncomingFileRecovery({ profileId: owner, peerId, messageId, sourceDeviceId, originalEnvelopeId,
      manifestDigest, pairRevision, friendSinceMs, nowMs, expiresAtMs, requestEnvelopeId }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      const keys = incomingFileDownloadKeys(logical);
      const digest = identifier(manifestDigest);
      identifier(sourceDeviceId);
      identifier(originalEnvelopeId);
      identifier(requestEnvelopeId);
      if (!validDownloadPair({ pairRevision, friendSinceMs }) || !validHistoryTime(nowMs) || !validHistoryTime(expiresAtMs) ||
          expiresAtMs <= nowMs || friendSinceMs > nowMs || originalEnvelopeId === requestEnvelopeId) {
        throw new Error('Invalid DM file recovery reservation');
      }
      return run(async () => {
        if (await read(history.deleted + messageId, 32, 32) !== null) return { status: 'none' };
        const pending = await readIncomingFileDownload(keys);
        if (!pending || pending.expiresAtMs === 0) return { status: 'none' };
        const content = await read(logical, maxTextBytes);
        const storedDigest = await read('file.' + logical, 32, 32);
        if (!content || !historyBody(content).attachment || !storedDigest) throw new Error('Invalid pending DM file');
        const address = await readIncomingFileAddress(owner, peerId, logical);
        if (address.senderDeviceId !== sourceDeviceId || address.envelopeId !== originalEnvelopeId ||
            storedDigest.toString('hex') !== digest || !await hasIncomingFile(addressKey(address))) return { status: 'none' };
        const active = await readIncomingFileRecovery(keys.recovery);
        if (active?.expiresAtMs > nowMs && active.pairRevision === pairRevision && active.friendSinceMs === friendSinceMs) {
          const sameSource = active.sourceDeviceId === sourceDeviceId && active.recipientDeviceId === address.recipientDeviceId &&
            active.originalEnvelopeId === originalEnvelopeId && active.manifestDigest === digest;
          return sameSource ? { status: 'recovering', expiresAtMs: active.expiresAtMs } : { status: 'none' };
        }
        if (pending.expiresAtMs > nowMs) return { status: 'none' };
        const header = Buffer.alloc(24);
        header.writeBigUInt64BE(BigInt(pairRevision), 0);
        header.writeBigUInt64BE(BigInt(friendSinceMs), 8);
        header.writeBigUInt64BE(BigInt(expiresAtMs), 16);
        const record = Buffer.concat([storedDigest, header,
          Buffer.from(sourceDeviceId + address.recipientDeviceId + originalEnvelopeId + requestEnvelopeId, 'hex')]);
        await connection.put(keys.recovery, record, false);
        return { status: 'reserved', expiresAtMs };
      });
    },
    isIncomingFileRecoveryCurrent({ profileId: owner, peerId, messageId, requestEnvelopeId, sourceDeviceId, nowMs }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      const keys = incomingFileDownloadKeys(logical);
      identifier(requestEnvelopeId);
      identifier(sourceDeviceId);
      if (!validHistoryTime(nowMs)) throw new Error('Invalid DM file recovery time');
      return run(async () => {
        if (await read(history.deleted + messageId, 32, 32) !== null || !await readIncomingFileDownload(keys)) return false;
        const recovery = await readIncomingFileRecovery(keys.recovery);
        return recovery?.expiresAtMs > nowMs && recovery.requestEnvelopeId === requestEnvelopeId &&
          recovery.sourceDeviceId === sourceDeviceId && (await read('file.' + logical, 32, 32))?.toString('hex') === recovery.manifestDigest;
      });
    },
    isIncomingFileDownloadRequested({ address, messageId, manifestDigest, pairRevision, friendSinceMs, nowMs, expiresAtMs }) {
      const history = unreadKeys(address.recipientProfileId, address.senderProfileId);
      const logical = logicalMessageKey(address, messageId);
      const keys = incomingFileDownloadKeys(logical);
      const physical = addressKey(address);
      const digest = identifier(manifestDigest);
      if (!validDownloadPair({ pairRevision, friendSinceMs }) || !validHistoryTime(nowMs)) {
        throw new Error('Invalid DM file download request');
      }
      return run(async () => {
        if (await read(history.deleted + messageId, 32, 32) !== null) return false;
        const pending = await readIncomingFileDownload(keys);
        if (!pending) return false;
        const saved = pending.expiresAtMs > nowMs && await readIncomingFileRequest(keys.request);
        const chosen = saved?.expiresAtMs > nowMs && saved.expiresAtMs <= pending.expiresAtMs && saved.manifestDigest === digest &&
          saved.pairRevision === pairRevision && saved.friendSinceMs === friendSinceMs;
        if (!chosen) {
          const recovery = await readIncomingFileRecovery(keys.recovery);
          if (!(recovery?.expiresAtMs > nowMs) || recovery.manifestDigest !== digest || recovery.pairRevision !== pairRevision ||
              recovery.friendSinceMs !== friendSinceMs || recovery.sourceDeviceId !== address.senderDeviceId ||
              recovery.recipientDeviceId !== address.recipientDeviceId || recovery.originalEnvelopeId === address.envelopeId ||
              recovery.requestEnvelopeId === address.envelopeId ||
              !validHistoryTime(expiresAtMs) || expiresAtMs <= nowMs) return false;
        }
        return (await read('file.' + logical, 32, 32))?.toString('hex') === digest && await hasIncomingFile(physical);
      });
    },
    readIncomingFileDownloadHistoryItem({ profileId: owner, peerId, messageId, nowMs, downloadPair, includeReceivedAt = false }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      if (!validHistoryTime(nowMs) || (downloadPair !== undefined && !validDownloadPair(downloadPair))) {
        throw new Error('Invalid DM file history options');
      }
      return run(async () => {
        if (await read(history.deleted + messageId, 32, 32) !== null) return null;
        const content = await read(logical, maxTextBytes);
        if (!content) return null;
        const body = historyBody(content);
        if (!body.attachment) return null;
        const sequence = await readSequence(history.order + messageId);
        const item = await projectBookmark(history.bookmark, messageId, { messageId, ...body, sequence: sequence || null });
        if (includeReceivedAt) await readHistoryReceivedAt(history, messageId, item);
        await projectIncomingFileDownload(history, item, nowMs, downloadPair);
        return item;
      });
    },
    hasIncomingFileHistoryBinding({ profileId: owner, peerId, messageId }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      return run(async () => await connection.get(logical) !== null ||
        await read('file.' + logical, 32, 32) !== null || await read(history.deleted + messageId, 32, 32) !== null);
    },
    readIncomingFileLocator({ profileId: owner, peerId, messageId }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      return run(async () => {
        const content = await read(logical, maxTextBytes);
        if (content === null || await read(history.deleted + messageId, 32, 32) !== null) return null;
        const { attachment } = historyBody(content);
        if (!attachment) return null;
        const address = await readIncomingFileAddress(owner, peerId, logical);
        const manifestDigest = await read('file.' + logical, 32, 32);
        if (!manifestDigest) throw new Error('Missing DM attachment digest');
        return { address, metadata: attachment, manifestDigest: manifestDigest.toString('hex') };
      });
    },
    rememberFriendsMedia({ profileId: owner, peerId, messageId, direction, name, ciphertextBytes, ciphertextDigest }) {
      requireMediaProfile(owner);
      identifier(messageId);
      if (direction !== 'incoming' && direction !== 'outgoing') throw new Error('Invalid Friends media direction');
      const incoming = direction === 'incoming';
      const timeline = timelineKeys(owner, peerId);
      const key = (incoming ? timeline.incoming.media : timeline.outgoingMedia) + messageId;
      const descriptor = mediaDescriptor({ name, ciphertextBytes, ciphertextDigest });
      return run(async () => {
        const tombstone = incoming ? timeline.incoming.deleted : timeline.outgoingDeleted;
        if (await read(tombstone + messageId, 32, 32) !== null) return false;
        const history = incoming ? timeline.incoming.legacy : timeline.outgoing;
        const raw = await read(history + messageId, incoming ? maxTextBytes : maxOutgoingHistoryRecordBytes);
        if (raw === null) return false;
        const { attachment } = incoming ? historyBody(raw) : readOutgoingHistoryRecord(raw, owner, peerId);
        if (!attachment) return false;
        if (descriptor.ciphertextBytes !== attachment.bytes + fileTagBytes) throw new Error('Conflicting Friends media size');
        const locator = await readMediaLocator(key);
        const previous = locator.find(item => item.name === name);
        const claim = media.owner + name;
        const selected = await read(claim, maxMediaDescriptorBytes);
        const ownerRecord = Buffer.from(key, 'ascii');
        if (previous) {
          if (!exactMediaDescriptor(previous, descriptor) || !selected?.equals(ownerRecord)) {
            throw new Error('Conflicting Friends media descriptor');
          }
          return true;
        }
        if (selected !== null) throw new Error('Conflicting Friends media owner');
        const { tracked } = await readMediaJournal();
        if (tracked === maxManagedMedia || locator.length === maxMediaPerMessage) {
          throw Object.assign(new Error('Friends media capacity reached'), { code: 'DM_FRIENDS_MEDIA_CAPACITY' });
        }
        await connection.put(claim, ownerRecord, true);
        await connection.put(key, encodeMediaRecord([...locator, descriptor]), locator.length === 0);
        await connection.put(media.count, mediaSequenceBytes(tracked + 1), false);
        return true;
      });
    },
    readFriendsMediaDeletion({ profileId: owner }) {
      requireMediaProfile(owner);
      return run(async () => mediaDeletionHead(await readMediaJournal()));
    },
    confirmFriendsMediaDeletion({ profileId: owner, sequence, name, ciphertextBytes, ciphertextDigest }) {
      requireMediaProfile(owner);
      if (!Number.isSafeInteger(sequence) || sequence < 1) throw new Error('Invalid Friends media deletion sequence');
      const descriptor = mediaDescriptor({ name, ciphertextBytes, ciphertextDigest });
      return run(async () => {
        const journal = await readMediaJournal();
        const first = await mediaDeletionHead(journal);
        if (first?.sequence !== sequence || !exactMediaDescriptor(first, descriptor)) return false;
        await connection.remove(media.queue + sequenceSuffix(sequence));
        await connection.remove(media.owner + name);
        await connection.put(media.through, mediaSequenceBytes(sequence), false);
        const remaining = journal.tracked - 1;
        if (remaining === 0) await connection.remove(media.count);
        else await connection.put(media.count, mediaSequenceBytes(remaining), false);
        return true;
      });
    },
    getIncoming(address) {
      const key = 'in.' + addressKey(address);
      const scope = { senderProfileId: address.senderProfileId, recipientProfileId: address.recipientProfileId };
      if (profileId !== null && scope.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      return run(async () => {
        const value = await read(key, 64 + maxEnvelopeBytes, 65);
        if (!value) return null;
        const messageId = value.subarray(0, 32).toString('hex');
        if (!await read(logicalMessageKey(scope, messageId), maxTextBytes) &&
            !await read(inboxKeys(scope).deleted + messageId, 32, 32)) throw new Error('Orphaned DM receipt');
        return {
          messageId,
          digest: value.subarray(32, 64).toString('hex'),
          receipt: Buffer.from(value.subarray(64)),
        };
      });
    },
    saveIncoming(address, { messageId, text, digest, receipt, replyTo, readReceiptContext }) {
      const physical = addressKey(address);
      const key = 'in.' + physical;
      const logical = logicalMessageKey(address, messageId);
      const reverse = reverseAddressKey(address);
      const interactive = interactiveEnvelopeKey(address);
      const interactiveHistory = interactiveHistoryKey(address.recipientProfileId, address.senderProfileId, 'incoming', messageId);
      if (profileId !== null && address.recipientProfileId !== profileId) throw new Error('Wrong DM inbox profile');
      const history = inboxKeys(address);
      const trackReadReceipt = hasInboxHistory && readReceiptContext !== undefined;
      if (trackReadReceipt && (!validHistoryTime(readReceiptContext?.friendSinceMs) ||
          !validHistoryTime(readReceiptContext.expiresAtMs) || readReceiptContext.expiresAtMs <= readReceiptContext.friendSinceMs)) {
        throw new Error('Invalid DM incoming read receipt context');
      }
      if (typeof text !== 'string' || !text.length || Buffer.byteLength(text) > maxTextBytes) {
        throw new Error('Invalid DM message text');
      }
      const content = blob(Buffer.from(JSON.stringify(text)), maxTextBytes);
      const reply = encodeStoredReplyReference(replyTo, messageId);
      const record = Buffer.concat([Buffer.from(identifier(messageId), 'hex'),
        Buffer.from(identifier(digest), 'hex'), blob(receipt, maxEnvelopeBytes)]);
      return run(async () => {
        if (await connection.get('out.' + reverse) !== null) throw new Error('DM incoming envelope reserved for a receipt');
        if (await hasInteractiveEnvelope(interactive) || await hasInteractiveHistory(interactiveHistory)) {
          throw new Error('DM incoming envelope reserved for an interactive event');
        }
        if (await hasIncomingFile(physical) || await connection.get('file.' + logical) !== null ||
            await hasLiveGalleryMember(address, messageId)) {
          throw new Error('DM incoming envelope reserved for a file');
        }
        const existing = await read(logical, maxTextBytes);
        const deleted = await read(history.deleted + messageId, 32, 32);
        const owner = address.recipientProfileId;
        const peerId = address.senderProfileId;
        const changed = await readTextMutationFact(textMutationKey(owner, peerId, 'incoming', messageId));
        await retainReplyReference(address, messageId, reply, existing !== null || deleted !== null);
        if (deleted !== null) {
          if (existing !== null || !(changed?.originalDigest ?? deleted).equals(contentDigest(content))) {
            throw new Error('Conflicting DM logical message');
          }
        } else if (existing !== null) {
          if (changed ? !changed.originalDigest.equals(contentDigest(content)) : !existing.equals(content)) {
            throw new Error('Conflicting DM logical message');
          }
        } else {
          if (changed !== null) throw new Error('Orphaned DM text mutation');
          await insertIncomingBody(address, messageId, content);
          if (hasInboxHistory) await connection.put(incomingTextAuthorKey(owner, peerId, messageId),
            Buffer.from(identifier(address.senderDeviceId), 'hex'), true);
        }
        await connection.put(key, record, true);
        if (trackReadReceipt && deleted === null) await rememberIncomingTextCopy(history, address, messageId, digest, readReceiptContext);
        return hasInboxHistory && existing === null && deleted === null;
      });
    },
    applyIncomingTextMutation(address, input) {
      const target = copyDMAddress(address);
      const { messageId, originalEnvelopeId, originalCiphertextDigest, ...mutation } = readTextMutation(input);
      const change = readTextChange(mutation);
      const { recipientProfileId: owner, senderProfileId: peerId, senderDeviceId: authorDeviceId } = target;
      const timeline = timelineKeys(owner, peerId);
      const originalKey = 'in.' + addressKey({ ...target, envelopeId: originalEnvelopeId });
      const bodyKey = timeline.incoming.legacy + messageId;
      return run(async () => {
        const physical = await read(originalKey, 64 + maxEnvelopeBytes, 65);
        if (physical === null) return { status: 'missing' };
        if (physical.toString('hex', 0, 64) !== messageId + originalCiphertextDigest ||
            (await read(incomingTextAuthorKey(owner, peerId, messageId), 32, 32))?.toString('hex') !== authorDeviceId) {
          throw new Error('Unverified Friends text mutation author');
        }
        const body = await read(bodyKey, maxTextBytes);
        if (body === null) {
          if (await read(timeline.incoming.deleted + messageId, 32, 32) !== null) return { status: 'unchanged' };
          throw new Error('Missing original Friends text');
        }
        if (historyBody(body).attachment || await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'incoming', messageId))) {
          throw new Error('DM text mutation requires regular text');
        }
        const key = textMutationKey(owner, peerId, 'incoming', messageId);
        const previous = await readTextMutationFact(key);
        if (!await recordTextMutation(timeline, key, previous, authorDeviceId, contentDigest(body), change, messageId, 'incoming')) {
          return { status: 'unchanged' };
        }
        if (change.action === 'edit') await connection.put(bodyKey, Buffer.from(JSON.stringify(change.text)), false);
        else if ((await removeHistoryBody(timeline.incoming, messageId, body)).indexed) {
          await connection.put(timeline.incoming.indexedDeletion, Buffer.of(1), false);
        }
        return { status: 'changed' };
      });
    },
    hasUnreadIncomingText({ profileId: owner, peerId, messageId, firstOnly = false }) {
      const history = unreadKeys(owner, peerId);
      identifier(messageId);
      const address = { senderProfileId: peerId, recipientProfileId: owner };
      return run(async () => {
        const progress = await readUnreadMessageProgress(history, address, messageId);
        return progress !== null && (!firstOnly || progress.order === progress.readThrough + 1);
      });
    },
    hasUnreadIncomingNotification({ profileId: owner, peerId, messageId, kind }) {
      const history = unreadKeys(owner, peerId);
      identifier(messageId);
      if (kind !== 'attachment' && kind !== 'interactive') throw new Error('Invalid DM notification kind');
      return run(async () => await readUnreadMessageProgress(history,
        { senderProfileId: peerId, recipientProfileId: owner }, messageId, kind) !== null);
    },
    readConversationTimeline({ profileId: owner, peerId, cursor = null, limit = 25, nowMs, includeReceivedAt = false,
      localOnly = false, downloadPair, mayRead }) {
      if (!Number.isInteger(limit) || limit < 1 || limit > historyPageLimit ||
          !Number.isSafeInteger(nowMs) || nowMs <= 0 || typeof includeReceivedAt !== 'boolean' ||
          (downloadPair !== undefined && !validDownloadPair(downloadPair))) {
        throw new Error('Invalid DM timeline options');
      }
      const timeline = timelineKeys(owner, peerId);
      const options = { cursor, limit, nowMs, includeReceivedAt, localOnly, downloadPair, mayRead };
      if (cursor?.phase === 'timeline') {
        if (!/^\d{16}$/.test(cursor.before)) throw new Error('Invalid DM timeline cursor');
        sequenceNumber(cursor.before);
        return readOrdinaryTimeline(timeline, owner, peerId, options);
      }
      if (cursor !== null && (cursor.phase !== 'chronological' || !isFriendsChronologicalCursor(cursor.before))) {
        throw new Error('Invalid DM timeline cursor');
      }
      return run(() => importedHistoryIndex(timeline)).then(imported => imported.length || cursor !== null
        ? readChronologicalTimeline(timeline, owner, peerId, imported, options) : readOrdinaryTimeline(timeline, owner, peerId, options));
    },
    importFriendsHistoryText({ profileId: owner, peerId, rows }) {
      const timeline = timelineKeys(owner, peerId);
      const records = readFriendsHistoryTransferRows(rows);
      return run(async () => {
        const previousIndex = await importedHistoryIndex(timeline);
        const inserted = [];
        for (const record of records) {
          const { direction, messageId } = record;
          const keys = importedHistoryKeys(timeline, direction, messageId);
          if (await connection.get(keys.local) !== null || await read(keys.localDeleted, 32, 32) !== null ||
              await read(keys.importedDeleted, 1, 1) !== null) continue;
          const previous = await readVisibleImportedHistory(timeline, direction, messageId);
          if (previous) {
            if (previous.attachment || previous.text !== record.text || JSON.stringify(previous.replyTo) !== JSON.stringify(record.replyTo)) {
              throw new Error('Conflicting imported DM history row');
            }
            continue;
          }
          await connection.put(keys.imported, blob(Buffer.from(JSON.stringify(record)), maxImportedHistoryBytes), true);
          inserted.push(importedReference(direction, messageId));
        }
        if (inserted.length) {
          await writeImportedHistoryIndex(timeline, previousIndex, [...previousIndex, ...inserted].sort());
          await advanceActivity(timeline.incoming);
        }
        return inserted.length;
      });
    },
    importOwnInteractiveRootHistory({ profileId: owner, peerId, messageId, title, sentAtMs, requireCurrent }) {
      const timeline = timelineKeys(owner, peerId);
      const [row] = readFriendsHistoryTransferRows([{ direction: 'outgoing', messageId, text: title, timeMs: sentAtMs }]);
      if (typeof requireCurrent !== 'function') throw new Error('Missing own interactive author authorization');
      const keys = importedHistoryKeys(timeline, 'outgoing', messageId);
      const marker = interactiveHistoryKey(owner, peerId, 'outgoing', messageId);
      return run(async () => {
        if (requireCurrent() !== true) throw new Error('Expired own interactive author authorization');
        if (await read(keys.localDeleted, 32, 32) !== null || await read(keys.importedDeleted, 1, 1) !== null) return 'deleted';
        const local = await connection.get(keys.local);
        if (local !== null) return await hasInteractiveHistory(marker) ? 'duplicate' : 'conflict';
        const previous = await readVisibleImportedHistory(timeline, 'outgoing', messageId);
        if (previous !== undefined) return previous?.text === row.text && await hasInteractiveHistory(marker)
          ? 'duplicate' : 'conflict';
        if (await hasInteractiveHistory(marker)) throw new Error('Orphaned own interactive history marker');
        if (requireCurrent() !== true) throw new Error('Expired own interactive author authorization');
        await connection.put(keys.imported, blob(Buffer.from(JSON.stringify(row)), maxImportedHistoryBytes), true);
        await connection.put(marker, Buffer.from(bookmarkMarker), true);
        const index = await importedHistoryIndex(timeline);
        await writeImportedHistoryIndex(timeline, index, [...index, importedReference('outgoing', messageId)].sort());
        await advanceActivity(timeline.incoming);
        return 'imported';
      });
    },
    hasOwnInteractiveRootTombstone({ profileId: owner, peerId, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      const keys = importedHistoryKeys(timeline, 'outgoing', messageId);
      return run(async () => await read(keys.localDeleted, 32, 32) !== null ||
        await read(keys.importedDeleted, 1, 1) !== null);
    },
    importFriendsHistoryPreview({ profileId: owner, peerId, direction, messageId, episodeId, transfer, requireCurrent }) {
      const timeline = timelineKeys(owner, peerId);
      const valid = readOwnPreviewTransfer(transfer, { profileId: owner, peerId, direction, messageId, episodeId });
      if (typeof requireCurrent !== 'function') throw new Error('Missing Friends preview authorization');
      const keys = importedHistoryKeys(timeline, direction, messageId);
      return run(async () => {
        if (requireCurrent() !== true) throw new Error('Expired Friends preview authorization');
        if (await connection.get(keys.local) !== null || await read(keys.localDeleted, 32, 32) !== null ||
            await read(keys.importedDeleted, 1, 1) !== null) return false;
        const bytes = Buffer.from(JSON.stringify(valid));
        const previous = await read(keys.attachmentPreview, maxImportedPreviewBytes);
        try {
          if (previous !== null) {
            if (!previous.equals(bytes)) throw new Error('Conflicting imported Friends preview');
            return false;
          }
          const visible = await readVisibleImportedHistory(timeline, direction, messageId);
          if (visible) {
            const archived = await read(keys.attachment, maxImportedAttachmentBytes);
            if (archived === null) throw new Error('Missing imported Friends preview record');
            const original = readArchivedFriendsAttachment({ profileId: owner, peerId, direction, messageId },
              JSON.parse(archived.toString('utf8')));
            if (valid.manifestDigest !== dmFileManifestDigest(original.manifest) ||
                JSON.stringify(valid.row) !== JSON.stringify(original.row) ||
                JSON.stringify(valid.metadata) !== JSON.stringify(visible.attachment) ||
                JSON.stringify(valid.gallery ?? null) !== JSON.stringify(original.group ?? null) ||
                JSON.stringify(valid.group ?? null) !== JSON.stringify(visible.attachmentGroup ?? null)) {
              throw new Error('Conflicting imported Friends preview and original');
            }
          } else {
            if (await read(keys.attachment, maxImportedAttachmentBytes) !== null ||
                await read(keys.attachmentMetadata, 1024) !== null ||
                await read(keys.attachmentGallery, maxImportedGalleryMetadataBytes) !== null) {
              throw new Error('Orphaned imported Friends preview');
            }
          }
          if (requireCurrent() !== true) throw new Error('Expired Friends preview authorization');
          await stageArchivedFriendsPreviewGallery(archivedGalleryState, {
            senderProfileId: valid.authorProfileId, senderDeviceId: valid.authorDeviceId,
            recipientProfileId: direction === 'incoming' ? owner : peerId, messageId,
            manifestDigest: valid.manifestDigest, gallery: valid.gallery,
          }, async memberId => {
            const member = importedHistoryKeys(timeline, direction, memberId);
            return await connection.get(member.local) !== null || await connection.get(member.imported) !== null;
          });
          await connection.put(keys.attachmentPreview, blob(bytes, maxImportedPreviewBytes), true);
          if (!visible) {
            await connection.put(keys.attachmentMetadata, blob(Buffer.from(JSON.stringify(valid.metadata)), 1024), true);
            if (valid.group) await connection.put(keys.attachmentGallery,
              blob(Buffer.from(JSON.stringify(valid.group)), maxImportedGalleryMetadataBytes), true);
            await connection.put(keys.imported, blob(Buffer.from(JSON.stringify(valid.row)), maxImportedHistoryBytes), true);
            const index = await importedHistoryIndex(timeline);
            await writeImportedHistoryIndex(timeline, index, [...index, importedReference(direction, messageId)].sort());
            await advanceActivity(timeline.incoming);
          }
          if (requireCurrent() !== true) throw new Error('Expired Friends preview authorization');
          return true;
        } finally { bytes.fill(0); previous?.fill(0); }
      });
    },
    readImportedFriendsHistoryPreview({ profileId: owner, peerId, direction, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      return run(async () => {
        const visible = await readVisibleImportedHistory(timeline, direction, messageId);
        if (!visible?.attachmentThumbnailAvailable) return null;
        const bytes = await read(importedHistoryKeys(timeline, direction, messageId).attachmentPreview, maxImportedPreviewBytes);
        if (bytes === null) throw new Error('Missing imported Friends preview');
        try { return readOwnPreviewTransfer(JSON.parse(bytes.toString('utf8')),
          { profileId: owner, peerId, direction, messageId }); }
        finally { bytes.fill(0); }
      });
    },
    importFriendsHistoryAttachment({ profileId: owner, peerId, direction, messageId, attachment, requireCurrent }) {
      const timeline = timelineKeys(owner, peerId);
      const valid = readArchivedFriendsAttachment({ profileId: owner, peerId, direction, messageId }, attachment);
      const keys = importedHistoryKeys(timeline, direction, messageId);
      return run(async () => {
        const record = Buffer.from(JSON.stringify(valid));
        const previous = await read(keys.attachment, maxImportedAttachmentBytes);
        try {
          if (await connection.get(keys.local) !== null || await read(keys.localDeleted, 32, 32) !== null ||
              await read(keys.importedDeleted, 1, 1) !== null) return false;
          const visible = await readVisibleImportedHistory(timeline, direction, messageId);
          if (visible && previous !== null) {
            if (!previous.equals(record)) throw new Error('Conflicting imported Friends attachment');
            await verifyArchivedFriendsFileGroup(archivedGalleryState, valid);
            return false;
          }
          if (visible && previous === null) {
            const previewBytes = await read(keys.attachmentPreview, maxImportedPreviewBytes);
            if (previewBytes === null) throw new Error('Missing imported Friends attachment bytes');
            const preview = readOwnPreviewTransfer(JSON.parse(previewBytes.toString('utf8')),
              { profileId: owner, peerId, direction, messageId });
            const file = valid.manifest.file;
            if (preview.manifestDigest !== dmFileManifestDigest(valid.manifest) ||
                JSON.stringify(preview.row) !== JSON.stringify(valid.row) ||
                JSON.stringify(preview.gallery ?? null) !== JSON.stringify(valid.group ?? null) ||
                preview.metadata.name !== file.originalName || preview.metadata.bytes !== file.plaintextBytes ||
                preview.metadata.mediaType !== file.mediaType || preview.metadata.kind !== file.kind ||
                JSON.stringify(preview.group ?? null) !==
                  JSON.stringify(valid.group ? projectFriendsGalleryDescriptor(valid.group) : null)) {
              throw new Error('Conflicting imported Friends preview and original');
            }
          } else if (previous !== null || await read(keys.attachmentMetadata, 1024) !== null ||
              await read(keys.attachmentGallery, maxImportedGalleryMetadataBytes) !== null ||
              await read(keys.attachmentPreview, maxImportedPreviewBytes) !== null) {
            throw new Error('Missing imported Friends attachment row');
          }
          const sealed = Buffer.from(valid.sealed, 'base64url');
          try {
            await useArchivedFriendsAttachment(sealed, valid.manifest, () => {}, requireCurrent);
          } finally {
            sealed.fill(0);
          }
          const file = valid.manifest.file;
          const metadata = projectHistoryAttachment({
            name: file.originalName, bytes: file.plaintextBytes, mediaType: file.mediaType, kind: file.kind,
          });
          await stageArchivedFriendsFileGroup(archivedGalleryState, valid, async memberId => {
            const member = importedHistoryKeys(timeline, direction, memberId);
            if (await connection.get(member.local) !== null) return true;
            if (await connection.get(member.imported) === null) return false;
            // A previously imported JPEG is historical presentation only. It
            // may precede the verified original, but its exact gallery member
            // and presentation identity must agree before reserving the group.
            const prior = await read(member.attachmentPreview, maxImportedPreviewBytes);
            if (prior === null || !valid.group) return true;
            const candidate = readOwnPreviewTransfer(JSON.parse(prior.toString('utf8')),
              { profileId: owner, peerId, direction, messageId: memberId });
            const expected = valid.group.members.find(item => item.messageId === memberId);
            return !expected || candidate.manifestDigest !== expected.manifestDigest ||
              JSON.stringify(candidate.group) !== JSON.stringify(projectFriendsGalleryDescriptor(valid.group));
          });
          const gallery = valid.group && projectFriendsGalleryDescriptor(valid.group);
          await connection.put(keys.attachment, blob(record, maxImportedAttachmentBytes), true);
          if (!visible) {
            await connection.put(keys.attachmentMetadata, blob(Buffer.from(JSON.stringify(metadata)), 1024), true);
            if (gallery) await connection.put(keys.attachmentGallery,
              blob(Buffer.from(JSON.stringify(gallery)), maxImportedGalleryMetadataBytes), true);
            await connection.put(keys.imported, blob(Buffer.from(JSON.stringify(valid.row)), maxImportedHistoryBytes), true);
            const index = await importedHistoryIndex(timeline);
            await writeImportedHistoryIndex(timeline, index, [...index, importedReference(direction, messageId)].sort());
          }
          await advanceActivity(timeline.incoming);
          return true;
        } finally {
          record.fill(0);
          previous?.fill(0);
        }
      });
    },
    readImportedFriendsHistoryAttachment({ profileId: owner, peerId, direction, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      if (direction !== 'incoming' && direction !== 'outgoing') throw new Error('Invalid imported Friends attachment direction');
      return run(async () => {
        const row = await readVisibleImportedHistory(timeline, direction, messageId);
        if (!row?.attachment) return null;
        const data = await read(importedHistoryKeys(timeline, direction, messageId).attachment, maxImportedAttachmentBytes);
        if (!data) {
          if (row.attachmentThumbnailAvailable) return null;
          throw new Error('Missing imported Friends attachment bytes');
        }
        try {
          const attachment = readArchivedFriendsAttachment({ profileId: owner, peerId, direction, messageId },
            JSON.parse(data.toString('utf8')));
          const { file } = attachment.manifest;
          const { attachment: metadata, attachmentGroup, attachmentThumbnailAvailable, ...body } = row;
          if (JSON.stringify(attachment.row) !== JSON.stringify(body) || metadata.name !== file.originalName ||
              metadata.bytes !== file.plaintextBytes || metadata.mediaType !== file.mediaType || metadata.kind !== file.kind ||
              JSON.stringify(attachment.group && projectFriendsGalleryDescriptor(attachment.group)) !== JSON.stringify(attachmentGroup)) {
            throw new Error('Diverged imported Friends attachment');
          }
          await verifyArchivedFriendsFileGroup(archivedGalleryState, attachment);
          return attachment;
        } finally {
          data.fill(0);
        }
      });
    },
    async readConversationPreview({ profileId: owner, peerId, nowMs, mayRead }) {
      unreadKeys(owner, peerId);
      let cursor = null;
      // Tombstones can leave empty pages. Bound directory work and omit a
      // preview if the last live message is deeper or stored without an index.
      for (let checked = 0; checked < previewHistoryLimit && mayRead(); checked++) {
        const input = { profileId: owner, peerId, cursor, limit: 1, includeReceivedAt: true };
        const page = hasTimeline && (cursor === null || cursor.phase === 'timeline' || cursor.phase === 'chronological')
          ? await operations.readConversationTimeline({ ...input, nowMs, mayRead }) : null;
        const history = page ?? await operations.readIncomingHistory(input);
        const item = history.items[0];
        if (item) return item.direction === 'outgoing' || item.sequence !== null || item.historyImported ? item : null;
        cursor = history.nextCursor;
        if (cursor === null || cursor.phase === 'legacy') break;
      }
      return null;
    },
    readConversationTimelineHead({ profileId: owner, peerId }) {
      const timeline = timelineKeys(owner, peerId);
      return run(async () => {
        const { head, inboxHead } = await readTimelineBounds(timeline);
        return { head, inboxHead };
      });
    },
    readConversationTimelineUpdates({ profileId: owner, peerId, after, limit = 25, nowMs, downloadPair }) {
      if (!Number.isSafeInteger(after) || after < 0 || !Number.isInteger(limit) || limit < 1 ||
          limit > historyPageLimit || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
          (downloadPair !== undefined && !validDownloadPair(downloadPair))) {
        throw new Error('Invalid DM timeline update options');
      }
      const timeline = timelineKeys(owner, peerId);
      return run(async () => {
        const { head, inboxHead, cleared, base } = await readTimelineBounds(timeline);
        if (after > head) throw new Error('Invalid DM timeline update position');
        const start = Math.max(after, cleared);
        const count = Math.min(limit, head - start);
        if (count === 0) return { items: [], coverage: [], through: start, inboxHead, hasMore: false };
        const through = start + count;
        // Use the existing descending index. The exclusive upper position is
        // finite only when a later index exists, including near MAX_SAFE_INTEGER.
        const before = through === head ? '' : sequenceSuffix(through + 1);
        const rows = await listTimelineRows(owner, peerId, before, through, count);
        const { items, coverage } = await projectTimelineRows(rows, timeline, owner, peerId, { base, inboxHead, nowMs, downloadPair });
        return { items, coverage, through, inboxHead, hasMore: through < head };
      });
    },
    markInteractiveHistoryChanged({ profileId: owner, peerId, messageId, direction }) {
      const timeline = timelineKeys(owner, peerId);
      const marker = interactiveHistoryKey(owner, peerId, direction, messageId);
      return run(async () => {
        if (!await hasInteractiveHistory(marker)) return false;
        const outgoing = direction === 'outgoing';
        const deleted = outgoing ? timeline.outgoingDeleted : timeline.incoming.deleted;
        if (await read(deleted + messageId, 32, 32) !== null) return false;
        const body = outgoing ? timeline.outgoing + messageId : timeline.incoming.legacy + messageId;
        if (await connection.get(body) === null) throw new Error('Missing interactive DM history body');
        await appendTimelineChange(timeline, timeline.interactiveRevision, timeline.interactiveChanges,
          Buffer.concat([Buffer.of(outgoing ? 1 : 0), Buffer.from(messageId, 'hex')]));
        return true;
      });
    },
    markOutgoingReadReceipt({ profileId: owner, peerId, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      return run(async () => {
        if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) return false;
        if (await connection.get(timeline.outgoing + messageId) === null) return false;
        await appendTimelineChange(timeline, timeline.readReceiptRevision, timeline.readReceiptChanges, Buffer.from(messageId, 'hex'));
        return true;
      });
    },
    readConversationReadReceiptHead({ profileId: owner, peerId }) {
      return run(() => readSequence(timelineKeys(owner, peerId).readReceiptRevision));
    },
    readConversationReadReceiptUpdates({ profileId: owner, peerId, after, limit = 25, nowMs }) {
      if (!Number.isSafeInteger(after) || after < 0 || !Number.isInteger(limit) || limit < 1 || limit > historyPageLimit ||
          !Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid DM read receipt history cursor');
      const timeline = timelineKeys(owner, peerId);
      return run(async () => {
        const head = await readSequence(timeline.readReceiptRevision);
        if (after > head) throw new Error('Invalid DM read receipt history revision');
        const through = after + Math.min(limit, head - after);
        const items = [];
        const seen = new Set();
        for (let revision = through; revision > after; revision--) {
          const record = await read(timeline.readReceiptChanges + sequenceSuffix(revision), 32, 32);
          if (record === null) throw new Error('Missing DM read receipt history change');
          const messageId = record.toString('hex');
          if (seen.has(messageId)) continue;
          seen.add(messageId);
          const item = await readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs);
          if (item?.deliveryStatus === 'read') items.push(item);
        }
        return { items, through, hasMore: through < head };
      });
    },
    readConversationInteractiveHead({ profileId: owner, peerId }) {
      const timeline = timelineKeys(owner, peerId);
      return run(() => readSequence(timeline.interactiveRevision));
    },
    readConversationTextMutationHead({ profileId: owner, peerId }) {
      const timeline = timelineKeys(owner, peerId);
      return run(() => readSequence(timeline.textMutationRevision));
    },
    readConversationTextMutationUpdates({ profileId: owner, peerId, after, limit = 25, nowMs }) {
      if (!Number.isSafeInteger(after) || after < 0 || !Number.isInteger(limit) || limit < 1 || limit > historyPageLimit ||
          !validHistoryTime(nowMs)) throw new Error('Invalid DM text mutation history cursor');
      const timeline = timelineKeys(owner, peerId);
      return run(async () => {
        const head = await readSequence(timeline.textMutationRevision);
        if (after > head) throw new Error('Invalid DM text mutation history revision');
        const through = after + Math.min(limit, head - after);
        const seen = new Set();
        const items = [];
        const removed = [];
        for (let revision = through; revision > after; revision--) {
          const record = await read(timeline.textMutationChanges + sequenceSuffix(revision), 33, 33);
          if (!record || record[0] > 1) throw new Error('Invalid DM text mutation change');
          const identity = record.toString('hex');
          if (seen.has(identity)) continue;
          seen.add(identity);
          const direction = record[0] ? 'outgoing' : 'incoming';
          const messageId = record.toString('hex', 1);
          if (direction === 'outgoing') {
            const item = await readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs);
            if (item) items.push(item);
            else removed.push({ direction, messageId });
          } else {
            const content = await read(timeline.incoming.legacy + messageId, maxTextBytes);
            if (content === null) removed.push({ direction, messageId });
            else {
              const sequence = await readSequence(timeline.incoming.order + messageId);
              const item = await projectBookmark(timeline.incoming.bookmark, messageId, { messageId, ...historyBody(content), sequence, edited: true });
              items.push(await projectReply(timeline, owner, peerId, item));
            }
          }
        }
        return { items, removed, through, hasMore: through < head };
      });
    },
    hasConversationInteractiveHistory({ profileId: owner, peerId, messageId, direction }) {
      timelineKeys(owner, peerId);
      const marker = interactiveHistoryKey(owner, peerId, direction, messageId);
      return run(() => hasInteractiveHistory(marker));
    },
    readConversationInteractiveItem({ profileId: owner, peerId, messageId, direction, nowMs }) {
      const timeline = timelineKeys(owner, peerId);
      const marker = interactiveHistoryKey(owner, peerId, direction, messageId);
      if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid interactive DM history time');
      return run(async () => await hasInteractiveHistory(marker)
        ? readInteractiveTimelineItem(timeline, owner, peerId, messageId, direction, nowMs) : null);
    },
    readConversationInteractiveUpdates({ profileId: owner, peerId, after, limit = 25, nowMs }) {
      if (!Number.isSafeInteger(after) || after < 0 || !Number.isInteger(limit) || limit < 1 || limit > historyPageLimit ||
          !Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid interactive DM history cursor');
      const timeline = timelineKeys(owner, peerId);
      return run(async () => {
        const head = await readSequence(timeline.interactiveRevision);
        if (after > head) throw new Error('Invalid interactive DM history revision');
        const through = after + Math.min(limit, head - after);
        const seen = new Set();
        const items = [];
        for (let revision = through; revision > after; revision--) {
          const record = await read(timeline.interactiveChanges + sequenceSuffix(revision), 33, 33);
          if (!record || record[0] > 1) throw new Error('Invalid interactive DM history change');
          const identity = record.toString('hex');
          if (seen.has(identity)) continue;
          seen.add(identity);
          const direction = record[0] === 1 ? 'outgoing' : 'incoming';
          const item = await readInteractiveTimelineItem(timeline, owner, peerId, record.toString('hex', 1), direction, nowMs);
          if (item) items.push(item);
        }
        return { items, through, hasMore: through < head };
      });
    },
    scanArchivedOutgoing({ profileId: owner, peerId, cursor = null, limit = 8 }) {
      const timeline = timelineKeys(owner, peerId);
      const before = cursor ?? '';
      if (typeof before !== 'string' || (before !== '' && !/^\d{16}$/.test(before)) ||
          !Number.isInteger(limit) || limit < 1 || limit > historyPageLimit) throw new Error('Invalid DM archive scan');
      return run(async () => {
        const head = await readSequence(timeline.head);
        const cleared = await readSequence(timeline.cleared);
        const highest = before === '' ? head : sequenceNumber(before) - 1;
        if (highest < cleared || highest > head) throw new Error('Invalid DM archive range');
        if (highest === cleared) return { found: false, nextCursor: null };
        const count = Math.min(limit, highest - cleared);
        const rows = await listTimelineRows(owner, peerId, before, highest, count);
        for (const [, row] of rows) {
          if (row[0] !== 1) continue;
          const messageId = row.toString('hex', 1);
          if (await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes) !== null) {
            return { found: true, nextCursor: null };
          }
          if (await read(timeline.outgoingDeleted + messageId, 32, 32) === null) throw new Error('Missing outgoing DM timeline reference');
        }
        return { found: false, nextCursor: highest - count > cleared ? rows.at(-1)[0] : null };
      });
    },
    readOutgoingHistory({ profileId: owner, peerId, messageId, nowMs }) {
      if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid DM timeline clock');
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      return run(() => readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs));
    },
    readOutgoingHistoryDelivery({ profileId: owner, peerId, messageId, nowMs, currentPair }) {
      if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid DM timeline clock');
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      return run(() => readOutgoingTimelineItem(timeline, owner, peerId, messageId, nowMs, false, false, currentPair));
    },
    removeOutgoingHistory({ profileId: owner, peerId, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      return run(async () => {
        const removed = await removeOutgoingHistoryBody(timeline, owner, peerId, messageId);
        return await removeImportedHistory(timeline, 'outgoing', messageId) || removed;
      });
    },
    clearConversationHistory({ profileId: owner, peerId, mayContinue }) {
      const timeline = timelineKeys(owner, peerId);
      const ensurePermission = checkHistoryClear(mayContinue);
      return run(async () => {
        await clearIncomingHistoryRows(timeline.incoming, ensurePermission);
        const imported = await importedHistoryIndex(timeline);
        for (const [index, ref] of imported.entries()) {
          if (index % historyClearBatchSize === 0) {
            await yieldToEventLoop();
            ensurePermission();
          }
          if (!await deleteImportedBody(timeline, importedDirection(ref), ref.slice(1))) {
            throw new Error('Missing imported DM history reference');
          }
        }
        if (imported.length) await writeImportedHistoryIndex(timeline, imported, []);
        const head = await readSequence(timeline.head);
        const cleared = await readSequence(timeline.cleared);
        if (cleared > head) throw new Error('Invalid DM timeline clear boundary');
        let before = '';
        let highest = head;
        while (highest > cleared) {
          const limit = Math.min(historyClearBatchSize, highest - cleared);
          const rows = await listTimelineRows(owner, peerId, before, highest, limit);
          ensurePermission();
          for (const [, row] of rows) {
            if (row[0] === 1 && !await removeOutgoingHistoryBody(timeline, owner, peerId, row.toString('hex', 1))) {
              throw new Error('Missing outgoing DM timeline reference');
            }
          }
          before = rows.at(-1)[0];
          highest -= limit;
          await yieldToEventLoop();
          ensurePermission();
        }
        if (head > cleared) {
          const watermark = Buffer.alloc(8);
          watermark.writeBigUInt64BE(BigInt(head));
          await connection.put(timeline.cleared, watermark, false);
        }
        ensurePermission();
      });
    },
    hasCommittedOutgoingIntent({ profileId: owner, peerId, messageId, textDigest, replyTo }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      const expectedText = blob(textDigest, 32, 32);
      const expectedReply = encodeStoredReplyReference(replyTo, messageId);
      const scope = { senderProfileId: owner, recipientProfileId: peerId };
      return run(async () => {
        if (await read(timeline.outgoingUnstagedRetired + messageId, 1, 1) !== null) return false;
        if (await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'outgoing', messageId))) {
          throw new Error('Conflicting committed DM intent');
        }
        const raw = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
        const deleted = await read(timeline.outgoingDeleted + messageId, 32, 32);
        const savedReply = await read(replyKey(scope, messageId), 33, 33);
        if (raw === null && deleted === null && savedReply === null) return false;
        if ((raw === null) === (deleted === null) ||
            (savedReply === null ? expectedReply !== null : expectedReply === null || !savedReply.equals(expectedReply))) {
          throw new Error('Conflicting committed DM intent');
        }
        const outgoing = raw === null ? null : readOutgoingHistoryRecord(raw, owner, peerId);
        const changed = await readTextMutationFact(textMutationKey(owner, peerId, 'outgoing', messageId));
        const savedText = changed?.originalDigest ?? deleted ?? contentDigest(outgoingHistoryBody(outgoing));
        if (!savedText.equals(expectedText)) throw new Error('Conflicting committed DM intent');
        return outgoing === null || (!outgoing.pendingText && (outgoing.transfers.length !== 0 || !outgoing.retryHistory));
      });
    },
    hasOutgoingReplyTarget(address, messageId, replyTo) {
      const owner = address.senderProfileId;
      const peerId = address.recipientProfileId;
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      const reference = decodeStoredReplyReference(encodeStoredReplyReference(replyTo, messageId), messageId, true);
      return run(async () => await replyTargetBody(timeline, owner, peerId, reference) !== null);
    },
    saveOutgoingHistory(address, input) {
      return saveOutgoingTextHistory(address, input, false);
    },
    allowOutgoingTextMutationOrigin({ profileId: owner, peerId, messageId }) {
      timelineKeys(owner, peerId);
      const key = outgoingTextMutationOrigin(owner, peerId, messageId);
      return run(() => connection.put(key, Buffer.from(bookmarkMarker), true));
    },
    allowSharedPinTextReference({ profileId: owner, peerId, authorProfileId, messageId, friendSinceMs }) {
      timelineKeys(owner, peerId);
      if (!validHistoryTime(friendSinceMs)) throw new Error('Invalid Friends shared pin room');
      const key = sharedPinTextKey(owner, peerId, authorProfileId, messageId);
      const record = Buffer.alloc(8);
      record.writeBigUInt64BE(BigInt(friendSinceMs));
      return run(() => connection.put(key, record, true));
    },
    readSharedPinTextReference({ profileId: owner, peerId, authorProfileId, messageId, friendSinceMs }) {
      const timeline = timelineKeys(owner, peerId);
      if (!validHistoryTime(friendSinceMs)) throw new Error('Invalid Friends shared pin room');
      const key = sharedPinTextKey(owner, peerId, authorProfileId, messageId);
      const outgoing = authorProfileId === owner;
      return run(async () => {
        const deleted = outgoing ? timeline.outgoingDeleted : timeline.incoming.deleted;
        if (await read(deleted + messageId, 32, 32) !== null) return 'unavailable';
        const bodyKey = outgoing ? timeline.outgoing + messageId : logicalMessageKey({ senderProfileId: peerId, recipientProfileId: owner }, messageId);
        if (await connection.get(bodyKey) === null) return outgoing ? 'unavailable' : 'missing';
        const marker = await read(key, 8, 8);
        return marker?.readBigUInt64BE() === BigInt(friendSinceMs) ? 'ready' : 'unavailable';
      });
    },
    prepareOutgoingTextMutation(scope) {
      const { profileId: owner, peerId, messageId, localDeviceId, peerDeviceIds, nowMs } = scope;
      const timeline = timelineKeys(owner, peerId);
      const bodyKey = timeline.outgoing + identifier(messageId);
      if (!validHistoryTime(nowMs) || !Array.isArray(peerDeviceIds) || !peerDeviceIds.length || peerDeviceIds.length > 10 ||
          new Set(peerDeviceIds.map(identifier)).size !== peerDeviceIds.length) throw new Error('Invalid DM text mutation audience');
      return run(async () => {
        const state = { getState: (namespace, key) => read(stateKey(namespace, key), maxStateBytes) };
        if (!await matchesTextRetryOrigin(state, scope) ||
            !(await read(outgoingTextMutationOrigin(owner, peerId, messageId), 1, 1))?.equals(bookmarkMarker)) return null;
        const raw = await read(bodyKey, maxOutgoingHistoryRecordBytes);
        if (raw === null || await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'outgoing', messageId))) return null;
        const original = readOutgoingHistoryRecord(raw, owner, peerId);
        const mutation = await readTextMutationFact(textMutationKey(owner, peerId, 'outgoing', messageId));
        const revision = (mutation?.revision ?? 0) + 1;
        if (original.attachment || original.sentAtMs > nowMs || mutation?.deleted || revision > maxTextMutationRevision) return null;
        const copies = [];
        for (const peerDeviceId of peerDeviceIds) {
          const candidates = original.transfers.filter(({ address }) => address.senderDeviceId === localDeviceId &&
            address.recipientDeviceId === peerDeviceId).sort((left, right) => right.expiresAtMs - left.expiresAtMs);
          let selected;
          for (const { address, expiresAtMs } of candidates) {
            const key = addressKey(address);
            const delivered = await read('delivered.' + key, 32, 32) !== null;
            if (!delivered && (expiresAtMs <= nowMs || await readTextDispatch(state, address) === 'retired')) continue;
            const ciphertext = await read('out.' + key, maxEnvelopeBytes);
            if (!ciphertext) throw new Error('Missing original DM ciphertext');
            const copy = { peerDeviceId, originalEnvelopeId: address.envelopeId,
              originalCiphertextDigest: contentDigest(ciphertext).toString('hex') };
            if (delivered) { selected = copy; break; }
            selected ??= copy;
          }
          if (!selected) return null;
          copies.push(selected);
        }
        return { revision, copies };
      });
    },
    applyOutgoingTextMutation({ profileId: owner, peerId, messageId, localDeviceId, ...input }) {
      const timeline = timelineKeys(owner, peerId);
      const bodyKey = timeline.outgoing + identifier(messageId);
      const change = readTextChange(input);
      identifier(localDeviceId);
      return run(async () => {
        const raw = await read(bodyKey, maxOutgoingHistoryRecordBytes);
        if (raw === null) return false;
        const original = readOutgoingHistoryRecord(raw, owner, peerId);
        if (original.attachment || !original.transfers.length) return false;
        const key = textMutationKey(owner, peerId, 'outgoing', messageId);
        const previous = await readTextMutationFact(key);
        if (change.revision !== (previous?.revision ?? 0) + 1 ||
            !await recordTextMutation(timeline, key, previous, localDeviceId, contentDigest(outgoingHistoryBody(original)), change, messageId, 'outgoing')) {
          return false;
        }
        if (change.action === 'edit') await connection.put(bodyKey, rewriteOutgoingTextHistory(original, change.text), false);
        else await removeOutgoingHistoryBody(timeline, owner, peerId, messageId);
        return true;
      });
    },
    savePendingOutgoingText({ profileId: owner, peerId, messageId, text, sentAtMs, authorizationRequired = false }) {
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoing + identifier(messageId);
      const queued = createPendingTextHistoryRecord({ text, sentAtMs });
      const blocked = createPendingTextHistoryRecord({ text, sentAtMs, authorizationRequired: true });
      return run(async () => {
        if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null ||
            await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'outgoing', messageId))) {
          throw new Error('Conflicting pending DM text');
        }
        const prior = await read(key, maxOutgoingHistoryRecordBytes);
        if (prior !== null) {
          if (prior.equals(blocked)) return false;
          if (!prior.equals(queued)) throw new Error('Conflicting pending DM text');
          if (authorizationRequired) {
            await connection.put(key, blocked, false);
            await advanceActivity(timeline.incoming);
            return true;
          }
          return false;
        }
        await connection.put(key, authorizationRequired ? blocked : queued, true);
        await appendTimeline(timeline, 1, messageId, await readSequence(timeline.incoming.head));
        await advanceActivity(timeline.incoming);
        return true;
      });
    },
    readExpiredUnstagedTextForDraft({ profileId: owner, peerId, messageId, ...origin }) {
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoing + identifier(messageId);
      return run(async () => {
        const history = await read(key, maxOutgoingHistoryRecordBytes);
        if (history === null) return null;
        if (!await matchesExpiredDraftProof(timeline, messageId, origin, history)) return null;
        const outgoing = readOutgoingHistoryRecord(history, owner, peerId);
        if (!outgoing.retryHistory || outgoing.transfers.length) return null;
        return { text: outgoing.text, sentAtMs: outgoing.sentAtMs };
      });
    },
    retirePendingOutgoingTextForDraft({ profileId: owner, peerId, messageId, text, sentAtMs, expiredOrigin, temporaryRoom }) {
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoing + identifier(messageId);
      const expected = expiredOrigin ? createRetryTextHistoryRecord({ text, sentAtMs }) : null;
      return run(async () => {
        const history = await read(key, maxOutgoingHistoryRecordBytes);
        if (expiredOrigin) {
          if (!history?.equals(expected) || !await matchesExpiredDraftProof(timeline, messageId, expiredOrigin, expected)) return false;
        } else if (!history?.equals(createPendingTextHistoryRecord({ text, sentAtMs,
          ...(temporaryRoom && { authorizationRequired: true }) }))) return false;
        // A pending index alone is not evidence that no device packet was prepared.
        if (!expiredOrigin && await read(stateKey('dm-native-text-recipients', [owner, peerId, messageId].join('.')), 40, 40) !== null) return false;
        await connection.put(timeline.outgoingUnstagedRetired + messageId, bookmarkMarker, true);
        await removeOutgoingHistoryBody(timeline, owner, peerId, messageId);
        await advanceActivity(timeline.incoming);
        return true;
      });
    },
    saveExpiredOutgoingText({ profileId: owner, peerId, messageId, text, sentAtMs, expiredDraftOrigin }) {
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoing + identifier(messageId);
      const record = createRetryTextHistoryRecord({ text, sentAtMs });
      return run(async () => {
        if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) return;
        const prior = await read(key, maxOutgoingHistoryRecordBytes);
        if (prior?.equals(createPendingTextHistoryRecord({ text, sentAtMs })) ||
            prior?.equals(createPendingTextHistoryRecord({ text, sentAtMs, authorizationRequired: true }))) {
          await connection.put(key, record, false);
          if (expiredDraftOrigin) {
            await connection.put(timeline.outgoingExpiredDraft + messageId, expiredDraftProof(expiredDraftOrigin, record), true);
          }
          await advanceActivity(timeline.incoming);
          return;
        }
        if (prior !== null || await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'outgoing', messageId))) {
          if (!prior?.equals(record)) throw new Error('Conflicting expired DM text');
          return;
        }
        await connection.put(key, record, true);
        await appendTimeline(timeline, 1, messageId, await readSequence(timeline.incoming.head));
        await advanceActivity(timeline.incoming);
      });
    },
    hasRetiredUnstagedText({ profileId: owner, peerId, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoing + identifier(messageId);
      return run(async () => {
        if (await read(timeline.outgoingUnstagedRetired + messageId, 1, 1) !== null) return true;
        const raw = await read(key, maxOutgoingHistoryRecordBytes);
        return raw !== null && readOutgoingHistoryRecord(raw, owner, peerId, false).retryHistory === true && raw[1] === 0;
      });
    },
    prepareExpiredOutgoingTextRetry(scope) {
      const { profileId: owner, peerId, messageId, nowMs } = scope;
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoing + identifier(messageId);
      if (!validHistoryTime(nowMs)) throw new Error('Invalid DM timeline clock');
      return run(async () => {
        const state = {
          getState: (namespace, key) => read(stateKey(namespace, key), maxStateBytes),
          putState: (namespace, key, value) => connection.put(stateKey(namespace, key), value, false),
        };
        if (!await matchesTextRetryOrigin(state, scope) || await read(replyKey({ senderProfileId: owner,
          recipientProfileId: peerId }, messageId), 33, 33) !== null ||
          await readTextMutationFact(textMutationKey(owner, peerId, 'outgoing', messageId)) !== null) return null;
        const raw = await read(key, maxOutgoingHistoryRecordBytes);
        if (raw === null) return null;
        const outgoing = readOutgoingHistoryRecord(raw, owner, peerId);
        if (outgoing.attachment || outgoing.sentAtMs > nowMs || !outgoingTextHistoryHasRetryCapacity(outgoing.transfers) ||
            outgoing.transfers.some(({ address }) => address.senderDeviceId !== scope.localDeviceId)) return null;
        const { safeTextExpiry } = await readOutgoingTransferFacts(outgoing, nowMs, 0, true, messageId);
        if (!safeTextExpiry) return null;
        for (const { address } of outgoing.transfers) await retireTextDispatch(state, address);
        if (!outgoing.retryHistory) await connection.put(key, createRetryTextHistoryRecord(outgoing), false);
        return outgoing.text;
      });
    },
    saveOutgoingInteractiveHistory(address, { messageId, text, sentAtMs, expiresAtMs }) {
      return saveOutgoingTextHistory(copyDMAddress(address), { messageId, text, sentAtMs, expiresAtMs }, true);
    },
    saveOutgoingFileHistory({ profileId: owner, peerId, messageId, sentAtMs, metadata }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      const key = timeline.outgoing + messageId;
      const attachment = projectHistoryAttachment(metadata);
      const record = createOutgoingFileHistoryRecord({ metadata: attachment, sentAtMs });
      const body = outgoingHistoryBody({ attachment });
      return run(async () => {
        if (await hasInteractiveHistory(interactiveHistoryKey(owner, peerId, 'outgoing', messageId))) {
          throw new Error('Conflicting interactive DM history kind');
        }
        const deleted = await read(timeline.outgoingDeleted + messageId, 32, 32);
        if (deleted !== null) throw new Error('Outgoing DM file history has been deleted');
        const raw = await read(key, maxOutgoingHistoryRecordBytes);
        if (raw !== null) {
          const current = readOutgoingHistoryRecord(raw, owner, peerId);
          if (!current.attachment || current.sentAtMs !== sentAtMs || !outgoingHistoryBody(current).equals(body)) {
            throw new Error('Conflicting outgoing DM file history');
          }
          return;
        }
        await connection.put(key, record, true);
        await appendTimeline(timeline, 1, messageId, await readSequence(timeline.incoming.head));
        await advanceActivity(timeline.incoming);
      });
    },
    linkOutgoingFileHistoryTransfer(input, { messageId, expiresAtMs }) {
      const address = copyDMAddress(input);
      const { senderProfileId: owner, recipientProfileId: peerId } = address;
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      const key = timeline.outgoing + messageId;
      const packet = addressKey(address);
      return run(async () => {
        if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) {
          throw new Error('Outgoing DM file history has been deleted');
        }
        const raw = await read(key, maxOutgoingHistoryRecordBytes);
        if (raw === null || await read('out.' + packet, maxEnvelopeBytes) === null) {
          throw new Error('Missing outgoing DM file history or packet');
        }
        const { expired, retryFloor } = await readOutgoingFileControl(timeline, messageId);
        const record = addOutgoingFileHistoryTransfer(readOutgoingHistoryRecord(raw, owner, peerId), address, expiresAtMs, retryFloor);
        if (record !== null) {
          if (expired) throw new Error('Outgoing DM file history has expired');
          await connection.put(key, record, false);
        }
      });
    },
    isOutgoingFileHistoryDeleted({ profileId: owner, peerId, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      const key = timeline.outgoingDeleted + identifier(messageId);
      return run(async () => await read(key, 32, 32) !== null);
    },
    markOutgoingFileHistoryExpired({ profileId: owner, peerId, messageId }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      return run(async () => {
        const raw = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
        if (raw === null || !readOutgoingHistoryRecord(raw, owner, peerId, false).isAttachment) {
          throw new Error('Missing outgoing DM file history');
        }
        await connection.put(timeline.outgoingFileExpired + messageId, bookmarkMarker, false);
      });
    },
    requeueOutgoingFileHistory({ profileId: owner, peerId, messageId, nowMs, recoveryAddress }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Invalid DM timeline clock');
      const recovery = recoveryAddress === undefined ? null : copyDMAddress(recoveryAddress);
      if (recovery && (recovery.senderProfileId !== owner || recovery.recipientProfileId !== peerId)) {
        throw new Error('Invalid outgoing DM recovery address');
      }
      const recoveryKey = recovery && addressKey(recovery);
      return run(async () => {
        if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) return false;
        const raw = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
        if (raw === null) return false;
        const outgoing = readOutgoingHistoryRecord(raw, owner, peerId, false);
        if (!outgoing.isAttachment || nowMs < outgoing.sentAtMs ||
            !outgoingFileHistoryHasRetryCapacity(outgoing.transfers, recovery ? nowMs : undefined)) return false;
        const { expired, retryFloor } = await readOutgoingFileControl(timeline, messageId);
        if (nowMs < retryFloor) return false;
        if (recovery) {
          // Only the requesting device can gain a new transfer. Advancing
          // the floor to now preserves still-live sibling transfers.
          let originalFound = false;
          for (const { address, expiresAtMs } of outgoing.transfers) {
            if (address.recipientDeviceId !== recovery.recipientDeviceId) continue;
            const key = addressKey(address);
            if (key === recoveryKey) originalFound = true;
            if (expiresAtMs > nowMs || await read('delivered.' + key, 32, 32) !== null) return false;
          }
          if (!originalFound) return false;
        } else {
          const { delivered, projected, live } = await readOutgoingTransferFacts(outgoing, nowMs, retryFloor, false);
          if (delivered || live || (!expired && projected !== 'expired')) return false;
        }
        const nextFloor = Buffer.alloc(8);
        nextFloor.writeBigUInt64BE(BigInt(nowMs));
        await connection.put(timeline.outgoingFileRetried + messageId, nextFloor, false);
        if (expired) await connection.remove(timeline.outgoingFileExpired + messageId);
        return true;
      });
    },
    findOutgoingFileDeliveredAddress({ profileId: owner, peerId, messageId, recipientDeviceId }) {
      const timeline = timelineKeys(owner, peerId);
      identifier(messageId);
      identifier(recipientDeviceId);
      return run(async () => {
        if (await read(timeline.outgoingDeleted + messageId, 32, 32) !== null) return null;
        const raw = await read(timeline.outgoing + messageId, maxOutgoingHistoryRecordBytes);
        if (raw === null) return null;
        const outgoing = readOutgoingHistoryRecord(raw, owner, peerId, false);
        if (!outgoing.isAttachment) return null;
        for (const { address } of outgoing.transfers) {
          if (address.recipientDeviceId === recipientDeviceId &&
              await read('delivered.' + addressKey(address), 32, 32) !== null) return address;
        }
        return null;
      });
    },
    readIncomingHistory({
      profileId: owner, peerId, cursor = null, limit = 25, includeReceivedAt = false, includeCoverage = false, nowMs = Date.now(), downloadPair,
    }) {
      if (!hasInboxHistory || identifier(owner) !== profileId) throw new Error('DM inbox history unavailable');
      if (!Number.isInteger(limit) || limit < 1 || limit > historyPageLimit) throw new Error('Invalid DM history page size');
      if (typeof includeReceivedAt !== 'boolean') throw new TypeError('Invalid DM history date option');
      if (typeof includeCoverage !== 'boolean') throw new TypeError('Invalid DM history coverage option');
      if (!validHistoryTime(nowMs) || (downloadPair !== undefined && !validDownloadPair(downloadPair))) {
        throw new Error('Invalid DM file history options');
      }
      const scope = { senderProfileId: identifier(peerId), recipientProfileId: owner };
      const history = inboxKeys(scope);
      const { phase, before } = historyCursor(cursor);
      return run(async () => {
        const items = [];
        const page = { items, nextCursor: null };
        if (includeCoverage) page.coverage = [];
        if (phase === 'recent') {
          const recent = await list(history.recent, before, limit + 1, true);
          for (const [key, value] of recent.slice(0, limit)) {
            const messageId = value.toString('hex');
            const order = await read(history.order + messageId, 8, 8);
            const sequence = sequenceNumber(key);
            if (order === null || sequence !== sequenceNumber(order.readBigUInt64BE())) {
              throw new Error('Invalid DM history reference');
            }
            if (includeCoverage) page.coverage.push(sequence);
            if (await read(history.deleted + messageId, 32, 32)) continue;
            const content = await read(logicalMessageKey(scope, messageId), maxTextBytes);
            if (content === null) throw new Error('Invalid DM history reference');
            const item = { messageId, ...historyBody(content), sequence };
            if (await readTextMutationFact(textMutationKey(owner, peerId, 'incoming', messageId))) item.edited = true;
            if (includeReceivedAt) await readHistoryReceivedAt(history, messageId, item);
            await projectIncomingFileDownload(history, item, nowMs, downloadPair);
            items.push(await projectReply(null, owner, peerId, await projectBookmark(history.bookmark, messageId, item)));
          }
          if (recent.length > limit) {
            page.nextCursor = { phase: 'recent', before: recent[limit - 1][0] };
            return page;
          }
        }
        const remaining = limit - items.length;
        const legacyBefore = phase === 'legacy' ? before : '';
        const legacy = await list(history.legacy, legacyBefore, remaining + 1, false);
        for (const [messageId, content] of legacy.slice(0, remaining)) {
          if (await read(history.deleted + messageId, 32, 32)) continue;
          const order = await read(history.order + messageId, 8, 8);
          if (order === null) {
            const item = await projectBookmark(history.bookmark, messageId, { messageId, ...historyBody(content), sequence: null });
            await projectIncomingFileDownload(history, item, nowMs, downloadPair);
            items.push(await projectReply(null, owner, peerId, item));
          } else {
            const sequence = sequenceNumber(order.readBigUInt64BE());
            const indexed = await read(history.recent + sequenceSuffix(sequence), 32, 32);
            if (indexed?.toString('hex') !== messageId) throw new Error('Invalid DM history reference');
          }
        }
        if (legacy.length > remaining) {
          page.nextCursor = { phase: 'legacy', before: remaining === 0 ? legacyBefore : legacy[remaining - 1][0] };
        }
        return page;
      });
    },
    setIncomingBookmark({ profileId: owner, peerId, messageId, bookmarked, outgoing = false }) {
      const timeline = timelineKeys(owner, peerId);
      const history = timeline.incoming;
      identifier(messageId);
      if (typeof bookmarked !== 'boolean' || typeof outgoing !== 'boolean') throw new TypeError('Invalid DM bookmark action');
      requireBookmarkListing();
      return run(async () => {
        const direction = outgoing ? 'outgoing' : 'incoming';
        if (outgoing && typeof connection.listOutboxBookmarks !== 'function') {
          throw Object.assign(new Error('DM bookmarks unavailable'), { code: 'DM_BOOKMARKS_UNAVAILABLE' });
        }
        const keys = importedHistoryKeys(timeline, direction, messageId);
        if (await read(keys.localDeleted, 32, 32) !== null ||
            (await read(keys.local, outgoing ? maxOutgoingHistoryRecordBytes : maxTextBytes) === null &&
              !await readVisibleImportedHistory(timeline, direction, messageId))) return false;
        const key = (outgoing ? timeline.outgoingBookmark : history.bookmark) + messageId;
        if (bookmarked) await connection.put(key, Buffer.from(bookmarkMarker), false);
        else await connection.remove(key);
        return true;
      });
    },
    listIncomingBookmarks({ profileId: owner, peerId, cursor = null, limit = 25 }) {
      const timeline = timelineKeys(owner, peerId);
      const history = timeline.incoming;
      if (!Number.isInteger(limit) || limit < 1 || limit > historyPageLimit) throw new Error('Invalid DM bookmark page size');
      let outgoing = typeof cursor === 'string' && cursor.startsWith('outgoing:');
      const markerCursor = outgoing ? cursor.slice('outgoing:'.length) : cursor;
      const before = markerCursor === null || (outgoing && markerCursor === '') ? '' : identifier(markerCursor);
      requireBookmarkListing();
      return run(async () => {
        const listOutgoing = typeof connection.listOutboxBookmarks === 'function';
        if (outgoing && !listOutgoing) return { items: [], nextCursor: null };
        let previous = before;
        let rows = outgoing ? await connection.listOutboxBookmarks(owner, peerId, before, limit + 1)
          : await connection.listInboxBookmarks(owner, peerId, before, limit + 1);
        if (Array.isArray(rows) && rows.length === 0 && !outgoing && listOutgoing) {
          outgoing = true;
          previous = '';
          rows = await connection.listOutboxBookmarks(owner, peerId, '', limit + 1);
        }
        if (!Array.isArray(rows) || rows.length > limit + 1) throw new Error('Invalid DM bookmark page');
        for (const row of rows) {
          if (!Array.isArray(row) || row.length !== 2) throw new Error('Invalid DM bookmark row');
          const [messageId, marker] = row;
          identifier(messageId);
          if ((previous && messageId >= previous) || !Buffer.isBuffer(marker) || !marker.equals(bookmarkMarker)) {
            throw new Error('Invalid DM bookmark row');
          }
          previous = messageId;
        }
        const items = [];
        for (const [messageId] of rows.slice(0, limit)) {
          if (outgoing) {
            const item = await readOutgoingTimelineItem(timeline, owner, peerId, messageId, 0, true, true) ??
              (await readVisibleImportedHistory(timeline, 'outgoing', messageId) ?
                await projectImportedHistory(timeline, owner, peerId, 'outgoing', messageId) : null);
            if (item) items.push(item);
            continue;
          }
          if (await read(history.deleted + messageId, 32, 32)) continue;
          const content = await read(history.legacy + messageId, maxTextBytes);
          if (content === null) {
            if (await readVisibleImportedHistory(timeline, 'incoming', messageId)) {
              items.push(await projectImportedHistory(timeline, owner, peerId, 'incoming', messageId));
            }
            continue;
          }
          const order = await readSequence(history.order + messageId);
          if (order > 0) {
            const indexed = await read(history.recent + sequenceSuffix(order), 32, 32);
            if (indexed?.toString('hex') !== messageId) throw new Error('Invalid DM history reference');
          }
          items.push({ messageId, ...historyBody(content), sequence: order || null, bookmarked: true });
        }
        if (rows.length > limit) return { items, nextCursor: (outgoing ? 'outgoing:' : '') + rows[limit - 1][0] };
        const nextPhase = !outgoing && listOutgoing && (await connection.listOutboxBookmarks(owner, peerId, '', 1)).length > 0;
        return { items, nextCursor: nextPhase ? 'outgoing:' : null };
      });
    },
    removeIncomingHistory({ profileId: owner, peerId, messageId }) {
      const history = unreadKeys(owner, peerId);
      const logical = history.legacy + identifier(messageId);
      return run(async () => {
        const content = await read(logical, maxTextBytes);
        const { removed, indexed } = await removeHistoryBody(history, messageId, content);
        if (indexed) await connection.put(history.indexedDeletion, Buffer.from([1]), false);
        return await removeImportedHistory(timelineKeys(owner, peerId), 'incoming', messageId) || removed;
      });
    },
    clearIncomingHistory({ profileId: owner, peerId, mayContinue }) {
      const history = unreadKeys(owner, peerId);
      if (!hasInboxHistory) {
        throw Object.assign(new Error('DM history clear unavailable'), { code: 'DM_HISTORY_REMOVE_UNAVAILABLE' });
      }
      const ensurePermission = checkHistoryClear(mayContinue);
      return run(() => clearIncomingHistoryRows(history, ensurePermission));
    },
    readIncomingUnread({ profileId: owner, peerId }) {
      const history = unreadKeys(owner, peerId);
      return run(async () => {
        const progress = await readInboxProgress(history);
        const indexedDeletion = await read(history.indexedDeletion, 1, 1);
        if (indexedDeletion === null) return progress;
        if (indexedDeletion[0] !== 1 || typeof connection.countIncomingUnread !== 'function') {
          throw new Error('DM unread count unavailable');
        }
        const { head, readThrough } = progress;
        const { count, firstSequence } = await connection.countIncomingUnread(owner, peerId, readThrough);
        if (!Number.isSafeInteger(count) || count < 0 || count > head - readThrough ||
            (count === 0 ? firstSequence !== null :
              !Number.isSafeInteger(firstSequence) || firstSequence <= readThrough || count > head - firstSequence + 1)) {
          throw new Error('Invalid DM unread count');
        }
        return { ...progress, unread: count, firstUnread: firstSequence };
      });
    },
    readConversationActivity({ profileId: owner, peerId }) {
      const history = unreadKeys(owner, peerId);
      return run(async () => {
        const activity = await readSequence(history.activity);
        if (activity > 0 && activity > await readSequence(history.activityHead)) {
          throw new Error('Invalid DM conversation activity');
        }
        return activity;
      });
    },
    readInboxActivityHead({ profileId: owner }) {
      if (profileId === null || identifier(owner) !== profileId) throw new Error('Wrong DM inbox profile');
      return run(() => readSequence(activityHeadKey(owner)));
    },
    markIncomingRead({ profileId: owner, peerId, through, readReceiptFriendSinceMs }) {
      const history = unreadKeys(owner, peerId);
      if (!Number.isSafeInteger(through) || through <= 0 ||
          (readReceiptFriendSinceMs !== undefined && !validHistoryTime(readReceiptFriendSinceMs))) throw new Error('Invalid DM read progress');
      return run(async () => {
        const { head, readThrough } = await readInboxProgress(history);
        if (through > head) throw new Error('DM read progress exceeds history');
        if (through <= readThrough) return;
        if (readReceiptFriendSinceMs !== undefined) {
          await authorizeReadReceiptWindow(history, owner, peerId, readReceiptFriendSinceMs, readThrough, through);
        }
        await writeReadThrough(history, through);
      });
    },
    markIncomingNotificationRead({ profileId: owner, peerId, messageId, readReceiptFriendSinceMs }) {
      const history = unreadKeys(owner, peerId);
      identifier(messageId);
      if (!validHistoryTime(readReceiptFriendSinceMs)) throw new Error('Invalid DM notification read time');
      return run(async () => {
        const progress = await readUnreadMessageProgress(history, { senderProfileId: peerId, recipientProfileId: owner }, messageId);
        if (!progress || progress.order !== progress.readThrough + 1) return false;
        await authorizeReadReceiptWindow(history, owner, peerId, readReceiptFriendSinceMs, progress.readThrough, progress.order);
        await writeReadThrough(history, progress.order);
        return true;
      });
    },
    readIncomingTextReadEvidence({ address: input, messageId, friendSinceMs, nowMs, privacyEpoch }) {
      const address = copyDMAddress(input);
      const { recipientProfileId: owner, senderProfileId: peerId } = address;
      const history = unreadKeys(owner, peerId);
      identifier(messageId);
      if (!validHistoryTime(friendSinceMs) || !validHistoryTime(nowMs)) throw new Error('Invalid DM read receipt time');
      if (privacyEpoch !== undefined) identifier(privacyEpoch);
      return run(async () => {
        const window = await activeReadReceiptWindow(history, owner, peerId, friendSinceMs, privacyEpoch);
        if (!window) return null;
        const sequence = await readSequence(history.order + messageId);
        if (sequence <= window.after || sequence > window.through ||
            await read(history.deleted + messageId, 32, 32) !== null ||
            await read(history.legacy + messageId, maxTextBytes) === null) return null;
        const copies = await readTextCopyRecords(history, messageId);
        const exact = address.senderDeviceId + address.recipientDeviceId + address.envelopeId;
        for (let offset = 0; offset < copies.length; offset += incomingTextCopyBytes) {
          const row = copies.subarray(offset, offset + incomingTextCopyBytes);
          if (row.toString('hex', 16, 112) === exact) return readPhysicalTextCopy(row, owner, peerId, messageId, window, nowMs);
        }
        return null;
      });
    },
    readIncomingTextReadCandidates({ profileId: owner, peerId, friendSinceMs, nowMs, after = 0, limit = 8 }) {
      const history = unreadKeys(owner, peerId);
      if (!validHistoryTime(friendSinceMs) || !validHistoryTime(nowMs) || !Number.isSafeInteger(after) || after < 0 ||
          !Number.isSafeInteger(limit) || limit < 1 || limit > historyPageLimit) throw new Error('Invalid DM read receipt page');
      return run(async () => {
        const window = await activeReadReceiptWindow(history, owner, peerId, friendSinceMs);
        if (!window || after >= window.through) return { candidates: [], nextAfter: null };
        const begin = Math.max(after, window.after);
        const through = begin + Math.min(limit, window.through - begin);
        const candidates = [];
        for (let position = begin + 1; position <= through; position++) {
          const indexed = await read(history.recent + sequenceSuffix(position), 32, 32);
          if (!indexed) throw new Error('Missing DM read receipt inbox position');
          const messageId = indexed.toString('hex');
          if (await read(history.deleted + messageId, 32, 32) !== null ||
              await read(history.legacy + messageId, maxTextBytes) === null) continue;
          const copies = await readTextCopyRecords(history, messageId);
          for (let offset = 0; offset < copies.length; offset += incomingTextCopyBytes) {
            const proof = await readPhysicalTextCopy(copies.subarray(offset, offset + incomingTextCopyBytes), owner, peerId, messageId, window, nowMs);
            if (proof) candidates.push(proof);
          }
        }
        return { candidates, nextAfter: through < window.through ? through : null };
      });
    },
    listIncomingConversations({ profileId: owner, cursor = null, limit = 25 }) {
      if (profileId === null || identifier(owner) !== profileId || typeof connection.listInboxPeers !== 'function') {
        throw new Error('DM inbox conversations unavailable');
      }
      if (!Number.isInteger(limit) || limit < 1 || limit > historyPageLimit) throw new Error('Invalid DM conversation page size');
      const before = cursor === null ? '' : identifier(cursor);
      return run(async () => {
        const page = await connection.listInboxPeers(profileId, before, limit);
        if (!Array.isArray(page?.peers) || page.peers.length > limit) throw new Error('Invalid DM conversation page');
        let previous = before;
        const peers = [];
        for (const value of page.peers) {
          const peer = identifier(value);
          if (previous && peer >= previous) throw new Error('Invalid DM conversation order');
          peers.push(peer);
          previous = peer;
        }
        const nextCursor = page.nextBefore === null ? null : identifier(page.nextBefore);
        if (nextCursor !== null && ((before && nextCursor >= before) || (previous && nextCursor > previous))) {
          throw new Error('Invalid DM conversation cursor');
        }
        if (!hasTimeline) return { peers, nextCursor };
        const imported = (await importedHistoryPeers()).peers;
        const start = before === '' ? 0 : imported.findIndex(peer => peer < before);
        if (start < 0 || start >= imported.length) return { peers, nextCursor };
        const historical = imported.slice(start, start + limit);
        const importedCursor = start + limit < imported.length ? historical.at(-1) : '';
        const boundary = importedCursor > (nextCursor ?? '') ? importedCursor : nextCursor;
        const combined = [...new Set([...peers, ...historical])].sort().reverse()
          .filter(peer => !boundary || peer >= boundary);
        const items = combined.slice(0, limit);
        return { peers: items, nextCursor: combined.length > limit ? items.at(-1) : boundary };
      });
    },
    getOutgoing(address) {
      const key = addressKey(address);
      return run(async () => {
        const ciphertext = await read('out.' + key, maxEnvelopeBytes);
        const receiptDigest = await read('delivered.' + key, 32, 32);
        if (ciphertext === null) {
          if (receiptDigest !== null) throw new Error('Orphaned DM delivery state');
          return null;
        }
        return { ciphertext, receiptDigest: receiptDigest?.toString('hex') ?? null };
      });
    },
    saveOutgoing(address, ciphertext) {
      const key = 'out.' + addressKey(address);
      const reverse = reverseAddressKey(address);
      const interactive = interactiveEnvelopeKey(reverseAddress(address));
      const packet = Buffer.from(blob(ciphertext, maxEnvelopeBytes));
      return run(async () => {
        if (await connection.get('in.' + reverse) !== null || await hasIncomingFile(reverse) || await hasInteractiveEnvelope(interactive)) {
          throw new Error('DM outgoing envelope already used by peer');
        }
        await connection.put(key, packet, true);
      });
    },
    markDelivered(address, digest) {
      const key = addressKey(address);
      const interactive = interactiveEnvelopeKey(reverseAddress(address));
      const receipt = Buffer.from(identifier(digest), 'hex');
      return run(async () => {
        if (await hasInteractiveEnvelope(interactive)) throw new Error('DM receipt envelope reserved for an interactive event');
        if (await read('out.' + key, maxEnvelopeBytes) === null) throw new Error('DM outbox envelope is missing');
        const existing = await read('delivered.' + key, 32, 32);
        if (existing === null) await connection.put('delivered.' + key, receipt, true);
        else if (!existing.equals(receipt)) throw new Error('Conflicting DM delivery state');
      });
    },
    listFriendsPairPeers(owner, before, limit) {
      if (profileId === null || identifier(owner) !== profileId) throw new Error('Wrong DM Friends profile');
      if (typeof connection.listFriendsPairPeers !== 'function') {
        throw Object.assign(new Error('DM Friends directory unavailable'), { code: 'DM_FRIENDS_DIRECTORY_UNAVAILABLE' });
      }
      if (before !== '') identifier(before);
      if (!Number.isInteger(limit) || limit < 1 || limit > historyPageLimit + 1) {
        throw new Error('Invalid DM Friends directory page size');
      }
      return run(async () => {
        const peers = await connection.listFriendsPairPeers(owner, before, limit);
        if (!Array.isArray(peers) || peers.length > limit) throw new Error('Invalid DM Friends pair page');
        let previous = before;
        for (const peer of peers) {
          if (identifier(peer) === owner || (previous && peer >= previous)) {
            throw new Error('Invalid DM Friends pair order');
          }
          previous = peer;
        }
        return peers;
      });
    },
    getState(namespace, key) {
      const record = stateKey(namespace, key);
      return run(async () => {
        // The native driver returns an owned Buffer for the ratchet caller.
        const value = await connection.get(record);
        return value === null ? null : blob(value, maxStateBytes);
      });
    },
    putState(namespace, key, value) {
      if (namespace === interactiveEnvelopeNamespace || namespace === interactiveHistoryNamespace) {
        throw new Error('DM interactive state requires addressed reservation');
      }
      const record = stateKey(namespace, key);
      const bytes = Buffer.from(blob(value, maxStateBytes));
      return run(() => connection.put(record, bytes, false), () => bytes.fill(0));
    },
    insertState(namespace, key, value) {
      if (namespace === interactiveEnvelopeNamespace || namespace === interactiveHistoryNamespace) {
        throw new Error('DM interactive state requires addressed reservation');
      }
      const record = stateKey(namespace, key);
      const bytes = Buffer.from(blob(value, maxStateBytes));
      return run(() => connection.put(record, bytes, true), () => bytes.fill(0));
    },
    removeState(namespace, key) {
      if (namespace === interactiveEnvelopeNamespace || namespace === interactiveHistoryNamespace) {
        throw new Error('DM interactive state requires addressed reservation');
      }
      const record = stateKey(namespace, key);
      return run(() => connection.remove(record));
    },
  };
  if (!hasInboxHistory) delete operations.readConversationPreview;
  if (!hasTimeline) {
    delete operations.readConversationTimeline;
    delete operations.importFriendsHistoryText;
    delete operations.importFriendsHistoryAttachment;
    delete operations.importFriendsHistoryPreview;
    delete operations.importOwnInteractiveRootHistory;
    delete operations.readImportedFriendsHistoryPreview;
    delete operations.readImportedFriendsHistoryAttachment;
    delete operations.readConversationTimelineHead;
    delete operations.readConversationTimelineUpdates;
    delete operations.markInteractiveHistoryChanged;
    delete operations.markOutgoingReadReceipt;
    delete operations.readConversationReadReceiptHead;
    delete operations.readConversationReadReceiptUpdates;
    delete operations.readConversationInteractiveHead;
    delete operations.hasConversationInteractiveHistory;
    delete operations.readConversationInteractiveItem;
    delete operations.readConversationInteractiveUpdates;
    delete operations.scanArchivedOutgoing;
    delete operations.readOutgoingHistory;
    delete operations.readOutgoingHistoryDelivery;
    delete operations.saveOutgoingHistory;
    delete operations.savePendingOutgoingText;
    delete operations.retirePendingOutgoingTextForDraft;
    delete operations.readExpiredUnstagedTextForDraft;
    delete operations.saveExpiredOutgoingText;
    delete operations.hasRetiredUnstagedText;
    delete operations.prepareExpiredOutgoingTextRetry;
    delete operations.saveOutgoingInteractiveHistory;
    delete operations.saveOutgoingFileHistory;
    delete operations.linkOutgoingFileHistoryTransfer;
    delete operations.isOutgoingFileHistoryDeleted;
    delete operations.markOutgoingFileHistoryExpired;
    delete operations.requeueOutgoingFileHistory;
    delete operations.findOutgoingFileDeliveredAddress;
    delete operations.removeOutgoingHistory;
    delete operations.clearConversationHistory;
    delete operations.hasOutgoingReplyTarget;
    delete operations.hasCommittedOutgoingIntent;
  }
  const api = Object.fromEntries(Object.entries(operations).map(([name, operation]) => [name, (...args) => {
    if (!accepting) return Promise.reject(new Error('DM transaction is closed'));
    try {
      return operation(...args);
    } catch (error) {
      // Validation runs synchronously so callers cannot mutate queued inputs.
      // It still poisons this transaction if the caller catches the rejection.
      return run(() => { throw error; });
    }
  }]));
  return {
    seal() {
      accepting = false;
      return commands;
    },
    api: Object.freeze(api),
  };
}

class DMTransactionalState {
  #connection;
  #profileId;
  #tail = Promise.resolve();
  #closing;
  #failed = false;

  constructor(connection, profileId = null) {
    if (!connection || !['begin', 'commit', 'rollback', 'get', 'put', 'remove', 'close']
      .every(method => typeof connection[method] === 'function')) {
      throw new TypeError('Invalid Messenger native database connection');
    }
    if (ownedConnections.has(connection)) throw new Error('Messenger database connection already owned');
    this.#profileId = profileId === null ? null : identifier(profileId);
    ownedConnections.add(connection);
    this.#connection = connection;
  }

  readIncomingHistory(query) {
    const { profileId, peerId, cursor, limit, includeReceivedAt, nowMs, downloadPair } = query;
    if (this.#profileId === null || profileId !== this.#profileId) {
      return Promise.reject(new Error('DM inbox history unavailable'));
    }
    const boundCursor = cursor == null ? cursor : { phase: cursor.phase, before: cursor.before };
    return this.transaction(tx => tx.readIncomingHistory({ profileId, peerId, cursor: boundCursor, limit, includeReceivedAt, nowMs, downloadPair }));
  }

  listIncomingConversations({ profileId, cursor, limit }) {
    if (this.#profileId === null || profileId !== this.#profileId) {
      return Promise.reject(new Error('DM inbox conversations unavailable'));
    }
    return this.transaction(tx => tx.listIncomingConversations({ profileId, cursor, limit }));
  }

  transaction(callback, beforeCommit) {
    if (activeStore.getStore()) return Promise.reject(new Error('Nested DM transaction'));
    if (this.#closing || this.#failed) return Promise.reject(new Error('DM store is closed'));
    if (typeof callback !== 'function') return Promise.reject(new TypeError('DM transaction callback required'));
    if (beforeCommit !== undefined && typeof beforeCommit !== 'function') return Promise.reject(new TypeError('Invalid DM commit guard'));
    const current = this.#tail.then(() => this.#transact(callback, beforeCommit));
    this.#tail = current.catch(() => {});
    return current;
  }

  // The existing libsignal adapter receives this exact transaction's state
  // operations. No cryptographic callback holds a separate DB connection.
  delivery(bindCrypto) {
    return Object.freeze({
      transaction: (callback, beforeCommit) => this.transaction(tx => {
        const { encryptMessage, decryptMessage, encryptReceipt, decryptReceipt } = bindCrypto(tx);
        return callback(Object.freeze({ ...tx, decryptMessage, encryptReceipt, decryptReceipt,
          ...(typeof encryptMessage === 'function' && { encryptMessage }) }));
      }, beforeCommit),
    });
  }

  close() {
    if (activeStore.getStore()) return Promise.reject(new Error('Cannot close within a DM transaction'));
    this.#closing ??= this.#tail.then(() => this.#connection.close());
    return this.#closing;
  }

  async #transact(callback, beforeCommit) {
    if (this.#failed) throw new Error('DM store is closed');
    const connection = this.#connection;
    try {
      await connection.begin();
    } catch (error) {
      this.#failed = true;
      throw error;
    }
    const scoped = openTransaction(connection, this.#profileId);
    let committing = false;
    try {
      const result = await activeStore.run(this, () => callback(scoped.api));
      await scoped.seal();
      // The guard is synchronous so revocation cannot interleave with commit.
      beforeCommit?.();
      committing = true;
      await connection.commit();
      return result;
    } catch (error) {
      await scoped.seal().catch(() => {});
      try {
        await connection.rollback();
      } catch (rollbackError) {
        this.#failed = true;
        throw new AggregateError([error, rollbackError], 'DM transaction rollback could not be confirmed');
      }
      if (committing) this.#failed = true;
      throw error;
    }
  }
}

// The native module is selected and qualified by the application bootstrap.
// Key buffers are borrowed from the protected provider only during native open.
async function openDMTransactionalState({ keyProvider, native, profileId, initialize = false }) {
  if (typeof initialize !== 'boolean' || typeof native?.open !== 'function') {
    throw new TypeError('Messenger native storage is unavailable');
  }
  let connection;
  const openDatabase = async ({ databasePath, key }, mode = initialize ? 'initialize' : 'open') => {
    connection = await native.open(databasePath, key, mode);
  };
  try {
    if (initialize) await keyProvider.initialize(profileId, openDatabase, {
      verifyDatabase: ({ databasePath, key }) => native.open(databasePath, key, 'verify'),
      resumeDatabase: scope => openDatabase(scope, 'open'),
    });
    else await keyProvider.open(profileId, openDatabase, {
      verifyDatabase: ({ databasePath, key }) => native.open(databasePath, key, 'verify'),
    });
    if (!connection) throw new Error('Messenger native database did not open');
    return new DMTransactionalState(connection, profileId);
  } catch (error) {
    if (connection && !ownedConnections.has(connection)) {
      try {
        await connection.close();
      } catch (closeError) {
        throw new AggregateError([error, closeError], 'Messenger native database could not be closed');
      }
    }
    throw error;
  }
}

module.exports = { DMTransactionalState, openDMTransactionalState };
