'use strict';

const { createHash } = require('node:crypto');
const { readFriendsHistoryTransferRows } = require('./friends-history-transfer.cjs');
const { readFriendsFileManifest, friendsFileReadOptions } = require('./friends-file-manifest.cjs');
const { readVerifiedFriendsFile } = require('./friends-file-crypto.cjs');
const { readDMFileGallery, readDMFileCaption } = require('./dm-file-envelope.cjs');
const { maxGalleryFiles } = require('./friends-media-publication.cjs');

// Bounded by the existing own-device packet count and SQLCipher row budget.
const maxArchivedAttachmentBytes = 14 * 1024;
const chunkLength = 896;
const invalid = () => new Error('Invalid protected Friends attachment archive');
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);

function projectArchivedFriendsGallery(input) {
  const { groupId, index, count, caption } = input ?? {};
  const hasCaption = input != null && Object.hasOwn(input, 'caption');
  const fields = ['groupId', 'index', 'count', ...(hasCaption ? ['caption'] : [])];
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Reflect.ownKeys(input).length !== fields.length || !fields.every(field => Object.hasOwn(input, field)) ||
      !id(groupId) || !Number.isSafeInteger(count) || count < 2 || count > maxGalleryFiles ||
      !Number.isSafeInteger(index) || Object.is(index, -0) || index < 0 || index >= count ||
      (hasCaption && (index !== 0 || !readDMFileCaption(caption)))) throw invalid();
  return { groupId, index, count, ...(hasCaption && { caption }) };
}

// Exact archive and live copies can share a presentation group. An archived
// copy with another membership list cannot borrow the live group's identity.
function projectFriendsGalleryDescriptor(group) {
  const { groupId, members, captionDigest, index, caption } = group;
  const presentationId = createHash('sha256').update(JSON.stringify([groupId, members, captionDigest])).digest('hex');
  return projectArchivedFriendsGallery({ groupId: presentationId, index, count: members.length,
    ...(caption !== undefined && { caption }) });
}

function decodeArchiveChunk(value) {
  if (typeof value !== 'string' || !value.length || value.length > chunkLength || /[^a-zA-Z0-9_-]/.test(value)) throw invalid();
  return value;
}

function readArchivedFriendsAttachment(scope, input) {
  const hasGroup = input != null && Object.hasOwn(input, 'group');
  const fields = ['row', 'manifest', 'sealed', ...(hasGroup ? ['group'] : [])];
  if (!input || typeof input !== 'object' || Array.isArray(input) || Reflect.ownKeys(input).length !== fields.length ||
      !fields.every(field => Object.hasOwn(input, field))) throw invalid();
  const manifest = readFriendsFileManifest(input.manifest);
  const [row] = readFriendsHistoryTransferRows([input.row]);
  const { file, ciphertextBytes } = manifest;
  const direction = file.originProfileId === scope.profileId && file.peerProfileId === scope.peerId ? 'outgoing'
    : file.originProfileId === scope.peerId && file.peerProfileId === scope.profileId ? 'incoming' : null;
  if (row.direction !== direction || row.direction !== scope.direction || row.messageId !== scope.messageId ||
      file.messageId !== row.messageId || file.originalName !== row.text || ciphertextBytes > maxArchivedAttachmentBytes ||
      typeof input.sealed !== 'string' || input.sealed.length !== Math.ceil(ciphertextBytes * 4 / 3) ||
      /[^a-zA-Z0-9_-]/.test(input.sealed)) throw invalid();
  const raw = Buffer.from(input.sealed, 'base64url');
  try {
    if (raw.length !== ciphertextBytes || raw.toString('base64url') !== input.sealed) throw invalid();
  } finally {
    raw.fill(0);
  }
  return { row, manifest, sealed: input.sealed, ...(hasGroup && { group: readDMFileGallery(input.group, manifest) }) };
}

async function useArchivedFriendsAttachment(sealed, manifest, consume, requireCurrent, signal) {
  if (!Buffer.isBuffer(sealed) || sealed.length !== manifest.ciphertextBytes || sealed.length > maxArchivedAttachmentBytes) throw invalid();
  const options = friendsFileReadOptions(manifest);
  const current = () => {
    signal?.throwIfAborted();
    if (requireCurrent() !== true) throw invalid();
  };
  try {
    current();
    await readVerifiedFriendsFile({
      stat: async () => ({ isFile: () => true, size: sealed.length, dev: 0, ino: 0, mtimeMs: 0, ctimeMs: 0 }),
      async read(target, offset, length, position) {
        current();
        return { bytesRead: sealed.copy(target, offset, position, Math.min(position + length, sealed.length)) };
      },
    }, options, async (bytes, range) => {
      current();
      await consume(bytes, range);
    }, { signal });
    current();
  } finally {
    options.key.fill(0);
  }
}

async function captureArchivedFriendsAttachment(tx, scope, directory, nowMs, requireCurrent) {
  const { readStoredDMIncomingFile } = require('./dm-incoming-file.cjs');
  const { readStoredDMOutgoingFile } = require('./dm-outgoing-file-intent.cjs');
  const { readSealedFriendsFileForHistory } = require('./friends-received-file-store.cjs');
  const query = { ...scope, nowMs };
  const archived = await tx.readImportedFriendsHistoryAttachment(query);
  if (archived) return { status: 'captured', attachment: archived };
  const outgoing = scope.direction === 'outgoing';
  const row = outgoing ? await tx.readOutgoingHistory(query)
    : await tx.readIncomingFileDownloadHistoryItem({ ...query, includeReceivedAt: true });
  if (!row?.attachment || (outgoing && !['device-delivered', 'read'].includes(row.deliveryStatus))) return null;
  const file = outgoing ? await readStoredDMOutgoingFile(tx, query) : await readStoredDMIncomingFile(tx, query);
  if (!file) return null;
  if (file.manifest.ciphertextBytes > maxArchivedAttachmentBytes) return { status: 'too-large' };
  const bytes = await readSealedFriendsFileForHistory({ ...file, directory, direction: scope.direction, requireCurrent });
  try {
    const reply = row.replyTo;
    const attachment = readArchivedFriendsAttachment(scope, {
      row: { direction: scope.direction, messageId: scope.messageId, text: row.attachment.name,
        timeMs: (outgoing ? row.sentAtMs : row.receivedAtMs) ?? null,
        ...(reply && { replyTo: { direction: reply.direction, messageId: reply.messageId } }) },
      manifest: file.manifest, sealed: bytes.toString('base64url'), ...(file.group && { group: file.group }),
    });
    return { status: 'captured', attachment };
  } finally {
    bytes.fill(0);
  }
}

module.exports = { maxArchivedAttachmentBytes, chunkLength, decodeArchiveChunk, readArchivedFriendsAttachment, projectArchivedFriendsGallery,
  projectFriendsGalleryDescriptor, useArchivedFriendsAttachment, captureArchivedFriendsAttachment };
