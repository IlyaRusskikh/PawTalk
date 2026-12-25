'use strict';

const { createHash } = require('node:crypto');
const { inspectImage } = require('../../../../shared/image.mjs');
const { readFriendsFileManifest } = require('./friends-file-manifest.cjs');
const { dmFileManifestDigest, readDMFileGallery } = require('./dm-file-envelope.cjs');
const { readFriendsHistoryTransferRows } = require('./friends-history-transfer.cjs');
const { projectArchivedFriendsGallery, projectFriendsGalleryDescriptor } =
  require('./friends-history-attachment-transfer.cjs');
const { maxDMFilePreviewJPEGBytes, maxDMFilePreviewEdge } = require('./dm-file-preview-envelope.cjs');
const { maxFileBytes } = require('./friends-file-crypto.cjs');
const { projectHistoryAttachment } = require('./dm-history-attachment.cjs');
const { readStoredDMIncomingFilePresentation } = require('./dm-incoming-file.cjs');

const maxPages = 32;
const maxPageBytes = 1536;
const fragmentBytes = 640;
const maxPayloadBytes = maxPages * fragmentBytes;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/u.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = value => createHash('sha256').update(value).digest('hex');
const invalid = () => new Error('Invalid protected own-device preview transfer');

function exact(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readPreview(value) {
  if (!exact(value, ['mediaType', 'width', 'height', 'byteLength', 'digest', 'originalEnvelopeDigest', 'bytes']) ||
      value.mediaType !== 'image/jpeg' || !positive(value.width) || !positive(value.height) ||
      Math.max(value.width, value.height) > maxDMFilePreviewEdge ||
      !positive(value.byteLength) || value.byteLength > maxDMFilePreviewJPEGBytes ||
      !id(value.digest) || !id(value.originalEnvelopeDigest) ||
      typeof value.bytes !== 'string' || value.bytes.length !== 4 * Math.ceil(value.byteLength / 3)) throw invalid();
  const jpeg = Buffer.from(value.bytes, 'base64');
  try {
    const image = inspectImage(jpeg);
    if (jpeg.length !== value.byteLength || jpeg.toString('base64') !== value.bytes ||
        jpeg.at(-2) !== 0xff || jpeg.at(-1) !== 0xd9 ||
        image?.mime !== 'image/jpeg' || image.width !== value.width || image.height !== value.height ||
        digest(jpeg) !== value.digest) throw invalid();
    return Object.freeze({ ...value });
  } finally { jpeg.fill(0); }
}

function readMetadata(value, name) {
  if (!exact(value, ['name', 'bytes', 'mediaType', 'kind']) || value.name !== name ||
      typeof value.name !== 'string' || Buffer.byteLength(value.name) > 255 ||
      !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > maxFileBytes ||
      !['image', 'video'].includes(value.kind) || typeof value.mediaType !== 'string' ||
      value.mediaType.length > 128 || !/^[a-z0-9][a-z0-9.+_-]*\/[a-z0-9][a-z0-9.+_-]*$/u.test(value.mediaType)) throw invalid();
  return Object.freeze(projectHistoryAttachment(value));
}

// The source must have authenticated the addressed v5 notice and its Relay
// reference before calling this. The output deliberately excludes the original
// manifest, file key, ciphertext, Relay locator and device-session state.
function createOwnPreviewTransfer({ profileId, peerId, episodeId, direction, messageId, manifest,
  preview, sourcePacketDigest, group, timeMs = null, replyTo } = {}) {
  const checked = readFriendsFileManifest(manifest);
  const { file } = checked;
  if (!id(profileId) || !id(peerId) || profileId === peerId || !id(episodeId) ||
      !id(messageId) || file.messageId !== messageId || !['incoming', 'outgoing'].includes(direction) ||
      file.originProfileId !== (direction === 'outgoing' ? profileId : peerId) ||
      file.peerProfileId !== (direction === 'outgoing' ? peerId : profileId) ||
      !id(sourcePacketDigest) || !['image', 'video'].includes(file.kind)) throw invalid();
  const [row] = readFriendsHistoryTransferRows([{ direction, messageId, text: file.originalName, timeMs,
    ...(replyTo && { replyTo }) }]);
  const gallery = group && readDMFileGallery(group, checked);
  return readOwnPreviewTransfer({ version: 1, kind: 'own-file-preview', peerId, episodeId,
    row, metadata: { name: file.originalName, bytes: file.plaintextBytes, mediaType: file.mediaType, kind: file.kind },
    authorProfileId: file.originProfileId, authorDeviceId: file.originDeviceId,
    manifestDigest: dmFileManifestDigest(checked), sourcePacketDigest, preview,
    ...(gallery && { group: projectFriendsGalleryDescriptor(gallery), gallery }) },
  { peerId, episodeId, direction, messageId });
}

// Capture only an addressed v5 JPEG already committed with the authenticated
// incoming file locator. A transport provider must still verify the separate
// preview consent and current friendship before using the returned record.
async function captureVerifiedOwnPreviewTransfer(tx, { profileId, peerId, episodeId, messageId,
  deviceId, requireCurrent, timeMs = null } = {}) {
  if (![profileId, peerId, episodeId, messageId, deviceId].every(id) || profileId === peerId ||
      typeof requireCurrent !== 'function' || typeof tx?.readIncomingFileLocator !== 'function') throw invalid();
  if (requireCurrent() !== true) return null;
  const presentation = await readStoredDMIncomingFilePresentation(tx, { profileId, peerId, messageId, deviceId });
  if (requireCurrent() !== true || !presentation?.thumbnail) return null;
  const { address, manifest, preview, packetDigest } = presentation.thumbnail;
  if (address.senderProfileId !== peerId || address.recipientProfileId !== profileId ||
      address.recipientDeviceId !== deviceId || manifest.file.originDeviceId !== address.senderDeviceId) throw invalid();
  return createOwnPreviewTransfer({ profileId, peerId, episodeId, direction: 'incoming', messageId,
    manifest, preview, sourcePacketDigest: packetDigest, group: presentation.group, timeMs });
}

function readOwnPreviewTransfer(value, expected = {}) {
  const grouped = value != null && Object.hasOwn(value, 'group');
  if (!exact(value, ['version', 'kind', 'peerId', 'episodeId', 'row', 'metadata', 'authorProfileId',
    'authorDeviceId', 'manifestDigest', 'sourcePacketDigest', 'preview', ...(grouped ? ['group', 'gallery'] : [])]) ||
      value.version !== 1 || value.kind !== 'own-file-preview' ||
      ![value.peerId, value.episodeId, value.authorProfileId, value.authorDeviceId,
        value.manifestDigest, value.sourcePacketDigest].every(id)) throw invalid();
  const [row] = readFriendsHistoryTransferRows([value.row]);
  if (value.peerId !== expected.peerId && expected.peerId !== undefined ||
      value.episodeId !== expected.episodeId && expected.episodeId !== undefined ||
      row.direction !== expected.direction && expected.direction !== undefined ||
      row.messageId !== expected.messageId && expected.messageId !== undefined ||
      (row.direction === 'incoming' && value.authorProfileId !== value.peerId) ||
      (row.direction === 'outgoing' && value.authorProfileId === value.peerId) ||
      (expected.profileId !== undefined && value.authorProfileId !==
        (row.direction === 'outgoing' ? expected.profileId : value.peerId))) throw invalid();
  const metadata = readMetadata(value.metadata, row.text);
  const preview = readPreview(value.preview);
  const group = grouped ? projectArchivedFriendsGallery(value.group) : null;
  const gallery = grouped ? readDMFileGallery(value.gallery) : null;
  if (gallery && (gallery.members[gallery.index].messageId !== row.messageId ||
      gallery.members[gallery.index].manifestDigest !== value.manifestDigest ||
      JSON.stringify(projectFriendsGalleryDescriptor(gallery)) !== JSON.stringify(group))) throw invalid();
  return Object.freeze({ version: 1, kind: 'own-file-preview', peerId: value.peerId, episodeId: value.episodeId,
    row, metadata, authorProfileId: value.authorProfileId, authorDeviceId: value.authorDeviceId,
    manifestDigest: value.manifestDigest, sourcePacketDigest: value.sourcePacketDigest, preview,
    ...(group && { group, gallery }) });
}

function encodeOwnPreviewTransfer(value, expected) {
  const record = readOwnPreviewTransfer(value, expected);
  const bytes = Buffer.from(JSON.stringify(record));
  if (bytes.length > maxPayloadBytes) { bytes.fill(0); throw invalid(); }
  return bytes;
}

function ownPreviewPage(header, fragment) {
  if (!exact(header, ['binding', 'envelopeId', 'expiresAtMs', 'revision', 'pageCount',
    'snapshotDigest', 'transferId', 'peerId', 'episodeId']) ||
      ![header.binding, header.envelopeId, header.snapshotDigest, header.peerId, header.episodeId].every(id) ||
      !operation(header.transferId) || !positive(header.expiresAtMs) ||
      !positive(header.revision) || !positive(header.pageCount) ||
      header.pageCount > maxPages || header.revision > header.pageCount ||
      typeof fragment !== 'string' || !fragment.length || fragment.length > 4 * Math.ceil(fragmentBytes / 3)) throw invalid();
  const bytes = Buffer.from(fragment, 'base64url');
  try {
    if (!bytes.length || bytes.length > fragmentBytes || bytes.toString('base64url') !== fragment) throw invalid();
  } finally { bytes.fill(0); }
  const packet = { version: 1, kind: 'own-preview-page', ...header, fragment };
  if (Buffer.byteLength(JSON.stringify(packet)) > maxPageBytes) throw invalid();
  return Object.freeze(packet);
}

function splitOwnPreviewTransfer(value, expiresAtMs) {
  const bytes = encodeOwnPreviewTransfer(value);
  try {
    const count = Math.ceil(bytes.length / fragmentBytes);
    if (!positive(expiresAtMs) || count > maxPages) throw invalid();
    const fragments = [];
    for (let offset = 0; offset < bytes.length; offset += fragmentBytes) {
      const fragment = bytes.subarray(offset, offset + fragmentBytes).toString('base64url');
      ownPreviewPage({ binding: '0'.repeat(64), envelopeId: '0'.repeat(64), expiresAtMs,
        revision: fragments.length + 1, pageCount: count, snapshotDigest: '0'.repeat(64),
        transferId: '0'.repeat(32), peerId: value.peerId, episodeId: value.episodeId }, fragment);
      fragments.push(fragment);
    }
    return Object.freeze({ snapshotDigest: digest(bytes), fragments: Object.freeze(fragments) });
  } finally { bytes.fill(0); }
}

function assembleOwnPreviewTransfer(pages, expected) {
  if (!Array.isArray(pages) || !pages.length || pages.length > maxPages) throw invalid();
  const checked = pages.map(page => {
    if (!exact(page, ['version', 'kind', 'binding', 'envelopeId', 'expiresAtMs', 'revision', 'pageCount',
      'snapshotDigest', 'transferId', 'peerId', 'episodeId', 'fragment']) ||
        page.version !== 1 || page.kind !== 'own-preview-page') throw invalid();
    return ownPreviewPage({ binding: page.binding, envelopeId: page.envelopeId, expiresAtMs: page.expiresAtMs,
      revision: page.revision, pageCount: page.pageCount, snapshotDigest: page.snapshotDigest,
      transferId: page.transferId, peerId: page.peerId, episodeId: page.episodeId }, page.fragment);
  });
  const head = checked[0];
  if ((expected?.binding !== undefined && expected.binding !== head.binding) ||
      (expected?.transferId !== undefined && expected.transferId !== head.transferId) ||
      (expected?.expiresAtMs !== undefined && expected.expiresAtMs !== head.expiresAtMs) ||
      head.pageCount !== checked.length || checked.some((page, index) => page.revision !== index + 1 ||
      page.binding !== head.binding || page.expiresAtMs !== head.expiresAtMs ||
      page.snapshotDigest !== head.snapshotDigest || page.transferId !== head.transferId ||
      page.peerId !== head.peerId || page.episodeId !== head.episodeId) ||
      new Set(checked.map(page => page.envelopeId)).size !== checked.length) throw invalid();
  const pieces = checked.map(page => Buffer.from(page.fragment, 'base64url'));
  const bytes = Buffer.concat(pieces);
  try {
    if (bytes.length > maxPayloadBytes || digest(bytes) !== head.snapshotDigest) throw invalid();
    const record = readOwnPreviewTransfer(JSON.parse(bytes.toString('utf8')),
      { ...expected, peerId: head.peerId, episodeId: head.episodeId });
    if (!bytes.equals(Buffer.from(JSON.stringify(record)))) throw invalid();
    return record;
  } finally { bytes.fill(0); for (const piece of pieces) piece.fill(0); }
}

module.exports = { createOwnPreviewTransfer, captureVerifiedOwnPreviewTransfer, readOwnPreviewTransfer, encodeOwnPreviewTransfer,
  ownPreviewPage, splitOwnPreviewTransfer, assembleOwnPreviewTransfer, maxPages, maxPageBytes };
