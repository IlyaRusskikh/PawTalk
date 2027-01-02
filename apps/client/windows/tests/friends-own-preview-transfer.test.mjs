import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';

const require = createRequire(import.meta.url);
const { buildFriendsFileManifest } = require('../electron/friends-file-manifest.cjs');
const { dmFileManifestDigest, dmFileCaptionDigest } = require('../electron/dm-file-envelope.cjs');
const { maxGalleryFiles } = require('../electron/friends-media-publication.cjs');
const { createOwnPreviewTransfer, readOwnPreviewTransfer, splitOwnPreviewTransfer,
  ownPreviewPage, assembleOwnPreviewTransfer, maxPageBytes } = require('../electron/friends-own-preview-transfer.cjs');
const { splitPersistentOwnPreviewPages, assemblePersistentOwnPreviewPages } =
  require('../electron/friends-persistent-own-preview-pages.cjs');
const { encodeOwnDeviceContentPacket } = require('../electron/dm-own-device-sync.cjs');
const hash = value => createHash('sha256').update(value).digest('hex');
const id = digit => digit.repeat(64);
const profileId = id('1');
const peerId = id('2');
const episodeId = id('3');
const messageId = id('4');
const now = 1_798_000_000_000;

function source() {
  const manifest = buildFriendsFileManifest({ fileId: id('5'), messageId, originProfileId: peerId,
    originDeviceId: id('6'), originAuthorization: id('7'), peerProfileId: profileId,
    plaintextBytes: 1234, kind: 'image', mediaType: 'image/jpeg', originalName: 'photo.jpg' },
  { plaintextBytes: 1234, ciphertextBytes: 1250, key: Buffer.alloc(32, 8), nonce: Buffer.alloc(12, 9),
    blobDigest: Buffer.alloc(32, 10) });
  const preview = { mediaType: 'image/jpeg', width: 8, height: 6, byteLength: jpeg.length,
    digest: hash(jpeg), originalEnvelopeDigest: id('a'), bytes: jpeg.toString('base64') };
  return { profileId, peerId, episodeId, direction: 'incoming', messageId, manifest, preview,
    sourcePacketDigest: id('b'), timeMs: now };
}

test('own-device preview transfers only bounded JPEG and historical metadata over complete ordered pages', () => {
  const record = createOwnPreviewTransfer(source());
  assert.equal(record.row.messageId, messageId);
  assert.equal(record.authorProfileId, peerId);
  assert.equal(record.preview.digest, hash(jpeg));
  assert.ok(!JSON.stringify(record).includes(source().manifest.key), 'original file key must not travel');
  assert.equal(Object.hasOwn(record, 'manifest'), false);
  assert.equal(Object.hasOwn(record, 'reference'), false);
  const split = splitOwnPreviewTransfer(record, now + 60_000);
  assert.ok(split.fragments.length >= 1 && split.fragments.length <= 32);
  const pages = split.fragments.map((fragment, index) => ownPreviewPage({
    binding: id('c'), envelopeId: (index + 1).toString(16).padStart(64, '0'),
    expiresAtMs: now + 60_000, revision: index + 1, pageCount: split.fragments.length,
    snapshotDigest: split.snapshotDigest, transferId: 'd'.repeat(32), peerId, episodeId,
  }, fragment));
  assert.ok(pages.every(page => Buffer.byteLength(JSON.stringify(page)) <= maxPageBytes));
  assert.deepEqual(assembleOwnPreviewTransfer(pages, { profileId, peerId, episodeId, direction: 'incoming', messageId }), record);
  assert.throws(() => assembleOwnPreviewTransfer(pages, { profileId, binding: id('e') }), /Invalid protected/);
  assert.throws(() => assembleOwnPreviewTransfer(pages.slice(1), { profileId }), /Invalid protected/);
  assert.throws(() => assembleOwnPreviewTransfer([...pages].reverse(), { profileId }), /Invalid protected/);
  assert.throws(() => assembleOwnPreviewTransfer(pages.map((page, index) => index ? page :
    { ...page, snapshotDigest: id('e') }), { profileId }), /Invalid protected/);
});

test('preview transfer rejects a changed JPEG, another episode and extra original authority', () => {
  const record = createOwnPreviewTransfer(source());
  assert.throws(() => readOwnPreviewTransfer({ ...record, episodeId: id('e') },
    { profileId, peerId, episodeId }), /Invalid protected/);
  assert.throws(() => readOwnPreviewTransfer({ ...record, preview: { ...record.preview, digest: id('e') } },
    { profileId }), /Invalid protected/);
  assert.throws(() => readOwnPreviewTransfer({ ...record, originalKey: 'secret' },
    { profileId }), /Invalid protected/);
  assert.throws(() => readOwnPreviewTransfer({ ...record, row: { ...record.row, text: '../photo.jpg' },
    metadata: { ...record.metadata, name: '../photo.jpg' } }, { profileId }), /Invalid Friends history attachment/);
  assert.throws(() => createOwnPreviewTransfer({ ...source(), direction: 'outgoing' }), /Invalid protected/);
});

test('gallery preview must name the exact original manifest at its own position', () => {
  const input = source();
  const group = { groupId: id('c'), index: 0,
    members: [{ messageId, manifestDigest: dmFileManifestDigest(input.manifest) },
      { messageId: id('d'), manifestDigest: id('e') }], captionDigest: dmFileCaptionDigest() };
  const record = createOwnPreviewTransfer({ ...input, group });
  assert.equal(record.group.count, 2);
  assert.throws(() => createOwnPreviewTransfer({ ...input, group: { ...group,
    members: [{ ...group.members[0], manifestDigest: id('f') }, group.members[1]] } }), /binding or format mismatch/);
  assert.throws(() => createOwnPreviewTransfer({ ...input, group: { ...group, index: 1 } }), /binding or format mismatch/);
});

test('maximum accepted JPEG fits the 32-page plaintext budget with all bindings', t => {
  const filler = Buffer.alloc(12_288 - jpeg.length - 4, 0x41);
  const comment = Buffer.alloc(4);
  comment[0] = 0xff; comment[1] = 0xfe;
  comment.writeUInt16BE(filler.length + 2, 2);
  const large = Buffer.concat([jpeg.subarray(0, 2), comment, filler, jpeg.subarray(2)]);
  const input = source();
  input.preview = { ...input.preview, byteLength: large.length, digest: hash(large), bytes: large.toString('base64') };
  const record = createOwnPreviewTransfer(input);
  const split = splitOwnPreviewTransfer(record, now + 60_000);
  assert.ok(split.fragments.length <= 32);
  assert.ok(split.fragments.length >= 19);
  const group = { groupId: id('c'), index: 0, captionDigest: dmFileCaptionDigest(),
    members: Array.from({ length: maxGalleryFiles }, (_, index) => ({
      messageId: index === 0 ? messageId : index.toString(16).padStart(64, '0'),
      manifestDigest: index === 0 ? dmFileManifestDigest(input.manifest) : id('e'),
    })) };
  const grouped = splitOwnPreviewTransfer(createOwnPreviewTransfer({ ...input, group }), now + 60_000);
  assert.ok(grouped.fragments.length <= 32, 'the largest gallery must fit without increasing the queue');
  const consentDigest = id('d');
  const transferId = 'c'.repeat(32);
  const compact = splitPersistentOwnPreviewPages(createOwnPreviewTransfer({ ...input, group }), consentDigest, transferId);
  assert.ok(compact.pages.length <= 32, 'the largest gallery fits the permanent content queue');
  let maxPayload = 0;
  let maxPlaintext = 0;
  for (const page of compact.pages) {
    maxPayload = Math.max(maxPayload, Buffer.byteLength(JSON.stringify(page)));
    maxPlaintext = Math.max(maxPlaintext, Buffer.byteLength(JSON.stringify(
      encodeOwnDeviceContentPacket(id('e'), id('f'), now + 60_000, 'transfer-page', page))));
  }
  assert.ok(maxPayload <= 1024, `content payload exceeded 1024 bytes: ${maxPayload}`);
  assert.ok(maxPlaintext <= 2048, `Signal plaintext exceeded 2048 bytes: ${maxPlaintext}`);
  t.diagnostic(`permanent JPEG worst case: ${compact.pages.length} pages, ` +
    `${maxPayload} bytes/page payload, ${maxPlaintext} bytes/page Signal plaintext; native ciphertext and HTTP remain unmeasured`);
  assert.deepEqual(assemblePersistentOwnPreviewPages(compact.pages,
    { profileId, peerId, episodeId, approvalDigest: consentDigest, transferId,
      snapshotDigest: compact.snapshotDigest }),
  createOwnPreviewTransfer({ ...input, group }));
  assert.throws(() => assemblePersistentOwnPreviewPages(compact.pages,
    { profileId, peerId, episodeId, approvalDigest: id('e'), transferId,
      snapshotDigest: compact.snapshotDigest }), /Invalid protected/);
  assert.throws(() => assemblePersistentOwnPreviewPages(compact.pages.map((page, index) => index === 1
    ? { ...page, f: compact.pages[0].f } : page),
  { profileId, peerId, episodeId, approvalDigest: consentDigest, transferId,
    snapshotDigest: compact.snapshotDigest }), /Invalid protected/);
  assert.throws(() => assemblePersistentOwnPreviewPages(compact.pages.slice(1),
    { profileId, peerId, episodeId, approvalDigest: consentDigest, transferId,
      snapshotDigest: compact.snapshotDigest }), /Invalid protected/);
});
