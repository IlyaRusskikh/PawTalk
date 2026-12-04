import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { buildFriendsFileManifest } from '../electron/friends-file-manifest.cjs';
import { decodeDMFileEnvelope, dmFileCaptionDigest, dmFileManifestDigest, encodeDMFileEnvelope } from '../electron/dm-file-envelope.cjs';
import { decodeDMFilePreviewEnvelope, encodeDMFilePreviewEnvelope, maxDMFilePreviewEdge, maxDMFilePreviewEnvelopeBytes,
  maxDMFilePreviewJPEGBytes, readDMFilePreviewEnvelopeCandidate } from '../electron/dm-file-preview-envelope.cjs';

const id = digit => digit.repeat(64);
const address = { envelopeId: id('1'), senderProfileId: id('2'), senderDeviceId: id('3'),
  recipientProfileId: id('4'), recipientDeviceId: id('5') };
const reference = { relayId: id('6'), generationId: id('7'), objectId: id('8'), routeRevision: 11, expiresAtMs: 1800000000000 };
const expected = { originAuthorization: id('9'), recipientAuthorization: id('a'), reference };
const legacyBinding = { recipientAuthorization: expected.recipientAuthorization, reference };
const routeScope = { originAuthorization: expected.originAuthorization, recipientAuthorization: expected.recipientAuthorization,
  relayId: reference.relayId, generationId: reference.generationId, expiresAtMs: reference.expiresAtMs, routeRevision: reference.routeRevision };
const rejected = { code: 'DM_FILE_PREVIEW_ENVELOPE_INVALID' };
const legacyRejected = { code: 'DM_FILE_ENVELOPE_INVALID' };
const json = value => Buffer.from(JSON.stringify(value));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

// An 8×6 solid-color JPEG generated with the Windows JPEG encoder.
const jpeg = Buffer.from(
  '/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4RDgsLEBYQERMUFRUVDA8XGB' +
  'YUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCAAG' +
  'AAgDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhBy' +
  'JxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT' +
  'lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAA' +
  'AAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRom' +
  'JygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExc' +
  'bHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDh6KKK/rA/HD//2Q==', 'base64');

function manifest(fileId, messageId, kind = 'image', mediaType = 'image/jpeg') {
  return buildFriendsFileManifest({ fileId: id(fileId), messageId: id(messageId), originProfileId: address.senderProfileId,
    originDeviceId: address.senderDeviceId, originAuthorization: expected.originAuthorization, peerProfileId: address.recipientProfileId,
    plaintextBytes: 120, kind, mediaType, originalName: 'fixture' }, {
    plaintextBytes: 120, ciphertextBytes: 136, key: Buffer.alloc(32, 1), nonce: Buffer.alloc(12, 2), blobDigest: Buffer.alloc(32, 3),
  });
}

const photo = manifest('b', 'c');
const movie = manifest('d', 'e', 'video', 'video/mp4');
const first = encodeDMFileEnvelope(address, photo, legacyBinding);
const members = [photo, movie].map(item => ({ messageId: item.file.messageId, manifestDigest: dmFileManifestDigest(item) }));
const group = { groupId: id('f'), members, index: 0, caption: 'Synthetic caption', captionDigest: dmFileCaptionDigest('Synthetic caption') };
const grouped = encodeDMFileEnvelope(address, photo, { ...legacyBinding, group });

test('qualified v5 preserves the canonical v3/v4 bytes and their exact commitment', () => {
  assert.equal(hash(first), '253a24a8bf22747c3d2b417c9a470bef421536f00c9396be51b8e0476745f19b');
  assert.equal(hash(grouped), '679f01d8ce9e5c7c9b1536e12ceee9f1cfc1b849ae403d3be6a92319fd732c89');
  for (const [original, version, golden] of [
    [first, 3, '646a0a439b7f96c0b08b901266868048c99070580603fc4fca83dbdd6aedd662'],
    [grouped, 4, '3e548e19baeac4b7c0d9c42d2032d1702ac6f6dea259b823172974293e886934'],
  ]) {
    const encoded = encodeDMFilePreviewEnvelope(address, original, expected, jpeg);
    const { preview, ...payload } = JSON.parse(encoded);
    assert.equal(hash(encoded), golden);
    assert.equal(payload.version, 5);
    assert.deepEqual(json({ ...payload, version }), original);
    assert.deepEqual(preview, { mediaType: 'image/jpeg', width: 8, height: 6, byteLength: jpeg.length,
      digest: hash(jpeg), originalEnvelopeDigest: hash(original), bytes: jpeg.toString('base64') });
    const decoded = { ...decodeDMFileEnvelope(address, original, expected), preview };
    assert.deepEqual(decodeDMFilePreviewEnvelope(address, encoded, expected), decoded);
    assert.deepEqual(readDMFilePreviewEnvelopeCandidate(address, encoded, routeScope), decoded);
    assert.throws(() => decodeDMFileEnvelope(address, encoded, expected), legacyRejected);
    assert.throws(() => decodeDMFilePreviewEnvelope(address, original, expected), rejected);
  }
});

test('preview commitments reject a different original, slot, gallery, device or transport reference', () => {
  const { preview } = JSON.parse(encodeDMFilePreviewEnvelope(address, grouped, expected, jpeg));
  const siblingDevice = { ...address, recipientDeviceId: id('6') };
  const siblingEnvelope = { ...address, envelopeId: id('6') };
  const siblingSlot = { groupId: group.groupId, index: 1, members, captionDigest: group.captionDigest };
  const otherGallery = { ...group, groupId: id('1') };
  const otherRef = { ...reference, objectId: id('9') };
  const copies = [
    [address, photo, legacyBinding, expected],
    [siblingDevice, photo, { ...legacyBinding, group }, expected],
    [siblingEnvelope, photo, { ...legacyBinding, group }, expected],
    [address, movie, { ...legacyBinding, group: siblingSlot }, expected],
    [address, photo, { ...legacyBinding, group: otherGallery }, expected],
    [address, photo, { ...legacyBinding, group, reference: otherRef }, { ...expected, reference: otherRef }],
  ];
  for (const [target, original, binding, trusted] of copies) {
    const legacy = encodeDMFileEnvelope(target, original, binding);
    const moved = json({ ...JSON.parse(legacy), version: 5, preview });
    assert.throws(() => decodeDMFilePreviewEnvelope(target, moved, trusted), rejected);
  }

  const encoded = encodeDMFilePreviewEnvelope(address, grouped, expected, jpeg);
  assert.throws(() => decodeDMFilePreviewEnvelope(address, encoded, { ...expected, reference: otherRef }), legacyRejected);
  assert.throws(() => encodeDMFilePreviewEnvelope(address, grouped, { ...expected, reference: otherRef }, jpeg), legacyRejected);
  for (const [field, replacement] of Object.entries({ relayId: id('0'), generationId: id('0'), expiresAtMs: 1800000000001,
    routeRevision: 12, originAuthorization: id('0'), recipientAuthorization: id('0') })) {
    assert.throws(() => readDMFilePreviewEnvelopeCandidate(address, encoded, { ...routeScope, [field]: replacement }), legacyRejected);
  }
});

test('JPEG shape, raw size, canonical Base64 and all descriptor fields are checked', () => {
  const encoded = encodeDMFilePreviewEnvelope(address, first, expected, jpeg);
  const decoded = JSON.parse(encoded);
  const { preview } = decoded;
  for (const changes of [{ mediaType: 'image/png' }, { width: 7 }, { height: 7 }, { byteLength: jpeg.length - 1 },
    { digest: id('0') }, { originalEnvelopeDigest: id('0') }, { extra: 'unexpected' },
    { bytes: preview.bytes.slice(0, -2) }, { bytes: preview.bytes.replace('/', '_') }, { bytes: preview.bytes + '\n' },
    { bytes: Buffer.alloc(maxDMFilePreviewJPEGBytes + 1).toString('base64') }, { bytes: '////' }]) {
    assert.throws(() => decodeDMFilePreviewEnvelope(address, json({ ...decoded, preview: { ...preview, ...changes } }), expected), rejected);
  }
  assert.throws(() => decodeDMFilePreviewEnvelope(address, Buffer.concat([encoded, Buffer.from('\n')]), expected), rejected);
  assert.throws(() => decodeDMFilePreviewEnvelope(address, Buffer.alloc(maxDMFilePreviewEnvelopeBytes + 1), expected), rejected);
  assert.throws(() => decodeDMFilePreviewEnvelope(address, json({ ...decoded, extra: 1 }), expected), legacyRejected);

  const frame = jpeg.indexOf(Buffer.from([0xff, 0xc0]));
  assert.ok(frame > 0);
  const wide = Buffer.from(jpeg);
  wide.writeUInt16BE(maxDMFilePreviewEdge, frame + 7);
  assert.equal(JSON.parse(encodeDMFilePreviewEnvelope(address, first, expected, wide)).preview.width, maxDMFilePreviewEdge);
  wide.writeUInt16BE(maxDMFilePreviewEdge + 1, frame + 7);
  const boundaryComment = Buffer.alloc(maxDMFilePreviewJPEGBytes - jpeg.length);
  boundaryComment.writeUInt16BE(0xfffe, 0);
  boundaryComment.writeUInt16BE(boundaryComment.length - 2, 2);
  const atBound = Buffer.concat([jpeg.subarray(0, 2), boundaryComment, jpeg.subarray(2)]);
  assert.equal(JSON.parse(encodeDMFilePreviewEnvelope(address, first, expected, atBound)).preview.byteLength, maxDMFilePreviewJPEGBytes);
  for (const candidate of [wide, jpeg.subarray(0, -1), jpeg.subarray(0, -2), Buffer.alloc(634), Buffer.alloc(0),
    Buffer.concat([jpeg, Buffer.from('trailing')]), Buffer.concat([atBound, Buffer.from([0])])]) {
    assert.throws(() => encodeDMFilePreviewEnvelope(address, first, expected, candidate), rejected);
  }
  const genericFile = encodeDMFileEnvelope(address, manifest('b', 'c', 'file', 'application/octet-stream'), legacyBinding);
  assert.throws(() => encodeDMFilePreviewEnvelope(address, genericFile, expected, jpeg), rejected);
});
