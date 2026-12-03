import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { mkdtemp, open, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { decodeDMFileEnvelope, encodeDMFileEnvelope, readDMFileEnvelopeCandidate, readDMFileGallery,
  dmFileCaptionDigest, dmFileGalleryDigest, dmFileManifestDigest, maxDMFileCaptionBytes } from '../electron/dm-file-envelope.cjs';
import { readVerifiedFriendsFile, sealFriendsFile } from '../electron/friends-file-crypto.cjs';
import { buildFriendsFileManifest, friendsFileAAD, friendsFileReadOptions, readFriendsFileManifest }
  from '../electron/friends-file-manifest.cjs';

const id = text => text.repeat(64);
const plaintext = Buffer.from('Synthetic file data');
const file = Object.freeze({ fileId: id('1'), messageId: id('2'), originProfileId: id('3'), originDeviceId: id('4'),
  originAuthorization: id('5'), peerProfileId: id('6'), plaintextBytes: plaintext.length,
  kind: 'file', mediaType: 'application/octet-stream', originalName: 'файл café.bin' });
const rejected = { code: 'DM_FILE_MANIFEST_INVALID' };

function fixture(context = file) {
  const key = Buffer.alloc(32, 173);
  const nonce = Buffer.alloc(12, 251);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(friendsFileAAD(context));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const manifest = buildFriendsFileManifest(context, { plaintextBytes: plaintext.length,
    ciphertextBytes: ciphertext.length, blobDigest: createHash('sha256').update(ciphertext).digest(), key, nonce });
  key.fill(0);
  return { ciphertext, manifest };
}

test('Friends AAD has an independent domain and fixed, length-prefixed UTF-8 fields', () => {
  const values = ['pawtalk-friends-file-v1', '1', id('1'), id('2'), id('3'), id('4'), id('5'), id('6'),
    String(plaintext.length), 'file', 'application/octet-stream', 'файл café.bin'];
  const independent = Buffer.concat(values.map(value => {
    const bytes = Buffer.from(value, 'utf8');
    const size = Buffer.alloc(4);
    size.writeUInt32BE(bytes.length);
    return Buffer.concat([size, bytes]);
  }));
  assert.deepEqual(friendsFileAAD(file), independent);
  assert.notDeepEqual(friendsFileAAD({ ...file, originalName: file.originalName.normalize('NFD') }), independent);
  assert.throws(() => friendsFileAAD({ ...file, relayId: id('7') }), rejected);
  assert.throws(() => friendsFileAAD({ ...file, recipientDeviceId: id('8') }), rejected);
});

test('the private manifest reconstructs the authenticated file context', () => {
  const { ciphertext, manifest } = fixture();
  assert(Object.isFrozen(manifest));
  assert(Object.isFrozen(manifest.file));
  assert.equal(manifest.ciphertextBytes, plaintext.length + 16);
  assert.deepEqual(readFriendsFileManifest(JSON.parse(JSON.stringify(manifest))), manifest);
  const parsed = friendsFileReadOptions(manifest);
  try {
    const open = createDecipheriv('aes-256-gcm', parsed.key, parsed.nonce, { authTagLength: 16 });
    open.setAAD(parsed.aad);
    open.setAuthTag(ciphertext.subarray(-16));
    assert.deepEqual(Buffer.concat([open.update(ciphertext.subarray(0, -16)), open.final()]), plaintext);
    assert.deepEqual(parsed.blobDigest, createHash('sha256').update(ciphertext).digest());
  } finally {
    parsed.key.fill(0);
  }
});

test('a structurally valid replacement of the author authorization does not open the file', () => {
  const { ciphertext, manifest } = fixture();
  const parsed = friendsFileReadOptions({ ...manifest, file: { ...file, originAuthorization: id('9') } });
  try {
    const open = createDecipheriv('aes-256-gcm', parsed.key, parsed.nonce, { authTagLength: 16 });
    open.setAAD(parsed.aad);
    open.setAuthTag(ciphertext.subarray(-16));
    open.update(ciphertext.subarray(0, -16)).fill(0);
    assert.throws(() => open.final());
  } finally {
    parsed.key.fill(0);
  }
});

test('the persisted sealed bytes open with the manifest and reject a validly shaped context substitution', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'pawtalk-friends-file-'));
  const sourcePath = join(directory, 'source');
  const stagePath = join(directory, 'sealed');
  let source, stage, sealed, options, altered;
  try {
    await writeFile(sourcePath, plaintext);
    source = await open(sourcePath, 'r');
    stage = await open(stagePath, 'wx+');
    sealed = await sealFriendsFile(source, stage, { plaintextBytes: file.plaintextBytes, aad: friendsFileAAD(file) });
    const manifest = buildFriendsFileManifest(file, sealed);
    await stage.close();
    stage = await open(stagePath, 'r');
    options = friendsFileReadOptions(JSON.parse(JSON.stringify(manifest)));
    const output = [];
    assert.deepEqual(await readVerifiedFriendsFile(stage, options, bytes => { output.push(Buffer.from(bytes)); }),
      { plaintextBytes: plaintext.length });
    assert.deepEqual(Buffer.concat(output), plaintext);
    altered = friendsFileReadOptions({ ...manifest, file: { ...file, messageId: id('7') } });
    await assert.rejects(readVerifiedFriendsFile(stage, altered, () => assert.fail('wrong context released bytes')),
      { code: 'FRIENDS_FILE_INTEGRITY' });
  } finally {
    altered?.key.fill(0);
    options?.key.fill(0);
    sealed?.key.fill(0);
    await stage?.close();
    await source?.close();
    await unlink(stagePath).catch(error => { if (error.code !== 'ENOENT') throw error; });
    await unlink(sourcePath).catch(error => { if (error.code !== 'ENOENT') throw error; });
    await rmdir(directory);
  }
});

test('invalid field sets, sizes, key encodings and filesystem names fail closed', () => {
  const { manifest } = fixture();
  for (const changed of [
    { ...manifest, version: 2 }, { ...manifest, suite: 'aes-gcm' }, { ...manifest, aad: 'relay-selected context' },
    { ...manifest, ciphertextBytes: plaintext.length + 15 }, { ...manifest, key: manifest.key + '=' },
    { ...manifest, nonce: 'x'.repeat(16) + '=' }, { ...manifest, ciphertextDigest: 'A'.repeat(64) },
    { ...manifest, file: { ...file, plaintextBytes: -0 } }, { ...manifest, file: { ...file, plaintextBytes: Number.MAX_SAFE_INTEGER } },
    { ...manifest, file: { ...file, originalName: 'C:\\file' } }, { ...manifest, file: { ...file, originalName: '\ud800' } },
    { ...manifest, file: { ...file, originalName: '..' } }, { ...manifest, file: { ...file, originalName: 'я'.repeat(129) } },
    { ...manifest, file: { ...file, mediaType: 'text/plain;evil=x' } },
    { ...manifest, file: { ...file, originProfileId: file.peerProfileId } },
    { ...manifest, file: { ...file, fetchUrl: 'https://relay.invalid/blob' } },
  ]) assert.throws(() => readFriendsFileManifest(changed), rejected);
});

test('a new Relay attempt keeps the sealed file intact and authenticates its own envelope and binding', () => {
  const { manifest } = fixture();
  const firstAddress = { envelopeId: id('7'), senderProfileId: file.originProfileId, senderDeviceId: file.originDeviceId,
    recipientProfileId: file.peerProfileId, recipientDeviceId: id('8') };
  const first = { recipientAuthorization: id('9'), reference: { relayId: id('a'), generationId: id('b'),
    objectId: id('c'), routeRevision: 4, expiresAtMs: 1800000000000 } };
  const secondAddress = { ...firstAddress, envelopeId: id('d') };
  const second = { ...first, reference: { relayId: id('e'), generationId: id('f'), objectId: id('0'),
    routeRevision: 1, expiresAtMs: 1800000000100 } };
  const bytes = encodeDMFileEnvelope(firstAddress, manifest, first);
  assert.deepEqual(bytes, Buffer.from(JSON.stringify({ version: 3, kind: 'attachment', ...firstAddress,
    recipientAuthorization: first.recipientAuthorization, manifest, reference: first.reference })));
  const retry = encodeDMFileEnvelope(secondAddress, manifest, second);
  const origin = { originAuthorization: file.originAuthorization };
  const wrong = { code: 'DM_FILE_ENVELOPE_INVALID' };
  assert.notDeepEqual(bytes, retry);
  assert.deepEqual(decodeDMFileEnvelope(firstAddress, bytes, { ...origin, ...first }), { manifest, reference: first.reference });
  assert.deepEqual(decodeDMFileEnvelope(secondAddress, retry, { ...origin, ...second }), { manifest, reference: second.reference });
  assert.throws(() => decodeDMFileEnvelope(firstAddress, bytes, { ...origin, ...second }), wrong);
  assert.throws(() => decodeDMFileEnvelope(secondAddress, bytes, { ...origin, ...first }), wrong);
  assert.throws(() => decodeDMFileEnvelope({ ...firstAddress, recipientDeviceId: id('1') }, bytes, { ...origin, ...first }), wrong);
  assert.throws(() => decodeDMFileEnvelope(firstAddress, bytes, { ...origin, ...first, recipientAuthorization: id('1') }), wrong);
  assert.throws(() => decodeDMFileEnvelope(firstAddress, bytes, { ...first, originAuthorization: id('1') }), wrong);
  assert.throws(() => decodeDMFileEnvelope(firstAddress, Buffer.from(`${bytes}\n`), { ...origin, ...first }), wrong);
  const renamed = JSON.parse(bytes);
  renamed.version = 2;
  assert.throws(() => decodeDMFileEnvelope(firstAddress, Buffer.from(JSON.stringify(renamed)), { ...origin, ...first }), wrong);
});

test('grouped v4 encryptable attachment bodies bind ordered members and carry the caption only on the first member', () => {
  const { manifest } = fixture({ ...file, kind: 'image', mediaType: 'image/png', originalName: 'photo.png' });
  const { manifest: companion } = fixture({ ...file, fileId: id('d'), messageId: id('e'), kind: 'video',
    mediaType: 'video/mp4', originalName: 'video.mp4' });
  const address = { envelopeId: id('7'), senderProfileId: file.originProfileId, senderDeviceId: file.originDeviceId,
    recipientProfileId: file.peerProfileId, recipientDeviceId: id('8') };
  const binding = { recipientAuthorization: id('9'), reference: { relayId: id('a'), generationId: id('b'),
    objectId: id('c'), routeRevision: 4, expiresAtMs: 1800000000000 } };
  const expected = { originAuthorization: file.originAuthorization, ...binding };
  const caption = 'Группа 📎\nс подписью';
  const members = [manifest, companion].map(item => ({ messageId: item.file.messageId, manifestDigest: dmFileManifestDigest(item) }));
  const base = { groupId: id('f'), members, captionDigest: dmFileCaptionDigest(caption) };
  const group = { ...base, index: 0, caption };
  const bytes = encodeDMFileEnvelope(address, manifest, { ...binding, group });
  assert.equal(JSON.parse(bytes).version, 4);
  assert.deepEqual(decodeDMFileEnvelope(address, bytes, expected), { manifest, reference: binding.reference, group });
  const { objectId, ...route } = binding.reference;
  assert.deepEqual(readDMFileEnvelopeCandidate(address, bytes, { ...route, originAuthorization: file.originAuthorization,
    recipientAuthorization: binding.recipientAuthorization }), { manifest, reference: binding.reference, group });
  assert.ok(Object.isFrozen(readDMFileGallery(group).members[0]));
  assert.strictEqual(dmFileManifestDigest(manifest), createHash('sha256').update(JSON.stringify(manifest), 'utf8').digest('hex'));
  assert.strictEqual(base.captionDigest, createHash('sha256').update(caption, 'utf8').digest('hex'));

  const otherAddress = { ...address, envelopeId: id('8'), recipientDeviceId: id('0') };
  const otherGroup = { ...base, index: 1 };
  const other = encodeDMFileEnvelope(otherAddress, companion, { ...binding, group: otherGroup });
  assert.deepEqual(decodeDMFileEnvelope(otherAddress, other, expected), { manifest: companion, reference: binding.reference, group: otherGroup });
  assert.equal(Object.hasOwn(JSON.parse(other).group, 'caption'), false);
  assert.equal(dmFileGalleryDigest(group), dmFileGalleryDigest(decodeDMFileEnvelope(address, bytes, expected).group));
  assert.notEqual(dmFileGalleryDigest(group), dmFileGalleryDigest(otherGroup));

  const empty = { ...base, index: 0, captionDigest: dmFileCaptionDigest() };
  const omitted = encodeDMFileEnvelope(address, manifest, { ...binding, group: empty });
  assert.deepEqual(decodeDMFileEnvelope(address, omitted, expected).group, empty);
  assert.throws(() => encodeDMFileEnvelope(address, manifest, { ...binding, group: { ...empty, caption: '' } }),
    { code: 'DM_FILE_ENVELOPE_INVALID' });
});

test('grouped attachment codec rejects invalid members, caption, author and transport without loosening v3', () => {
  const { manifest } = fixture({ ...file, kind: 'image', mediaType: 'image/png', originalName: 'photo.png' });
  const address = { envelopeId: id('7'), senderProfileId: file.originProfileId, senderDeviceId: file.originDeviceId,
    recipientProfileId: file.peerProfileId, recipientDeviceId: id('8') };
  const binding = { recipientAuthorization: id('9'), reference: { relayId: id('a'), generationId: id('b'),
    objectId: id('c'), routeRevision: 4, expiresAtMs: 1800000000000 } };
  const expected = { originAuthorization: file.originAuthorization, ...binding };
  const first = { messageId: file.messageId, manifestDigest: dmFileManifestDigest(manifest) };
  const second = { messageId: id('d'), manifestDigest: id('e') };
  const caption = 'я'.repeat(maxDMFileCaptionBytes / 2);
  const group = { groupId: id('f'), index: 0, members: [first, second], captionDigest: dmFileCaptionDigest(caption), caption };
  const wrong = { code: 'DM_FILE_ENVELOPE_INVALID' };
  const bytes = encodeDMFileEnvelope(address, manifest, { ...binding, group });
  assert.equal(decodeDMFileEnvelope(address, bytes, expected).group.caption, caption);
  for (const context of [file, { ...file, kind: 'voice', mediaType: 'audio/webm', originalName: 'voice.webm' }]) {
    const { manifest: nonGallery } = fixture(context);
    const members = [{ messageId: nonGallery.file.messageId, manifestDigest: dmFileManifestDigest(nonGallery) }, second];
    assert.throws(() => encodeDMFileEnvelope(address, nonGallery, { ...binding, group: { ...group, members } }), wrong);
  }
  for (const change of [
    { index: -0 }, { index: 1 }, { index: 2 }, { index: 0.1 }, { groupId: group.groupId + '\n' },
    { members: [first] }, { members: [first, first] }, { members: [second, first] }, { members: [first, , second] },
    { members: Array(11).fill(first) }, { members: [{ ...first, manifestDigest: id('0') }, second] },
    { members: [first, { ...second, extra: true }] }, { members: [first, { ...second, messageId: second.messageId + '\n' }] },
    { members: [first, { ...second, manifestDigest: second.manifestDigest.toUpperCase() }] },
    { captionDigest: id('1') }, { caption: caption + 'я' }, { caption: '\ud800' }, { caption: null }, { extra: 'unexpected' },
  ]) assert.throws(() => encodeDMFileEnvelope(address, manifest, { ...binding, group: { ...group, ...change } }), wrong);
  const parsed = JSON.parse(bytes);
  const { group: removed, ...withoutGroup } = parsed;
  for (const malformed of [
    { ...parsed, version: 3 }, withoutGroup, { ...parsed, version: 5 }, { ...parsed, unknown: true },
    { ...parsed, group: { ...parsed.group, members: [second, first] } },
    { ...parsed, group: { ...parsed.group, captionDigest: id('1') } },
    { ...parsed, group: { ...parsed.group, index: 1 } },
  ]) assert.throws(() => decodeDMFileEnvelope(address, Buffer.from(JSON.stringify(malformed)), expected), wrong);
  assert.throws(() => decodeDMFileEnvelope(address, bytes, { ...expected, originAuthorization: id('0') }), wrong);
  assert.throws(() => decodeDMFileEnvelope(address, bytes, { ...expected, reference: { ...binding.reference, objectId: id('0') } }), wrong);
  const { objectId, ...route } = binding.reference;
  assert.throws(() => readDMFileEnvelopeCandidate(address, bytes, { ...route, routeRevision: route.routeRevision + 1,
    originAuthorization: file.originAuthorization, recipientAuthorization: binding.recipientAuthorization }), wrong);
});
