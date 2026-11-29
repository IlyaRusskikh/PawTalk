import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { mkdtemp, open, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { decodeDMFileEnvelope, encodeDMFileEnvelope } from '../electron/dm-file-envelope.cjs';
import { readVerifiedFriendsFile, sealFriendsFile } from '../electron/friends-file-crypto.cjs';
import { buildFriendsFileManifest, friendsFileAAD, friendsFileReadOptions, readFriendsFileManifest }
  from '../electron/friends-file-manifest.cjs';

const id = text => text.repeat(64);
const plaintext = Buffer.from('Synthetic file data');
const file = Object.freeze({ fileId: id('1'), messageId: id('2'), originProfileId: id('3'), originDeviceId: id('4'),
  originAuthorization: id('5'), peerProfileId: id('6'), plaintextBytes: plaintext.length,
  kind: 'file', mediaType: 'application/octet-stream', originalName: 'файл café.bin' });
const rejected = { code: 'DM_FILE_MANIFEST_INVALID' };

function fixture() {
  const key = Buffer.alloc(32, 173);
  const nonce = Buffer.alloc(12, 251);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(friendsFileAAD(file));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const manifest = buildFriendsFileManifest(file, { plaintextBytes: plaintext.length,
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
