import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import crypto from '../electron/friends-file-crypto.cjs';
import manifests from '../electron/friends-file-manifest.cjs';
import store from '../electron/friends-received-file-store.cjs';
import fixtureGIF from './fixtures/friends-local-gif.cjs';
import { inspectLocalFriendsGIF, maxLocalFriendsGIFBytes } from '../../../../shared/friends-local-gif.mjs';

const { sealFriendsFile } = crypto;
const { buildFriendsFileManifest, friendsFileAAD } = manifests;
const { persistReceivedFriendsFile, previewReceivedFriendsFile, saveReceivedFriendsFile, thumbnailReceivedFriendsFile } = store;
const { animatedGIF, dictionaryGIF } = fixtureGIF;
const id = char => char.repeat(64);
const address = Object.freeze({ senderProfileId: id('a'), senderDeviceId: id('b'), recipientProfileId: id('c'),
  recipientDeviceId: id('d'), envelopeId: id('e') });
const plaintext = Buffer.from('Synthetic protected Friends attachment');

async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-received-file-'));
  const directory = path.join(root, 'media');
  await fs.mkdir(directory);
  t.after(async () => {
    for (const name of await fs.readdir(directory)) await fs.unlink(path.join(directory, name));
    await fs.rmdir(directory);
    for (const name of await fs.readdir(root)) await fs.unlink(path.join(root, name));
    await fs.rmdir(root);
  });
  let fixtureNumber = 0;
  async function seal(payload = plaintext, metadata) {
    const context = { fileId: id('f'), messageId: id('1'), originProfileId: address.senderProfileId,
      originDeviceId: address.senderDeviceId, originAuthorization: id('2'), peerProfileId: address.recipientProfileId,
      plaintextBytes: payload.length, kind: 'file', mediaType: 'text/plain', originalName: 'synthetic.txt', ...metadata };
    const name = String(++fixtureNumber);
    const origin = path.join(root, name + '.input');
    const encrypted = path.join(root, name + '.encrypted');
    await fs.writeFile(origin, payload);
    const source = await fs.open(origin, 'r');
    const staging = await fs.open(encrypted, 'wx+', 0o600);
    try {
      const sealed = await sealFriendsFile(source, staging, { plaintextBytes: payload.length, aad: friendsFileAAD(context) });
      try {
        return { manifest: buildFriendsFileManifest(context, sealed), blob: await fs.readFile(encrypted) };
      } finally {
        sealed.key.fill(0);
      }
    } finally {
      await staging.close();
      await source.close();
    }
  }
  const { manifest, blob } = await seal();
  const persist = (changes = {}) => persistReceivedFriendsFile({
    directory, address, manifest, requireCurrent: () => true,
    async download({ offset, ciphertextBytes, consume }) {
      assert.equal(offset, 0);
      assert.equal(ciphertextBytes, blob.length);
      await consume(blob.subarray(0, 11));
      await consume(blob.subarray(11));
    },
    ...changes,
  });
  function save(name, changes = {}) {
    return saveReceivedFriendsFile({ directory, address, manifest, destination: path.join(root, name),
      requireCurrent: () => true, withCurrent: work => work(), ...changes });
  }
  return { root, directory, manifest, blob, persist, seal, save };
}

test('local GIF inspection rejects malformed, excess, and missing raster data', () => {
  const animated = animatedGIF();
  assert.deepEqual(inspectLocalFriendsGIF(animated), { width: 1, height: 1, frames: 2 });
  assert.deepEqual(inspectLocalFriendsGIF(dictionaryGIF()), { width: 100, height: 50, frames: 1 });
  const malformedRaster = Buffer.from(animated);
  malformedRaster[malformedRaster.length - 3] = 0;
  for (const denied of [animated.subarray(0, -1), malformedRaster, Buffer.concat([animated, Buffer.of(0)]),
    animatedGIF({ frames: 0 }), animatedGIF({ frames: 121 }), animatedGIF({ width: 2049 }),
    animatedGIF({ width: 2048, height: 2048, frames: 5 }), Buffer.alloc(maxLocalFriendsGIFBytes + 1)]) {
    assert.equal(inspectLocalFriendsGIF(denied), null);
  }
});

test('authenticated generic GIF files preview locally, stay outside thumbnails and retain exact Save As', async t => {
  const f = await fixture(t);
  const animated = animatedGIF();
  const sealGIF = bytes => f.seal(bytes, { originalName: 'detail.gif', mediaType: 'application/octet-stream' });
  const valid = await sealGIF(animated);
  const preflight = { directory: f.directory, address, requireCurrent: () => true };
  await f.persist({ manifest: valid.manifest, async download({ consume }) { await consume(valid.blob); } });
  const visible = await previewReceivedFriendsFile({ ...preflight, manifest: valid.manifest });
  assert.equal(visible.kind, 'gif');
  assert.equal(visible.mediaType, 'image/gif');
  assert.deepEqual(Buffer.from(visible.bytes), animated);
  assert.equal(await thumbnailReceivedFriendsFile({ ...preflight, manifest: valid.manifest }), null);
  assert.equal(await f.save('exported.gif', { manifest: valid.manifest }), true);
  assert.deepEqual(await fs.readFile(path.join(f.root, 'exported.gif')), animated);

  const damaged = Buffer.from(valid.blob);
  damaged[0] ^= 1;
  await assert.rejects(previewReceivedFriendsFile({ ...preflight, manifest: valid.manifest, sealed: damaged }));
  for (const bytes of [animated.subarray(0, -1), Buffer.alloc(maxLocalFriendsGIFBytes + 1)]) {
    const sealed = await sealGIF(bytes);
    assert.equal(await previewReceivedFriendsFile({ ...preflight, manifest: sealed.manifest, sealed: sealed.blob }), null);
  }
});

test('publish authenticated ciphertext exclusively and reuse it across physical retries', async t => {
  const f = await fixture(t);
  await f.persist();
  const names = await fs.readdir(f.directory);
  assert.equal(names.length, 1);
  assert.match(names[0], /^received-[a-f0-9]{64}\.sealed$/);
  const final = path.join(f.directory, names[0]);
  assert.deepEqual(await fs.readFile(final), f.blob);
  assert.equal((await fs.readFile(final)).includes(plaintext), false);

  await f.persist({ address: { ...address, envelopeId: id('3') },
    download() { assert.fail('an authenticated physical retry should use the settled file'); } });
  assert.deepEqual(await fs.readdir(f.directory), names);

  await assert.rejects(f.persist({ address: { ...address, senderDeviceId: id('3') },
    download() { assert.fail('a manifest for another origin device should never request bytes'); } }),
  { code: 'DM_FILE_RECEIVED_INTEGRITY' });
  await f.persist({ address: { ...address, recipientDeviceId: id('3') } });
  assert.equal((await fs.readdir(f.directory)).length, 2, 'the receiving device is part of the storage scope');
});

test('first received file creates only the private media directory', async t => {
  const f = await fixture(t);
  await fs.rmdir(f.directory);
  await f.persist();
  assert.equal((await fs.lstat(f.directory)).isDirectory(), true);
  assert.equal((await fs.readdir(f.directory)).length, 1);
  await assert.rejects(f.persist({ directory: path.join(f.root, 'missing-parent', 'media') }), { code: 'ENOENT' });
});

test('image preview returns only authenticated supported image content in memory', async t => {
  const f = await fixture(t);
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  const sealed = await f.seal(png);
  await f.persist({ manifest: sealed.manifest, download: ({ consume }) => consume(sealed.blob) });
  const preview = (changes = {}) => previewReceivedFriendsFile({
    directory: f.directory, address, manifest: sealed.manifest, requireCurrent: () => true, ...changes,
  });
  const image = await preview();
  assert.equal(image.mediaType, 'image/png', 'classification uses bytes, even for a generic attachment');
  assert.ok(image.bytes instanceof ArrayBuffer);
  assert.deepEqual(Buffer.from(image.bytes), png);
  const [name] = await fs.readdir(f.directory);
  const file = path.join(f.directory, name);
  assert.deepEqual(await fs.readFile(file), sealed.blob);
  await assert.rejects(preview({ requireCurrent: () => false }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  const corrupted = Buffer.from(sealed.blob);
  corrupted[corrupted.length - 1] ^= 1;
  await fs.writeFile(file, corrupted);
  await assert.rejects(preview());
  await fs.unlink(file);
  await f.persist();
  assert.equal(await preview({ manifest: f.manifest }), null);
  const oversized = await f.seal(Buffer.alloc(16 * 1024 * 1024 + 1));
  assert.equal(await preview({ manifest: oversized.manifest }), null);
});

test('video preview requires authenticated container bytes and keeps audio-only WebM out of the player', async t => {
  const f = await fixture(t);
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  const mp4 = Buffer.from('00000018667479706d7034320000000069736f6d6d703432', 'hex');
  const webm = Buffer.from('1a45dfa3874282847765626d18538067ff1654ae6b8cae8a8381018685565f565038', 'hex');
  const audio = Buffer.from('1a45dfa3874282847765626d18538067ff1654ae6b8dae8b8381028686415f4f505553', 'hex');
  for (const [payload, mediaType, originalName, playable] of [
    [mp4, 'video/mp4', 'fixture.mp4', true],
    [webm, 'video/webm', 'fixture.webm', true],
    [audio, 'video/webm', 'fixture.webm', false],
    [webm, 'video/mp4', 'fixture.mp4', false],
  ]) {
    const sealed = await f.seal(payload, { kind: 'video', mediaType, originalName });
    const input = { directory: f.directory, address, manifest: sealed.manifest, requireCurrent: () => true };
    await f.persist({ manifest: sealed.manifest, download: ({ consume }) => consume(sealed.blob) });
    const video = await previewReceivedFriendsFile(input);
    if (playable) {
      assert.equal(video.kind, 'video');
      assert.equal(video.mediaType, mediaType);
      assert.deepEqual(Buffer.from(video.bytes), payload);
    } else assert.equal(video, null);
    assert.equal(await thumbnailReceivedFriendsFile(input, { createFromBuffer: () => assert.fail('video thumbnail') }), null);
    let decoded;
    const renderFrame = async ({ bytes, mediaType: type }) => {
      assert.equal(playable, true);
      assert.equal(type, mediaType);
      decoded = Buffer.from(bytes);
      assert.deepEqual(decoded, payload);
      return { mediaType: 'image/png', bytes: Uint8Array.from(png).buffer };
    };
    const poster = await thumbnailReceivedFriendsFile(input, null, renderFrame);
    if (playable) {
      assert.equal(poster.mediaType, 'image/png');
      assert.deepEqual(Buffer.from(poster.bytes), png);
      assert.ok(decoded.every(byte => byte === 0));
      let current = true;
      let abandoned;
      await assert.rejects(thumbnailReceivedFriendsFile({ ...input, requireCurrent: () => current }, null, async work => {
        const frame = await renderFrame(work);
        abandoned = Buffer.from(frame.bytes);
        current = false;
        return frame;
      }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
      assert.ok(abandoned.every(byte => byte === 0) && decoded.every(byte => byte === 0));
    } else assert.equal(poster, null);
    const [name] = await fs.readdir(f.directory);
    const file = path.join(f.directory, name);
    if (playable) {
      assert.deepEqual(await fs.readFile(file), sealed.blob);
      const corrupt = Buffer.from(sealed.blob);
      corrupt[corrupt.length - 1] ^= 1;
      await fs.writeFile(file, corrupt);
      await assert.rejects(previewReceivedFriendsFile(input), { code: 'FRIENDS_FILE_INTEGRITY' });
      await assert.rejects(thumbnailReceivedFriendsFile(input, null, () => assert.fail('tampered video must not be decoded')),
        { code: 'FRIENDS_FILE_INTEGRITY' });
    }
    await fs.unlink(file);
  }
});

test('automatic thumbnails reject generic, oversized, corrupt and high-pixel sources before native decode', async t => {
  const f = await fixture(t);
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aR5sAAAAASUVORK5CYII=', 'base64');
  const metadata = { kind: 'image', mediaType: 'image/png', originalName: 'synthetic.png' };
  const preview = manifest => thumbnailReceivedFriendsFile({ directory: f.directory, address, manifest,
    requireCurrent: () => true }, { createFromBuffer() { assert.fail('ineligible bytes must not reach the native decoder'); } });
  assert.equal(await preview((await f.seal(png)).manifest), null);
  assert.equal(await preview((await f.seal(Buffer.alloc(2 * 1024 * 1024 + 1), metadata)).manifest), null);

  // The authenticated fixture passes the small header inspector. Its pixel
  // dimensions exceed the automatic budget before the PNG decoder is called.
  const larger = Buffer.from(png);
  larger.writeUInt32BE(2200, 16);
  larger.writeUInt32BE(2200, 20);
  const oversized = await f.seal(larger, metadata);
  await f.persist({ manifest: oversized.manifest, download: ({ consume }) => consume(oversized.blob) });
  assert.equal(await preview(oversized.manifest), null);

  const [name] = await fs.readdir(f.directory);
  const corrupt = Buffer.from(oversized.blob);
  corrupt[0] ^= 1;
  await fs.writeFile(path.join(f.directory, name), corrupt);
  await assert.rejects(preview(oversized.manifest), { code: 'FRIENDS_FILE_INTEGRITY' });
});

test('interruption, revocation, incorrect length and bad GCM never publish a file', async t => {
  const f = await fixture(t);
  await assert.rejects(f.persist({ async download({ consume }) {
    await consume(f.blob.subarray(0, 11));
    throw new Error('Fixture transfer stopped');
  } }), /Fixture transfer stopped/);
  await assert.rejects(f.persist({ async download({ consume }) {
    await consume(f.blob.subarray(0, -1));
  } }), { code: 'DM_FILE_RECEIVED_INTEGRITY' });
  await assert.rejects(f.persist({ async download({ consume }) {
    await consume(Buffer.concat([f.blob, Buffer.of(42)]));
  } }), { code: 'DM_FILE_RECEIVED_INTEGRITY' });

  const changed = Buffer.from(f.blob);
  changed[0] ^= 1;
  const manifest = { ...f.manifest, ciphertextDigest: createHash('sha256').update(changed).digest('hex') };
  await assert.rejects(f.persist({ manifest,
    async download({ consume }) { await consume(changed); } }), { code: 'FRIENDS_FILE_INTEGRITY' });
  await assert.rejects(f.persist({ manifest: { ...f.manifest, ciphertextDigest: id('0') } }),
    { code: 'FRIENDS_FILE_INTEGRITY' });

  let authorized = true;
  await assert.rejects(f.persist({ requireCurrent: () => authorized,
    async download({ consume }) {
      await consume(f.blob);
      authorized = false;
    } }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  const controller = new AbortController();
  await assert.rejects(f.persist({ signal: controller.signal, async download({ consume }) {
    await consume(f.blob.subarray(0, 11));
    controller.abort();
    await consume(f.blob.subarray(11));
  } }), { name: 'AbortError' });
  assert.deepEqual(await fs.readdir(f.directory), []);
  await f.persist();
  assert.equal((await fs.readdir(f.directory)).length, 1);
});

test('a concurrent publication cannot overwrite a different settled ciphertext', async t => {
  const f = await fixture(t);
  const other = await f.seal(Buffer.from('Conflicting authenticated metadata and bytes'));
  let entered;
  let resume;
  const began = new Promise(resolve => { entered = resolve; });
  const resumeDownload = new Promise(resolve => { resume = resolve; });
  const first = f.persist({ async download({ consume }) {
    entered();
    await resumeDownload;
    await consume(f.blob);
  } });
  await began;
  const late = f.persist({ manifest: other.manifest, download() { assert.fail('blocked conflicting download'); } });
  resume();
  await first;
  await assert.rejects(late, { code: 'FRIENDS_FILE_INTEGRITY' });
  const [published] = await fs.readdir(f.directory);
  assert.deepEqual(await fs.readFile(path.join(f.directory, published)), f.blob);
  assert.deepEqual(await fs.readdir(f.directory), [published]);
  await assert.rejects(f.persist({ manifest: other.manifest,
    download() { assert.fail('a conflicting existing file should fail before downloading'); } }),
  { code: 'FRIENDS_FILE_INTEGRITY' });
});

test('a full media budget blocks download, but exact existing ciphertext can be verified', async t => {
  const f = await fixture(t);
  await assert.rejects(f.persist({ maxMediaBytes: f.blob.length - 1,
    download() { assert.fail('do not download without capacity'); } }), { code: 'DM_FILE_STORAGE_QUOTA' });
  assert.deepEqual(await fs.readdir(f.directory), []);
  await f.persist({ maxMediaBytes: f.blob.length });
  await f.persist({ maxMediaBytes: f.blob.length, download() { assert.fail('verified existing ciphertext should be reused'); } });
  assert.equal((await fs.readdir(f.directory)).length, 1);
});

test('a receiver that rolls back the history commit can reclaim its two publication names', async t => {
  const f = await fixture(t);
  const records = new Map();
  const storage = { transaction: use => use({
    getState(namespace, key) { return records.get(namespace + key) ?? null; },
    putState(namespace, key, value) { records.set(namespace + key, Buffer.from(value)); },
    removeState(namespace, key) { records.delete(namespace + key); },
  }) };
  await assert.rejects(f.persist({ storage, async finalize() {
    assert.equal((await fs.readdir(f.directory)).length, 2);
    throw new Error('fixture inbox commit refused');
  } }), /fixture inbox commit refused/);
  assert.deepEqual(await fs.readdir(f.directory), []);
  assert.equal(records.size, 0);
});

test('explicit export waits for the final scope check and never overwrites an existing destination', async t => {
  const f = await fixture(t);
  await f.persist();
  const destination = path.join(f.root, 'user-output.txt');
  let entered = 0;
  assert.equal(await f.save('user-output.txt', {
    async withCurrent(write) {
      entered++;
      assert.equal(existsSync(destination), false);
      await write();
    },
  }), true);
  assert.equal(entered, 1);
  assert.deepEqual(await fs.readFile(destination), plaintext);
  await assert.rejects(f.save('user-output.txt'), { code: 'EEXIST' });
  assert.deepEqual(await fs.readFile(destination), plaintext);
  const unsafe = path.join(f.directory, 'plaintext.txt');
  await assert.rejects(f.save('plaintext.txt', { destination: unsafe }), { code: 'DM_FILE_RECEIVED_INTEGRITY' });
  assert.equal(existsSync(unsafe), false);
  const sibling = path.join(f.root, 'sibling-profile.txt');
  await assert.rejects(f.save('sibling-profile.txt', { destination: sibling, protectedRoot: f.root }),
    { code: 'DM_FILE_RECEIVED_INTEGRITY' });
  assert.equal(existsSync(sibling), false);
});

test('export drops corrupt bytes and loses its destination on denied or revoked scope', async t => {
  const f = await fixture(t);
  await f.persist();
  const destination = path.join(f.root, 'unavailable-output.txt');
  await assert.rejects(f.save('unavailable-output.txt', { withCurrent: () => null }),
    { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  await assert.rejects(f.save('unavailable-output.txt', { requireCurrent: () => !existsSync(destination) }),
    { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  assert.equal(existsSync(destination), false, 'an exclusive open cancelled before writing should be cleaned up');

  const controller = new AbortController();
  await assert.rejects(f.save('unavailable-output.txt', {
    signal: controller.signal, withCurrent(write) { controller.abort(); return write(); },
  }), { name: 'AbortError' });
  assert.equal(existsSync(destination), false);

  const [name] = await fs.readdir(f.directory);
  const corrupt = Buffer.from(f.blob);
  corrupt[0] ^= 1;
  await fs.writeFile(path.join(f.directory, name), corrupt);
  await assert.rejects(f.save('unavailable-output.txt', {
    withCurrent() { assert.fail('corrupt ciphertext must fail before destination handoff'); },
  }), { code: 'FRIENDS_FILE_INTEGRITY' });
  assert.equal(existsSync(destination), false);
});
