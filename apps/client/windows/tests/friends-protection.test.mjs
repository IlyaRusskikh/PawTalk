import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createFriendsProtection, friendsContainerKind } = require('../electron/friends-protection.cjs');
const { CredentialStore } = require('../electron/credentials.cjs');
const rootSlot = 'pawtalk:friends:root:v1';
const deviceSlot = `pawtalk:friends:device:v1:${'a'.repeat(64)}`;
const pawMarkerSlot = `pawtalk:paw-lock-registered:v1:${'b'.repeat(64)}`;
const marker = 'PAWTALK-FRIENDS-DPAPI';

function fixture() {
  const native = {
    protect(plaintext, entropy) { return Buffer.concat([entropy, plaintext]); },
    unprotect(ciphertext, entropy) {
      if (!ciphertext.subarray(0, 32).equals(entropy)) throw new Error('wrong user or purpose');
      return Buffer.from(ciphertext.subarray(32));
    },
  };
  let legacyReads = 0;
  let legacyWrites = 0;
  const legacy = {
    async isAsyncEncryptionAvailable() { return true; },
    async encryptStringAsync(value) { legacyWrites++; return Buffer.from(`v10${value}`); },
    async decryptStringAsync(bytes) {
      legacyReads++;
      if (bytes.subarray(0, 3).toString() !== 'v10') throw new Error('legacy refused');
      return { result: bytes.subarray(3).toString(), shouldReEncrypt: true };
    },
  };
  return { native, legacy, counts: () => ({ legacyReads, legacyWrites }) };
}

test('Friends direct container binds the exact credential and rejects corrupted tags without fallback', async () => {
  const { native, legacy, counts } = fixture();
  const root = createFriendsProtection({ native, legacy, scope: `credential:${rootSlot}` });
  const device = createFriendsProtection({ native, legacy, scope: `credential:${deviceSlot}` });
  const sealed = await root.encryptStringAsync('synthetic root');
  assert.equal(sealed.subarray(0, marker.length).toString(), marker);
  assert.deepEqual(await root.decryptStringAsync(sealed), { result: 'synthetic root', shouldReEncrypt: false });
  await assert.rejects(device.decryptStringAsync(sealed), { code: 'FRIENDS_DPAPI_UNSEAL_FAILED' });
  const version = Buffer.from(sealed);
  version[marker.length] = 9;
  await assert.rejects(root.decryptStringAsync(version), { code: 'FRIENDS_DPAPI_VERSION' });
  const damaged = Buffer.from(sealed);
  damaged[0] ^= 1;
  await assert.rejects(root.decryptStringAsync(damaged), { code: 'FRIENDS_DPAPI_CORRUPT' });
  assert.deepEqual(counts(), { legacyReads: 0, legacyWrites: 0 });
  assert.deepEqual(await root.decryptStringAsync(Buffer.from('v10synthetic old root')),
    { result: 'synthetic old root', shouldReEncrypt: false });
  assert.equal(counts().legacyReads, 1);
});

test('Friends roster checkpoint binds a canonical base64url root without accepting malformed scopes', async () => {
  const { native, legacy } = fixture();
  const pinnedRoot = Buffer.alloc(32, 255).toString('base64url');
  assert.equal(pinnedRoot.length, 43);
  assert.match(pinnedRoot, /_/);
  const checkpoint = `credential:pawtalk:friends:roster-checkpoint:v1:${'a'.repeat(64)}:${pinnedRoot}`;
  const slots = [rootSlot, deviceSlot, `pawtalk:friends:device-name:v1:${'a'.repeat(64)}:${'b'.repeat(64)}`,
    'pawtalk:friends:link-device:v1', checkpoint.slice('credential:'.length),
    `pawtalk:friends:roster-writer-fence:v1:${'a'.repeat(64)}:${'b'.repeat(64)}`,
    `pawtalk:friends:profile-details:v1:${'a'.repeat(64)}`];
  for (const slot of slots) assert.doesNotThrow(() => createFriendsProtection({ native, legacy, scope: `credential:${slot}` }));
  const provider = createFriendsProtection({ native, legacy, scope: checkpoint });
  const sealed = await provider.encryptStringAsync('synthetic checkpoint');
  assert.deepEqual(await provider.decryptStringAsync(sealed),
    { result: 'synthetic checkpoint', shouldReEncrypt: false });
  assert.throws(() => createFriendsProtection({ native, legacy, scope: checkpoint + '/' }), TypeError);
  assert.throws(() => createFriendsProtection({ native, legacy, scope: 'credential:community:root' }), TypeError);
});

test('missing native addon reads legacy Friends only and never creates a new Friends secret', async () => {
  const { legacy, counts } = fixture();
  const protection = createFriendsProtection({ native: null, legacy, scope: `credential:${rootSlot}` });
  assert.deepEqual(await protection.decryptStringAsync(Buffer.from('v10old')),
    { result: 'old', shouldReEncrypt: false });
  await assert.rejects(protection.encryptStringAsync('new'), { code: 'FRIENDS_DPAPI_UNAVAILABLE' });
  assert.equal(counts().legacyWrites, 0);
  await assert.rejects(protection.decryptStringAsync(Buffer.from('v11unknown')),
    { code: 'FRIENDS_DPAPI_CORRUPT' });
});

test('a fresh Paw access marker uses direct DPAPI while an existing legacy marker keeps its original provider', async t => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-marker-protection-test-'));
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const { native, legacy } = fixture();
  const oldProvider = { isEncryptionAvailable: () => legacy.isAsyncEncryptionAvailable(),
    encryptString: value => legacy.encryptStringAsync(value),
    decryptString: async bytes => (await legacy.decryptStringAsync(bytes)).result };
  const store = new CredentialStore(home, oldProvider, { encryptionFor(origin, existing) {
    if (origin !== pawMarkerSlot) return null;
    if (existing !== undefined && friendsContainerKind(existing) === 'legacy') return null;
    const protection = createFriendsProtection({ native, legacy, scope: `credential:${origin}` });
    return { isEncryptionAvailable: () => protection.isAsyncEncryptionAvailable(),
      encryptString: value => protection.encryptStringAsync(value),
      decryptString: async bytes => (await protection.decryptStringAsync(bytes)).result };
  } });
  await store.save(pawMarkerSlot, 'new profile marker');
  assert.equal((await fs.readFile(store.file(pawMarkerSlot))).subarray(0, marker.length).toString(), marker);
  assert.equal(await store.load(pawMarkerSlot, { required: true }), 'new profile marker');
  await fs.writeFile(store.file(pawMarkerSlot), Buffer.from('v10old profile marker'));
  assert.equal(await store.load(pawMarkerSlot, { required: true }), 'old profile marker');
  await store.save(pawMarkerSlot, 'updated old marker');
  assert.equal((await fs.readFile(store.file(pawMarkerSlot))).toString(), 'v10updated old marker');
  await fs.writeFile(store.file(pawMarkerSlot), Buffer.from('damaged'));
  await assert.rejects(store.save(pawMarkerSlot, 'must not overwrite'), { code: 'FRIENDS_DPAPI_CORRUPT' });
  assert.equal((await fs.readFile(store.file(pawMarkerSlot))).toString(), 'damaged');
});

test('one credential queue selects Friends per exact slot while Community keeps its old bytes', async t => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-protection-test-'));
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const { native, legacy, counts } = fixture();
  const store = new CredentialStore(home, {
    isEncryptionAvailable: () => legacy.isAsyncEncryptionAvailable(),
    encryptString: value => legacy.encryptStringAsync(value),
    decryptString: async bytes => (await legacy.decryptStringAsync(bytes)).result,
  }, { encryptionFor(origin, existing) {
    if (!origin.startsWith('pawtalk:friends:')) return null;
    if (existing !== undefined && friendsContainerKind(existing) === 'legacy') return null;
    const protection = createFriendsProtection({ native, legacy, scope: `credential:${origin}` });
    return { isEncryptionAvailable: () => protection.isAsyncEncryptionAvailable(),
      encryptString: value => protection.encryptStringAsync(value),
      decryptString: async bytes => (await protection.decryptStringAsync(bytes)).result };
  } });
  const community = 'https://community.example.invalid:443';
  await store.saveMany([[community, 'synthetic community'], [rootSlot, 'synthetic root']]);
  const communityBytes = await fs.readFile(store.file(community));
  const friendBytes = await fs.readFile(store.file(rootSlot));
  assert.equal(communityBytes.toString(), 'v10synthetic community');
  assert.equal(friendBytes.subarray(0, marker.length).toString(), marker);
  assert.deepEqual(await store.loadMany([community, rootSlot], { required: true }),
    ['synthetic community', 'synthetic root']);
  assert.deepEqual(await fs.readFile(store.file(community)), communityBytes);
  assert.deepEqual(await fs.readFile(store.file(rootSlot)), friendBytes);
  const oldClient = new CredentialStore(home, {
    isEncryptionAvailable: () => legacy.isAsyncEncryptionAvailable(),
    encryptString: value => legacy.encryptStringAsync(value),
    decryptString: async bytes => (await legacy.decryptStringAsync(bytes)).result,
  });
  await assert.rejects(oldClient.load(rootSlot, { required: true }));
  assert.deepEqual(await fs.readFile(store.file(rootSlot)), friendBytes,
    'downgraded safeStorage-only client leaves the direct Friends record untouched');
  assert.equal(counts().legacyWrites, 1);
  await fs.writeFile(store.file(rootSlot), Buffer.from('v10legacy root'));
  const legacyBefore = await fs.readFile(store.file(rootSlot));
  assert.equal(await store.load(rootSlot, { required: true }), 'legacy root');
  assert.deepEqual(await fs.readFile(store.file(rootSlot)), legacyBefore);
  await store.save(rootSlot, 'changed legacy root');
  assert.equal((await fs.readFile(store.file(rootSlot))).toString(), 'v10changed legacy root');
  assert.equal(counts().legacyWrites, 2);
  await fs.writeFile(store.file(rootSlot), Buffer.from('unknown broken protected record'));
  await assert.rejects(store.save(rootSlot, 'would overwrite broken record'), { code: 'FRIENDS_DPAPI_CORRUPT' });
  assert.equal((await fs.readFile(store.file(rootSlot))).toString(), 'unknown broken protected record');
});
