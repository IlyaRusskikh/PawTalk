import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import provider from '../electron/dm-storage-keys.cjs';
import protection from '../electron/friends-protection.cjs';

const { DMStorageKeyProvider, reauthorizedDMStorageId } = provider;
const { createFriendsProtection } = protection;
const profile = 'a'.repeat(64);
const otherProfile = 'b'.repeat(64);
const mark = Buffer.from('synthetic database');
const noCallback = async () => assert.fail('database callback should be unreachable');

function fakeStorage() {
  const keys = [randomBytes(32), randomBytes(32)];
  let version = 0;
  return {
    available: true,
    failEncrypt: false,
    rotate() { version = 1; },
    async isAsyncEncryptionAvailable() { return this.available; },
    async encryptStringAsync(text) {
      if (this.failEncrypt) throw new Error('OS encrypt refused');
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', keys[version], iv);
      const bytes = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
      return Buffer.concat([Buffer.from([version]), iv, cipher.getAuthTag(), bytes]);
    },
    async decryptStringAsync(bytes) {
      const keyVersion = bytes[0];
      const decipher = createDecipheriv('aes-256-gcm', keys[keyVersion], bytes.subarray(1, 13));
      decipher.setAuthTag(bytes.subarray(13, 29));
      const result = Buffer.concat([decipher.update(bytes.subarray(29)), decipher.final()]).toString('utf8');
      return { result, shouldReEncrypt: keyVersion !== version };
    },
  };
}

async function fixture(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-storage-key-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const safeStorage = fakeStorage();
  return {
    root, safeStorage, keyPath: path.join(root, profile, 'storage.key'),
    databasePath: path.join(root, profile, 'messenger.db'),
    provider: new DMStorageKeyProvider({ root, safeStorage }),
  };
}

const createMarker = async ({ databasePath }) => fs.writeFile(databasePath, mark, { flag: 'wx' });

test('reauthorized storage uses a flat device-bound slot and leaves the prior database and key untouched', async t => {
  const f = await fixture(t);
  await f.provider.initialize(profile, createMarker);
  const initialKey = await fs.readFile(f.keyPath);
  const directoryId = reauthorizedDMStorageId(profile, otherProfile);
  assert.match(directoryId, /^[a-f0-9]{64}$/);
  assert.notEqual(directoryId, profile);
  assert.notEqual(directoryId, reauthorizedDMStorageId(profile, 'c'.repeat(64)));
  assert.throws(() => reauthorizedDMStorageId(profile, '../untrusted'));
  const reauthorized = new DMStorageKeyProvider({ ...f, directoryId });
  await assert.rejects(reauthorized.open(profile, noCallback), { code: 'DM_STORAGE_UNINITIALIZED' });
  await reauthorized.initialize(profile, async input => {
    assert.equal(input.databasePath, path.join(f.root, directoryId, 'messenger.db'));
    await createMarker(input);
  });
  const reopened = new DMStorageKeyProvider({ ...f, directoryId });
  await reopened.open(profile, async ({ databasePath }) => assert.equal(databasePath, path.join(f.root, directoryId, 'messenger.db')));
  await assert.rejects(reopened.open(otherProfile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readFile(f.keyPath), initialKey);
  assert.deepEqual(await fs.readFile(f.databasePath), mark);
  assert.notDeepEqual(await fs.readFile(path.join(f.root, directoryId, 'storage.key')), initialKey);
});

test('initialization publishes a protected stable key and wipes each borrowed Buffer', async t => {
  const f = await fixture(t);
  let initialKey, original;
  await assert.rejects(f.provider.open(profile, noCallback), { code: 'DM_STORAGE_UNINITIALIZED' });
  assert.deepEqual(await fs.readdir(f.root), []);
  await f.provider.initialize(profile, async input => {
    assert.equal(input.databasePath, f.databasePath);
    assert.equal(input.key.length, 32);
    initialKey = Buffer.from(input.key);
    original = input.key;
    await createMarker(input);
  });
  assert.deepEqual(original, Buffer.alloc(32));
  const protectedBefore = await fs.readFile(f.keyPath);
  assert.equal(protectedBefore.includes(initialKey), false);
  assert.equal(protectedBefore.includes(initialKey.toString('base64url')), false);
  await assert.rejects(f.provider.initialize(profile, noCallback), { code: 'DM_STORAGE_ALREADY_INITIALIZED' });
  const reopened = new DMStorageKeyProvider(f);
  const callbackError = new Error('native callback rejected');
  await assert.rejects(reopened.open(profile, async input => {
    assert.deepEqual(input.key, initialKey);
    original = input.key;
    throw callbackError;
  }), error => error === callbackError);
  assert.deepEqual(original, Buffer.alloc(32));
  assert.deepEqual(await fs.readFile(f.keyPath), protectedBefore);
  initialKey.fill(0);
});

test('versioned Friends key resumes only protected initializing phase with no database', async t => {
  const f = await fixture(t);
  const current = new DMStorageKeyProvider({ root: f.root, safeStorage: f.safeStorage, newProtection: true });
  let firstKey;
  await assert.rejects(current.initialize(profile, async ({ key }) => {
    firstKey = Buffer.from(key);
    throw new Error('simulated stop before database');
  }), /simulated stop/);
  const pending = await fs.readFile(f.keyPath);
  await assert.rejects(current.open(profile, noCallback), { code: 'DM_STORAGE_UNINITIALIZED' });
  const reopened = new DMStorageKeyProvider({ root: f.root, safeStorage: f.safeStorage, newProtection: true });
  await reopened.initialize(profile, async scope => {
    assert.deepEqual(scope.key, firstKey);
    await createMarker(scope);
  });
  assert.notDeepEqual(await fs.readFile(f.keyPath), pending);
  await reopened.open(profile, async ({ key }) => assert.deepEqual(key, firstKey));
  await fs.rm(f.databasePath);
  await assert.rejects(reopened.initialize(profile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  firstKey.fill(0);
});

test('versioned Friends key verifies database before completing interrupted ready transition', async t => {
  const f = await fixture(t);
  const current = new DMStorageKeyProvider({ root: f.root, safeStorage: f.safeStorage, newProtection: true });
  let firstKey;
  await assert.rejects(current.initialize(profile, async scope => {
    firstKey = Buffer.from(scope.key);
    await createMarker(scope);
    f.safeStorage.failEncrypt = true;
  }), { code: 'DM_STORAGE_UNAVAILABLE' });
  const pending = await fs.readFile(f.keyPath);
  f.safeStorage.failEncrypt = false;
  const reopened = new DMStorageKeyProvider({ root: f.root, safeStorage: f.safeStorage, newProtection: true });
  await assert.rejects(reopened.initialize(profile, noCallback, { verifyDatabase: async () => {
    throw new Error('verification refused');
  }, resumeDatabase: noCallback }), /verification refused/);
  assert.deepEqual(await fs.readFile(f.keyPath), pending);
  let verified = 0;
  await reopened.initialize(profile, noCallback, {
    verifyDatabase: async ({ databasePath, key }) => {
      assert.deepEqual(key, firstKey);
      assert.deepEqual(await fs.readFile(databasePath), mark);
      verified++;
    },
    resumeDatabase: async ({ key }) => assert.deepEqual(key, firstKey),
  });
  assert.equal(verified, 1);
  assert.notDeepEqual(await fs.readFile(f.keyPath), pending);
  await reopened.open(profile, async ({ key }) => assert.deepEqual(key, firstKey));
  firstKey.fill(0);
});

test('missing native user protector preserves a direct key and reports unavailable, then reopens', async t => {
  const f = await fixture(t);
  const native = {
    protect(plaintext, entropy) { return Buffer.concat([entropy, plaintext]); },
    unprotect(ciphertext, entropy) {
      if (!ciphertext.subarray(0, 32).equals(entropy)) throw new Error('wrong scope');
      return Buffer.from(ciphertext.subarray(32));
    },
  };
  const scope = `storage:${profile}`;
  const present = new DMStorageKeyProvider({ root: f.root, newProtection: true,
    safeStorage: createFriendsProtection({ native, legacy: f.safeStorage, scope }) });
  await present.initialize(profile, createMarker);
  const exact = await fs.readFile(f.keyPath);
  const absent = new DMStorageKeyProvider({ root: f.root, newProtection: true,
    safeStorage: createFriendsProtection({ native: null, legacy: f.safeStorage, scope }) });
  await assert.rejects(absent.open(profile, noCallback), { code: 'DM_STORAGE_UNAVAILABLE' });
  assert.deepEqual(await fs.readFile(f.keyPath), exact);
  await present.open(profile, async ({ databasePath }) => assert.deepEqual(await fs.readFile(databasePath), mark));
  assert.deepEqual(await fs.readFile(f.keyPath), exact);
});

test('concurrent initialization through separate provider instances commits a single key', async t => {
  const f = await fixture(t);
  const other = new DMStorageKeyProvider(f);
  const results = await Promise.allSettled([f.provider.initialize(profile, createMarker),
    other.initialize(profile, noCallback)]);
  assert.equal(results[0].status, 'fulfilled');
  assert.equal(results[1].status, 'rejected');
  assert.equal(results[1].reason.code, 'DM_STORAGE_ALREADY_INITIALIZED');
});

test('missing database or missing and corrupt protected key cannot trigger reinitialization', async t => {
  const f = await fixture(t);
  await f.provider.initialize(profile, createMarker);
  const originalKey = await fs.readFile(f.keyPath);
  await fs.rm(f.keyPath);
  for (const action of ['initialize', 'open']) {
    await assert.rejects(f.provider[action](profile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  }
  await fs.writeFile(f.keyPath, Buffer.from('corrupted'));
  await assert.rejects(f.provider.open(profile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  await fs.writeFile(f.keyPath, originalKey);
  await fs.rm(f.databasePath);
  for (const action of ['open', 'initialize']) {
    await assert.rejects(f.provider[action](profile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  }
  assert.deepEqual(await fs.readFile(f.keyPath), originalKey);
});

test('an interrupted creation or an orphaned WAL preserves evidence and blocks recovery automation', async t => {
  const f = await fixture(t);
  let borrowed;
  await assert.rejects(f.provider.initialize(profile, async ({ key }) => {
    borrowed = key;
    throw new Error('creation interrupted');
  }), /creation interrupted/);
  assert.deepEqual(borrowed, Buffer.alloc(32));
  const protectedKey = await fs.readFile(f.keyPath);
  await assert.rejects(f.provider.initialize(profile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readFile(f.keyPath), protectedKey);

  const other = path.join(f.root, otherProfile);
  await fs.mkdir(other);
  await fs.writeFile(path.join(other, 'messenger.db-wal'), mark);
  await assert.rejects(f.provider.initialize(otherProfile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
});

test('OS rotation keeps the database key and preserves the old container if rewrap fails', async t => {
  const f = await fixture(t);
  let initialKey;
  await f.provider.initialize(profile, async input => {
    initialKey = Buffer.from(input.key);
    await createMarker(input);
  });
  const oldContainer = await fs.readFile(f.keyPath);
  f.safeStorage.rotate();
  let verificationKey;
  const verifyDatabase = async ({ key, databasePath }) => {
    assert.deepEqual(await fs.readFile(databasePath), mark);
    assert.deepEqual(await fs.readFile(f.keyPath), oldContainer);
    assert.deepEqual(key, initialKey);
    verificationKey = key;
  };
  await assert.rejects(f.provider.open(profile, noCallback), { code: 'DM_STORAGE_UNAVAILABLE' });
  await assert.rejects(f.provider.open(profile, noCallback, {
    verifyDatabase: async () => { throw new Error('SQLCipher rejected key and database pair'); },
  }), /SQLCipher rejected/);
  assert.deepEqual(await fs.readFile(f.keyPath), oldContainer);
  f.safeStorage.failEncrypt = true;
  await assert.rejects(f.provider.open(profile, noCallback, { verifyDatabase }), { code: 'DM_STORAGE_UNAVAILABLE' });
  assert.deepEqual(await fs.readFile(f.keyPath), oldContainer);
  f.safeStorage.failEncrypt = false;
  await f.provider.open(profile, async ({ key, databasePath }) => {
    assert.deepEqual(await fs.readFile(databasePath), mark);
    assert.deepEqual(key, initialKey);
    assert.deepEqual(verificationKey, Buffer.alloc(32));
    assert.notDeepEqual(await fs.readFile(f.keyPath), oldContainer);
  }, { verifyDatabase });
  assert.deepEqual(await fs.readdir(path.dirname(f.keyPath)), ['messenger.db', 'storage.key']);
  initialKey.fill(0);
});

test('a replacement observed during read-only SQLCipher verification is preserved', async t => {
  const f = await fixture(t);
  await f.provider.initialize(profile, createMarker);
  const replacement = await f.safeStorage.encryptStringAsync('another protected container');
  f.safeStorage.rotate();
  await assert.rejects(f.provider.open(profile, noCallback, {
    verifyDatabase: async () => fs.writeFile(f.keyPath, replacement),
  }), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readFile(f.keyPath), replacement);
});

test('Windows key rewrap retries a transient sharing failure without replacing a changed container',
  { skip: process.platform !== 'win32' }, async t => {
    for (const outcome of ['transient', 'replaced', 'persistent']) await t.test(outcome, async sub => {
      const f = await fixture(sub);
      await f.provider.initialize(profile, createMarker);
      const original = await fs.readFile(f.keyPath);
      f.safeStorage.rotate();
      const replacement = await f.safeStorage.encryptStringAsync('protected replacement');
      const rename = fs.rename;
      const attempts = sub.mock.method(fs, 'rename', async (staged, destination) => {
        assert.equal(destination, f.keyPath);
        assert.ok(staged.endsWith('.pending'));
        if (outcome === 'transient' && attempts.mock.callCount() > 0) return rename(staged, destination);
        if (outcome === 'replaced') await fs.writeFile(destination, replacement);
        throw Object.assign(new Error('Sharing denied'), { code: 'EPERM' });
      });
      const open = () => f.provider.open(profile, outcome === 'transient' ? ({ databasePath }) => fs.readFile(databasePath)
        : noCallback, { verifyDatabase: async ({ databasePath }) => assert.deepEqual(await fs.readFile(databasePath), mark) });
      if (outcome === 'transient') {
        assert.deepEqual(await open(), mark);
        assert.notDeepEqual(await fs.readFile(f.keyPath), original);
        assert.ok(attempts.mock.callCount() >= 2 && attempts.mock.callCount() <= 4);
      } else {
        await assert.rejects(open(), { code: outcome === 'replaced' ? 'DM_STORAGE_RECOVERY_REQUIRED' : 'EPERM' });
        assert.deepEqual(await fs.readFile(f.keyPath), outcome === 'replaced' ? replacement : original);
        assert.equal(attempts.mock.callCount(), outcome === 'replaced' ? 1 : 4);
      }
      assert.deepEqual(await fs.readdir(path.dirname(f.keyPath)), ['messenger.db', 'storage.key']);
    });
  });

test('secure storage unavailability and a container for a different profile deny open', async t => {
  const f = await fixture(t);
  f.safeStorage.available = false;
  await assert.rejects(f.provider.initialize(profile, noCallback), { code: 'DM_STORAGE_UNAVAILABLE' });
  assert.deepEqual(await fs.readdir(path.join(f.root, profile)), []);
  f.safeStorage.available = true;
  await f.provider.initialize(profile, createMarker);
  f.safeStorage.available = false;
  await assert.rejects(f.provider.open(profile, noCallback), { code: 'DM_STORAGE_UNAVAILABLE' });
  f.safeStorage.available = true;

  const other = path.join(f.root, otherProfile);
  await fs.mkdir(other);
  await fs.copyFile(f.keyPath, path.join(other, 'storage.key'));
  await fs.copyFile(f.databasePath, path.join(other, 'messenger.db'));
  await assert.rejects(f.provider.open(otherProfile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
});

test('a profile directory junction is rejected before creating a key', async t => {
  const f = await fixture(t);
  const outside = path.join(f.root, 'target');
  await fs.mkdir(outside);
  await fs.symlink(outside, path.join(f.root, profile), process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(f.provider.initialize(profile, noCallback), { code: 'DM_STORAGE_RECOVERY_REQUIRED' });
  assert.deepEqual(await fs.readdir(outside), []);
});
