import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, rmdir, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { CredentialStore } = require('../electron/credentials.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');

const scope = { localProfileId: 'a'.repeat(64), pinnedRoot: Buffer.alloc(32, 1).toString('base64url') };
const otherPin = { ...scope, pinnedRoot: Buffer.alloc(32, 2).toString('base64url') };
const otherLocal = { ...scope, localProfileId: 'b'.repeat(64) };
const head = (revision, digest, predecessor = null, root = scope.pinnedRoot) => ({ root, revision, digest, predecessor });

const marker = 'fixture:';
const wrap = value => Buffer.from(marker + Buffer.from(value).toString('base64url'));

async function fixture(t) {
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-roster-checkpoint-'));
  t.after(async () => {
    for (const filename of await readdir(directory)) {
      await rm(path.join(directory, filename), { force: true });
    }
    await rmdir(directory);
  });
  let available = true;
  let onEncrypt = async () => {};
  const encryption = {
    async isEncryptionAvailable() { return available; },
    async encryptString(value) {
      await onEncrypt();
      return wrap(value);
    },
    async decryptString(bytes) {
      const encoded = bytes.toString();
      if (!encoded.startsWith(marker)) throw Error('corrupt fixture envelope');
      return Buffer.from(encoded.slice(marker.length), 'base64url').toString();
    },
  };
  const credentials = new CredentialStore(directory, encryption);
  return {
    credentials,
    store: new DMRosterCheckpointStore(credentials),
    reopen() { return new DMRosterCheckpointStore(new CredentialStore(directory, encryption)); },
    async files() { return (await readdir(directory)).map(filename => path.join(directory, filename)); },
    setAvailable(value) { available = value; },
    encryptWith(callback) { onEncrypt = callback; },
  };
}

const observe = (store, checkpoint, target = scope) => store.observeVerified({ ...target, checkpoint });

test('stores and reopens a head in the exact local profile and pinned root scope', async t => {
  const f = await fixture(t);
  assert.equal(await f.store.load(scope), null);
  assert.deepEqual(await f.files(), []);
  const accepted = await observe(f.store, head(7, 'seen'));
  assert.equal(accepted.decision, 'accepted');
  const reopened = f.reopen();
  const stored = await reopened.load(scope);
  assert.deepEqual(stored, accepted.nextState);
  assert.equal(Object.isFrozen(stored), true);
  assert.equal(Object.isFrozen(stored.head), true);
  assert.equal(await reopened.load(otherLocal), null);
  assert.equal(await reopened.load(otherPin), null);
  assert.equal((await f.files()).length, 1);

  await observe(reopened, head(9, 'newer-for-other-pin', null, otherPin.pinnedRoot), otherPin);
  await observe(reopened, head(4, 'other-local-profile'), otherLocal);
  assert.equal((await f.files()).length, 3);
  assert.equal((await reopened.load(scope)).head.digest, 'seen');
  assert.equal((await reopened.load(otherPin)).head.digest, 'newer-for-other-pin');
  assert.equal((await reopened.load(otherLocal)).head.digest, 'other-local-profile');
});

test('wakes same-profile watchers after durable changes and isolates subscriber errors', async t => {
  const f = await fixture(t);
  const secondStore = new DMRosterCheckpointStore(f.credentials);
  const ready = Promise.withResolvers();
  const observed = [];
  const stopFailures = f.store.subscribeChanges(scope.localProfileId, () => { throw Error('watcher failure'); });
  const stop = secondStore.subscribeChanges(scope.localProfileId, async () => {
    observed.push((await secondStore.load(scope)).head.digest);
    ready.resolve();
  });
  let otherWakes = 0;
  const stopOther = secondStore.subscribeChanges(otherLocal.localProfileId, () => { otherWakes++; });
  t.after(() => { stop(); stopFailures(); stopOther(); });

  f.encryptWith(async () => { throw Error('protected write failure'); });
  await assert.rejects(observe(f.store, head(1, 'first')), /protected write failure/);
  await new Promise(setImmediate);
  assert.deepEqual(observed, []);
  f.encryptWith(async () => {});
  assert.equal((await secondStore.load(scope)).head.digest, 'first');
  await ready.promise;
  assert.deepEqual(observed, ['first']);
  assert.equal(otherWakes, 0);

  await observe(f.store, head(1, 'first'));
  assert.equal((await observe(f.store, head(1, 'other-profile'), otherLocal)).decision, 'accepted');
  stop();
  await observe(f.store, head(2, 'second', 'first'));
  await new Promise(setImmediate);
  assert.deepEqual(observed, ['first']);
  assert.equal(otherWakes, 1);
});

test('serializes compare and write and does not read ahead of a blocked save', async t => {
  const f = await fixture(t);
  const secondStore = new DMRosterCheckpointStore(f.credentials);
  const entered = Promise.withResolvers();
  const unblock = Promise.withResolvers();
  let encryptions = 0;
  f.encryptWith(async () => {
    if (++encryptions === 1) {
      entered.resolve();
      await unblock.promise;
    }
  });
  const first = observe(f.store, head(1, 'first'));
  await entered.promise;
  const observation = head(2, 'second', 'first');
  const next = observe(secondStore, observation);
  observation.digest = 'changed-after-verification';
  let readCompleted = false;
  const reading = secondStore.load(scope).then(value => {
    readCompleted = true;
    return value;
  });
  await new Promise(setImmediate);
  assert.equal(readCompleted, false);
  unblock.resolve();
  const [initial, advanced, read] = await Promise.all([first, next, reading]);
  assert.equal(initial.decision, 'accepted');
  assert.equal(advanced.decision, 'accepted');
  assert.equal(read.head.digest, 'second');
  assert.equal(encryptions, 2);
});

test('a concurrent verified fork persists quarantine and keeps the prior head after reopen', async t => {
  const f = await fixture(t);
  const [accepted, fork] = await Promise.all([
    observe(f.store, head(1, 'first')),
    observe(f.store, head(1, 'other')),
  ]);
  assert.equal(accepted.decision, 'accepted');
  assert.equal(fork.decision, 'conflict');
  const [file] = await f.files();
  const before = await readFile(file);
  const reopened = f.reopen();
  assert.deepEqual(await reopened.load(scope), { head: accepted.nextState.head, quarantined: true });
  assert.equal((await observe(reopened, head(2, 'successor', 'first'))).decision, 'quarantined');
  assert.deepEqual(await readFile(file), before);
});

test('unavailable required storage and corrupt plaintext or envelopes leave the file untouched', async t => {
  const f = await fixture(t);
  await observe(f.store, head(1, 'first'));
  const [file] = await f.files();
  const good = await readFile(file);
  f.setAvailable(false);
  await assert.rejects(f.store.load(scope), { code: 'SECURE_STORAGE_UNAVAILABLE' });
  await assert.rejects(observe(f.store, head(2, 'second', 'first')), { code: 'SECURE_STORAGE_UNAVAILABLE' });
  assert.deepEqual(await readFile(file), good);
  f.setAvailable(true);

  for (const bad of [wrap('{invalid'), Buffer.from('damaged fixture ciphertext')]) {
    await writeFile(file, bad);
    await assert.rejects(f.store.load(scope));
    await assert.rejects(observe(f.store, head(2, 'second', 'first')));
    assert.deepEqual(await readFile(file), bad);
  }
});

test('copying a decodable slot into a different profile context is rejected without rewriting it', async t => {
  const f = await fixture(t);
  await observe(f.store, head(1, 'first'));
  const [source] = await f.files();
  await observe(f.store, head(1, 'second-context'), otherLocal);
  const target = (await f.files()).find(file => file !== source);
  const copied = await readFile(source);
  await writeFile(target, copied);

  await assert.rejects(f.store.load(otherLocal), { code: 'DM_ROSTER_STATE_INVALID' });
  await assert.rejects(observe(f.store, head(2, 'advanced', 'second-context'), otherLocal), { code: 'DM_ROSTER_STATE_INVALID' });
  assert.deepEqual(await readFile(target), copied);
});

test('a failed fork save blocks subsequent operations until the quarantine commits', async t => {
  const f = await fixture(t);
  const active = await observe(f.store, head(1, 'first'));
  const [file] = await f.files();
  const original = await readFile(file);
  const secondStore = new DMRosterCheckpointStore(f.credentials);
  f.encryptWith(async () => { throw Error('synthetic protected write failure'); });

  await assert.rejects(observe(f.store, head(1, 'other')), /synthetic protected write failure/);
  await assert.rejects(secondStore.load(scope), /synthetic protected write failure/);
  await assert.rejects(observe(secondStore, head(2, 'successor', 'first')), /synthetic protected write failure/);
  assert.deepEqual(await readFile(file), original);

  f.encryptWith(async () => {});
  assert.deepEqual(await secondStore.load(scope), { head: active.nextState.head, quarantined: true });
  assert.equal((await f.reopen().load(scope)).quarantined, true);
});

test('a failed advance never returns old state while retrying or overwrites a changed baseline', async t => {
  const f = await fixture(t);
  await observe(f.store, head(1, 'first'));
  const [file] = await f.files();
  f.encryptWith(async () => { throw Error('synthetic protected write failure'); });
  await assert.rejects(observe(f.store, head(2, 'second', 'first')), /synthetic protected write failure/);
  await assert.rejects(f.store.load(scope), /synthetic protected write failure/);

  f.encryptWith(async () => {});
  // This is deliberately a separate fixture writer to check recovery's
  // comparison. It represents an unexpected replacement, not normal use.
  const alternate = f.reopen();
  await observe(alternate, head(2, 'alternate', 'first'));
  const changed = await readFile(file);
  await assert.rejects(f.store.load(scope), { code: 'DM_ROSTER_STATE_CHANGED' });
  assert.deepEqual(await readFile(file), changed);
});

test('catch-up writes only the terminal checkpoint and retries a failed protected write atomically', async t => {
  const f = await fixture(t);
  const initial = await observe(f.store, head(1, 'first'));
  const input = {
    ...scope, expectedPrevious: initial.nextState,
    checkpoints: [head(2, 'second', 'first'), head(3, 'terminal', 'second')],
  };
  const [file] = await f.files();
  const original = await readFile(file);
  let writes = 0;
  f.encryptWith(async () => {
    if (++writes === 1) throw Error('synthetic protected write failure');
  });
  await assert.rejects(f.store.observeVerifiedChain(input), /synthetic protected write failure/);
  assert.deepEqual(await readFile(file), original);
  assert.deepEqual(await f.reopen().load(scope), initial.nextState);
  assert.equal((await f.store.load(scope)).head.digest, 'terminal');
  assert.equal((await f.reopen().load(scope)).head.digest, 'terminal');
  assert.equal(writes, 2, 'one failed attempt and one terminal retry');
});

test('scope values cannot alias another local identity or an alternative root encoding', async t => {
  const f = await fixture(t);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = scope.pinnedRoot.at(-1);
  const alias = scope.pinnedRoot.slice(0, -1) + alphabet[alphabet.indexOf(last) + 1];
  assert.deepEqual(Buffer.from(alias, 'base64url'), Buffer.from(scope.pinnedRoot, 'base64url'));
  for (const invalid of [undefined, null, { ...scope, localProfileId: 'A'.repeat(64) }, { ...scope, pinnedRoot: alias }]) {
    await assert.rejects(f.store.load(invalid), { code: 'DM_ROSTER_SCOPE_INVALID' });
  }
  assert.deepEqual(await f.files(), []);
});
