import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import publications from '../electron/friends-media-publication.cjs';

const {
  beginFriendsMediaPublication, commitFriendsMediaPublication, readFriendsMediaPublication,
  reconcileFriendsMediaPublication, requireAbsentFriendsMediaNames,
} = publications;
const profileId = '1'.repeat(64);
const otherProfile = '2'.repeat(64);
const names = { stage: `${'a'.repeat(64)}.pending`, final: `${'b'.repeat(64)}.sealed` };
const received = { stage: `received-${names.stage}`, final: `received-${names.final}` };
const integrity = { code: 'DM_FILE_PUBLICATION_INTEGRITY' };

async function fixture(t, usedNames = names) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-media-publication-'));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));
  let records = new Map();
  const storage = {
    async transaction(work) {
      const next = new Map(records);
      const tx = {
        getState: async (namespace, key) => next.get(`${namespace}/${key}`) ?? null,
        putState: async (namespace, key, buffer) => next.set(`${namespace}/${key}`, Buffer.from(buffer)),
        removeState: async (namespace, key) => next.delete(`${namespace}/${key}`),
      };
      const result = await work(tx);
      records = next;
      return result;
    },
  };
  const stage = path.join(directory, usedNames.stage);
  const final = path.join(directory, usedNames.final);
  return {
    storage, directory, stage, final,
    async begin() {
      await requireAbsentFriendsMediaNames(directory, usedNames);
      await beginFriendsMediaPublication(storage, profileId, usedNames);
    },
    async link() {
      await fs.writeFile(stage, 'ciphertext');
      await fs.link(stage, final);
    },
    commit: () => storage.transaction(tx => commitFriendsMediaPublication(tx, profileId, usedNames)),
    read: (owner = profileId) => storage.transaction(tx => readFriendsMediaPublication(tx, owner)),
    reconcile: options => reconcileFriendsMediaPublication({ storage, profileId, directory, requireCurrent: () => true, ...options }),
  };
}

test('committed publication keeps the exact final link and clears only its own slot', async t => {
  const media = await fixture(t, received);
  const legacy = path.join(media.directory, names.stage);
  await fs.writeFile(legacy, 'previous staging file');
  assert.equal(await media.reconcile(), false);
  await media.begin();
  await beginFriendsMediaPublication(media.storage, otherProfile, names);
  await media.link();
  await media.commit();
  assert.deepEqual(await media.read(), { version: 1, profileId, ...received, committed: true });
  assert.equal(await media.reconcile(), true);
  assert.equal(await fs.readFile(media.final, 'utf8'), 'ciphertext');
  assert.equal(await fs.readFile(legacy, 'utf8'), 'previous staging file');
  assert.equal(existsSync(media.stage), false);
  assert.equal(await media.read(), null);
  assert.equal((await media.read(otherProfile)).profileId, otherProfile);
});

test('an abandoned journal removes both matching links, with a recoverable boundary between unlinks', async t => {
  const media = await fixture(t);
  await media.begin();
  await media.link();
  await assert.rejects(media.reconcile({ requireCurrent: () => existsSync(media.final) }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  assert.equal(existsSync(media.final), false);
  assert.equal(existsSync(media.stage), true);
  assert.equal((await media.read()).committed, false);
  assert.equal(await media.reconcile(), true);
  assert.equal(existsSync(media.stage), false);
  assert.equal(await media.reconcile(), false);
});

test('group recovery resumes after a partial publication and preserves unrelated files', async t => {
  const media = await fixture(t);
  const second = { stage: `${'c'.repeat(64)}.pending`, final: `${'d'.repeat(64)}.sealed` };
  const files = [names, second];
  const unrelated = path.join(media.directory, received.final);
  await fs.writeFile(unrelated, 'other ciphertext');
  await assert.rejects(beginFriendsMediaPublication(media.storage, profileId, [names, names]), integrity);
  await beginFriendsMediaPublication(media.storage, profileId, files);
  await media.link();
  await fs.writeFile(path.join(media.directory, second.stage), 'second ciphertext');
  await assert.rejects(media.reconcile({ requireCurrent: () => existsSync(media.final) }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  assert.deepEqual(await media.read(), { version: 2, profileId, files, committed: false });
  assert.equal(await media.reconcile(), true);
  assert.equal(await media.read(), null);
  assert.deepEqual(await fs.readdir(media.directory), [received.final]);
});

test('keeps conflicting data and committed staging evidence when final is missing', async t => {
  const media = await fixture(t);
  await media.begin();
  await fs.writeFile(media.final, 'opaque ciphertext');
  await assert.rejects(media.reconcile(), integrity);
  await fs.writeFile(media.stage, 'separate ciphertext');
  await assert.rejects(media.reconcile(), integrity);
  assert.equal(await fs.readFile(media.final, 'utf8'), 'opaque ciphertext');
  assert.equal(await fs.readFile(media.stage, 'utf8'), 'separate ciphertext');
  await fs.unlink(media.final);
  await media.commit();
  await assert.rejects(media.reconcile(), integrity);
  assert.equal(await fs.readFile(media.stage, 'utf8'), 'separate ciphertext');
  assert.equal((await media.read()).committed, true);
});

test('retains a committed final even when the stage was already removed', async t => {
  const media = await fixture(t);
  await media.begin();
  await media.link();
  await media.commit();
  await fs.unlink(media.stage);
  assert.equal(await media.reconcile(), true);
  assert.equal(await fs.readFile(media.final, 'utf8'), 'ciphertext');
  assert.equal(await media.read(), null);
});

test('validates basenames and profile, rejects occupied slots and rolls back commit flag with its transaction', async t => {
  const media = await fixture(t);
  for (const invalid of [
    { ...names, stage: `../${names.stage}` },
    { ...names, final: `${names.final}\n` },
    { ...names, stage: received.stage },
  ]) {
    await assert.rejects(requireAbsentFriendsMediaNames(media.directory, invalid), integrity);
    await assert.rejects(beginFriendsMediaPublication(media.storage, profileId, invalid), integrity);
  }
  await assert.rejects(media.read(`${profileId}\n`), integrity);
  await fs.writeFile(media.stage, 'preexisting');
  await assert.rejects(requireAbsentFriendsMediaNames(media.directory, names), { code: 'EEXIST' });
  assert.equal(await media.read(), null);
  await fs.unlink(media.stage);
  await media.begin();
  await assert.rejects(beginFriendsMediaPublication(media.storage, profileId, names), integrity);
  await assert.rejects(media.storage.transaction(tx => commitFriendsMediaPublication(tx, profileId, { ...names, final: `${'c'.repeat(64)}.sealed` })), integrity);
  await assert.rejects(media.storage.transaction(async tx => {
    await commitFriendsMediaPublication(tx, profileId, names);
    throw new Error('downstream manifest failed');
  }), /downstream manifest failed/);
  assert.equal((await media.read()).committed, false);
  assert.equal(await media.reconcile(), true);
  assert.equal(await media.read(), null);
});

test('recovery confirms the exact slot after disk effects before clearing it', async t => {
  const media = await fixture(t);
  await media.begin();
  const before = await media.read();
  let transactions = 0;
  const storage = { async transaction(work) {
    if (++transactions === 2) await media.commit();
    return media.storage.transaction(work);
  } };
  await assert.rejects(media.reconcile({ storage }), integrity);
  assert.deepEqual(await media.read(), { ...before, committed: true });
  assert.equal(await media.reconcile(), true);
});
