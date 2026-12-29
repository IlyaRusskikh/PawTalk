import assert from 'node:assert/strict';
import test from 'node:test';
import commit from '../electron/friends-lifecycle-roster-commit.cjs';
import ownArchive from '../electron/friends-lifecycle-own-roster-archive.cjs';

const scope = { profileId: 'a'.repeat(64), proofs: [{ version: 2 }, { version: 2 }], nowMs: 200 };

test('SQLCipher archive commits before bounded roster checkpoint persist', async () => {
  const order = [];
  let live = true;
  const lifecycleArchive = {
    async archive({ profileId, proofs, requireCurrent }) {
      assert.equal(profileId, scope.profileId);
      assert.equal(proofs, scope.proofs);
      assert.equal(requireCurrent(), true);
      order.push('archive-commit');
      return 'archived';
    },
  };
  assert.equal(await commit.archiveBeforeRosterCommit({ ...scope, lifecycleArchive,
    requireCurrent: () => live, persist: () => { order.push('checkpoint-persist'); return true; } }), true);
  assert.deepEqual(order, ['archive-commit', 'checkpoint-persist']);
  live = false;
  assert.equal(await commit.archiveBeforeRosterCommit({ ...scope, lifecycleArchive,
    requireCurrent: () => live, persist: () => { throw new Error('must not persist'); } }), false);
});

test('failed archive cannot advance checkpoint; missing archive preserves ordinary roster edits', async () => {
  let persisted = 0;
  const persist = () => { persisted++; return true; };
  assert.equal(await commit.archiveBeforeRosterCommit({ ...scope,
    lifecycleArchive: { archive: async () => null }, requireCurrent: () => true, persist }), false);
  assert.equal(persisted, 0);
  await assert.rejects(commit.archiveBeforeRosterCommit({ ...scope,
    lifecycleArchive: { archive: async () => { throw new Error('SQLCipher unavailable'); } },
    requireCurrent: () => true, persist }), /SQLCipher unavailable/);
  assert.equal(persisted, 0);
  assert.equal(await commit.archiveBeforeRosterCommit({ ...scope,
    requireCurrent: () => true, persist }), true);
  assert.equal(persisted, 1);
  assert.equal(await commit.confirmRosterArchive({ lifecycleArchive: {
    confirm: async () => { throw new Error('confirm lost after persist'); },
  }, profileId: scope.profileId, rosterHead: 'b'.repeat(64), requireCurrent: () => true }), false);
});

test('own-roster archive enumerates protected peers under the exact local profile', async () => {
  const reads = [];
  const storage = { transaction: async work => work({
    listFriendsPairPeers: async (owner, after, limit) => {
      reads.push({ owner, after, limit });
      return [];
    },
  }) };
  const provider = ownArchive.createLocalLifecycleRosterArchive({ storage, localProfileId: scope.profileId });
  assert.equal(await provider.archive({ ...scope, requireCurrent: () => true }), 'archived');
  assert.equal(await provider.confirm({ profileId: scope.profileId,
    currentRosterHead: 'b'.repeat(64), requireCurrent: () => true }), true);
  assert.deepEqual(reads, [0, 1].map(() => ({ owner: scope.profileId, after: '', limit: 64 })));
  assert.equal(await provider.archive({ ...scope, profileId: 'c'.repeat(64), requireCurrent: () => true }), null);
});
