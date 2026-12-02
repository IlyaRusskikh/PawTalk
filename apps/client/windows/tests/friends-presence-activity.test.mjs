import assert from 'node:assert/strict';
import test from 'node:test';
import { createFriendsPresenceActivity } from '../electron/presence/friends-presence-activity.cjs';

const profileId = 'a'.repeat(64), deviceId = 'b'.repeat(64);
const now = 1_800_000_000_000;

test('only an opted-in confirmed Paw action yields an activity timestamp for that publisher revision', async () => {
  let at = now;
  let live = true;
  let policy = { revision: 1, mode: 'available', shareLastActivity: true };
  let signature = 'A'.repeat(86);
  const scope = { profileId, deviceId, signal: new AbortController().signal,
    storage: { transaction: work => work({ readPolicy: () => policy }) }, requireCurrent: () => live };
  const enabled = createFriendsPresenceActivity({ clock: () => at, openPublication: async input => ({
    publisherProofs: [{ profileId, writerDeviceId: deviceId, validFromMs: now - 1, signature }],
    current: input.requireCurrent,
    async readPolicy(tx, { requireCurrent }) { return requireCurrent() ? tx.readPolicy() : null; },
  }) });
  async function last(input = scope) { return (await enabled.open(input))?.readLastActivity(policy); }
  assert.equal(await last(), null, 'opening a route does not create user activity');
  assert.equal(await enabled.record(scope), true);
  assert.equal(await last(), now);
  at += 1000;
  assert.equal(await last(), now, 'refreshes never move the last activity timestamp');
  policy = { revision: 2, mode: 'away', shareLastActivity: false };
  assert.equal(await enabled.record(scope), false);
  assert.equal(await last(), null);
  policy = { revision: 3, mode: 'away', shareLastActivity: true };
  assert.equal(await last(), null, 'opting in again cannot reveal earlier activity');
  assert.equal(await enabled.record(scope), true);
  assert.equal(await last(), at);
  assert.equal(await last({ ...scope, profileId: 'c'.repeat(64) }), undefined);
  assert.equal(await last({ ...scope, deviceId: 'd'.repeat(64) }), undefined);
  signature = 'B'.repeat(86);
  assert.equal(await last(), null, 'a successor assignment does not inherit local observations');
  policy = { revision: 4, mode: 'invisible', shareLastActivity: true };
  assert.equal(await enabled.record(scope), false);
  assert.equal(await last(), null);

  policy = { revision: 5, mode: 'available', shareLastActivity: true };
  assert.equal(await enabled.record(scope), true);
  live = false;
  assert.equal(await last(), null, 'a locked scope does not expose a cached observation');
  assert.equal(await enabled.record(scope), false);
  live = true;
  at--;
  assert.equal(await last(), null, 'a rolled-back clock cannot publish earlier observations');
  assert.equal(await enabled.record(scope), false);
});

test('a late transaction cannot record Paw activity after its authority ends', async () => {
  const waiting = Promise.withResolvers();
  let active = true;
  const source = createFriendsPresenceActivity({ clock: () => now, openPublication: () => ({
    publisherProofs: [{ profileId, writerDeviceId: deviceId, validFromMs: now - 1, signature: 'C'.repeat(86) }],
    current: () => active,
    readPolicy: () => waiting.promise,
  }) });
  const scope = { profileId, deviceId, requireCurrent: () => active, storage: { transaction: work => work({}) } };
  const result = source.record(scope);
  active = false;
  waiting.resolve({ revision: 1, mode: 'available', shareLastActivity: true });
  assert.equal(await result, false);
  active = true;
  assert.equal((await source.open(scope)).readLastActivity({ revision: 1, mode: 'available', shareLastActivity: true }), null);
});

test('activity from before confirmation or assignment cannot cross either authority boundary', async () => {
  let at = now;
  const scope = { profileId, deviceId, requireCurrent: () => true, storage: { transaction: work => work({}) } };
  const publication = Promise.withResolvers();
  let approvedAt = now - 1;
  let validFromMs = now - 2;
  const source = createFriendsPresenceActivity({ clock: () => at, openPublication: async () => {
    await publication.promise;
    return {
      publisherProofs: [{ profileId, writerDeviceId: deviceId, validFromMs, signature: 'D'.repeat(86) }],
      current: () => true,
      readPolicy: (_tx, { activityAtMs }) => activityAtMs > approvedAt
        ? { revision: 1, mode: 'available', shareLastActivity: true } : null,
    };
  } });
  const action = source.record(scope);
  approvedAt = now;
  at += 1000;
  publication.resolve();
  assert.equal(await action, false, 'a policy confirmed while opening cannot reveal an older action');
  validFromMs = now + 500;
  assert.equal(await source.record(scope, now + 400), false, 'a new assignment cannot inherit an older action');
  assert.equal(await source.record(scope), true);
  assert.equal((await source.open(scope)).readLastActivity({ revision: 1, mode: 'available', shareLastActivity: true }), at);
});

test('an already aborted Paw action cannot open publication or protected storage', async () => {
  const controller = new AbortController();
  controller.abort();
  let publicationCalls = 0;
  let transactionCalls = 0;
  const source = createFriendsPresenceActivity({
    clock: () => now,
    openPublication: async () => {
      publicationCalls++;
      return null;
    },
  });
  const scope = {
    profileId, deviceId, signal: controller.signal,
    requireCurrent: () => true,
    storage: { transaction: async () => { transactionCalls++; } },
  };
  assert.equal(await source.record(scope), false);
  assert.equal(publicationCalls, 0);
  assert.equal(transactionCalls, 0);
});
