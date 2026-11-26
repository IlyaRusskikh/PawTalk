import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';
import badges from '../electron/friends-badges.cjs';

const { createFriendsBadgeMonitor, registerFriendsBadgeIPC } = badges;
const message = unreadMessages => ({ unreadMessages, incomingRequests: 0, expiresAtMs: null });
const counts = unreadMessages => ({ unreadMessages, incomingRequests: 0 });

test('the badge monitor suppresses results already in flight across the privacy boundary', async t => {
  const first = Promise.withResolvers();
  const published = [];
  let allowed = true;
  let fence;
  const monitor = createFriendsBadgeMonitor({
    mayRead: () => allowed,
    readSnapshot: canRead => { fence = canRead; return first.promise; },
    publish: value => published.push(value),
  });
  t.after(monitor.clear);
  monitor.refresh();
  assert.equal(fence(), true);
  allowed = false;
  monitor.clear();
  assert.equal(fence(), false);
  first.resolve(message(6));
  await setImmediate();
  assert.equal(monitor.get(), null);
  assert.deepEqual(published, []);
});

test('state changes coalesce and replace the current badge without publishing intermediate scans', async t => {
  const published = [];
  const reads = [];
  const monitor = createFriendsBadgeMonitor({
    mayRead: () => true,
    readSnapshot(canRead) {
      const result = Promise.withResolvers();
      reads.push({ canRead, result });
      return result.promise;
    },
    publish: value => published.push(value),
  });
  t.after(monitor.clear);
  monitor.refresh();
  reads[0].result.resolve(message(3));
  await setImmediate();
  assert.deepEqual(monitor.get(), counts(3));

  monitor.refresh();
  monitor.refresh();
  monitor.refresh();
  assert.equal(reads.length, 2);
  assert.equal(reads[1].canRead(), false);
  reads[1].result.resolve(message(7));
  await setImmediate();
  assert.equal(reads.length, 3);
  reads[2].result.resolve(message(1));
  await setImmediate();
  assert.deepEqual(published, [counts(3), counts(1)]);
  monitor.clear();
  assert.deepEqual(published, [counts(3), counts(1), null]);
});

test('an expired request cannot leak through snapshot IPC or a completed scan', async t => {
  let time = 100;
  const published = [];
  const monitor = createFriendsBadgeMonitor({
    mayRead: () => true,
    readSnapshot: async () => ({ unreadMessages: 4, incomingRequests: 1, expiresAtMs: 200 }),
    publish: value => published.push(value),
    now: () => time,
  });
  t.after(monitor.clear);
  monitor.refresh();
  await setImmediate();
  assert.deepEqual(monitor.get(), { unreadMessages: 4, incomingRequests: 1 });
  time = 200;
  assert.equal(monitor.get(), null);
  monitor.refresh();
  await setImmediate();
  assert.equal(monitor.get(), null);
  assert.deepEqual(published, [{ unreadMessages: 4, incomingRequests: 1 }, null]);
});

test('foreground polling refreshes at a request expiry and stops on revocation', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 100 });
  let allowed = true;
  let reads = 0;
  const published = [];
  const monitor = createFriendsBadgeMonitor({
    mayRead: () => allowed,
    async readSnapshot() {
      reads++;
      return Date.now() < 200 ? { unreadMessages: 4, incomingRequests: 1, expiresAtMs: 200 } : message(4);
    },
    publish: value => published.push(value),
  });
  t.after(monitor.clear);
  monitor.refresh();
  await setImmediate();
  t.mock.timers.tick(99);
  assert.equal(reads, 1);
  t.mock.timers.tick(1);
  await setImmediate();
  assert.equal(reads, 2);
  assert.deepEqual(published, [{ unreadMessages: 4, incomingRequests: 1 }, null, counts(4)]);
  allowed = false;
  monitor.clear();
  t.mock.timers.tick(30_000);
  assert.equal(reads, 2);
});

test('directory refresh observes new incoming activity even when displayed counts are capped', async t => {
  let activityRevision = 10;
  let allowed = true;
  let changes = 0;
  const published = [];
  const monitor = createFriendsBadgeMonitor({
    mayRead: () => allowed,
    readSnapshot: async () => ({ ...message(100), activityRevision }),
    publish: value => published.push(value),
    onActivityChanged: () => changes++,
  });
  t.after(monitor.clear);
  monitor.refresh();
  await setImmediate();
  assert.equal(changes, 1);
  monitor.refresh();
  await setImmediate();
  assert.equal(changes, 1);

  activityRevision = 11;
  monitor.refresh();
  await setImmediate();
  assert.equal(changes, 2);
  assert.deepEqual(published, [counts(100)]);
  assert.deepEqual(monitor.get(), counts(100));

  allowed = false;
  activityRevision = 12;
  monitor.refresh();
  await setImmediate();
  assert.equal(changes, 2);
  assert.equal(monitor.get(), null);
});

test('badge snapshot IPC requires the authorized sender and zero arguments and exposes only counts', async t => {
  const monitor = createFriendsBadgeMonitor({
    mayRead: () => true,
    readSnapshot: async () => ({ ...message(100), profileId: 'private' }),
    publish() {},
  });
  t.after(monitor.clear);
  const expected = {};
  let handler;
  registerFriendsBadgeIPC({
    ipcMain: { handle(channel, callback) { assert.equal(channel, 'friends-badges-get'); handler = callback; } },
    authorized: sender => assert.equal(sender, expected),
    badges: monitor,
  });
  monitor.refresh();
  await setImmediate();
  assert.deepEqual(handler(expected), counts(100));
  assert.throws(() => handler({}));
  assert.throws(() => handler(expected, {}), /FRIENDS_BADGES_INVALID_INPUT/);
});
