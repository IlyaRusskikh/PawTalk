import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createFriendsTypingWindowLane } = require('../electron/friends-typing-window-lane.cjs');
const peerId = 'a'.repeat(64);
const token = 'b'.repeat(32);
const tick = () => new Promise(resolve => setImmediate(resolve));
async function until(predicate) {
  const deadline = Date.now() + 2000;
  while (!predicate() && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(predicate(), true, 'typing lane did not reach the expected state');
}

function fixture({ enabled = true, opener, now = Date.now } = {}) {
  let allowed = true;
  const calls = [];
  const events = [];
  const history = { async withTypingAudience(scope, work) {
    if (!allowed || scope.peerId !== peerId || scope.token !== token) return null;
    return work({ requireCurrent: () => allowed });
  } };
  const lane = createFriendsTypingWindowLane({ history, enabled,
    openCurrent: async input => { calls.push(input); return opener?.(input) ?? null; },
    publishEvent: event => events.push(event), retryDelayMs: 100, now });
  return { lane, calls, events, revoke() { allowed = false; } };
}

test('disabled foreground lane cannot open or create background traffic', async () => {
  const f = fixture({ enabled: false });
  assert.equal(f.lane.open({ peerId, token }), null);
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.calls.length, 0);
});

test('one foreground subscription binds exact token, closes old pair, and refuses stale events', async () => {
  let closed = 0;
  const f = fixture({ opener: () => ({ canSend: true, canReceive: true,
    close() { closed++; }, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: () => new Promise(() => {}) }) });
  const first = f.lane.open({ peerId, token });
  await tick();
  assert.equal(f.events[0].type, 'connected');
  f.lane.wake({ peerId: 'c'.repeat(64) });
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.calls.length, 1);
  assert.equal(f.lane.request('wrong'), false);
  assert.equal(await f.lane.publish('wrong'), false);
  const second = f.lane.open({ peerId, token });
  await tick();
  assert.notEqual(first, second);
  assert.equal(closed, 1);
  assert.equal(await f.lane.publish(first), false);
  f.revoke();
  f.lane.wake({ peerId });
  await tick();
  assert.equal(await f.lane.publish(second), false);
  assert.equal(f.events.at(-1).type, 'closed');
  f.lane.dispose();
});

test('an unresolved open after close cannot publish a connected event', async () => {
  let resolveOpen;
  let closed = 0;
  const f = fixture({ opener: () => new Promise(resolve => { resolveOpen = resolve; }) });
  const id = f.lane.open({ peerId, token });
  await tick();
  assert.equal(f.lane.close(id), true);
  resolveOpen({ close() { closed++; }, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: async () => ({ expiresAtMs: Date.now() + 1000 }) });
  await tick();
  assert.equal(closed, 1);
  assert.deepEqual(f.events.map(event => event.type), ['closed']);
});

test('typing request wakes only the selected open conversation and rechecks authority', async () => {
  const f = fixture();
  const id = f.lane.open({ peerId, token });
  await tick();
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].requested, false);
  assert.equal(f.lane.request(id), true);
  await tick();
  assert.equal(f.calls.at(-1).requested, true);
  f.revoke();
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.lane.request(id), false);
  f.lane.dispose();
});

test('authenticated control retries receive discovery after ordinary traffic quiets', async () => {
  let ready = false;
  const f = fixture({ opener: () => ready ? { canSend: false, canReceive: true,
    close() {}, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: () => new Promise(() => {}) } : null });
  f.lane.open({ peerId, token });
  await tick();
  assert.equal(f.calls.length, 1);
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.calls.length, 2);
  ready = true;
  await until(() => f.calls.length >= 3);
  assert.equal(f.calls.length, 3);
  assert.deepEqual(f.events.map(event => event.type), ['connected']);
  f.lane.dispose();
});

test('a failed control discovery stops retrying after its bounded window', async () => {
  let wall = 1000;
  const f = fixture({ opener: () => null, now: () => wall });
  f.lane.open({ peerId, token });
  await tick();
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.calls.length, 2);
  wall = 11_001;
  await until(() => f.calls.length >= 3);
  assert.equal(f.calls.length, 3);
  await new Promise(resolve => setTimeout(resolve, 150));
  assert.equal(f.calls.length, 3);
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.calls.length, 4, 'a new authenticated control can restart discovery');
  f.lane.dispose();
});

test('a permanently failing receive socket stops reconnecting after its recovery window', async () => {
  let wall = 1000;
  let closed = 0;
  const f = fixture({ now: () => wall, opener: () => ({ canSend: false, canReceive: true,
    close() { closed++; }, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: async () => { throw new Error('socket lost'); } }) });
  f.lane.open({ peerId, token });
  await tick();
  assert.equal(f.calls.length, 1);
  assert.equal(closed, 1);
  wall = 11_001;
  await until(() => f.calls.length >= 2);
  assert.equal(f.calls.length, 2);
  assert.equal(closed, 2);
  await new Promise(resolve => setTimeout(resolve, 150));
  assert.equal(f.calls.length, 2);
  f.lane.wake({ peerId });
  await tick();
  assert.equal(f.calls.length, 3, 'a later control can restart receive recovery');
  f.lane.dispose();
});

test('receive recovery tolerates a temporary route failure without endless polling', async () => {
  let attempts = 0;
  const f = fixture({ opener: () => {
    attempts++;
    if (attempts === 2) return null;
    return { canSend: false, canReceive: true, close() {}, requireCurrent: () => true,
      publish: async () => {}, receiveOnce: attempts === 1
        ? async () => { throw new Error('socket lost'); }
        : () => new Promise(() => {}) };
  } });
  f.lane.open({ peerId, token });
  await until(() => attempts >= 3);
  assert.equal(attempts, 3);
  assert.equal(f.events.filter(event => event.type === 'connected').length, 2);
  f.lane.dispose();
});

test('a failed idle open retains the foreground subscription for a later control', async () => {
  let attempts = 0;
  const f = fixture({ opener: () => {
    attempts++;
    if (attempts === 1) throw new Error('ordinary priority still busy');
    return { canSend: false, canReceive: true, close() {}, requireCurrent: () => true,
      publish: async () => {}, receiveOnce: () => new Promise(() => {}) };
  } });
  f.lane.open({ peerId, token });
  await tick();
  assert.equal(attempts, 1);
  assert.deepEqual(f.events, []);
  f.lane.wake({ peerId });
  await tick();
  assert.equal(attempts, 2);
  assert.deepEqual(f.events.map(event => event.type), ['connected']);
  f.lane.dispose();
});

test('invalid received lifetime closes the pair and never emits typing', async () => {
  let closed = 0;
  const f = fixture({ opener: () => ({ close() { closed++; }, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: async () => ({ expiresAtMs: Date.now() + 60_000 }) }) });
  f.lane.open({ peerId, token });
  await tick();
  assert.equal(closed, 1);
  assert.deepEqual(f.events.map(event => event.type), ['connected']);
  f.lane.dispose();
});

test('publish completion after conversation closure is not accepted', async () => {
  let resolvePublish;
  const f = fixture({ opener: () => ({ close() {}, requireCurrent: () => true,
    publish: () => new Promise(resolve => { resolvePublish = resolve; }),
    receiveOnce: () => new Promise(() => {}) }) });
  const id = f.lane.open({ peerId, token });
  await tick();
  const sent = f.lane.publish(id);
  f.lane.close(id);
  resolvePublish();
  assert.equal(await sent, false);
  assert.deepEqual(f.events.map(event => event.type), ['connected', 'closed']);
});

test('inbound control wakes a receive-only pair into a qualified two-way pair', async () => {
  let ready = false;
  let closed = 0;
  const f = fixture({ opener: () => ({ canSend: ready, canReceive: true,
    close() { closed++; }, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: () => new Promise(() => {}) }) });
  const id = f.lane.open({ peerId, token });
  await tick();
  assert.equal(await f.lane.publish(id), false);
  ready = true;
  f.lane.wake({ peerId });
  await tick();
  assert.equal(closed, 1);
  assert.equal(f.calls.length, 2);
  assert.equal(await f.lane.publish(id), true);
  f.lane.dispose();
});

test('foreground typing switches one socket from receive to send and back', async () => {
  let closed = 0;
  const f = fixture({ opener: ({ requested }) => ({ canSend: requested, canReceive: !requested,
    close() { closed++; }, requireCurrent: () => true,
    publish: async () => {}, receiveOnce: () => new Promise(() => {}) }) });
  const id = f.lane.open({ peerId, token });
  await tick();
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].requested, false);
  assert.equal(f.lane.request(id, true), true);
  await tick();
  assert.equal(closed, 1);
  assert.equal(f.calls.at(-1).requested, true);
  assert.equal(await f.lane.publish(id), true);
  assert.equal(f.lane.request(id, false), true);
  await tick();
  assert.equal(closed, 2);
  assert.equal(f.calls.at(-1).requested, false);
  f.lane.dispose();
});
