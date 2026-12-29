import assert from 'node:assert/strict';
import test from 'node:test';
import { setImmediate as flush, setTimeout as delay } from 'node:timers/promises';
import outboxWorker from '../electron/dm-relay-outbox-worker.cjs';

const { createRelayOutboxWorker } = outboxWorker;
const local = { profileId: 'a'.repeat(64), deviceId: 'b'.repeat(64) };
const target = { recipientProfileId: 'c'.repeat(64), recipientDeviceId: 'd'.repeat(64), envelopeId: 'e'.repeat(64) };
const finished = { deferred: 0, failed: 0, nextCursor: null };

function fixture(t, processPage, overrides = {}) {
  const worker = createRelayOutboxWorker({ storage: { transaction() {} }, local, resolveRoute: async () => null,
    mayProceed: () => true, now: () => 1000, processPage, pageDelayMs: 1, retryDelayMs: 10, maxDelayMs: 20, ...overrides });
  t.after(() => worker.stop());
  return worker;
}

async function until(ready) {
  for (let attempt = 0; attempt < 150; attempt++) {
    if (ready()) return;
    await delay(4);
  }
  assert.fail('The Relay outbox worker did not reach the expected state');
}

test('ordinary priority invalidates before wake and covers the complete retry page', async t => {
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const events = [];
  const worker = fixture(t, async () => {
    events.push('page');
    entered.resolve();
    await release.promise;
    return finished;
  }, { ordinaryPriority: {
    invalidate() { events.push('invalidate'); },
    begin() { events.push('begin'); return () => events.push('done'); },
  } });
  try {
    await entered.promise;
    assert.deepEqual(events, ['invalidate', 'begin', 'page']);
    worker.wake();
    assert.equal(events.at(-1), 'invalidate');
  } finally { release.resolve(); }
  await until(() => events.includes('done'));
  assert.equal(events.filter(event => event === 'begin').length, events.filter(event => event === 'done').length);
});

test('drains bounded pages and checks for newly staged rows before a previously visited cursor', async t => {
  const cursors = [];
  const first = Promise.withResolvers();
  const worker = fixture(t, async ({ cursor }) => {
    cursors.push(cursor);
    if (cursors.length === 1) {
      await first.promise;
      return { ...finished, nextCursor: 'second' };
    }
    return finished;
  });
  try {
    await until(() => cursors.length === 1);
    worker.wake();
  } finally {
    first.resolve();
  }
  await until(() => cursors.length === 3);
  await delay(20);
  assert.deepEqual(cursors, [null, 'second', null]);
});

test('backs off blocked work and leaves an accepted packet to the receipt path within the same route scope', async t => {
  let calls = 0;
  let submissions = 0;
  const worker = fixture(t, async ({ shouldAttempt, onAccepted }) => {
    calls++;
    if (!shouldAttempt(target)) return finished;
    submissions++;
    if (submissions === 1) return { ...finished, deferred: 1 };
    onAccepted(target, 4000);
    return finished;
  });
  await until(() => submissions === 2);
  worker.wake();
  await until(() => calls === 3);
  await delay(24);
  assert.equal(calls, 3);
  assert.equal(submissions, 2);
});

test('a trusted resume advances one blocked retry and retains the backoff for repeated wakeups', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let attempts = 0;
  let recovered = false;
  const worker = fixture(t, async ({ shouldAttempt, onAccepted }) => {
    if (!shouldAttempt(target)) return finished;
    attempts++;
    if (!recovered) return { ...finished, deferred: 1 };
    onAccepted(target, 4000);
    return finished;
  }, { retryDelayMs: 2000, maxDelayMs: 4000 });
  t.mock.timers.tick(1);
  await flush();
  assert.equal(attempts, 1);
  worker.resume();
  t.mock.timers.tick(1);
  await flush();
  assert.equal(attempts, 2);
  for (let index = 0; index < 3; index++) worker.resume();
  t.mock.timers.tick(20);
  await flush();
  assert.equal(attempts, 2);
  recovered = true;
  t.mock.timers.tick(4000);
  await flush();
  assert.equal(attempts, 3);
  worker.resume();
  t.mock.timers.tick(1);
  await flush();
  assert.equal(attempts, 3);
});

test('revocation aborts the active run and ignores its late cursor', async t => {
  const released = Promise.withResolvers();
  const passes = [];
  const onTransmit = () => () => {};
  const worker = fixture(t, async input => {
    passes.push(input);
    await released.promise;
    return { ...finished, nextCursor: 'old' };
  }, { onTransmit });
  let stopping;
  try {
    await until(() => passes.length === 1);
    assert.equal(passes[0].onTransmit, onTransmit);
    stopping = worker.stop();
    assert.equal(passes[0].signal.aborted, true);
    assert.equal(passes[0].mayProceed(), false);
  } finally {
    released.resolve();
  }
  await stopping;
  worker.wake();
  await delay(20);
  assert.equal(passes.length, 1);
});
