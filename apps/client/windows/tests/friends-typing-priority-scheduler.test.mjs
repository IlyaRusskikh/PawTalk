import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createFriendsTypingPriorityScheduler, createFriendsTypingProtectedPendingProbe, withOrdinaryPriority } =
  require('../electron/friends-typing-priority-scheduler.cjs');
const names = ['text', 'interactive', 'file', 'receipt'];
const empty = () => Object.fromEntries(names.map(name => [name, false]));

test('typing priority stays closed without explicit coverage of every ordinary lane', async () => {
  let time = 10_000;
  const gate = createFriendsTypingPriorityScheduler({ pendingProbe: async () => empty(), now: () => time });
  assert.equal(await gate.qualify(), false);
  for (const name of names.slice(0, -1)) gate.cover(name);
  assert.equal(await gate.qualify(), false);
  gate.cover('receipt');
  assert.equal(await gate.qualify(), false, 'quiet interval still applies');
  time += 2000;
  assert.equal(await gate.qualify(), true);
  assert.equal(gate.idle(), true);
  gate.close();
  assert.equal(gate.idle(), false);
});

test('ordinary intent preempts typing proof before commit and through retry', async () => {
  let time = 10_000;
  const gate = createFriendsTypingPriorityScheduler({ pendingProbe: async () => empty(), now: () => time });
  const hooks = names.map(name => gate.cover(name));
  time += 2000;
  assert.equal(await gate.qualify(), true);
  const done = hooks[0].begin();
  assert.equal(gate.idle(), false, 'begin must be called before staging ordinary ciphertext');
  done();
  done();
  assert.equal(await gate.qualify(), false);
  time += 2000;
  assert.equal(await gate.qualify(), true);
  hooks[2].invalidate();
  assert.equal(gate.idle(), false, 'a worker wake or retry invalidates a prior proof');
});

test('a concurrent ordinary operation or incomplete queue probe cannot mint proof', async () => {
  let finish;
  let time = 10_000;
  const gate = createFriendsTypingPriorityScheduler({ pendingProbe: () => new Promise(resolve => { finish = resolve; }),
    now: () => time, quietMs: 0, proofLifetimeMs: 100 });
  const hooks = names.map(name => gate.cover(name));
  const pending = gate.qualify();
  const done = hooks[3].begin();
  finish(empty());
  assert.equal(await pending, false);
  done();
  const malformed = gate.qualify();
  finish({ text: false, interactive: false, file: false });
  assert.equal(await malformed, false);
  const clean = gate.qualify();
  finish(empty());
  assert.equal(await clean, true);
  time += 101;
  assert.equal(gate.idle(), false, 'a stale proof never authorizes a later pulse');
});

test('all ordinary pending categories are read in one protected transaction', async () => {
  let commits = 0;
  const tx = {};
  const visited = [];
  const readers = Object.fromEntries(names.map(name => [name, async current => {
    assert.equal(current, tx);
    visited.push(name);
    return false;
  }]));
  const probe = createFriendsTypingProtectedPendingProbe({
    storage: { async transaction(work) { commits++; return work(tx); } }, ...readers });
  assert.deepEqual(await probe(names), empty());
  assert.equal(commits, 1);
  assert.deepEqual(visited, names);
  await assert.rejects(probe(['text']), /Incomplete/);
  assert.equal(commits, 1);
});

test('ordinary producer releases priority after a failed protected operation', async () => {
  const events = [];
  const priority = { begin() { events.push('begin'); return () => events.push('done'); } };
  await assert.rejects(withOrdinaryPriority(priority, async () => {
    events.push('work');
    throw new Error('transaction rejected');
  }), /transaction rejected/);
  assert.deepEqual(events, ['begin', 'work', 'done']);
});
