import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import storage from '../electron/dm-transactional-state.cjs';
import journals from '../electron/friends-interactive-journal.cjs';

const { DMTransactionalState } = storage;
const { createFriendsInteractiveJournal } = journals;
const id = digit => digit.repeat(64);
const scope = { profileId: id('1'), peerId: id('2'), objectId: id('3'), rootMessageId: id('4'), rootEventId: id('5'), authorProfileId: id('2') };
const poll = { id: scope.rootEventId, parents: [], actorProfileId: scope.authorProfileId, type: 'poll.create',
  options: ['x', 'y'], closeDeviceRef: 'author-device-incarnation' };
const vote = (id, choiceId, parents = [poll.id]) => ({ id, choiceId, parents, actorProfileId: scope.profileId, type: 'poll.vote' });
const close = (id, parents) => ({ id, parents, actorProfileId: scope.authorProfileId, type: 'poll.close', deviceRef: poll.closeDeviceRef });
const limits = { maxEventBytes: 4096, maxEvents: 128, maxJournalBytes: 32768 };
const denied = { code: 'FRIENDS_INTERACTIVE_UNAUTHORIZED' };
const invalid = { code: 'FRIENDS_INTERACTIVE_JOURNAL_INVALID' };

function memoryConnection(rows) {
  let pending;
  return {
    begin() { pending = new Map(rows); },
    commit() { rows.clear(); for (const entry of pending) rows.set(...entry); },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture record');
      pending.set(key, Buffer.from(bytes));
    },
    remove(key) { pending.delete(key); },
    close() {},
  };
}

async function fixture(t, native, owner = scope.profileId, options) {
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-interactive-journal-'));
  const database = directory && path.join(directory, 'journal.db');
  const key = Buffer.alloc(32, 37);
  const rows = new Map();
  const auth = new WeakMap();
  let current = true;
  function open(mode) {
    return new DMTransactionalState(native ? native.open(database, key, mode) : memoryConnection(rows), owner);
  }
  let store = open('initialize');
  t.after(async () => {
    await store.close();
    key.fill(0);
    if (directory) await fs.rm(directory, { recursive: true, force: true });
  });
  function makeJournal(overrides) {
    return createFriendsInteractiveJournal({ profileId: scope.profileId, requireCurrent: () => current,
      verifyEvent: async ({ evidence }) => auth.get(evidence) ?? null, limits, ...overrides });
  }
  const journal = makeJournal(options);
  function evidence(event, verifiedScope = scope) {
    const proof = {};
    auth.set(proof, { scope: verifiedScope, event });
    return proof;
  }
  return { transaction: work => store.transaction(work), evidence, rows, journal, makeJournal,
    append: (event, requestedScope = scope, verifiedScope = requestedScope) =>
      store.transaction(tx => journal.append(tx, requestedScope, evidence(event, verifiedScope))),
    read: (requestedScope = scope) => store.transaction(tx => journal.read(tx, requestedScope)),
    setCurrent(value) { current = value; },
    async reopen() { await store.close(); store = open('open'); },
  };
}

async function verifyAtomicReopen(t, native) {
  const f = await fixture(t, native);
  const closeEvent = close('close', ['ballot']);
  assert.equal((await f.append(closeEvent)).projection.status, 'pending-root');
  await f.reopen();
  assert.deepEqual(await f.read(), { status: 'pending-root', pendingIds: ['close'], missingIds: ['ballot'] });
  assert.equal((await f.append(poll)).projection.status, 'closing-pending');

  const ballot = vote('ballot', 'x');
  await assert.rejects(f.transaction(async tx => {
    await tx.putState('test-ratchet', 'received', Buffer.of(1));
    assert.equal((await f.journal.append(tx, scope, f.evidence(ballot))).projection.status, 'closed');
    throw new Error('rollback the whole receive transaction');
  }), /rollback the whole receive/);
  assert.equal(await f.transaction(tx => tx.getState('test-ratchet', 'received')), null);
  assert.equal((await f.read()).status, 'closing-pending');

  await f.transaction(async tx => {
    await tx.putState('test-ratchet', 'received', Buffer.of(2));
    await f.journal.append(tx, scope, f.evidence(ballot));
  });
  await f.reopen();
  assert.deepEqual(await f.transaction(tx => tx.getState('test-ratchet', 'received')), Buffer.of(2));
  const closed = await f.read();
  assert.equal(closed.status, 'closed');
  assert.deepEqual(closed.tally.options, [{ choiceId: 'x', votes: 1 }, { choiceId: 'y', votes: 0 }]);
  assert.equal((await f.append(vote('late', null, ['ballot']))).projection.status, 'closed');
  assert.deepEqual((await f.read()).tally, closed.tally);
  assert.equal((await f.append(closeEvent)).status, 'replayed');
}

test('protected journal persists pending dependencies and atomically joins the receive transaction', t => verifyAtomicReopen(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher reopens the exact journal and rolls back a shared ratchet and projection', { skip: !nativePath },
  t => verifyAtomicReopen(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('rejects unverified evidence, cross-scope claims, incorrect transaction owner, and revoked scope', async t => {
  const f = await fixture(t);
  for (const changed of [
    { ...scope, peerId: id('6'), authorProfileId: id('6') },
    { ...scope, objectId: id('7') },
    { ...scope, rootMessageId: id('8') },
    { ...scope, rootEventId: id('9') },
    { ...scope, authorProfileId: scope.profileId },
  ]) {
    await assert.rejects(f.append(poll, scope, changed), denied);
  }
  await assert.rejects(f.transaction(tx => f.journal.append(tx, scope, { verified: true, scope, event: poll })), denied);
  await assert.rejects(f.append(poll, { ...scope, profileId: id('6') }), denied);
  assert.equal(await f.read(), null);
  f.setCurrent(false);
  await assert.rejects(f.append(poll), denied);
  await assert.rejects(f.read(), denied);
  f.setCurrent(true);
  await assert.rejects(f.transaction(tx => f.journal.append({ ...tx, async putState(...args) {
    await tx.putState(...args);
    f.setCurrent(false);
  } }, scope, f.evidence(poll))), denied);
  f.setCurrent(true);
  assert.equal(await f.read(), null);
  await f.append(poll);
  await assert.rejects(f.read({ ...scope, rootMessageId: id('9') }), invalid);
  assert.equal(await f.read({ ...scope, objectId: id('9') }), null);
  const foreign = await fixture(t, undefined, id('f'));
  await assert.rejects(foreign.append(poll), /Wrong DM inbox profile/);
  await assert.rejects(foreign.read(), /Wrong DM inbox profile/);
  assert.equal(foreign.rows.size, 0);
});

test('normalizes exact replays and durably retains conflicting authenticated ID variants', async t => {
  const f = await fixture(t);
  const x = vote('x', 'x');
  const y = vote('y', 'y');
  await f.append(poll);
  await Promise.all([f.append(x), f.append(y)]);
  const merge = vote('merge', 'x', ['x', 'y']);
  assert.equal((await f.append(merge)).projection.tally.conflictingProfiles, 0);
  assert.equal((await f.append({ ...merge, parents: ['y', 'x'] })).status, 'replayed');
  await assert.rejects(f.append({ ...merge, extra: true }), invalid);
  const fork = { ...merge, choiceId: 'y' };
  const conflicted = { status: 'history-conflict', reason: 'event-id' };
  assert.deepEqual(await f.append(fork), { status: 'appended', projection: conflicted });
  await f.reopen();
  assert.deepEqual(await f.read(), conflicted);
  assert.deepEqual(await f.append(fork), { status: 'replayed', projection: conflicted });
  assert.deepEqual(await f.append(merge), { status: 'replayed', projection: conflicted });
});

test('explicit event-count and byte exhaustion never exposes an incomplete tally after reopen', async t => {
  const f = await fixture(t, undefined, scope.profileId, { limits: { ...limits, maxEvents: 2 } });
  await f.append(poll);
  await f.append(vote('x', 'x'));
  await assert.rejects(f.append(vote('invalid', 'not-an-option')), TypeError);
  assert.equal((await f.read()).status, 'open');
  const exhausted = { status: 'capacity', projection: { status: 'capacity-incomplete' } };
  assert.deepEqual(await f.append(vote('y', 'y')), exhausted);
  await f.reopen();
  assert.deepEqual(await f.read(), exhausted.projection);
  assert.deepEqual(await f.append(vote('x', 'x')), { status: 'replayed', projection: exhausted.projection });
  assert.deepEqual(await f.append(vote('y', 'y')), exhausted);

  const byteBound = await fixture(t);
  await byteBound.append(poll);
  const maxJournalBytes = [...byteBound.rows.values()].find(bytes => bytes.toString('utf8').includes('capacityIncomplete')).length;
  const capped = byteBound.makeJournal({ limits: { ...limits, maxJournalBytes, maxEventBytes: maxJournalBytes } });
  const huge = vote('z'.repeat(maxJournalBytes + 1), 'x');
  await assert.rejects(byteBound.transaction(tx => capped.append(tx, scope, byteBound.evidence(huge))), { code: 'FRIENDS_INTERACTIVE_CAPACITY' });
  assert.equal((await byteBound.read()).status, 'open');
  assert.deepEqual(await byteBound.transaction(tx => capped.append(tx, scope, byteBound.evidence(vote('y', 'y')))), exhausted);
  assert.deepEqual(await byteBound.read(), exhausted.projection);
  assert.throws(() => byteBound.makeJournal({ limits: undefined }), /Explicit Friends interactive journal limits/);
});

test('checks materialized state against the exact immutable journal on reload', async t => {
  const f = await fixture(t);
  await f.append(poll);
  const [key] = [...f.rows.keys()].filter(candidate => candidate.startsWith('state.friends-interactive-journal.'));
  const corrupt = JSON.parse(f.rows.get(key).toString('utf8'));
  corrupt.projection.tally.votingProfiles = 1;
  f.rows.set(key, Buffer.from(JSON.stringify(corrupt), 'utf8'));
  await f.reopen();
  await assert.rejects(f.read(), invalid);
  await assert.rejects(f.append(vote('x', 'x')), invalid);
});
