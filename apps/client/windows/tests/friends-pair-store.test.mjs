import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import friendsStore from '../electron/friends-pair-store.cjs';
import historyService from '../electron/friends-history-service.cjs';
import publicIdentity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { FriendsPairStore } = friendsStore;
const { friendsProfileIdForRoot } = publicIdentity;
const { DMTransactionalState } = transactional;
const now = 1_700_000_000_000;

function identity() {
  const root = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  return { id: friendsProfileIdForRoot(root), root };
}

function fixture(t) {
  const local = identity(), peer = identity(), other = identity();
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  const listPairs = sqlite.prepare('SELECT key FROM records WHERE key > ? AND key < ? ORDER BY key DESC LIMIT ?');
  const writes = [];
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) {
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    listFriendsPairPeers(owner, before, limit) {
      const prefix = 'state.friends-pair.' + owner + '.';
      return listPairs.all(prefix, prefix + (before || 'g'), limit).map(({ key }) => key.slice(prefix.length));
    },
    put(key, value, insertOnly) {
      (insertOnly ? insert : put).run(key, value);
      writes.push({ key, insertOnly });
    },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, local.id);
  t.after(() => storage.close());
  const store = new FriendsPairStore({ storage, localProfileId: local.id });
  const key = local.id + '.' + peer.id;

  function state(previous = null, { kind = 'block', nowMs = now, event } = {}) {
    const result = applyFriendshipEvent({
      localProfileId: local.id, peerProfileId: peer.id, previous: previous?.pair ?? null,
      event: event ?? { kind, actorProfileId: local.id, expectedRevision: previous?.pair.revision ?? 0 },
      nowMs, policy: 'community-members', maximumRequests: 8,
    });
    assert.ok(result.nextState, result.decision);
    return { peerRoot: peer.root, peerTrust: 'tofu', pair: result.nextState };
  }

  return {
    local, peer, other, storage, store, writes, state,
    read: () => store.readPair(local.id, peer.id),
    compareAndSet: (previous, next) => store.compareAndSetPair(local.id, peer.id, previous, next),
    readBytes: () => storage.transaction(tx => tx.getState('friends-pair', key)),
    putBytes: value => storage.transaction(tx => tx.putState('friends-pair', key, value)),
  };
}

test('competing inserts and updates advance exactly once and compare the complete previous state', async t => {
  const setup = fixture(t);
  const a = setup.state();
  const b = setup.state(null, { nowMs: now + 1 });
  assert.equal(await setup.read(), null);
  assert.deepEqual(await Promise.all([setup.compareAndSet(null, a), setup.compareAndSet(null, b)]), [true, false]);
  const previous = await setup.read();
  assert.deepEqual(previous, a);

  const forkSuccessor = setup.state(b, { kind: 'unblock', nowMs: now + 2 });
  assert.equal(await setup.compareAndSet(b, forkSuccessor), false, 'same revision with different bytes is stale');
  const next = setup.state(previous, { kind: 'unblock', nowMs: now + 2 });
  const competing = setup.state(previous, { kind: 'unblock', nowMs: now + 3 });
  assert.deepEqual(await Promise.all([setup.compareAndSet(previous, next), setup.compareAndSet(previous, competing)]), [true, false]);
  assert.deepEqual(await setup.read(), next);
  assert.deepEqual(setup.writes.map(write => write.insertOnly), [true, false]);
  assert.equal(setup.writes[0].key, setup.writes[1].key);
  assert.ok(Buffer.isBuffer(await setup.readBytes()));
  assert.equal(await setup.store.readPair(setup.local.id, setup.other.id), null);
});

test('a bound pair store refuses another local profile, self-pairs, and a peer pin for another root', async t => {
  const setup = fixture(t);
  const previous = setup.state();
  const next = setup.state(previous, { kind: 'unblock', nowMs: now + 1 });
  await assert.rejects(setup.store.readPair(setup.other.id, setup.peer.id));
  await assert.rejects(setup.store.readPair(setup.local.id, setup.local.id));
  await assert.rejects(setup.store.compareAndSetPair(setup.other.id, setup.peer.id, null, previous));
  await assert.rejects(setup.compareAndSet(null, { ...previous, peerRoot: setup.other.root }));
  assert.equal(await setup.read(), null);
  assert.equal(setup.writes.length, 0);

  assert.equal(await setup.compareAndSet(null, previous), true);
  await assert.rejects(setup.compareAndSet(previous, { ...next, peerRoot: setup.other.root }));
  await assert.rejects(setup.compareAndSet(previous, { ...next, peerTrust: 'unverified' }));
  await assert.rejects(setup.compareAndSet(previous, { ...next, pair: { ...next.pair, peerProfileId: setup.other.id } }));
  assert.deepEqual(await setup.read(), previous);
  assert.equal(setup.writes.length, 1);
});

test('stored malformed or noncanonical bytes never become an absent pair that can be overwritten', async t => {
  const setup = fixture(t);
  const initial = setup.state();
  assert.equal(await setup.compareAndSet(null, initial), true);
  const canonical = await setup.readBytes();
  const record = JSON.parse(canonical);
  assert.equal(record.version, 1);
  const invalid = [
    Buffer.from([0xff, 0xfe]),
    Buffer.from('{}'),
    Buffer.from(JSON.stringify({ ...record, version: 2 })),
    Buffer.concat([canonical, Buffer.from('\n')]),
  ];
  for (const bytes of invalid) {
    await setup.putBytes(bytes);
    const before = setup.writes.length;
    await assert.rejects(setup.read());
    await assert.rejects(setup.compareAndSet(null, initial));
    assert.deepEqual(await setup.readBytes(), bytes);
    assert.equal(setup.writes.length, before);
  }
});

test('CAS refuses invalid state and revision-skip writes before persistence', async t => {
  const setup = fixture(t);
  const initial = setup.state();
  await assert.rejects(setup.compareAndSet(null, { ...initial, pair: { ...initial.pair, revision: 2 } }));
  await assert.rejects(setup.compareAndSet(null, { ...initial, pair: { ...initial.pair, friendSinceMs: now } }));
  assert.equal(await setup.read(), null);
  assert.equal(setup.writes.length, 0);

  assert.equal(await setup.compareAndSet(null, initial), true);
  const next = setup.state(initial, { kind: 'unblock', nowMs: now + 1 });
  await assert.rejects(setup.compareAndSet(initial, { ...next, pair: { ...next.pair, revision: 3 } }));
  await assert.rejects(setup.compareAndSet(initial, { ...next, pair: { ...next.pair, changedAtMs: 1 } }));
  assert.deepEqual(await setup.read(), initial);
  assert.equal(setup.writes.length, 1);
});

test('CAS keeps replay history and its original request identity across a valid transition', async t => {
  const setup = fixture(t);
  const prior = setup.state(null, { event: {
    kind: 'request', actorProfileId: setup.peer.id, proofKind: 'targeted-friend-code',
    request: {
      requestId: 'd'.repeat(64), requestDigest: 'e'.repeat(64),
      senderProfileId: setup.peer.id, recipientProfileId: setup.local.id,
      issuedAtMs: now - 1, expiresAtMs: now + 60_000,
    },
  } });
  assert.equal(await setup.compareAndSet(null, prior), true);
  assert.equal(prior.pair.requests[0].status, 'pending');
  const next = setup.state(prior, { nowMs: now + 1 });
  const [record] = next.pair.requests;
  assert.equal(record.status, 'closed');
  for (const requests of [[], [{ ...record, requestDigest: 'f'.repeat(64) }], [{ ...record, expiresAtMs: now + 60_001 }]]) {
    await assert.rejects(setup.compareAndSet(prior, { ...next, pair: { ...next.pair, requests } }));
    assert.deepEqual(await setup.read(), prior);
  }
  assert.equal(setup.writes.length, 1);
  assert.equal(await setup.compareAndSet(prior, next), true);
  assert.deepEqual(await setup.read(), next);
});

test('a declined request cannot be made pending again through direct CAS', async t => {
  const setup = fixture(t);
  const request = {
    requestId: 'd'.repeat(64), requestDigest: 'e'.repeat(64),
    senderProfileId: setup.peer.id, recipientProfileId: setup.local.id,
    issuedAtMs: now - 1, expiresAtMs: now + 60_000,
  };
  const before = setup.state(null, { event: { kind: 'request', actorProfileId: setup.peer.id,
    proofKind: 'targeted-friend-code', request } });
  assert.equal(await setup.compareAndSet(null, before), true);
  const declined = setup.state(before, { nowMs: now + 1, event: { kind: 'decline',
    actorProfileId: setup.local.id, requestId: request.requestId, requestDigest: request.requestDigest } });
  assert.equal(await setup.compareAndSet(before, declined), true);
  assert.equal(declined.pair.requests[0].status, 'declined');
  const reopened = { ...declined, pair: { ...declined.pair,
    revision: declined.pair.revision + 1, changedAtMs: now + 2,
    requests: [{ ...request, status: 'pending' }],
  } };
  await assert.rejects(setup.compareAndSet(declined, reopened), { code: 'FRIENDS_PAIR_INVALID' });
  assert.deepEqual(await setup.read(), declined);
});

test('directory scans only canonical pairs and pages past closed or expired state without exposing pair proofs', async t => {
  const setup = fixture(t);
  const peers = Array.from({ length: 5 }, identity).sort((a, b) => a.id < b.id ? 1 : -1);
  const [blocked, expired, accepted, incoming, outgoing] = peers;
  const localId = setup.local.id;
  const expiry = now + 60_000;

  function apply(peer, previous, event, nowMs = now) {
    const result = applyFriendshipEvent({
      localProfileId: localId, peerProfileId: peer.id, previous, event, nowMs,
      policy: 'community-members', maximumRequests: 8,
    });
    assert.ok(result.nextState, result.decision);
    return result.nextState;
  }
  for (const [index, peer] of peers.entries()) {
    const sent = peer === outgoing;
    let pair = apply(peer, null, {
      kind: 'request', actorProfileId: sent ? localId : peer.id, proofKind: 'targeted-friend-code',
      request: {
        requestId: String(index + 1).repeat(64), requestDigest: 'e'.repeat(64),
        senderProfileId: sent ? localId : peer.id, recipientProfileId: sent ? peer.id : localId,
        issuedAtMs: now - 10, expiresAtMs: peer === expired ? now + 1 : expiry,
      },
    });
    const initial = { peerRoot: peer.root, peerTrust: 'tofu', pair };
    assert.equal(await setup.store.compareAndSetPair(localId, peer.id, null, initial), true);
    const { requestId, requestDigest } = pair.requests[0];
    if (peer === blocked) pair = apply(peer, pair, { kind: 'block', actorProfileId: localId, expectedRevision: pair.revision }, now + 1);
    if (peer === accepted) pair = apply(peer, pair, { kind: 'accept', actorProfileId: localId, requestId, requestDigest }, now + 1);
    if (pair !== initial.pair) assert.equal(await setup.store.compareAndSetPair(localId, peer.id, initial, { ...initial, pair }), true);
  }
  await setup.storage.transaction(tx => tx.insertState('friends-pair', setup.other.id + '.' + blocked.id, Buffer.from('{}')));
  const options = { kind: 'requests', nowMs: now + 2, limit: 2 };
  const first = await setup.store.listDirectory(options);
  assert.deepEqual(first, { rows: [], nextCursor: expired.id });
  const second = await setup.store.listDirectory({ ...options, cursor: first.nextCursor });
  assert.deepEqual(second, {
    rows: [{ peerId: incoming.id, direction: 'incoming', expiresAtMs: expiry }], nextCursor: incoming.id,
  });
  assert.deepEqual(await setup.store.listDirectory({ ...options, cursor: second.nextCursor }), {
    rows: [{ peerId: outgoing.id, direction: 'outgoing', expiresAtMs: expiry }], nextCursor: null,
  });
  assert.deepEqual(await setup.store.listDirectory({ ...options, kind: 'friends', limit: 5 }),
    { rows: [{ peerId: accepted.id }], nextCursor: null });
  assert.deepEqual(await setup.store.listDirectory({ ...options, limit: 5, nowMs: expiry }), { rows: [], nextCursor: null });
  assert.deepEqual(await setup.store.listDirectory({ ...options, kind: 'friends', limit: 5, nowMs: now - 1 }),
    { rows: [], nextCursor: null });

  const { createFriendsHistoryService } = historyService;
  let allowed = true;
  const service = createFriendsHistoryService({
    readIdentity: async () => ({ profileId: localId }), openStore: async () => setup.storage,
    mayRead: () => allowed, now: () => now + 2,
  });
  t.after(() => service.close());
  assert.deepEqual(await service.friends({ cursor: null }),
    { status: 'ready', rows: [{ peerId: accepted.id }], nextCursor: null });
  assert.deepEqual(await service.requests({ cursor: null }), {
    status: 'ready', rows: [
      { peerId: incoming.id, direction: 'incoming', expiresAtMs: expiry },
      { peerId: outgoing.id, direction: 'outgoing', expiresAtMs: expiry },
    ], nextCursor: null,
  });
  for (const peer of Array.from({ length: 21 }, identity)) {
    const pair = apply(peer, null, { kind: 'block', actorProfileId: localId, expectedRevision: 0 });
    assert.equal(await setup.store.compareAndSetPair(localId, peer.id, null, { peerRoot: peer.root, peerTrust: 'tofu', pair }), true);
  }
  const { nextCursor } = await service.requests({ cursor: null });
  assert.match(nextCursor, /^[0-9a-f]{32}$/);
  assert.deepEqual(await service.friends({ cursor: nextCursor }), { status: 'invalid-request' });
  assert.equal((await service.requests({ cursor: nextCursor })).status, 'ready');
  await service.invalidate();
  assert.deepEqual(await service.requests({ cursor: nextCursor }), { status: 'invalid-request' });
  allowed = false;
  assert.deepEqual(await service.requests({ cursor: null }), { status: 'locked' });
});
