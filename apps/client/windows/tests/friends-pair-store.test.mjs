import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import friendsStore from '../electron/friends-pair-store.cjs';
import friendsIdentity from '../electron/friends-identity.cjs';
import friendProof from '../electron/friends-proof-service.cjs';
import friendOutbox from '../electron/friends-proof-outbox.cjs';
import resolutionWorker from '../electron/friends-resolution-outbox-worker.cjs';
import firstContactReturn from '../electron/friends-first-contact-return.cjs';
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

function fixture(t, local = identity()) {
  const peer = identity(), other = identity();
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('CREATE TABLE records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  const listPairs = sqlite.prepare('SELECT key FROM records WHERE key > ? AND key < ? ORDER BY key DESC LIMIT ?');
  const writes = [];
  const reads = [];
  const scans = [];
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) {
      reads.push(key);
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    listFriendsPairPeers(owner, before, limit) {
      scans.push({ owner, before, limit });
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
    local, peer, other, storage, store, writes, reads, scans, state,
    read: () => store.readPair(local.id, peer.id),
    compareAndSet: (previous, next) => store.compareAndSetPair(local.id, peer.id, previous, next),
    readBytes: () => storage.transaction(tx => tx.getState('friends-pair', key)),
    putBytes: value => storage.transaction(tx => tx.putState('friends-pair', key, value)),
    setProgress(peer, head, readThrough = 0) {
      const pair = local.id + '.' + peer.id;
      for (const [key, value] of [['history-head.', head], ['history-read.', readThrough]]) {
        if (!value) continue;
        const bytes = Buffer.alloc(8);
        bytes.writeBigUInt64BE(BigInt(value));
        put.run(key + pair, bytes);
      }
    },
    setActivity(peer, ordinal) {
      const head = 'history-activity-head.' + local.id;
      const record = Buffer.alloc(8);
      record.writeBigUInt64BE(BigInt(ordinal));
      put.run('history-activity.' + local.id + '.' + peer.id, record);
      const previous = select.get(head);
      if (!previous || Buffer.from(previous.value).readBigUInt64BE() < BigInt(ordinal)) put.run(head, record);
    },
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
  const blockedScope = { ...options, kind: 'blocked' };
  assert.deepEqual(await setup.store.listDirectory(blockedScope),
    { rows: [{ peerId: blocked.id }], nextCursor: expired.id });
  assert.deepEqual(await setup.store.listDirectory({ ...blockedScope, cursor: expired.id }),
    { rows: [], nextCursor: incoming.id });
  assert.equal(await setup.store.listDirectory({ ...blockedScope, mayRead: () => false }), null);
  assert.deepEqual(await setup.store.listDirectory({ ...blockedScope, nowMs: now }),
    { rows: [], nextCursor: expired.id });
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
  const original = await setup.store.readPair(localId, accepted.id);
  assert.deepEqual(await service.setContactAlias({ peerId: accepted.id, alias: '  Private nickname  ' }),
    { status: 'updated', alias: 'Private nickname' });
  assert.deepEqual(await setup.store.readPair(localId, accepted.id), original);
  assert.deepEqual(await service.setContactAlias({ peerId: incoming.id, alias: 'Private name' }), { status: 'none' });
  await setup.storage.transaction(tx => setup.store.writeAliasFromTransaction(tx, localId, incoming.id, 'Former friend'));
  assert.deepEqual(await service.friends({ cursor: null }),
    { status: 'ready', rows: [{ peerId: accepted.id, alias: 'Private nickname' }], nextCursor: null });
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

async function seedBadgePair(setup, peer, kind, { changedAtMs = now, expiresAtMs = now + 100 } = {}) {
  const { local, store } = setup;
  const blocked = kind === 'blocked';
  const confirmed = kind === 'confirmed';
  const outgoing = kind === 'outgoing';
  assert.equal(await store.compareAndSetPair(local.id, peer.id, null, {
    peerRoot: peer.root, peerTrust: 'tofu',
    pair: {
      localProfileId: local.id, peerProfileId: peer.id, blocked, revision: 1,
      changedAtMs, closedThroughMs: blocked ? changedAtMs : 0,
      friendSinceMs: confirmed ? changedAtMs : null,
      requests: [{
        requestId: '1'.repeat(64), requestDigest: '2'.repeat(64),
        senderProfileId: outgoing ? local.id : peer.id, recipientProfileId: outgoing ? peer.id : local.id,
        issuedAtMs: now - 10, expiresAtMs, status: blocked ? 'closed' : confirmed ? 'accepted' : 'pending',
      }],
    },
  }), true);
}

test('friends use an opaque globally sorted favorite and activity keyset without changing Requests', async t => {
  const setup = fixture(t);
  const peers = Array.from({ length: 30 }, identity).sort((a, b) => a.id < b.id ? -1 : 1);
  const confirmed = peers.slice(0, -3);
  const [outgoing, blocked, future] = peers.slice(-3);
  for (const peer of confirmed) await seedBadgePair(setup, peer, 'confirmed');
  await seedBadgePair(setup, outgoing, 'outgoing');
  await seedBadgePair(setup, blocked, 'blocked');
  await seedBadgePair(setup, future, 'confirmed', { changedAtMs: now + 1 });
  const [favoriteWithActivity, favoriteWithoutActivity, recent, older] =
    [confirmed.at(-1), confirmed[1], confirmed[9], confirmed[17]];
  await setup.storage.transaction(async tx => {
    await setup.store.writeFavoriteFromTransaction(tx, setup.local.id, favoriteWithActivity.id, true);
    await setup.store.writeFavoriteFromTransaction(tx, setup.local.id, favoriteWithoutActivity.id, true);
    await setup.store.writeFavoriteFromTransaction(tx, setup.local.id, blocked.id, true);
    await setup.store.writeAliasFromTransaction(tx, setup.local.id, recent.id, 'Local name');
  });
  setup.setActivity(recent, 100);
  setup.setActivity(older, 50);
  setup.setActivity(favoriteWithActivity, 20);
  setup.setProgress(recent, 10, 7);
  setup.setActivity(future, 101);

  const ordered = [favoriteWithActivity, favoriteWithoutActivity, recent, older];
  const remaining = confirmed.filter(peer => !ordered.includes(peer));
  const expected = [...ordered, ...remaining].map(peer => peer.id);
  const input = { kind: 'friends', nowMs: now, limit: 5 };
  const first = await setup.store.listDirectory(input);
  assert.deepEqual(first.rows.slice(0, 4), [
    { peerId: favoriteWithActivity.id, favorite: true },
    { peerId: favoriteWithoutActivity.id, favorite: true },
    { peerId: recent.id, alias: 'Local name', unread: 3 },
    { peerId: older.id },
  ]);
  assert.deepEqual(first.nextCursor, { favorite: false, activity: 0, peerId: remaining[0].id });
  assert.equal(setup.scans.length, 3, 'ordering reaches every raw keyset before selecting the first page');
  assert.ok(setup.scans.every(({ owner, limit }) => owner === setup.local.id && limit === 13));
  assert.equal(setup.reads.filter(key => key.startsWith('state.friends-contact-alias.')).length, 5);
  const collected = first.rows.map(row => row.peerId);
  for (let cursor = first.nextCursor; cursor !== null;) {
    const page = await setup.store.listDirectory({ ...input, cursor });
    collected.push(...page.rows.map(row => row.peerId));
    cursor = page.nextCursor;
  }
  assert.deepEqual(collected, expected);

  const service = historyService.createFriendsHistoryService({
    readIdentity: async () => ({ profileId: setup.local.id }), openStore: async () => setup.storage,
    mayRead: () => true, now: () => now,
  });
  t.after(() => service.close());
  const projected = await service.friends({});
  assert.match(projected.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(projected.rows.map(row => row.peerId), expected.slice(0, 12));
  assert.ok(projected.rows.every(row => !Object.hasOwn(row, 'activity')));
  assert.deepEqual(await service.requests({ cursor: projected.nextCursor }), { status: 'invalid-request' });
  const requests = await setup.store.listDirectory({ kind: 'requests', nowMs: now, limit: 40 });
  assert.deepEqual(requests.rows, [{ peerId: outgoing.id, direction: 'outgoing', expiresAtMs: now + 100 }]);

  const matching = confirmed.slice(-14);
  await setup.storage.transaction(async tx => {
    for (const peer of matching) await setup.store.writeAliasFromTransaction(tx, setup.local.id, peer.id, 'Ёжик Paw');
  });
  const result = await service.friends({ query: '  Е\u0308ЖИК ' });
  assert.equal(result.status, 'ready');
  assert.equal(result.rows.length, 12);
  assert.ok(result.rows.every(row => row.alias === 'Ёжик Paw'));
  assert.ok(result.rows[0].favorite, 'search must retain the favorite order');
  assert.match(result.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(await service.friends({ cursor: result.nextCursor }), { status: 'invalid-request' });
  assert.deepEqual(await service.friends({ cursor: result.nextCursor, query: 'another' }), { status: 'invalid-request' });
  assert.deepEqual(await service.friends({ cursor: result.nextCursor, query: 'Ёжик', hiddenOnly: true }), { status: 'invalid-request' });
  const moreMatches = await service.friends({ cursor: result.nextCursor, query: 'ёжик' });
  assert.equal(moreMatches.nextCursor, null);
  const hits = [...result.rows, ...moreMatches.rows].map(row => row.peerId);
  assert.equal(hits.length, matching.length);
  assert.deepEqual(new Set(hits), new Set(matching.map(peer => peer.id)));
  for (const [kind, peer] of [['requests', outgoing], ['blocked', blocked]]) {
    const page = await service[kind]({ cursor: null, query: peer.id.toUpperCase() });
    assert.equal(page.nextCursor, null);
    assert.deepEqual(page.rows.map(row => row.peerId), [peer.id]);
    assert.ok(!Object.hasOwn(page.rows[0], 'alias'));
  }
  assert.deepEqual(await service.friends({ query: '\u202e' }), { status: 'invalid-request' });
  assert.deepEqual(await service.friends({ query: 'x'.repeat(65) }), { status: 'invalid-request' });

  const moved = confirmed[12];
  setup.setActivity(moved, 130);
  const fresh = await service.friends({});
  assert.deepEqual(fresh.rows.slice(0, 4).map(row => row.peerId),
    [favoriteWithActivity.id, favoriteWithoutActivity.id, moved.id, recent.id]);
  const continuation = await setup.store.listDirectory({ ...input, cursor: first.nextCursor });
  assert.ok(continuation.rows.every(row => row.peerId !== moved.id));

  setup.scans.length = 0;
  let allowed = true;
  const pending = setup.store.listDirectory({ ...input, mayRead: () => allowed });
  setImmediate(() => { allowed = false; });
  assert.equal(await pending, null);
  assert.equal(setup.scans.length, 1, 'foreground revocation prevents the next rank batch');
});

test('badge scans use one time, count only eligible incoming requests and confirmed unread, and yield across keysets', async t => {
  const setup = fixture(t);
  const peers = Array.from({ length: 16 }, identity).sort((a, b) => b.id.localeCompare(a.id));
  const [earlyFriend, incoming, expired, future, blocked] = peers;
  const lateFriend = peers.at(-1);
  await seedBadgePair(setup, earlyFriend, 'confirmed');
  await seedBadgePair(setup, incoming, 'incoming', { expiresAtMs: now + 17 });
  await seedBadgePair(setup, expired, 'incoming', { expiresAtMs: now });
  await seedBadgePair(setup, future, 'incoming', { changedAtMs: now + 1 });
  await seedBadgePair(setup, blocked, 'blocked');
  for (const peer of peers.slice(5, -2)) await seedBadgePair(setup, peer, 'outgoing');
  await seedBadgePair(setup, peers.at(-2), 'incoming', { expiresAtMs: now + 8 });
  await seedBadgePair(setup, lateFriend, 'confirmed');
  setup.setProgress(earlyFriend, 39, 15);
  setup.setProgress(lateFriend, 20, 17);
  setup.setProgress(incoming, 99);
  setup.setProgress(blocked, 99);
  let timeCalls = 0;
  setup.reads.length = 0;
  assert.deepEqual(await setup.store.readBadgeSnapshot({
    mayRead: () => true, now: () => ++timeCalls === 1 ? now : now + 1_000,
  }), { unreadMessages: 27, incomingRequests: 2, expiresAtMs: now + 8 });
  assert.equal(timeCalls, 1);
  assert.deepEqual(setup.scans, [
    { owner: setup.local.id, before: '', limit: 13 },
    { owner: setup.local.id, before: peers[11].id, limit: 13 },
  ]);
  assert.ok(setup.reads.every(key => /^(state\.friends-pair\.|history-head\.|history-read\.|history-deleted-index\.)/.test(key)));

  setup.scans.length = 0;
  let allowed = true;
  const cancelled = setup.store.readBadgeSnapshot({ mayRead: () => allowed, now: () => now });
  setImmediate(() => { allowed = false; });
  assert.equal(await cancelled, null);
  assert.equal(setup.scans.length, 1, 'the next transaction must yield to revocation');
});

test('each badge count saturates independently across the full keyset, with a private expiry', async t => {
  const setup = fixture(t);
  const peers = Array.from({ length: 105 }, identity).sort((a, b) => b.id.localeCompare(a.id));
  const lateFriend = peers.at(-1);
  for (const [index, peer] of peers.slice(0, -1).entries()) {
    await seedBadgePair(setup, peer, 'incoming', { expiresAtMs: index === 50 ? now + 1 : now + 30 });
  }
  await seedBadgePair(setup, lateFriend, 'confirmed');
  setup.setProgress(lateFriend, 197, 3);
  assert.deepEqual(await setup.store.readBadgeSnapshot({ mayRead: () => true, now: () => now }),
    { unreadMessages: 100, incomingRequests: 100, expiresAtMs: now + 1 });
  assert.ok(setup.scans.length >= 9, 'must continue after only the incoming request count saturates');
  assert.deepEqual(await setup.store.readBadgeSnapshot({ mayRead: () => true, now: () => now + 100 }),
    { unreadMessages: 100, incomingRequests: 0, expiresAtMs: null });
});

async function signingIdentity() {
  let root;
  const signer = new friendsIdentity.FriendsIdentity({
    load: async () => root ?? null,
    save: async (_slot, value) => { root = value; },
  });
  const { profileId: id, profileKey } = await signer.create();
  const { card } = await signer.issuePrivateContactCard({
    expectedProfileId: id, selectedRoutes: [], purpose: 'identity-only', expiresAtMs: now + 60_000,
    maxLifetimeMs: 60_000, clock: () => now,
  });
  return { id, root: profileKey, signer, card };
}

test('outbound proof commits an exact packet with friendship and crypto state and rolls back on failure', async t => {
  const local = await signingIdentity();
  const peer = await signingIdentity();
  const { storage, store } = fixture(t, local);
  const destination = fixture(t, peer);
  const { stageOutgoingFriendProof, readOutgoingFriendPacket, listPendingFriendResolutions,
    markFriendResolutionRelayAccepted } = friendOutbox;
  const { processPrivateFriendProof } = friendProof;
  const id = character => character.repeat(64);
  const { proof, status } = await local.signer.issuePrivateFriendRequest({
    expectedProfileId: local.id, recipientProfileId: peer.id, requestId: id('a'),
    issuedAtMs: now, expiresAtMs: now + 40_000,
  });
  assert.equal(status, 'issued-request');
  const admission = {
    proofKind: 'targeted-friend-code', senderProfileId: local.id, recipientProfileId: peer.id,
    issuedNotBeforeMs: now - 1000, expiresAtMs: now + 20_000,
  };
  const context = { localProfileId: local.id, localRoot: local.root, peerProfileId: peer.id,
    policy: 'community-members', maximumRequests: 8, maxCardLifetimeMs: 60_000 };
  const input = { ...context, peerCard: peer.card, type: 'request', proof, admission };
  const scope = { localProfileId: local.id, peerProfileId: peer.id, type: 'request', requestId: proof.requestId };
  const ciphertext = Buffer.alloc(90, 0xc3);
  let authority = true;
  let sealed = 0;
  const args = {
    storage, input, envelopeId: id('b'), expectedPairRevision: 0, authorityExpiresAtMs: now + 100_000,
    requireCurrent: () => authority, now: () => now + 1,
    async sealPacket({ tx, proof: stagedProof, expiresAtMs }) {
      assert.deepEqual(stagedProof, proof);
      assert.equal(expiresAtMs, admission.expiresAtMs);
      sealed++;
      await tx.insertState('fixture-signal', 'advanced', Buffer.from('counter:1'));
      return ciphertext;
    },
  };
  assert.deepEqual(await stageOutgoingFriendProof({ ...args, requireCurrent: async () => true }),
    { status: 'authority-expired' });
  await assert.rejects(stageOutgoingFriendProof({ ...args, async sealPacket(info) {
    await args.sealPacket(info);
    authority = false;
    return ciphertext;
  } }), /authority expired/);
  authority = true;
  assert.equal(await store.readPair(local.id, peer.id), null);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'advanced')), null);
  assert.equal(await readOutgoingFriendPacket({ storage, scope, envelopeId: args.envelopeId, now: args.now }), null);

  const attempts = await Promise.all([stageOutgoingFriendProof(args), stageOutgoingFriendProof(args)]);
  assert.deepEqual(attempts.map(result => result.status).sort(), ['already-staged', 'staged']);
  assert.equal(sealed, 2, 'the failed attempt rolled back and concurrent retries sealed only once more');
  assert.deepEqual(await readOutgoingFriendPacket({ storage, scope, envelopeId: args.envelopeId, now: args.now }),
    { envelopeId: args.envelopeId, ciphertext, expiresAtMs: admission.expiresAtMs });
  ciphertext.fill(1);
  assert.equal((await readOutgoingFriendPacket({ storage, scope, envelopeId: args.envelopeId, now: args.now })).ciphertext[0], 0xc3);
  assert.equal(await readOutgoingFriendPacket({ storage, scope, envelopeId: id('c'), now: args.now }), null);
  assert.equal(await readOutgoingFriendPacket({ storage, scope, envelopeId: args.envelopeId,
    now: () => admission.expiresAtMs }), null);
  assert.equal((await stageOutgoingFriendProof({ ...args, envelopeId: id('c') })).status, 'outbox-conflict');

  const destinationContext = { ...context, localProfileId: peer.id, localRoot: peer.root, peerProfileId: local.id };
  assert.deepEqual(await processPrivateFriendProof({ ...destinationContext, peerCard: local.card,
    admission, store: destination.store, actorProfileId: local.id, type: 'request', proof, nowMs: now + 2 }),
  { status: 'pending' });
  const snapshot = await destination.store.readPair(peer.id, local.id);
  const request = snapshot.pair.requests[0];
  const declinedHistory = Array.from({ length: 14 }, (_, index) => ({ ...request,
    requestId: (index + 1).toString(16).padStart(64, '0'), status: 'declined', issuedAtMs: now - 1,
  }));
  assert(await destination.store.compareAndSetPair(peer.id, local.id, snapshot, { ...snapshot, pair: {
    ...snapshot.pair, revision: snapshot.pair.revision + 1, requests: [...declinedHistory, request],
  } }));
  const { proof: resolution, status: signed } = await peer.signer.issuePrivateFriendResolution({
    expectedProfileId: peer.id, request, kind: 'accept', issuedAtMs: now + 3,
  });
  assert.equal(signed, 'issued-resolution');
  const localDeviceId = id('4');
  const returnScope = { localProfileId: peer.id, peerProfileId: local.id, localDeviceId,
    direction: 'incoming', requestId: request.requestId };
  const { saveFirstContactReturnFromTransaction, loadFirstContactReturn, firstContactReturnBinding } = firstContactReturn;
  await destination.storage.transaction(tx => saveFirstContactReturnFromTransaction(tx, {
    ...returnScope, peerDeviceId: id('5'), requestDigest: request.requestDigest, expiresAtMs: request.expiresAtMs,
    peerRoot: local.root, peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'),
    route: { relayId: id('6'), generationId: id('7'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('8') },
  }));
  const locator = await loadFirstContactReturn({ storage: destination.storage, ...returnScope, nowMs: now + 4 });
  const routeBinding = firstContactReturnBinding(locator);
  const resolutionArgs = {
    ...args, storage: destination.storage, envelopeId: request.requestId, routeBinding, expectedPairRevision: snapshot.pair.revision + 1,
    now: () => now + 4, sealPacket: async () => Buffer.alloc(80, 0x99),
    input: { ...destinationContext, type: 'resolution', proof: resolution, authorizePending: offered =>
      offered.requestId === request.requestId && offered.requestDigest === request.requestDigest },
  };
  assert.deepEqual(await stageOutgoingFriendProof({ ...resolutionArgs,
    input: { ...resolutionArgs.input, authorizePending: () => false } }), { status: 'pending-admission-required' });
  assert.equal((await destination.store.readPair(peer.id, local.id)).pair.friendSinceMs, null);
  assert.deepEqual(await stageOutgoingFriendProof(resolutionArgs), { status: 'staged', envelopeId: request.requestId });
  const resume = { storage: destination.storage, localProfileId: peer.id, localDeviceId, nowMs: now + 5 };
  const pending = { peerProfileId: local.id, requestId: request.requestId, expiresAtMs: request.expiresAtMs };
  const firstPage = await listPendingFriendResolutions(resume);
  assert.deepEqual(firstPage, { items: [], nextCursor: { peerProfileId: local.id, afterRequestId: declinedHistory[11].requestId } });
  const lastPage = () => listPendingFriendResolutions({ ...resume, cursor: firstPage.nextCursor });
  assert.deepEqual(await lastPage(), { items: [pending], nextCursor: null });
  assert.deepEqual(await listPendingFriendResolutions({ ...resume, nowMs: request.expiresAtMs }), { items: [], nextCursor: null });
  assert.deepEqual(await listPendingFriendResolutions({ ...resume, cursor: local.id }), { items: [], nextCursor: null });
  assert.deepEqual((await listPendingFriendResolutions({ ...resume, cursor: firstPage.nextCursor, localDeviceId: id('9') })).items, []);
  const settlement = { ...resume, peerProfileId: local.id, requestId: request.requestId, routeBinding };
  assert.equal(await markFriendResolutionRelayAccepted({ ...settlement, routeBinding: id('5') }), false);
  assert.deepEqual((await lastPage()).items, [pending]);
  const controller = new AbortController();
  const submissions = [];
  const { drainFriendResolutions } = resolutionWorker;
  const worker = {
    store: destination.storage, profileId: peer.id, signal: controller.signal,
    requireCurrent: () => !controller.signal.aborted, consumeWake: () => false,
    listPendingResolutions: ({ cursor }) => listPendingFriendResolutions({ ...resume, cursor }),
    async submitResolution({ peerId, requestId, store: workerStore }) {
      const exact = await readOutgoingFriendPacket({ storage: workerStore,
        scope: { peerProfileId: peerId, requestId, localProfileId: peer.id, type: 'resolution' },
        envelopeId: requestId, routeBinding, now: () => now + 5 });
      submissions.push(exact);
      assert.equal(await markFriendResolutionRelayAccepted(settlement), true);
      return { status: 'relay-accepted' };
    },
  };
  const timer = setTimeout(() => controller.abort(), 1000);
  try {
    await drainFriendResolutions({ ...worker, pageDelayMs: 1 });
    await drainFriendResolutions({ ...worker, pageDelayMs: 1 });
  } finally {
    clearTimeout(timer);
  }
  assert.deepEqual(submissions, [{ envelopeId: request.requestId, ciphertext: Buffer.alloc(80, 0x99),
    expiresAtMs: request.expiresAtMs }]);
  assert.equal(await markFriendResolutionRelayAccepted(settlement), true);
  assert.deepEqual(await lastPage(), { items: [], nextCursor: null });
  assert.deepEqual(await readOutgoingFriendPacket({ storage: destination.storage,
    scope: { ...pending, localProfileId: peer.id, type: 'resolution' }, envelopeId: request.requestId,
    routeBinding, now: () => now + 5 }), { envelopeId: request.requestId,
    ciphertext: Buffer.alloc(80, 0x99), expiresAtMs: request.expiresAtMs });
  assert.deepEqual(await processPrivateFriendProof({ ...context, store, actorProfileId: peer.id, type: 'resolution',
    proof: resolution, authorizePending: () => true, nowMs: now + 5 }), { status: 'friends' });
  assert.equal((await store.readPair(local.id, peer.id)).pair.friendSinceMs, now + 5);
  assert.equal(await readOutgoingFriendPacket({ storage, scope, envelopeId: args.envelopeId, now: () => now + 5 }), null);
  assert.deepEqual(await stageOutgoingFriendProof(args), { status: 'outbox-unavailable' });
});

test('a queued request survives a valid one-step crossing and still expires with the earlier consent', async t => {
  const alice = await signingIdentity();
  const bob = await signingIdentity();
  const left = fixture(t, alice);
  const right = fixture(t, bob);
  const delayed = fixture(t, alice);
  const { stageOutgoingFriendProof, readOutgoingFriendPacket } = friendOutbox;
  const { processPrivateFriendProof } = friendProof;
  const ciphertext = Buffer.alloc(32, 0xcd);
  const earlier = now + 10;

  const context = (local, peer) => ({
    localProfileId: local.id, localRoot: local.root, peerProfileId: peer.id, peerCard: peer.card,
    policy: 'community-members', maximumRequests: 8, maxCardLifetimeMs: 60_000,
  });
  async function outgoing(local, peer, setup, marker, expiresAtMs) {
    const requestId = marker.repeat(64);
    const identity = { expectedProfileId: local.id, recipientProfileId: peer.id };
    const { proof, status } = await local.signer.issuePrivateFriendRequest({
      ...identity, requestId, issuedAtMs: now, expiresAtMs,
    });
    assert.equal(status, 'issued-request');
    const admission = { senderProfileId: local.id, recipientProfileId: peer.id,
      issuedNotBeforeMs: now - 1, expiresAtMs, proofKind: 'targeted-friend-code' };
    return {
      storage: setup.storage,
      input: { ...context(local, peer), type: 'request', proof, admission, authorizePending: () => true },
      envelopeId: marker.repeat(64), expectedPairRevision: 0, authorityExpiresAtMs: now + 4,
      now: () => now + 1, requireCurrent: () => true, sealPacket: async () => ciphertext,
    };
  }
  function receive(local, peer, setup, outgoingProof, nowMs) {
    return processPrivateFriendProof({ ...context(local, peer),
      store: setup.store, type: 'request', actorProfileId: peer.id,
      proof: outgoingProof.input.proof, admission: outgoingProof.input.admission, nowMs, authorizePending: () => true,
    });
  }

  const a = await outgoing(alice, bob, left, 'a', now + 50);
  const b = await outgoing(bob, alice, right, 'b', earlier);
  assert.equal((await stageOutgoingFriendProof(a)).status, 'staged');
  assert.equal((await stageOutgoingFriendProof(b)).status, 'staged');
  // B arrives before A's first network handoff. A must remain sendable even
  // though the exact recorded outgoing row is no longer pending.
  assert.equal((await receive(alice, bob, left, b, now + 5)).status, 'friends');
  const read = { storage: left.storage, envelopeId: a.envelopeId,
    scope: { ...context(alice, bob), type: 'request', requestId: a.input.proof.requestId } };
  assert.deepEqual(await readOutgoingFriendPacket({ ...read, now: () => now + 6 }),
    { envelopeId: a.envelopeId, ciphertext, expiresAtMs: earlier });
  assert.equal((await stageOutgoingFriendProof({ ...a, now: () => now + 6, authorityExpiresAtMs: earlier,
    sealPacket: () => assert.fail('crossed retry resealed') })).status, 'already-staged');
  assert.equal((await receive(bob, alice, right, a, now + 7)).status, 'friends');
  const crossed = await left.store.readPair(alice.id, bob.id);
  const revoked = applyFriendshipEvent({ ...context(alice, bob), previous: crossed.pair, nowMs: now + 7,
    event: { kind: 'remove', actorProfileId: alice.id, expectedRevision: crossed.pair.revision },
  });
  assert.equal(await left.store.compareAndSetPair(alice.id, bob.id, crossed, { ...crossed, pair: revoked.nextState }), true);
  assert.equal(await readOutgoingFriendPacket({ ...read, now: () => now + 8 }), null);

  assert.equal((await receive(alice, bob, delayed, b, now + 5)).status, 'pending');
  let clock = now + 6;
  await assert.rejects(stageOutgoingFriendProof({ ...a, storage: delayed.storage, expectedPairRevision: 1,
    now: () => clock, authorityExpiresAtMs: now + 50,
    async sealPacket({ tx, expiresAtMs }) {
      assert.equal(expiresAtMs, earlier);
      await tx.insertState('fixture-signal', 'advanced', Buffer.from('counter:1'));
      clock = earlier;
      return ciphertext;
    },
  }), /expired/);
  assert.equal((await delayed.store.readPair(alice.id, bob.id)).pair.friendSinceMs, null);
  assert.equal(await delayed.storage.transaction(tx => tx.getState('fixture-signal', 'advanced')), null);
  assert.equal(await readOutgoingFriendPacket({ ...read, storage: delayed.storage, now: () => now + 6 }), null);
});
