import assert from 'node:assert/strict';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import outgoing from '../electron/dm-outgoing-text.cjs';
import storage from '../electron/dm-transactional-state.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';

const { stageOutgoingDMText, readStagedOutgoingDMTextFromTransaction, listStagedOutgoingDMText } = outgoing;
const { DMTransactionalState } = storage;
const { FriendsPairStore } = pairStore;
const { friendsProfileIdForRoot } = identity;
const id = digit => digit.repeat(64);
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const address = { senderProfileId: id('a'), senderDeviceId: id('b'), recipientProfileId: friendsProfileIdForRoot(peerRoot),
  recipientDeviceId: id('c'), envelopeId: id('d') };
const messageId = id('e');
const ciphertext = Buffer.from([2, 9, 10]);
const now = 100;
const expiresAtMs = 200;
const queueKey = `${address.senderProfileId}.${address.senderDeviceId}`;

function list(storage, changes) {
  return listStagedOutgoingDMText({ storage, senderProfileId: address.senderProfileId,
    senderDeviceId: address.senderDeviceId, nowMs: now, ...changes });
}

async function fixture(t, { mayEncrypt } = {}) {
  let pending;
  let saved = new Map();
  const open = () => new DMTransactionalState({
    begin() { pending = new Map(saved); },
    commit() { saved = pending; pending = undefined; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('Duplicate fixture record');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    close() {},
  }, address.senderProfileId);
  const raw = open();
  t.after(() => raw.close());
  const pair = { localProfileId: address.senderProfileId, peerProfileId: address.recipientProfileId,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id('1'), requestDigest: id('2'), senderProfileId: address.senderProfileId,
      recipientProfileId: address.recipientProfileId, issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  const pairs = new FriendsPairStore({ storage: raw, localProfileId: address.senderProfileId });
  const initial = { peerRoot, peerTrust: 'tofu', pair };
  assert.equal(await pairs.compareAndSetPair(address.senderProfileId, address.recipientProfileId, null, initial), true);
  let accepted = true;
  let attempts = 0;
  let plaintext;
  const bound = raw.delivery(tx => ({
    async encryptMessage(selected, payload, options) {
      plaintext = payload;
      assert.notEqual(selected, address);
      assert.deepEqual({ ...selected, envelopeId: address.envelopeId }, address);
      assert.equal(JSON.parse(payload.toString()).text, 'synthetic outgoing text');
      assert.deepEqual(options, { requireWhisper: true });
      attempts++;
      await tx.putState('test-ratchet', 'current', Buffer.of(attempts));
      await mayEncrypt?.();
      return ciphertext;
    },
  }));
  const options = { storage: bound, address, messageId, text: 'synthetic outgoing text', expiresAtMs,
    requireCurrent: () => accepted, now: () => now };
  return {
    raw, options,
    async reopen() {
      await raw.close();
      const reopened = open();
      t.after(() => reopened.close());
      return reopened;
    },
    stage: changes => stageOutgoingDMText({ ...options, ...changes }),
    read: changes => raw.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, {
      storage: raw, address, nowMs: now, ...changes,
    })),
    deny() { accepted = false; },
    attempts: () => attempts,
    wiped: () => plaintext?.every(byte => byte === 0),
    async block() {
      const { decision, nextState } = applyFriendshipEvent({
        localProfileId: address.senderProfileId, peerProfileId: address.recipientProfileId, previous: pair,
        nowMs: now, maximumRequests: 1,
        event: { kind: 'block', actorProfileId: address.senderProfileId, expectedRevision: pair.revision },
      });
      assert.equal(decision, 'blocked');
      assert.equal(await pairs.compareAndSetPair(address.senderProfileId, address.recipientProfileId,
        initial, { ...initial, pair: nextState }), true);
    },
  };
}

test('ordinary text stages a unique physical packet and retries without another ratchet step', async t => {
  const f = await fixture(t);
  const results = await Promise.all([f.stage(), f.stage()]);
  assert.deepEqual(results, [{ status: 'staged' }, { status: 'already-staged' }]);
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest: null, expiresAtMs });
  assert.deepEqual(await f.stage({ messageId: id('f') }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ text: 'other text' }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ expiresAtMs: expiresAtMs + 1 }), { status: 'unavailable' });
  assert.equal(await f.read({ address: { ...address, recipientDeviceId: id('8') } }), null);
  assert.equal(await f.read({ nowMs: expiresAtMs }), null);
  const receiptDigest = id('9');
  await f.raw.transaction(tx => tx.markDelivered(address, receiptDigest));
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest, expiresAtMs });
  assert.equal(f.attempts(), 1);
  assert.equal(f.wiped(), true);
});

test('blocking invalidates the staged revision without deleting its durable packet', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  await f.block();
  assert.equal(await f.read(), null);
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(address)), { ciphertext, receiptDigest: null });
  assert.equal(f.attempts(), 1);
});

test('authorization loss after encryption rolls back ratchet, outbox, and marker together', async t => {
  const f = await fixture(t, { mayEncrypt: () => f.deny() });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(await f.read(), null);
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.equal(await f.raw.transaction(tx => tx.getState('dm-outgoing-text-queue', queueKey)), null);
  assert.equal(await f.raw.transaction(tx => tx.getOutgoing(address)), null);
  assert.equal(await f.raw.transaction(tx => tx.getState('test-ratchet', 'current')), null);
  assert.equal(f.attempts(), 1);
  assert.equal(f.wiped(), true);
});

test('pre-existing packets without the ordinary-text marker cannot be sent or replaced', async t => {
  const f = await fixture(t);
  await f.raw.transaction(tx => tx.saveOutgoing(address, ciphertext));
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(await f.read(), null);
  assert.equal(f.attempts(), 0);
});

test('reopening protected storage discovers exact pending transfers and keeps the prepared packet and deadline', async t => {
  const f = await fixture(t);
  const secondAddress = { ...address, envelopeId: id('f') };
  assert.deepEqual(await f.stage({ address: secondAddress, messageId: id('3'), expiresAtMs: 250 }), { status: 'staged' });
  assert.deepEqual(await f.stage(), { status: 'staged' });

  const reopened = await f.reopen();
  const first = await list(reopened, { limit: 1 });
  assert.deepEqual(first.items, [{ address, messageId, expiresAtMs }]);
  assert.equal(typeof first.nextCursor, 'string');
  assert.deepEqual(await list(reopened, { limit: 1, cursor: first.nextCursor }), {
    items: [{ address: secondAddress, messageId: id('3'), expiresAtMs: 250 }], nextCursor: null,
  });
  assert.deepEqual(await list(reopened, { senderDeviceId: id('1') }), { items: [], nextCursor: null });
  assert.deepEqual(await list(reopened, { senderProfileId: id('1') }), { items: [], nextCursor: null });
  assert.deepEqual(await list(reopened, { nowMs: 200, limit: 1 }), { items: [], nextCursor: first.nextCursor });
  assert.deepEqual(await reopened.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, {
    storage: reopened, address: first.items[0].address, nowMs: now,
  })), { ciphertext, receiptDigest: null, expiresAtMs });
  await reopened.transaction(tx => tx.markDelivered(address, id('9')));
  assert.deepEqual(await list(reopened), { items: [{ address: secondAddress, messageId: id('3'), expiresAtMs: 250 }], nextCursor: null });
  assert.equal(f.attempts(), 2);
});

test('keyed legacy text remains readable and exact stage retry backfills discovery without encryption', async t => {
  const f = await fixture(t);
  await f.stage();
  await f.raw.transaction(tx => tx.removeState('dm-outgoing-text-queue', queueKey));
  assert.deepEqual(await f.read(), { ciphertext, receiptDigest: null, expiresAtMs });
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage({ expiresAtMs: expiresAtMs + 1 }), { status: 'unavailable' });
  assert.deepEqual(await list(f.raw), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'already-staged' });
  assert.deepEqual(await list(f.raw), { items: [{ address, messageId, expiresAtMs }], nextCursor: null });
  assert.equal(f.attempts(), 1);
});

test('a malformed or oversized queue never authorizes discovery or another ratchet step', async t => {
  const f = await fixture(t);
  await assert.rejects(list(f.raw, { limit: 41 }), /Invalid outgoing DM text queue/);
  await assert.rejects(list(f.raw, { cursor: 'invalid' }), /Invalid outgoing DM text queue/);
  const entry = Buffer.from(address.recipientProfileId + address.recipientDeviceId + address.envelopeId, 'hex');
  for (const badRecord of [Buffer.alloc(1), Buffer.concat([Buffer.of(1), entry, entry]), Buffer.alloc(1 + 129 * 96, 1)]) {
    await f.raw.transaction(tx => tx.putState('dm-outgoing-text-queue', queueKey, badRecord));
    await assert.rejects(list(f.raw), /Invalid outgoing DM text queue/);
    await assert.rejects(f.stage(), /Invalid outgoing DM text queue/);
  }
  assert.equal(f.attempts(), 0);
});

test('capacity preserves pending transfers and only retires terminal index entries', async t => {
  const f = await fixture(t);
  const transfer = envelope => ({ ...address, envelopeId: envelope.toString(16).padStart(64, '0') });
  const legacyAddress = transfer(130);
  await f.stage({ address: legacyAddress });
  await f.raw.transaction(tx => tx.removeState('dm-outgoing-text-queue', queueKey));
  for (let envelope = 1; envelope <= 128; envelope++) {
    assert.deepEqual(await f.stage({ address: transfer(envelope) }), { status: 'staged' });
  }
  assert.deepEqual(await f.stage({ address: transfer(129) }), { status: 'unavailable' });
  assert.equal(f.attempts(), 129);
  assert.deepEqual(await f.stage({ address: legacyAddress }), { status: 'already-staged' });
  assert.deepEqual(await f.stage({ address: transfer(1) }), { status: 'already-staged' });
  await f.raw.transaction(tx => tx.markDelivered(transfer(1), id('9')));
  assert.deepEqual(await f.stage({ address: transfer(129) }), { status: 'staged' });
  assert.equal(f.attempts(), 130);
  assert.deepEqual(await list(f.raw, { limit: 1 }), {
    items: [{ address: transfer(2), messageId, expiresAtMs }],
    nextCursor: address.recipientProfileId + address.recipientDeviceId + transfer(2).envelopeId,
  });
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(transfer(1))), { ciphertext, receiptDigest: id('9') });
});
