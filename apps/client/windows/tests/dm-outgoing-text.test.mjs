import assert from 'node:assert/strict';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import outgoing from '../electron/dm-outgoing-text.cjs';
import storage from '../electron/dm-transactional-state.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';

const { stageOutgoingDMText, readStagedOutgoingDMTextFromTransaction } = outgoing;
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

async function fixture(t, { mayEncrypt } = {}) {
  let pending;
  let saved = new Map();
  const raw = new DMTransactionalState({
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
      assert.deepEqual(selected, address);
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
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.deepEqual(await f.raw.transaction(tx => tx.getOutgoing(address)), { ciphertext, receiptDigest: null });
  assert.equal(f.attempts(), 1);
});

test('authorization loss after encryption rolls back ratchet, outbox, and marker together', async t => {
  const f = await fixture(t, { mayEncrypt: () => f.deny() });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(await f.read(), null);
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
