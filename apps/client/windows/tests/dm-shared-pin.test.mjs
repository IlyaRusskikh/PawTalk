import assert from 'node:assert/strict';
import test from 'node:test';
import pins from '../electron/dm-shared-pin.cjs';
import state from '../electron/dm-shared-pin-state.cjs';

const alice = 'a'.repeat(64);
const bob = 'b'.repeat(64);
const outsider = 'c'.repeat(64);
const aliceDevice = 'd'.repeat(64);
const bobDevice = 'e'.repeat(64);
const messageId = '1'.repeat(64);
const participants = [alice, bob];
const reference = { authorProfileId: alice, messageId };
const binding = { originAuthorization: '2'.repeat(64), recipientAuthorization: '3'.repeat(64) };
const address = { senderProfileId: alice, senderDeviceId: aliceDevice, recipientProfileId: bob,
  recipientDeviceId: bobDevice, envelopeId: '4'.repeat(64) };

function change(actorProfileId, actorDeviceId, pinned, previous) {
  return pins.newSharedPinChange({ ...reference, actorProfileId, actorDeviceId, pinned }, participants, previous);
}

test('both Friends can act on the same referenced message; a concurrent remove wins', () => {
  const original = change(alice, aliceDevice, true);
  const removed = change(bob, bobDevice, false, original);
  const pinned = change(alice, aliceDevice, true, original);
  assert.deepEqual(pins.projectSharedPinHistory([pinned, original, removed]), { winner: removed, pending: [] });
  assert.deepEqual(pins.projectSharedPinHistory([removed, original, pinned]), { winner: removed, pending: [] });
  const repinned = change(alice, aliceDevice, true, removed);
  assert.deepEqual(pins.projectSharedPinHistory([repinned, original, removed, pinned]), { winner: repinned, pending: [] });
});

test('unseen or incorrectly sequenced parents cannot advance a shared pin', () => {
  const original = change(alice, aliceDevice, true);
  const removed = change(bob, bobDevice, false, original);
  const repinned = change(alice, aliceDevice, true, removed);
  const jumped = pins.createSharedPinChange({ ...removed, revision: 99 }, participants);
  assert.deepEqual(pins.projectSharedPinHistory([repinned, original, jumped]), { winner: original, pending: [repinned, jumped] });
  assert.deepEqual(pins.projectSharedPinHistory([repinned, original, removed, jumped]), { winner: repinned, pending: [jumped] });
});

test('the canonical Signal payload binds transport scope, event actor and exact message author', () => {
  const event = change(alice, aliceDevice, true);
  const expiry = 123456;
  const bytes = pins.encodeDMSharedPin(address, { ...event, expiresAtMs: expiry }, binding);
  assert.deepEqual(pins.decodeDMSharedPin(address, bytes, binding), { event, expiresAtMs: expiry });
  assert.throws(() => pins.decodeDMSharedPin({ ...address, recipientDeviceId: '0'.repeat(64) }, bytes, binding), /Invalid authenticated/);
  assert.throws(() => pins.decodeDMSharedPin(address, bytes, { ...binding, recipientAuthorization: '0'.repeat(64) }), /Invalid authenticated/);
  assert.throws(() => pins.encodeDMSharedPin(address, { ...change(bob, bobDevice, false), expiresAtMs: expiry }, binding), /Invalid authenticated/);
  assert.throws(() => pins.encodeDMSharedPin(address, { ...event, authorProfileId: outsider, expiresAtMs: expiry }, binding), /Invalid authenticated/);
  const peerReference = pins.newSharedPinChange({ ...reference, authorProfileId: bob, actorProfileId: alice,
    actorDeviceId: aliceDevice, pinned: true }, participants);
  assert.notEqual(peerReference.eventId, event.eventId);
  const source = JSON.parse(bytes.toString());
  assert.throws(() => pins.decodeDMSharedPin(address, Buffer.from(JSON.stringify({ ...source, extra: true })), binding), /Invalid authenticated/);
});

function transaction() {
  const records = new Map();
  return {
    getState(namespace, key) { const data = records.get(namespace + '.' + key); return data ? Buffer.from(data) : null; },
    putState(namespace, key, value) { records.set(namespace + '.' + key, Buffer.from(value)); },
    removeState(namespace, key) { records.delete(namespace + '.' + key); },
  };
}

test('a pending pin needs both its causal parent and the exact authenticated message before becoming visible', async () => {
  const tx = transaction();
  const room = { profileId: bob, peerId: alice, deviceId: bobDevice, friendSinceMs: 100 };
  const options = { authorization: binding.recipientAuthorization, actorDeviceId: aliceDevice, nowMs: 150, expiresAtMs: 250 };
  const original = change(alice, aliceDevice, true);
  const removed = change(alice, aliceDevice, false, original);
  assert.deepEqual(await state.settleSharedPin(tx, room, reference, { ...options, incoming: removed, referenceAvailable: false }), { changed: false });
  assert.deepEqual(await state.settleSharedPin(tx, room, reference, { ...options, incoming: original, referenceAvailable: false }), { changed: false });
  assert.equal(await state.readSharedPinWinner(tx, room, reference), undefined);
  assert.deepEqual(await state.settleSharedPin(tx, room, reference, { ...options, authorization: 'f'.repeat(64), referenceAvailable: true }), { changed: false });
  assert.equal(await state.readSharedPinWinner(tx, room, reference), undefined);
  assert.deepEqual(await state.settleSharedPin(tx, room, reference, { ...options, referenceAvailable: true }), { changed: false });
  assert.deepEqual(await state.readSharedPinWinner(tx, room, reference), removed);
  assert.equal(await state.readSharedPinWinner(tx, { ...room, friendSinceMs: 110 }, reference), undefined);
  await assert.rejects(() => state.settleSharedPin(tx, room, reference, { ...options, incoming: original, referenceAvailable: true }), /Invalid authenticated/);
  const repinned = await state.stageOwnSharedPin(tx, room, reference, true);
  assert.equal(repinned.actorProfileId, bob);
  assert.equal(repinned.previousId, removed.eventId);
  assert.equal(await state.stageOwnSharedPin(tx, room, reference, true), null);
});

test('exhausting unknown-reference slots cannot evict admitted pins; an expired unknown pin never applies', async () => {
  const tx = transaction();
  const room = { profileId: bob, peerId: alice, deviceId: bobDevice, friendSinceMs: 100 };
  const options = { authorization: binding.recipientAuthorization, actorDeviceId: aliceDevice, nowMs: 150, expiresAtMs: 250 };
  const pinned = await state.stageOwnSharedPin(tx, room, reference, true);
  for (let index = 0; index < 7; index++) {
    const pendingReference = { authorProfileId: alice, messageId: String(index + 2).repeat(64) };
    const incoming = pins.newSharedPinChange({ ...pendingReference, actorProfileId: alice, actorDeviceId: aliceDevice, pinned: true }, participants);
    const attempt = state.settleSharedPin(tx, room, pendingReference, { ...options, incoming, referenceAvailable: false });
    if (index < 6) assert.deepEqual(await attempt, { changed: false });
    else await assert.rejects(attempt, /journal capacity/);
  }
  assert.deepEqual(await state.readSharedPinWinner(tx, room, reference), pinned);
  const expiredReference = { authorProfileId: alice, messageId: '2'.repeat(64) };
  assert.deepEqual(await state.settleSharedPin(tx, room, expiredReference, { ...options, nowMs: 250, referenceAvailable: true }), { changed: false });
  assert.equal(await state.readSharedPinWinner(tx, room, expiredReference), undefined);
});
