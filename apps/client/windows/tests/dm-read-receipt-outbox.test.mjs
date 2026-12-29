import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import receiptOutbox from '../electron/dm-read-receipt-outbox.cjs';
import receipts from '../electron/dm-read-receipt.cjs';
import preferences from '../electron/friends-read-receipt-preferences.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { stageDMReadReceipt, listStagedDMReadReceipts, hasPendingDMReadReceiptFromTransaction,
  submitStagedDMReadReceipt, createReadReceiptSubmitter } = receiptOutbox;
const id = digit => digit.repeat(64);
const profileId = id('1');
const peerId = id('2');
const deviceId = id('3');
const original = { senderProfileId: peerId, senderDeviceId: id('4'), recipientProfileId: profileId,
  recipientDeviceId: deviceId, envelopeId: id('5') };
const evidence = { messageId: id('6'), ciphertextDigest: id('7') };
const address = receipts.dmReadReceiptAddress(original, evidence);
const route = { origin: 'https://relay.test', relayId: id('8'), generationId: id('9'), tlsFingerprint: id('a') };
const routeBinding = { digest: id('b'), sendRevision: 4, receiveRevision: 5 };
const secondEpoch = id('d');
const namespace = 'fixture-read-authority';
const expiresAtMs = 150;
const friendSinceMs = 10;

async function fixture(t, native, { markRead = true } = {}) {
  let committed = new Map();
  let pending;
  const directory = native && await mkdtemp(join(tmpdir(), 'pawtalk-read-outbox-'));
  const open = mode => new transactional.DMTransactionalState(native ? native.open(join(directory, 'friends.db'), Buffer.alloc(32, 18), mode) : {
    begin() { pending = new Map(committed); },
    commit() { committed = pending; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate record');
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    listInbox() { return []; },
    close() {},
  }, profileId);
  let db = open('initialize');
  t.after(async () => {
    await db.close();
    if (directory) await rm(directory, { recursive: true, force: true });
  });
  const state = { now: 100, type: 2, encryptions: 0, current: true, serverRoute: route, beforeSend: async () => {},
    failAfterSend: false };
  const captured = [];
  const authority = {
    route, routeBinding, friendSinceMs, expiresAtMs: 200,
    requireCurrent: () => state.current, withCurrent: work => work(),
    async verifyCapability(tx, scope) {
      assert.deepEqual(scope.address, address);
      assert.deepEqual(scope.original, original);
      assert.deepEqual(scope.evidence, evidence);
      return (await tx.getState(namespace, 'peer-device'))?.toString() === 'capable';
    },
    mailbox: { async submit(packet, guard) {
      await state.beforeSend();
      await guard.withSend(() => captured.push({ ...packet, ciphertext: Buffer.from(packet.ciphertext) }));
      if (state.failAfterSend) throw Object.assign(new Error('PubAck lost'), { code: 'DM_RELAY_MAILBOX_CLOSED' });
      return '1';
    } },
  };
  const submit = createReadReceiptSubmitter((mailbox, sender, device, scope) => {
    assert.deepEqual([mailbox, sender, device, scope], [authority.mailbox, profileId, deviceId, 'send']);
    return state.serverRoute;
  });
  const controller = new AbortController();
  const now = () => state.now;
  function stage(extra = {}) {
    const delivery = db.delivery(tx => ({ async encryptMessage(target, plaintext, options) {
      assert.deepEqual([target, options], [address, { requireWhisper: true }]);
      assert.deepEqual(receipts.decodeDMReadReceipt(target, plaintext), { original, ...evidence });
      state.encryptions++;
      await tx.putState(namespace, 'ratchet-counter', Buffer.of(state.encryptions));
      return Buffer.concat([Buffer.of(state.type), createHash('sha256').update(plaintext).digest()]);
    } }));
    return stageDMReadReceipt({ storage: delivery, original, evidence, expiresAtMs, authority, signal: controller.signal, now,
      isEstablishedPacket: packet => packet[0] === 2, ...extra });
  }
  await db.transaction(async tx => {
    await tx.saveIncoming(original, { messageId: evidence.messageId, digest: evidence.ciphertextDigest,
      receipt: Buffer.from('prior delivery receipt'), text: 'private incoming text',
      readReceiptContext: { friendSinceMs, expiresAtMs } });
    await tx.putState(namespace, 'peer-device', Buffer.from('capable'));
  });
  const mark = () => db.transaction(tx => tx.markIncomingRead({ profileId, peerId, through: 1, readReceiptFriendSinceMs: friendSinceMs }));
  if (markRead) await mark();
  authority.privacyEpoch = await db.transaction(tx => preferences.readFriendsReadReceiptAuthorization(tx, { profileId, peerId }));
  return {
    stage, state, captured, authority, mark,
    submit: extra => submit({ storage: db, address, authority, signal: controller.signal, now, ...extra }),
    defaultSubmit: () => submitStagedDMReadReceipt({ storage: db, address, authority, signal: controller.signal, now }),
    pending: () => listStagedDMReadReceipts({ storage: db, senderProfileId: profileId, senderDeviceId: deviceId, nowMs: now() }),
    pendingProtected: () => db.transaction(tx => hasPendingDMReadReceiptFromTransaction(tx,
      { senderProfileId: profileId, senderDeviceId: deviceId, nowMs: now() })),
    policy: mode => db.transaction(tx => preferences.writeFriendsReadReceiptPreference(tx, { profileId, peerId, mode })),
    put: (key, value) => db.transaction(tx => tx.putState(namespace, key, Buffer.from(value))),
    counter: () => db.transaction(tx => tx.getState(namespace, 'ratchet-counter')),
    async reopen() { await db.close(); db = open('open'); },
  };
}

async function verifyRetry(t, native) {
  const f = await fixture(t, native);
  assert.equal(await f.pendingProtected(), false);
  assert.deepEqual(await f.stage(), { status: 'staged', address });
  assert.equal(await f.pendingProtected(), true);
  assert.deepEqual(await f.stage(), { status: 'already-staged', address });
  assert.deepEqual(await f.pending(), { items: [{ address, expiresAtMs }], nextCursor: null });
  assert.deepEqual(await f.defaultSubmit(), { status: 'unavailable' }, 'default submitter rejects a mailbox without authenticated binding');
  assert.deepEqual(f.captured, []);
  f.state.failAfterSend = true;
  assert.deepEqual(await f.submit(), { status: 'retry' });
  await f.reopen();
  f.state.failAfterSend = false;
  assert.deepEqual(await f.submit(), { status: 'relay-accepted', sequence: '1' });
  assert.deepEqual(await f.submit(), { status: 'relay-accepted' });
  assert.deepEqual(f.captured, [f.captured[0], f.captured[0]]);
  assert.deepEqual(f.captured[0], { recipientId: peerId, recipientDeviceId: original.senderDeviceId,
    envelopeId: address.envelopeId, expiresAtMs, routeRevision: routeBinding.sendRevision, ciphertext: f.captured[0].ciphertext });
  assert.equal(f.state.encryptions, 1);
  assert.deepEqual(await f.pending(), { items: [], nextCursor: null });
  assert.equal(await f.pendingProtected(), false);
}

test('read receipts stage one Whisper ciphertext and retry those exact bytes after a lost PubAck and reopen', t => verifyRetry(t));
test('ordinary receipt priority spans protected stage and exact mailbox handoff', async t => {
  const f = await fixture(t);
  const events = [];
  const ordinaryPriority = { begin() { events.push('begin'); return () => events.push('done'); } };
  assert.equal((await f.stage({ ordinaryPriority })).status, 'staged');
  assert.equal((await f.submit({ ordinaryPriority })).status, 'relay-accepted');
  assert.deepEqual(events, ['begin', 'done', 'begin', 'done']);
});
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native protected storage reopens the same read receipt after a lost PubAck', { skip: !nativePath },
  t => verifyRetry(t, createRequire(import.meta.url)(nativePath)));

test('proof and recorded local read are mandatory, and a PreKey result rolls back all prepared state', async t => {
  const f = await fixture(t, null, { markRead: false });
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  await f.mark();
  await f.put('peer-device', 'unsupported');
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  await f.put('peer-device', 'capable');
  assert.deepEqual(await f.stage({ authority: { ...f.authority, privacyEpoch: secondEpoch } }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ evidence: { ...evidence, ciphertextDigest: id('e') } }), { status: 'unavailable' });
  assert.equal(f.state.encryptions, 0);
  f.state.type = 3;
  assert.deepEqual(await f.stage(), { status: 'unavailable' });
  assert.equal(f.state.encryptions, 1);
  assert.equal(await f.counter(), null);
  assert.deepEqual(await f.pending(), { items: [], nextCursor: null });
});

test('submission rechecks exact route, peer support and read privacy at synchronous handoff', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage(), { status: 'staged', address });
  f.state.serverRoute = { ...route, generationId: id('e') };
  assert.deepEqual(await f.submit(), { status: 'unavailable' });
  f.state.serverRoute = route;
  assert.deepEqual(await f.submit({ authority: { ...f.authority, routeBinding: { ...routeBinding, sendRevision: 3 } } }),
    { status: 'unavailable' });
  f.state.beforeSend = () => f.put('peer-device', 'unsupported');
  assert.deepEqual(await f.submit(), { status: 'unavailable' });
  await f.put('peer-device', 'capable');
  f.state.beforeSend = () => f.policy('off');
  assert.deepEqual(await f.submit(), { status: 'unavailable' });
  assert.deepEqual(f.captured, []);
  await f.policy('on');
  f.state.beforeSend = async () => {};
  assert.deepEqual(await f.submit(), { status: 'unavailable' });
  assert.deepEqual(await f.submit({ authority: { ...f.authority, privacyEpoch: secondEpoch } }), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ authority: { ...f.authority, privacyEpoch: secondEpoch } }), { status: 'unavailable' });
  f.state.now = expiresAtMs;
  assert.deepEqual(await f.pending(), { items: [], nextCursor: null });
  assert.deepEqual(f.captured, []);
  assert.equal(f.state.encryptions, 1);
});
