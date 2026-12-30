import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import v2 from '../electron/friends-first-contact-v2-inbox.cjs';
import requests from '../electron/friends-request-proof.cjs';
import cards from '../electron/friends-contact-card.cjs';
import identity from '../electron/friends-root-public.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import v1 from '../electron/friends-first-contact-inbox.cjs';
import proofService from '../electron/friends-proof-service.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import requestV2 from '../electron/friends-request-v2.cjs';
import withdrawalV2 from '../electron/friends-preaccept-withdraw-v2.cjs';
import eventFrame from '../electron/friends-preaccept-event-frame.cjs';

const { stageOpaqueWithdrawal, commitOpaqueWithdrawalPair, commitOpaqueWithdrawalAfterRequest } = v2;
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = requests;
const { preparePrivateContactCard } = cards;
const { friendsProfileIdForRoot } = identity;
const { FriendsPairStore } = pairs;
const { commitFirstContactPacket } = v1;
const { planPrivateFriendProof } = proofService;
const { DMTransactionalState } = transactional;
const nowMs = 1_700_000_000_000;
const id = value => String(value).padStart(64, '0');

function rootKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  return { root, privateKey, profileId: friendsProfileIdForRoot(root) };
}
async function fixture(local = rootKey()) {
  const sender = rootKey();
  const requestEventId = id(1);
  const unsigned = preparePrivateFriendRequest({ requestId: requestEventId, senderProfileId: sender.profileId,
    senderRoot: sender.root, recipientProfileId: local.profileId, issuedAtMs: nowMs - 2000,
    expiresAtMs: nowMs + 60_000 });
  const requestProof = { ...unsigned.proof, signature: sign(null, unsigned.frame, sender.privateKey).toString('base64url') };
  const verified = await verifyPrivateFriendRequest({ proof: requestProof, expectedSenderProfileId: sender.profileId,
    expectedRecipientProfileId: local.profileId, pinnedSenderRoot: sender.root, nowMs });
  assert.equal(verified.status, 'verified');
  const resolution = preparePrivateFriendResolution({ request: verified.request, kind: 'withdraw',
    actorProfileId: sender.profileId, actorRoot: sender.root, issuedAtMs: nowMs - 1000 });
  const withdrawalProof = { ...resolution.proof,
    signature: sign(null, resolution.frame, sender.privateKey).toString('base64url') };
  const withdrawalEventId = createHash('sha256').update(JSON.stringify(withdrawalProof)).digest('hex');
  const preparedCard = preparePrivateContactCard({ profileId: sender.profileId, profileRoot: sender.root,
    purpose: 'identity-only', routes: [], expiresAtMs: nowMs + 50_000,
    maxLifetimeMs: 24 * 60 * 60 * 1000, clock: () => nowMs - 1000 });
  assert.equal(preparedCard.status, 'prepared-card');
  const senderCard = { ...preparedCard.card,
    signature: sign(null, preparedCard.frame, sender.privateKey).toString('base64url') };
  const request = Buffer.from(JSON.stringify({ version: 1, kind: 'friend-request', proof: requestProof, senderCard }));
  const withdrawal = Buffer.from(JSON.stringify({ version: 2, kind: 'friend-withdraw', requestProof, withdrawalProof }));
  const input = { localProfileId: local.profileId, localRoot: local.root, localDeviceId: id(3),
    senderProfileId: sender.profileId, senderRoot: sender.root, senderDeviceId: id(4),
    eventId: withdrawalEventId, expiresAtMs: nowMs + 30_000,
    requireCurrent: () => true, now: () => nowMs, policy: 'community-members', maximumRequests: 8 };
  return { local, sender, input, requestEventId, request, withdrawal };
}
function openStore(file, profileId) {
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); }, close() { db.close(); },
  }, profileId);
}
function mockOpen(fixture, fail = false) {
  let calls = 0;
  return { calls: () => calls, async openPacket({ tx, address, ciphertext }) {
    calls++;
    assert.equal(address.senderProfileId, fixture.input.senderProfileId);
    assert.equal(address.recipientDeviceId, fixture.input.localDeviceId);
    await tx.putState('fixture-signal', 'session', Buffer.from([calls]));
    if (fail && calls === 2) throw new Error('injected second decrypt failure');
    if (address.envelopeId === fixture.requestEventId) {
      assert.deepEqual(ciphertext, Buffer.from([1, 7]));
      return Buffer.from(fixture.request);
    }
    assert.equal(address.envelopeId, fixture.input.eventId);
    assert.deepEqual(ciphertext, Buffer.from([2, 8]));
    return Buffer.from(fixture.withdrawal);
  } };
}

test('v2 opaque event arriving first closes the exact signed request after paired decrypt', async () => {
  const f = await fixture();
  const senderDevice = generateKeyPairSync('ed25519');
  const localDevice = generateKeyPairSync('ed25519');
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const localDeviceKey = localDevice.publicKey.export({ format: 'jwk' }).x;
  const deviceId = key => createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex');
  f.input.senderDeviceId = deviceId(senderDeviceKey);
  f.input.localDeviceId = deviceId(localDeviceKey);
  f.input.relayId = id(5);
  f.input.generationId = id(6);
  f.input.requestId = f.requestEventId;
  const fields = { requestId: f.requestEventId,
    senderProfileId: f.sender.profileId, senderRoot: f.sender.root,
    recipientProfileId: f.local.profileId,
    senderDeviceId: f.input.senderDeviceId, senderDeviceKey,
    senderRosterHead: id(7), recipientDeviceId: f.input.localDeviceId,
    recipientDeviceKey: localDeviceKey,
    issuedAtMs: nowMs - 2000, expiresAtMs: nowMs + 60_000 };
  const deviceSignature = sign(null, requestV2.preparePrivateFriendRequestDeviceV2(fields),
    senderDevice.privateKey).toString('base64url');
  const prepared = requestV2.preparePrivateFriendRequestV2({ ...fields, deviceSignature });
  const requestProof = { ...prepared.proof,
    signature: sign(null, prepared.frame, f.sender.privateKey).toString('base64url') };
  f.input.verifySenderDevice = () => ({ authoritative: true,
    deviceId: f.input.senderDeviceId, deviceKey: senderDeviceKey,
    rosterHead: fields.senderRosterHead });
  f.input.verifyRecipientDevice = () => ({ authoritative: true,
    deviceId: f.input.localDeviceId, deviceKey: localDeviceKey });
  const checked = await requestV2.verifyPrivateFriendRequestV2({ proof: requestProof,
    expectedSenderProfileId: f.sender.profileId,
    expectedRecipientProfileId: f.local.profileId,
    pinnedSenderRoot: f.sender.root, nowMs,
    verifySenderDevice: f.input.verifySenderDevice,
    verifyRecipientDevice: f.input.verifyRecipientDevice });
  assert.equal(checked.status, 'verified');
  const preparedWithdrawal = withdrawalV2.preparePreacceptWithdrawalV2({
    request: checked.request, issuedAtMs: nowMs - 1000,
    deviceSignature: sign(null,
      withdrawalV2.preparePreacceptWithdrawalDeviceV2({ request: checked.request,
        issuedAtMs: nowMs - 1000 }), senderDevice.privateKey).toString('base64url') });
  const withdrawalProof = { ...preparedWithdrawal.proof,
    signature: sign(null, preparedWithdrawal.frame, f.sender.privateKey).toString('base64url') };
  f.input.eventId = id(9);
  f.input.requestId = f.requestEventId;
  const card = JSON.parse(f.request).senderCard;
  f.request = Buffer.from(JSON.stringify({ version: 2, kind: 'friend-request', proof: requestProof,
    senderCard: card }));
  const makeEvent = proof => eventFrame.encodeEvent({ scope: {
    localProfileId: f.sender.profileId, localDeviceId: f.input.senderDeviceId,
    peerProfileId: f.local.profileId, relayId: f.input.relayId,
    generationId: f.input.generationId, requestId: f.requestEventId },
  targetDeviceId: f.input.localDeviceId, eventId: f.input.eventId, proof });
  f.withdrawal = makeEvent(withdrawalProof);
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-opaque-v2-device-'));
  const file = join(home, 'protected.db');
  let store = openStore(file, f.local.profileId);
  try {
    assert.equal((await stageOpaqueWithdrawal({ ...f.input, storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    assert.deepEqual(await commitOpaqueWithdrawalPair({ ...f.input, storage: store,
      requestEventId: id(6), requestCiphertext: Buffer.from([1, 7]),
      openPacket() { assert.fail('wrong request must not advance Signal'); } }),
    { status: 'event-conflict' });
    await store.close();
    store = openStore(file, f.local.profileId);
    assert.deepEqual(await commitFirstContactPacket({ storage: store,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, localDeviceKey,
      senderProfileId: f.input.senderProfileId, senderDeviceId: f.input.senderDeviceId,
      senderDeviceKey, senderRosterHead: fields.senderRosterHead,
      senderRoot: f.input.senderRoot, requestId: f.requestEventId,
      expiresAtMs: f.input.expiresAtMs, ciphertext: Buffer.from([1, 7]),
      requireCurrent: () => true, now: () => nowMs, deferOnOpaqueStage: true,
      openPacket() { assert.fail('staged control must fence request visibility'); },
    }), { status: 'opaque-stage-pending' });
    const validControl = Buffer.from(f.withdrawal);
    const legacy = Buffer.alloc(2048, 0x20);
    Buffer.from(JSON.stringify({ version: 1, type: 'preaccept-event',
      relayId: f.input.relayId, generationId: f.input.generationId,
      senderId: f.sender.profileId, senderDeviceId: f.input.senderDeviceId,
      recipientId: f.local.profileId, recipientDeviceId: f.input.localDeviceId,
      requestId: f.requestEventId, envelopeId: f.input.eventId,
      proof: withdrawalProof })).copy(legacy);
    f.withdrawal = legacy;
    await assert.rejects(commitOpaqueWithdrawalPair({ ...f.input, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: mockOpen(f).openPacket }), /Invalid opaque v2 withdrawal envelope/);
    await store.transaction(async tx => assert.equal(await tx.getState('fixture-signal', 'session'), null));
    f.withdrawal = Buffer.from(validControl);
    const damaged = makeEvent({ ...withdrawalProof, signature: 'A'.repeat(86) });
    damaged.copy(f.withdrawal);
    await assert.rejects(commitOpaqueWithdrawalPair({ ...f.input, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: mockOpen(f).openPacket }), /Invalid opaque v2 withdrawal proof/);
    await store.transaction(async tx => assert.equal(await tx.getState('fixture-signal', 'session'), null));
    validControl.copy(f.withdrawal);
    const opened = mockOpen(f);
    assert.deepEqual(await commitOpaqueWithdrawalPair({ ...f.input, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: opened.openPacket }), { status: 'committed', decision: 'tombstoned' });
    assert.equal(opened.calls(), 2);
    assert.equal(await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
      .readPair(f.local.profileId, f.sender.profileId), null);
    await store.close();
    store = openStore(file, f.local.profileId);
    assert.deepEqual(await commitFirstContactPacket({ storage: store,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, localDeviceKey,
      senderProfileId: f.input.senderProfileId, senderDeviceId: f.input.senderDeviceId,
      senderDeviceKey, senderRosterHead: fields.senderRosterHead,
      senderRoot: f.input.senderRoot, requestId: f.requestEventId,
      expiresAtMs: f.input.expiresAtMs, ciphertext: Buffer.from([1, 7]),
      requireCurrent: () => true, now: () => nowMs, openPacket: async () => Buffer.from(f.request),
    }), { status: 'committed', decision: 'withdrawn' });
    assert.equal(await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
      .readPair(f.local.profileId, f.sender.profileId), null);
  } finally { await store.close(); rmSync(home, { recursive: true, force: true }); }
});

test('unopened Signal packet survives restart; request and withdrawal commit without a visible request', async t => {
  const f = await fixture();
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-opaque-v2-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const file = join(home, 'protected.db');
  let store = openStore(file, f.local.profileId);
  assert.deepEqual(await stageOpaqueWithdrawal({ ...f.input, storage: store, ciphertext: Buffer.from([2, 8]) }),
    { status: 'staged' });
  assert.equal(await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
    .readPair(f.local.profileId, f.sender.profileId), null);
  await store.close();
  store = openStore(file, f.local.profileId);
  assert.deepEqual(await commitFirstContactPacket({ storage: store,
    localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
    localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
    senderDeviceId: f.input.senderDeviceId, senderRoot: f.input.senderRoot,
    requestId: f.requestEventId, expiresAtMs: f.input.expiresAtMs,
    ciphertext: Buffer.from([1, 7]), requireCurrent: f.input.requireCurrent, now: f.input.now,
    deferOnOpaqueStage: true,
    openPacket() { assert.fail('staged withdrawal must block visible request and Signal advance'); },
  }), { status: 'opaque-stage-pending' });
  await store.transaction(async tx => assert.equal(await tx.getState('fixture-signal', 'session'), null));
  const bad = mockOpen(f, true);
  await assert.rejects(commitOpaqueWithdrawalPair({ ...f.input, storage: store,
    requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]), openPacket: bad.openPacket }),
  /injected second decrypt failure/);
  await store.transaction(async tx => assert.equal(await tx.getState('fixture-signal', 'session'), null));
  assert.equal(await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
    .readPair(f.local.profileId, f.sender.profileId), null);
  const good = mockOpen(f);
  assert.deepEqual(await commitOpaqueWithdrawalPair({ ...f.input, storage: store,
    requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]), openPacket: good.openPacket }),
  { status: 'committed', decision: 'tombstoned' });
  assert.equal(good.calls(), 2);
  assert.equal(await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
    .readPair(f.local.profileId, f.sender.profileId), null);
  await store.close();
  store = openStore(file, f.local.profileId);
  assert.deepEqual(await stageOpaqueWithdrawal({ ...f.input, storage: store, ciphertext: Buffer.from([2, 8]) }),
    { status: 'duplicate' });
  assert.deepEqual(await commitOpaqueWithdrawalPair({ ...f.input, storage: store,
    requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
    openPacket() { assert.fail('exact replay entered Signal again'); } }), { status: 'duplicate' });
  assert.deepEqual(await commitOpaqueWithdrawalPair({ ...f.input, storage: store,
    requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 9]),
    openPacket() { assert.fail('conflicting replay entered Signal'); } }), { status: 'event-conflict' });
  await store.transaction(async tx => {
    assert.deepEqual(await tx.getState('fixture-signal', 'session'), Buffer.of(2));
    assert.equal(await tx.getState('friends-first-contact-v2-stage',
      [f.input.localProfileId, f.input.localDeviceId, f.input.senderProfileId].join('.')), null);
  });
  await store.close();
});

test('expired unopened control is removed in the protected request writer before a still-valid request becomes visible', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    assert.deepEqual(await stageOpaqueWithdrawal({ ...f.input, storage: store, ciphertext: Buffer.from([2, 8]) }),
      { status: 'staged' });
    const opened = mockOpen(f);
    const result = await commitFirstContactPacket({ storage: store,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
      senderDeviceId: f.input.senderDeviceId, senderRoot: f.input.senderRoot,
      requestId: f.requestEventId, expiresAtMs: nowMs + 60_000,
      ciphertext: Buffer.from([1, 7]), requireCurrent: f.input.requireCurrent, now: () => nowMs + 31_000,
      policy: f.input.policy, maximumRequests: f.input.maximumRequests,
      deferOnOpaqueStage: true, openPacket: opened.openPacket,
    });
    assert.deepEqual(result, { status: 'committed', decision: 'pending' });
    assert.equal(opened.calls(), 1);
    assert.equal((await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
      .readPair(f.local.profileId, f.sender.profileId)).pair.requests[0].status, 'pending');
    await store.transaction(async tx => assert.equal(await tx.getState('friends-first-contact-v2-stage',
      [f.input.localProfileId, f.input.localDeviceId, f.input.senderProfileId].join('.')), null));
  } finally { await store.close(); }
});

test('conflicting unopened event cannot overwrite the exact staged ciphertext', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    assert.equal((await stageOpaqueWithdrawal({ ...f.input, storage: store, ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    assert.equal((await stageOpaqueWithdrawal({ ...f.input, storage: store, ciphertext: Buffer.from([2, 9]) })).status, 'capacity');
    assert.equal((await stageOpaqueWithdrawal({ ...f.input, eventId: id(5), storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'capacity');
  } finally { await store.close(); }
});

test('a valid signed withdrawal rejects a substituted outer event ID without advancing the session', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  const wrong = { ...f.input, eventId: id(7) };
  try {
    assert.equal((await stageOpaqueWithdrawal({ ...wrong, storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    const opened = mockOpen({ ...f, input: wrong });
    await assert.rejects(commitOpaqueWithdrawalPair({ ...wrong, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: opened.openPacket }), /Invalid opaque withdrawal event ID/);
    await store.transaction(async tx => {
      assert.equal(await tx.getState('fixture-signal', 'session'), null);
      assert.equal(await tx.getState('friends-first-contact-v2-receipt', [wrong.localProfileId,
        wrong.localDeviceId, wrong.senderProfileId, wrong.senderDeviceId, wrong.eventId].join('.')), null);
    });
  } finally { await store.close(); }
});

test('a different currently pinned sender root cannot borrow an authenticated request proof', async () => {
  const f = await fixture();
  const other = rootKey();
  const changed = { ...f.input, senderProfileId: other.profileId, senderRoot: other.root };
  const store = openStore(':memory:', f.local.profileId);
  try {
    assert.equal((await stageOpaqueWithdrawal({ ...changed, storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    const opened = mockOpen({ ...f, input: changed });
    await assert.rejects(commitOpaqueWithdrawalPair({ ...changed, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: opened.openPacket }), /Invalid opaque request proof/);
    await store.transaction(tx => tx.getState('fixture-signal', 'session').then(value => assert.equal(value, null)));
  } finally { await store.close(); }
});

test('a damaged withdrawal signature rolls back both decryptions and leaves the staged event pending', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  const damaged = JSON.parse(f.withdrawal.toString());
  damaged.withdrawalProof.signature = 'A'.repeat(86);
  const changed = { ...f.input, eventId: createHash('sha256')
    .update(JSON.stringify(damaged.withdrawalProof)).digest('hex') };
  try {
    assert.equal((await stageOpaqueWithdrawal({ ...changed, storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    const opened = mockOpen({ ...f, input: changed });
    await assert.rejects(commitOpaqueWithdrawalPair({ ...changed, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: async args => {
        const plaintext = await opened.openPacket(args);
        if (args.address.envelopeId !== changed.eventId) return plaintext;
        plaintext.fill(0);
        return Buffer.from(JSON.stringify(damaged));
      } }), /Opaque withdrawal rejected: invalid-proof/);
    await store.transaction(async tx => {
      assert.equal(await tx.getState('fixture-signal', 'session'), null);
      assert.ok(await tx.getState('friends-first-contact-v2-stage',
        [changed.localProfileId, changed.localDeviceId, changed.senderProfileId].join('.')));
    });
  } finally { await store.close(); }
});

test('an accepted friendship stays accepted after the same authenticated v2 withdrawal', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    const v1Input = { storage: store, localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
      senderRoot: f.input.senderRoot, senderDeviceId: f.input.senderDeviceId,
      requestId: f.requestEventId, ciphertext: Buffer.from([1, 7]), expiresAtMs: f.input.expiresAtMs,
      requireCurrent: () => true, now: () => nowMs, policy: f.input.policy,
      maximumRequests: f.input.maximumRequests,
      openPacket: async ({ tx }) => { await tx.putState('fixture-signal', 'v1', Buffer.of(1)); return Buffer.from(f.request); } };
    assert.deepEqual(await commitFirstContactPacket(v1Input), { status: 'committed', decision: 'pending' });
    const pairStore = new FriendsPairStore({ storage: store, localProfileId: f.local.profileId });
    const before = await pairStore.readPair(f.local.profileId, f.sender.profileId);
    const prepared = preparePrivateFriendResolution({ request: before.pair.requests[0], kind: 'accept',
      actorProfileId: f.local.profileId, actorRoot: f.local.root, issuedAtMs: nowMs });
    const acceptance = { ...prepared.proof,
      signature: sign(null, prepared.frame, f.local.privateKey).toString('base64url') };
    const planned = await planPrivateFriendProof({ store: pairStore, localProfileId: f.local.profileId,
      localRoot: f.local.root, peerProfileId: f.sender.profileId, actorProfileId: f.local.profileId,
      nowMs, policy: f.input.policy, maximumRequests: f.input.maximumRequests,
      type: 'resolution', proof: acceptance, authorizePending: async () => true });
    assert.equal(planned.status, 'friends');
    assert.equal(await pairStore.compareAndSetPair(f.local.profileId, f.sender.profileId,
      planned.transition.previous, planned.transition.next), true);
    assert.equal((await stageOpaqueWithdrawal({ ...f.input, storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    assert.deepEqual(await commitOpaqueWithdrawalPair({ ...f.input, storage: store,
      requestEventId: f.requestEventId, requestCiphertext: Buffer.from([1, 7]),
      openPacket: mockOpen(f).openPacket }), { status: 'committed', decision: 'accepted' });
    assert.deepEqual(await pairStore.readPair(f.local.profileId, f.sender.profileId), planned.transition.next);
  } finally { await store.close(); }
});

test('request-first withdrawal commits with the original protected proof and survives reopen', async t => {
  const f = await fixture();
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-opaque-first-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const file = join(home, 'protected.db');
  let store = openStore(file, f.local.profileId);
  const original = mockOpen(f);
  const request = await commitFirstContactPacket({ storage: store,
    localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
    localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
    senderDeviceId: f.input.senderDeviceId, senderRoot: f.input.senderRoot,
    requestId: f.requestEventId, expiresAtMs: f.input.expiresAtMs,
    ciphertext: Buffer.from([1, 7]), requireCurrent: f.input.requireCurrent, now: f.input.now,
    policy: f.input.policy, maximumRequests: f.input.maximumRequests,
    deferOnOpaqueStage: true, openPacket: original.openPacket });
  assert.deepEqual(request, { status: 'committed', decision: 'pending' });
  await store.close();
  store = openStore(file, f.local.profileId);
  const withdrawal = mockOpen(f);
  const apply = () => commitOpaqueWithdrawalAfterRequest({ ...f.input, storage: store,
    requestEventId: f.requestEventId, ciphertext: Buffer.from([2, 8]),
    openPacket: withdrawal.openPacket });
  assert.deepEqual(await apply(), { status: 'committed', decision: 'withdrawn-locally' });
  assert.equal(withdrawal.calls(), 1);
  assert.equal((await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
    .readPair(f.local.profileId, f.sender.profileId)).pair.requests[0].status, 'withdrawn');
  await store.close();
  store = openStore(file, f.local.profileId);
  assert.deepEqual(await commitOpaqueWithdrawalAfterRequest({ ...f.input, storage: store,
    requestEventId: f.requestEventId, ciphertext: Buffer.from([2, 8]),
    openPacket() { assert.fail('exact replay entered Signal'); } }), { status: 'duplicate' });
  await store.close();
});

test('request-first forged withdrawal rolls back Signal and preserves the pending request', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    assert.deepEqual((await commitFirstContactPacket({ storage: store,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
      senderDeviceId: f.input.senderDeviceId, senderRoot: f.input.senderRoot,
      requestId: f.requestEventId, expiresAtMs: f.input.expiresAtMs,
      ciphertext: Buffer.from([1, 7]), requireCurrent: f.input.requireCurrent, now: f.input.now,
      policy: f.input.policy, maximumRequests: f.input.maximumRequests,
      openPacket: mockOpen(f).openPacket })), { status: 'committed', decision: 'pending' });
    const forged = JSON.parse(f.withdrawal.toString());
    forged.withdrawalProof.signature = 'A'.repeat(86);
    const badEventId = createHash('sha256').update(JSON.stringify(forged.withdrawalProof)).digest('hex');
    await assert.rejects(commitOpaqueWithdrawalAfterRequest({ ...f.input, eventId: badEventId,
      storage: store, requestEventId: f.requestEventId, ciphertext: Buffer.from([2, 8]),
      openPacket: async ({ tx }) => { await tx.putState('fixture-signal', 'forged', Buffer.of(1));
        return Buffer.from(JSON.stringify(forged)); } }), /invalid-proof/);
    await store.transaction(async tx => assert.equal(await tx.getState('fixture-signal', 'forged'), null));
    assert.equal((await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
      .readPair(f.local.profileId, f.sender.profileId)).pair.requests[0].status, 'pending');
  } finally { await store.close(); }
});

test('withdrawal after original request expiry cannot advance Signal or reopen the request', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    assert.deepEqual(await commitFirstContactPacket({ storage: store,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
      senderDeviceId: f.input.senderDeviceId, senderRoot: f.input.senderRoot,
      requestId: f.requestEventId, expiresAtMs: f.input.expiresAtMs,
      ciphertext: Buffer.from([1, 7]), requireCurrent: f.input.requireCurrent, now: f.input.now,
      policy: f.input.policy, maximumRequests: f.input.maximumRequests,
      openPacket: mockOpen(f).openPacket }), { status: 'committed', decision: 'pending' });
    await assert.rejects(commitOpaqueWithdrawalAfterRequest({ ...f.input, storage: store,
      expiresAtMs: nowMs + 90_000, now: () => nowMs + 61_000,
      requestEventId: f.requestEventId, ciphertext: Buffer.from([2, 8]),
      openPacket() { assert.fail('expired original request entered Signal'); } }), /Invalid original request signature/);
    assert.equal((await new FriendsPairStore({ storage: store, localProfileId: f.local.profileId })
      .readPair(f.local.profileId, f.sender.profileId)).pair.requests[0].status, 'pending');
  } finally { await store.close(); }
});

test('staged withdrawals are bounded globally while one sender cannot starve the others', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    const senders = Array.from({ length: 9 }, () => rootKey());
    const staged = senders.map((sender, n) => ({ ...f.input,
      senderProfileId: sender.profileId, senderRoot: sender.root,
      senderDeviceId: id(n + 11), eventId: id(n + 21) }));
    const outcomes = await Promise.all(staged.map((input, n) => stageOpaqueWithdrawal({ ...input,
      storage: store, ciphertext: Buffer.from([n + 1, 8]) })));
    assert.deepEqual(outcomes.map(result => result.status).sort(),
      [...Array(8).fill('staged'), 'capacity'].sort());
    const first = staged[outcomes.findIndex(result => result.status === 'staged')];
    assert.equal((await stageOpaqueWithdrawal({ ...first, storage: store,
      ciphertext: Buffer.from([staged.indexOf(first) + 1, 8]) })).status, 'staged');
    await store.transaction(async tx => {
      const raw = await tx.getState('friends-first-contact-v2-index', f.input.localProfileId + '.' + f.input.localDeviceId);
      assert.equal(JSON.parse(raw.toString()).entries.length, 8);
    });
  } finally { await store.close(); }
});

test('one sender staged control does not block another sender request', async () => {
  const first = await fixture();
  const second = await fixture(first.local);
  const store = openStore(':memory:', first.local.profileId);
  try {
    assert.equal((await stageOpaqueWithdrawal({ ...first.input, storage: store,
      ciphertext: Buffer.from([2, 8]) })).status, 'staged');
    const result = await commitFirstContactPacket({ storage: store,
      localProfileId: second.input.localProfileId, localRoot: second.input.localRoot,
      localDeviceId: second.input.localDeviceId, senderProfileId: second.input.senderProfileId,
      senderDeviceId: second.input.senderDeviceId, senderRoot: second.input.senderRoot,
      requestId: second.requestEventId, expiresAtMs: second.input.expiresAtMs,
      ciphertext: Buffer.from([1, 7]), requireCurrent: second.input.requireCurrent, now: second.input.now,
      policy: second.input.policy, maximumRequests: second.input.maximumRequests,
      deferOnOpaqueStage: true, openPacket: mockOpen(second).openPacket });
    assert.deepEqual(result, { status: 'committed', decision: 'pending' });
    await store.transaction(async tx => assert.ok(await tx.getState('friends-first-contact-v2-stage',
      [first.input.localProfileId, first.input.localDeviceId, first.input.senderProfileId].join('.'))));
  } finally { await store.close(); }
});

test('corrupt protected stage index fails closed without consuming a request', async () => {
  const f = await fixture();
  const store = openStore(':memory:', f.local.profileId);
  try {
    await store.transaction(tx => tx.putState('friends-first-contact-v2-index',
      f.input.localProfileId + '.' + f.input.localDeviceId, Buffer.from('{"version":1,"entries":["bad"]}')));
    await assert.rejects(commitFirstContactPacket({ storage: store,
      localProfileId: f.input.localProfileId, localRoot: f.input.localRoot,
      localDeviceId: f.input.localDeviceId, senderProfileId: f.input.senderProfileId,
      senderDeviceId: f.input.senderDeviceId, senderRoot: f.input.senderRoot,
      requestId: f.requestEventId, expiresAtMs: f.input.expiresAtMs,
      ciphertext: Buffer.from([1, 7]), requireCurrent: f.input.requireCurrent, now: f.input.now,
      deferOnOpaqueStage: true, openPacket() { assert.fail('Signal opened with corrupt index'); } }),
    /Invalid opaque stage index/);
  } finally { await store.close(); }
});
