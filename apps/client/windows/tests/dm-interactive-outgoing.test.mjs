import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import outgoing from '../electron/dm-interactive-outgoing.cjs';
import textOutgoing from '../electron/dm-outgoing-text.cjs';
import envelope from '../electron/dm-interactive-envelope.cjs';
import storage from '../electron/dm-transactional-state.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';
import transferJobs from '../electron/friends-own-transfer-jobs.cjs';
import authorJobs from '../electron/friends-own-interactive-author-jobs.cjs';
import nativeOutbox from '../electron/friends-native-interactive-outbox.cjs';

const { createDMInteractiveOutbox, initializeOriginalIndexEra } = outgoing;
const { DMTransactionalState } = storage;
const { FriendsPairStore } = pairStore;
const { decodeDMInteractiveEnvelope, interactiveDeviceRef } = envelope;
const id = value => value.toString(16).padStart(64, '0');
const profileId = id(1);
const deviceId = id(2);
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const peerId = identity.friendsProfileIdForRoot(peerRoot);
const address = { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId,
  recipientDeviceId: id(3), envelopeId: id(4) };
const scope = { profileId, peerId, objectId: id(5), rootMessageId: id(6), rootEventId: id(7), authorProfileId: profileId };
const originAuthorization = id(8);
const recipientAuthorization = id(9);
const closeDeviceRef = interactiveDeviceRef(deviceId, originAuthorization);
const options = ['x', 'y'];
const root = { id: scope.rootEventId, parents: [], actorProfileId: profileId, type: 'poll.create', options, closeDeviceRef };
const limits = { maxPayloadBytes: 4096, maxPendingEnvelopes: 4, journal: { maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 } };
const body = (event = root, writerSequence = 1, previousWriterEventId = null) => ({ objectId: scope.objectId,
  rootMessageId: scope.rootMessageId, rootEventId: scope.rootEventId, authorProfileId: scope.authorProfileId,
  writerSequence, previousWriterEventId, event });
const vote = (eventId, choiceId, parents) => ({ id: eventId, type: 'poll.vote', actorProfileId: profileId, choiceId, parents });
const reverse = target => ({ envelopeId: target.envelopeId, recipientProfileId: target.senderProfileId, recipientDeviceId: target.senderDeviceId,
  senderProfileId: target.recipientProfileId, senderDeviceId: target.recipientDeviceId });
const unavailable = { status: 'unavailable' };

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

async function fixture(t, { native, caps = limits, queueOwnOriginal, ordinaryPriority, allowDefinitionV2 = false } = {}) {
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-interactive-outbox-'));
  const database = directory && path.join(directory, 'outbox.db');
  const key = Buffer.alloc(32, 53);
  const rows = new Map();
  const open = mode => new DMTransactionalState(native ? native.open(database, key, mode) : memoryConnection(rows), profileId);
  let raw = open('initialize');
  const storage = { transaction: work => raw.delivery(tx => ({
    async encryptMessage(target, plaintext, sealing) {
      assert.deepEqual(sealing, { requireWhisper: true });
      const authorization = authorizedDevice(target);
      if (!authorization) throw new Error('fixture could not seal to an unauthorized recipient');
      lastBody = decodeDMInteractiveEnvelope(target, plaintext, { ...authorization, maxPayloadBytes: caps.maxPayloadBytes });
      borrowedPlaintext = plaintext;
      encryptions++;
      await tx.putState('test-ratchet', 'last', Buffer.of(encryptions));
      await afterEncrypt?.();
      lastCiphertext = Buffer.from([2, encryptions, 0x82]);
      return lastCiphertext;
    },
  })).transaction(work) };
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id(12), requestDigest: id(13), senderProfileId: profileId, recipientProfileId: peerId,
      issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  const initial = { peerRoot, peerTrust: 'tofu', pair };
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, initial), true);
  let current = true;
  let time = 100;
  let encryptions = 0;
  let lastBody;
  let lastCiphertext;
  let borrowedPlaintext;
  let afterEncrypt;
  const devices = new Map([[address.recipientDeviceId, recipientAuthorization]]);
  function authorizedDevice(target) {
    const recipient = target.recipientProfileId === peerId && devices.get(target.recipientDeviceId);
    return recipient ? { originAuthorization, recipientAuthorization: recipient } : null;
  }
  const outbox = createDMInteractiveOutbox({ storage, profileId, deviceId, limits: caps, now: () => time,
    ...(ordinaryPriority && { ordinaryPriority }),
    ...(queueOwnOriginal && { queueOwnOriginal }),
    requireCurrent: () => current, authorizePeer: ({ address: target }) => {
      const authority = authorizedDevice(target);
      return authority && { ...authority, allowDefinitionV2 };
    },
    resolveObject: ({ objectId }) => objectId === scope.objectId ? { scope, kind: 'poll', options, closeDeviceRef } : null });
  t.after(async () => {
    await raw.close();
    key.fill(0);
    if (directory) await fs.rm(directory, { recursive: true, force: true });
  });
  return { outbox, storage, raw: work => raw.transaction(work),
    stage: (input = body(), target = address, expiresAtMs = 200) => outbox.stage({ address: target, body: input, expiresAtMs }),
    prepared: (target = address) => raw.transaction(tx => outbox.readPrepared(tx, target)),
    setDevice: (id, authorization) => devices.set(id, authorization), setCurrent: value => { current = value; },
    setTime: value => { time = value; }, onEncrypt: callback => { afterEncrypt = callback; },
    stats: () => ({ encryptions, lastBody, lastCiphertext, wiped: borrowedPlaintext?.every(byte => byte === 0) }),
    async reopen() { await raw.close(); raw = open('open'); },
    async block() {
      const { nextState } = applyFriendshipEvent({ localProfileId: profileId, peerProfileId: peerId, previous: pair,
        nowMs: time, maximumRequests: 1, event: { kind: 'block', actorProfileId: profileId, expectedRevision: pair.revision } });
      assert.equal(await pairs.compareAndSetPair(profileId, peerId, initial, { ...initial, pair: nextState }), true);
    },
  };
}

async function verifyExactReplay(t, native) {
  const f = await fixture(t, { native });
  assert.equal(await f.raw(tx => f.outbox.hasPendingFromTransaction(tx)), false);
  assert.deepEqual(await Promise.all([f.stage(), f.stage()]), [{ status: 'staged' }, { status: 'already-staged' }]);
  assert.equal(await f.raw(tx => f.outbox.hasPendingFromTransaction(tx)), true);
  const { lastCiphertext, lastBody } = f.stats();
  assert.deepEqual(lastBody, body());
  assert.equal(f.stats().wiped, true);
  assert.deepEqual(await f.prepared(), { ciphertext: lastCiphertext, receiptDigest: null, expiresAtMs: 200 });
  await f.reopen();
  assert.deepEqual(await f.stage(), { status: 'already-staged' });
  assert.deepEqual(await f.prepared(), { ciphertext: lastCiphertext, receiptDigest: null, expiresAtMs: 200 });
  assert.deepEqual(await f.outbox.list({ limit: 1 }), { items: [{ address, expiresAtMs: 200 }], nextCursor: null });
  assert.deepEqual(await f.stage(body(), { ...address, envelopeId: id(20) }), unavailable);
  assert.deepEqual(await f.stage(body(), address, 300), unavailable);
  assert.equal(f.stats().encryptions, 1);
  assert.deepEqual(await textOutgoing.stageOutgoingDMText({ storage: f.storage, address, messageId: id(21),
    text: 'wrong envelope kind', expiresAtMs: 200, now: () => 100, requireCurrent: () => true }), unavailable);
  await assert.rejects(f.raw(tx => tx.reserveIncomingInteractive(reverse(address), Buffer.of(1))), /Conflicting incoming DM interactive envelope/);
  assert.equal(f.stats().encryptions, 1);
  await f.block();
  assert.equal(await f.prepared(), null);
  assert.deepEqual(await f.stage(), unavailable);
}

test('exact staging and retries share one packet and reserve the address against other kinds', t => verifyExactReplay(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('SQLCipher reopens the exact interactive packet, index and deduplication', { skip: !nativePath },
  t => verifyExactReplay(t, createRequire(import.meta.url)(path.resolve(nativePath))));

async function verifyAuthorizationRollback(t, native) {
  const f = await fixture(t, { native });
  const unknown = { ...address, recipientDeviceId: id(22) };
  assert.deepEqual(await f.stage(body(), unknown), unavailable);
  assert.equal(f.stats().encryptions, 0);
  f.onEncrypt(() => f.setCurrent(false));
  assert.deepEqual(await f.stage(), unavailable);
  assert.equal(await f.raw(tx => tx.getOutgoing(address)), null);
  assert.equal(await f.raw(tx => tx.getState('test-ratchet', 'last')), null);
  assert.equal(await f.raw(tx => tx.getState('friends-interactive-journal', `${profileId}.${peerId}.${scope.objectId}`)), null);
  assert.equal(await f.raw(tx => tx.getState('dm-interactive-out-original', `${profileId}.${peerId}.${scope.objectId}.${root.id}`)), null);
  assert.equal(f.stats().wiped, true);
  f.setCurrent(true);
  f.onEncrypt(undefined);
  assert.deepEqual(await f.outbox.list({ limit: 1 }), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(), { status: 'staged' });
  f.setDevice(address.recipientDeviceId, id(23));
  assert.equal(await f.prepared(), null);
  assert.deepEqual(await f.stage(), unavailable);
}

test('target authorization, durable packet and journal all roll back on late loss', t => verifyAuthorizationRollback(t));
test('native SQLCipher rolls back interactive projection and ratchet after a late authorization loss', { skip: !nativePath },
  t => verifyAuthorizationRollback(t, createRequire(import.meta.url)(path.resolve(nativePath))));

async function verifyAuthoredSource(t, native) {
  const f = await fixture(t, { native });
  const query = { peerId, objectId: scope.objectId, eventId: root.id };
  const read = () => f.raw(tx => f.outbox.readLocalAuthoredSource(tx, query));
  const provider = nativeOutbox.createNativeFriendsInteractiveOutbox({
    api: { PublicKey: { deserialize() {} } }, devices: { async get() {} }, async acquireRoute() {},
    interactive: { ttl: 100, pageLimit: 2, limits, supportsPeer: () => true }, clock: () => 100,
  });
  const throughProductionBridge = () => f.raw(tx => provider.readLocalAuthoredSourceFromTransaction(tx,
    { storage: f.storage, profileId, deviceId, ...query, requireCurrent: () => true }));
  assert.equal(await read(), null);
  assert.equal(await throughProductionBridge(), null);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  const source = await read();
  assert.deepEqual(source, { scope, body: body(), pairRevision: 1, friendSinceMs: 60, deviceId, originAuthorization,
    definitionDigest: source.definitionDigest, eventDigest: createHash('sha256').update(JSON.stringify(body())).digest('hex') });
  assert.match(source.definitionDigest, /^[a-f0-9]{64}$/);
  assert.deepEqual(await throughProductionBridge(), source);
  await f.reopen();
  assert.deepEqual(await read(), source);
  assert.deepEqual(await throughProductionBridge(), source);
  const second = { ...address, recipientDeviceId: id(27), envelopeId: id(28) };
  f.setDevice(second.recipientDeviceId, id(29));
  assert.deepEqual(await f.stage(body(), second), { status: 'staged' });
  assert.deepEqual(await read(), source);
  const choice = vote(id(30), 'x', [root.id]);
  assert.deepEqual(await f.stage(body(choice, 2, root.id), { ...address, envelopeId: id(31) }), { status: 'staged' });
  const voteSource = await f.raw(tx => f.outbox.readLocalAuthoredSource(tx,
    { peerId, objectId: scope.objectId, eventId: choice.id }));
  assert.deepEqual(voteSource.body, body(choice, 2, root.id));
  assert.equal(voteSource.originAuthorization, originAuthorization);
  assert.equal(await f.raw(tx => f.outbox.readLocalAuthoredSource(tx,
    { ...query, eventId: id(32) })), null);
  await f.block();
  assert.equal(await read(), null);
  assert.equal(await throughProductionBridge(), null);
}

test('locally authored interactive source is atomic, exact and inert without current friendship',
  t => verifyAuthoredSource(t));

test('ordinary interactive priority spans protected staging and closes after commit', async t => {
  const events = [];
  const f = await fixture(t, { ordinaryPriority: { begin() {
    events.push('begin');
    return () => events.push('done');
  } } });
  assert.deepEqual(await f.stage(), { status: 'staged' });
  assert.deepEqual(events, ['begin', 'done']);
  assert.equal(await f.raw(tx => f.outbox.hasPendingFromTransaction(tx)), true);
});

test('one at-origin sibling job shares the original author transaction and never follows a replay', async t => {
  let queued = 0;
  const f = await fixture(t, { queueOwnOriginal: async (tx, original) => {
    queued++;
    assert.equal(original.episodeId?.length, 64);
    assert.deepEqual(original.body, body());
    await tx.insertState('test-own-interactive-job', original.body.event.id, Buffer.from(original.eventDigest));
  } });
  f.onEncrypt(() => { throw new Error('late packet failure'); });
  await assert.rejects(f.stage(), /late packet failure/);
  assert.equal(await f.raw(tx => tx.getState('test-own-interactive-job', root.id)), null);
  f.onEncrypt(undefined);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  assert.equal((await f.raw(tx => tx.getState('test-own-interactive-job', root.id))).toString(),
    createHash('sha256').update(JSON.stringify(body())).digest('hex'));
  const second = { ...address, recipientDeviceId: id(27), envelopeId: id(28) };
  f.setDevice(second.recipientDeviceId, id(29));
  assert.deepEqual(await f.stage(body(), second), { status: 'staged' });
  assert.equal(queued, 2, 'one rolled-back attempt and one committed original; recipient replay did not enqueue');
});

async function verifyProtectedOriginalJob(t, native) {
  const approval = { profileId, deviceId, peerDeviceId: id(34), category: 'poll',
    consentDigest: id(35), rosterHead: id(36), relayId: id(37), generationId: id(38), expiresAtMs: 500 };
  let f;
  f = await fixture(t, { native, queueOwnOriginal: (tx, original) =>
    authorJobs.enqueueOwnInteractiveAuthorJobFromTransaction(tx, { storage: f.storage, approval,
      ...original, nowMs: 100, requireConsent: async () => true }) });
  await f.raw(tx => transferJobs.enqueueOwnTransferJobFromTransaction(tx, { storage: f.storage, approval,
    role: 'sender', peerId, nowMs: 80, expiresAtMs: 300 }));
  assert.deepEqual(await f.stage(), { status: 'staged' });
  const read = () => f.raw(tx => authorJobs.listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId, deviceId, nowMs: 101 }));
  const [job] = await read();
  assert.deepEqual(job.body, body());
  assert.equal(job.approval.peerDeviceId, approval.peerDeviceId);
  await f.reopen();
  assert.deepEqual(await read(), [job]);
  const second = { ...address, recipientDeviceId: id(39), envelopeId: id(40) };
  f.setDevice(second.recipientDeviceId, id(41));
  assert.deepEqual(await f.stage(body(), second), { status: 'staged' });
  assert.deepEqual(await read(), [job]);
  await f.block();
  assert.deepEqual(await read(), [job], 'closure does not erase the evidence; worker must reauthorize before send');
}

test('protected original author job persists once through peer fanout', t => verifyProtectedOriginalJob(t));
test('SQLCipher retains one exact original author job across reopen', { skip: !nativePath },
  t => verifyProtectedOriginalJob(t, createRequire(import.meta.url)(path.resolve(nativePath))));

async function verifyRequiredQueueCapacity(t, native, deferred = false) {
  const approval = { profileId, deviceId, peerDeviceId: id(34), category: 'poll',
    consentDigest: id(35), rosterHead: id(36), relayId: id(37), generationId: id(38), expiresAtMs: 500 };
  let f;
  f = await fixture(t, { native, allowDefinitionV2: deferred, queueOwnOriginal: (tx, original) => deferred
    ? authorJobs.queueCurrentOwnInteractiveAuthorEventFromTransaction(tx,
      { storage: f.storage, profileId, deviceId, original, nowMs: 100 })
    : authorJobs.enqueueOwnInteractiveAuthorJobFromTransaction(tx, { storage: f.storage, approval,
      ...original, nowMs: 100, requireConsent: async () => true }) });
  const selected = await f.raw(tx => transferJobs.enqueueOwnTransferJobFromTransaction(tx,
    { storage: f.storage, approval, role: 'sender', peerId, nowMs: 80, expiresAtMs: 300 }));
  assert.ok(selected);
  for (let index = 0; index < 32; index++) {
    const eventId = id(100 + index);
    const dummyScope = { ...scope, objectId: id(200 + index), rootMessageId: id(300 + index), rootEventId: eventId };
    const dummyBody = { ...body(), objectId: dummyScope.objectId, rootMessageId: dummyScope.rootMessageId,
      rootEventId: eventId, event: { ...root, id: eventId } };
    const saved = await f.raw(tx => authorJobs.enqueueOwnInteractiveAuthorJobFromTransaction(tx,
      { storage: f.storage, approval, scope: dummyScope, body: dummyBody, episodeId: selected.episodeId,
        originAuthorization, definitionDigest: id(50), pairRevision: 1, friendSinceMs: 60,
        nowMs: 100, requireConsent: async () => true }));
    assert.ok(saved);
  }
  if (deferred) {
    assert.deepEqual(await f.stage({ ...body(), definition: { title: 'Deferred original poll',
      labels: [{ optionId: 'x', label: 'X' }, { optionId: 'y', label: 'Y' }], showInterim: false } }),
    { status: 'staged', historyChanged: true });
    assert.ok(await f.raw(tx => tx.getState('dm-interactive-out-original',
      `${profileId}.${peerId}.${scope.objectId}.${root.id}`)));
    assert.ok(await f.raw(tx => tx.getState('dm-int-original-index-v1',
      `${profileId}.${deviceId}.0000000000000001`)));
    const saved = await f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
      { peerId, category: 'poll' }));
    assert.equal(saved.sources.length, 1);
    assert.equal(saved.sources[0].source.body.event.id, root.id,
      'a full sibling queue leaves the authentic author source available to the next bounded consent');
    return;
  }
  await assert.rejects(f.stage(), { code: 'DM_OWN_INTERACTIVE_JOB_CAPACITY' });
  assert.equal(await f.raw(tx => tx.getOutgoing(address)), null);
  assert.equal(await f.raw(tx => tx.getState('dm-interactive-out-original',
    `${profileId}.${peerId}.${scope.objectId}.${root.id}`)), null);
  assert.equal(await f.raw(tx => tx.getState('test-ratchet', 'last')), null);
  assert.equal(f.stats().encryptions, 0);
  assert.deepEqual(await f.outbox.list({ limit: 1 }), { items: [], nextCursor: null });
}
test('full required sibling queue rolls back original peer event and ciphertext', t => verifyRequiredQueueCapacity(t));
test('SQLCipher full sibling queue rolls back original peer event and ciphertext', { skip: !nativePath },
  t => verifyRequiredQueueCapacity(t, createRequire(import.meta.url)(path.resolve(nativePath))));
test('full sibling queue defers an original while ordinary authoring continues', { skip: !nativePath },
  t => verifyRequiredQueueCapacity(t, createRequire(import.meta.url)(path.resolve(nativePath)), true));

test('native SQLCipher retains the original authoring source across reopen', { skip: !nativePath },
  t => verifyAuthoredSource(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('SQLCipher discovers saved originals after later category consent', { skip: !nativePath }, async t => {
  const f = await fixture(t, { native: createRequire(import.meta.url)(path.resolve(nativePath)), allowDefinitionV2: true });
  const defined = { ...body(), definition: { title: 'Original poll',
    labels: [{ optionId: 'x', label: 'X' }, { optionId: 'y', label: 'Y' }], showInterim: false } };
  assert.deepEqual(await f.stage(defined), { status: 'staged', historyChanged: true });
  const page = (category, after = 0, limit = 8) => f.raw(tx =>
    f.outbox.listLocalAuthoredSourcesFromTransaction(tx, { peerId, category, after, limit }));
  const list = async category => (await page(category)).sources.map(item => item.source);
  const [source] = await list('poll');
  assert.equal(source.body.event.id, root.id);
  assert.equal((await list('poll')).length, 1);
  assert.deepEqual(await list('checklist'), []);
  const secondEvent = vote(id(101), 'x', [root.id]);
  assert.deepEqual(await f.stage(body(secondEvent, 2, root.id),
    { ...address, envelopeId: id(102) }), { status: 'staged', historyChanged: true });
  assert.deepEqual((await list('poll')).map(item => item.body.event.id), [root.id, secondEvent.id]);
  const firstPage = await page('poll', 0, 1);
  assert.equal(firstPage.sources.length, 1);
  assert.equal(firstPage.hasMore, true);
  assert.equal((await page('poll', firstPage.cursor, 1)).sources[0].source.body.event.id, secondEvent.id);
  assert.deepEqual(await f.outbox.stageCreate({ targetDeviceIds: [address.recipientDeviceId], peerId,
    creation: { kind: 'checklist', title: 'Original checklist', items: ['One'] },
    operationId: 'a'.repeat(32), expiresAtMs: 200, expectedPairRevision: 1,
    requireCurrent: () => true }), { status: 'staged', historyChanged: true });
  assert.equal((await list('checklist')).length, 1);
  await f.reopen();
  assert.equal((await list('poll'))[0].eventDigest, source.eventDigest);
  assert.equal((await list('poll')).length, 2);
  assert.equal((await list('checklist')).length, 1);
  await f.raw(tx => tx.removeState('dm-int-original-coverage-v1', `${profileId}.${deviceId}.${peerId}`));
  await assert.rejects(list('poll'), { code: 'DM_OWN_INTERACTIVE_BACKFILL_LEGACY' });
  await initializeOriginalIndexEra(f.storage, profileId);
  assert.equal((await list('poll')).length, 2, 'a new-store era can precede ordinary history');
  await f.raw(tx => tx.putState('dm-int-original-coverage-v1', `${profileId}.${deviceId}.${peerId}`,
    Buffer.from(JSON.stringify({ version: 1, status: 'complete' }))));
  await f.raw(tx => tx.removeOutgoingHistory({ profileId, peerId, messageId: scope.rootMessageId }));
  assert.deepEqual(await list('poll'), [], 'a deleted root cannot be restored by an indexed source');
  await f.block();
  await assert.rejects(list('checklist'), /Invalid protected Friends interactive outbox/);
});

test('original index resumes beyond ten thousand unrelated entries without dropping an author event',
  { skip: !nativePath }, async t => {
  const f = await fixture(t, { native: createRequire(import.meta.url)(path.resolve(nativePath)), allowDefinitionV2: true });
  const defined = { ...body(), definition: { title: 'Long poll',
    labels: [{ optionId: 'x', label: 'X' }, { optionId: 'y', label: 'Y' }], showInterim: false } };
  assert.equal((await f.stage(defined)).status, 'staged');
  const space = 'dm-int-original-index-v1';
  const prefix = `${profileId}.${deviceId}.`;
  await f.raw(async tx => {
    const unrelated = Buffer.from(JSON.stringify({ version: 1, peerId, objectId: scope.objectId,
      eventId: root.id, category: 'checklist' }));
    for (let index = 2; index <= 10_002; index++) {
      await tx.insertState(space, prefix + String(index).padStart(16, '0'), unrelated);
    }
    await tx.putState(space, prefix + 'head', Buffer.from(JSON.stringify({ version: 1, head: 10_002 })));
  });
  const second = vote(id(221), 'x', [root.id]);
  assert.equal((await f.stage(body(second, 2, root.id), { ...address, envelopeId: id(222) })).status, 'staged');
  let cursor = 0;
  const found = [];
  for (let round = 0; round < 100; round++) {
    const page = await f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
      { peerId, category: 'poll', after: cursor }));
    assert.ok(page.cursor > cursor);
    found.push(...page.sources.map(item => item.source.body.event.id));
    cursor = page.cursor;
    if (!page.hasMore) break;
  }
  assert.equal(cursor, 10_003);
  assert.deepEqual(found, [root.id, second.id]);
});

test('missing indexed original refuses a partial page', { skip: !nativePath }, async t => {
  const f = await fixture(t, { native: createRequire(import.meta.url)(path.resolve(nativePath)), allowDefinitionV2: true });
  assert.equal((await f.stage({ ...body(), definition: { title: 'Indexed poll',
    labels: [{ optionId: 'x', label: 'X' }, { optionId: 'y', label: 'Y' }], showInterim: false } })).status, 'staged');
  await f.raw(tx => tx.putState('dm-int-original-index-v1', `${profileId}.${deviceId}.head`,
    Buffer.from(JSON.stringify({ version: 1, head: 2 }))));
  await assert.rejects(f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
    { peerId, category: 'poll' })), /Invalid protected Friends interactive outbox/);
  await assert.rejects(f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
    { peerId, category: 'poll', after: 3 })), /Invalid protected Friends interactive outbox/,
  'a cursor ahead of the protected index cannot silently skip a page');
});

test('nine protected originals resume across the eight-source batch boundary and restart',
  { skip: !nativePath }, async t => {
  const f = await fixture(t, { native: createRequire(import.meta.url)(path.resolve(nativePath)),
    allowDefinitionV2: true, caps: { ...limits, maxPendingEnvelopes: 16 } });
  assert.equal((await f.stage({ ...body(), definition: { title: 'Batch poll',
    labels: [{ optionId: 'x', label: 'X' }, { optionId: 'y', label: 'Y' }], showInterim: false } })).status, 'staged');
  let previous = root.id;
  for (let sequence = 2; sequence <= 9; sequence++) {
    const next = id(300 + sequence);
    assert.equal((await f.stage(body(vote(next, 'x', [previous]), sequence, previous),
      { ...address, envelopeId: id(400 + sequence) })).status, 'staged');
    previous = next;
  }
  const first = await f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
    { peerId, category: 'poll' }));
  assert.equal(first.sources.length, 8);
  assert.equal(first.hasMore, true);
  await f.reopen();
  const second = await f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
    { peerId, category: 'poll', after: first.cursor }));
  assert.equal(second.sources.length, 1);
  assert.equal(second.hasMore, false);
  assert.equal(new Set([...first.sources, ...second.sources].map(item => item.source.body.event.id)).size, 9);
});

test('damaged or missing original authoring source cannot be reconstructed from a projection', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage(), { status: 'staged' });
  const query = { peerId, objectId: scope.objectId, eventId: root.id };
  const key = `${profileId}.${peerId}.${scope.objectId}.${root.id}`;
  const source = await f.raw(tx => f.outbox.readLocalAuthoredSource(tx, query));
  await f.raw(tx => tx.removeState('dm-interactive-out-original', key));
  assert.equal(await f.raw(tx => f.outbox.readLocalAuthoredSource(tx, query)), null);
  await f.raw(tx => tx.putState('dm-interactive-out-original', key,
    Buffer.from(JSON.stringify({ version: 1, scope, body: body(), pairRevision: 1, friendSinceMs: 61,
      eventDigest: source.eventDigest, deviceId, originAuthorization, definitionDigest: source.definitionDigest }))));
  await assert.rejects(f.raw(tx => f.outbox.readLocalAuthoredSource(tx, query)),
    /Invalid protected Friends interactive outbox/);
});

test('one authenticated logical event may target separate authorized devices exactly once', async t => {
  const f = await fixture(t);
  await f.stage();
  const second = { ...address, recipientDeviceId: id(27), envelopeId: id(28) };
  f.setDevice(second.recipientDeviceId, id(29));
  assert.deepEqual(await f.stage(body(), second), { status: 'staged' });
  assert.deepEqual(await f.stage(body(), second), { status: 'already-staged' });
  assert.notDeepEqual((await f.prepared()).ciphertext, (await f.prepared(second)).ciphertext);
  const firstPage = await f.outbox.list({ limit: 1 });
  assert.deepEqual(firstPage.items, [{ address, expiresAtMs: 200 }]);
  assert.ok(firstPage.nextCursor);
  assert.deepEqual(await f.outbox.list({ limit: 1, cursor: firstPage.nextCursor }),
    { items: [{ address: second, expiresAtMs: 200 }], nextCursor: null });
  assert.equal(f.stats().encryptions, 2);
});

test('the local writer cannot skip ancestry, close against missing dependencies, or vote after close', async t => {
  const f = await fixture(t);
  await f.stage();
  const close = { id: id(30), type: 'poll.close', actorProfileId: profileId, deviceRef: closeDeviceRef, parents: [root.id, id(31)] };
  const next = { ...address, envelopeId: id(32) };
  assert.deepEqual(await f.stage(body(close, 2, root.id), next), unavailable);
  assert.deepEqual(await f.stage(body(vote(id(33), 'x', [root.id]), 3, root.id), next), unavailable);
  assert.equal(await f.raw(tx => tx.getOutgoing(next)), null);
  assert.equal(f.stats().encryptions, 1);
  assert.deepEqual(await f.stage(body({ ...close, parents: [root.id] }, 2, root.id), next), { status: 'staged' });
  const late = { ...address, envelopeId: id(34) };
  assert.deepEqual(await f.stage(body(vote(id(35), 'x', [close.id]), 3, close.id), late), unavailable);
  assert.equal(await f.raw(tx => tx.getOutgoing(late)), null);
  assert.equal(f.stats().encryptions, 2);
});

test('pending-index limits and exact expiration preserve the ratchet and the prior ciphertext', async t => {
  const f = await fixture(t, { caps: { ...limits, maxPendingEnvelopes: 1 } });
  await f.stage();
  const next = { ...address, envelopeId: id(36) };
  const action = body(vote(id(37), 'x', [root.id]), 2, root.id);
  assert.deepEqual(await f.stage(action, next, 300), unavailable);
  assert.equal(f.stats().encryptions, 1);
  f.setTime(200);
  assert.equal(await f.prepared(), null);
  assert.deepEqual(await f.outbox.list({ limit: 1 }), { items: [], nextCursor: null });
  assert.deepEqual(await f.stage(action, next, 300), { status: 'staged' });
  assert.equal(f.stats().encryptions, 2);
  assert.ok((await f.raw(tx => tx.getOutgoing(address))).ciphertext);
  assert.deepEqual(await f.outbox.list({ limit: 1 }), { items: [{ address: next, expiresAtMs: 300 }], nextCursor: null });
});

test('a committed remote writer fork withdraws an existing interactive handoff', async t => {
  const f = await fixture(t);
  await f.stage();
  const definitionDigest = createHash('sha256').update(JSON.stringify({ kind: 'poll', options, closeDeviceRef })).digest('hex');
  await f.raw(tx => tx.putState('friends-interactive-admission', `${profileId}.${peerId}.${scope.objectId}`,
    Buffer.from(JSON.stringify({ version: 1, scope, definitionDigest, fault: 1 }))));
  assert.equal(await f.prepared(), null);
  assert.deepEqual(await f.stage(), unavailable);
  assert.equal(f.stats().encryptions, 1);
});
