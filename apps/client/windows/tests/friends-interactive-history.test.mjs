import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import delivery from '../electron/dm-message-delivery.cjs';
import frame from '../electron/dm-interactive-envelope.cjs';
import incoming from '../electron/dm-interactive-receive.cjs';
import outgoing from '../electron/dm-interactive-outgoing.cjs';
import history from '../electron/friends-interactive-history.cjs';
import storeModule from '../electron/dm-transactional-state.cjs';
import pairsModule from '../electron/friends-pair-store.cjs';
import rootModule from '../electron/friends-root-public.cjs';
import historyService from '../electron/friends-history-service.cjs';

const { acceptDiscoveredDMEnvelope, encodeDMText } = delivery;
const { encodeDMInteractiveEnvelope, decodeDMInteractiveEnvelope, interactiveDeviceRef } = frame;
const { createDMInteractiveReceiver } = incoming;
const { createDMInteractiveOutbox } = outgoing;
const { readFriendsInteractiveHistorySnapshot } = history;
const { createFriendsHistoryService } = historyService;
const { DMTransactionalState } = storeModule;
const { FriendsPairStore } = pairsModule;
const id = value => value.toString(16).padStart(64, '0');
const profileId = id(1);
const peerRoot = Buffer.alloc(32, 71).toString('base64url');
const peerId = rootModule.friendsProfileIdForRoot(peerRoot);
const fromPeer = { envelopeId: id(3), senderProfileId: peerId, senderDeviceId: id(4), recipientProfileId: profileId, recipientDeviceId: id(5) };
const toPeer = { envelopeId: id(30), senderProfileId: profileId, senderDeviceId: fromPeer.recipientDeviceId,
  recipientProfileId: peerId, recipientDeviceId: fromPeer.senderDeviceId };
const rootScope = { objectId: id(6), rootMessageId: id(7), rootEventId: id(8), authorProfileId: peerId };
const localScope = { ...rootScope, authorProfileId: profileId };
const binding = { originAuthorization: id(9), recipientAuthorization: id(10), maxPayloadBytes: 4096 };
const closeDeviceRef = interactiveDeviceRef(fromPeer.senderDeviceId, binding.originAuthorization);
const optionA = rootScope.rootEventId;
const optionB = peerId;
const title = 'A **literal** poll title';
const labels = [{ optionId: optionA, label: '[A](https://fixture.invalid)' }, { optionId: optionB, label: 'B' }];
const poll = { id: rootScope.rootEventId, type: 'poll.create', parents: [], actorProfileId: peerId, options: [optionA, optionB], closeDeviceRef };
const definition = { title, labels, showInterim: false };
const journal = { maxEventBytes: 2048, maxEvents: 32, maxJournalBytes: 8192 };
const envelopeError = { code: 'DM_INTERACTIVE_ENVELOPE_INVALID' };
const definitionError = { code: 'DM_INTERACTIVE_ADMISSION_INVALID' };

const eventBody = (event, writerSequence = 1, previousWriterEventId = null, scope = rootScope) => ({
  ...scope, writerSequence, previousWriterEventId, event,
});
const incomingAddress = envelopeId => ({ ...fromPeer, envelopeId: id(envelopeId) });
const wrap = bytes => Buffer.concat([Buffer.of(0x7a), bytes]);

test('the root definition is canonical v2, with exact mapped option IDs and byte-identical v1', () => {
  const v1 = encodeDMInteractiveEnvelope(fromPeer, eventBody(poll), binding);
  const old = { version: 1, kind: 'friends-interactive', ...fromPeer, originAuthorization: binding.originAuthorization,
    recipientAuthorization: binding.recipientAuthorization, body: eventBody({ id: poll.id, parents: [],
      actorProfileId: peerId, type: 'poll.create', options: poll.options, closeDeviceRef }) };
  assert.equal(v1.toString(), JSON.stringify(old));
  const body = { ...eventBody(poll), definition };
  const v2 = encodeDMInteractiveEnvelope(fromPeer, body, binding);
  assert.equal(JSON.parse(v2.toString()).version, 2);
  assert.deepEqual(decodeDMInteractiveEnvelope(fromPeer, v2, binding), body);
  assert.throws(() => decodeDMInteractiveEnvelope(fromPeer, Buffer.from(v2.toString().replace('"version":2', '"version":1')), binding), envelopeError);
  assert.throws(() => encodeDMInteractiveEnvelope(fromPeer, { ...body, definition: { ...definition, labels: [...labels].reverse() } }, binding), envelopeError);
  assert.throws(() => encodeDMInteractiveEnvelope(fromPeer, { ...body, definition: { ...definition, extra: true } }, binding), envelopeError);
  const vote = { id: id(11), type: 'poll.vote', parents: [poll.id], actorProfileId: peerId, choiceId: optionA };
  assert.throws(() => encodeDMInteractiveEnvelope(fromPeer, { ...eventBody(vote, 2, poll.id), definition }, binding), envelopeError);
});

function memoryConnection(committed) {
  let pending;
  const list = (prefix, before, limit) => [...pending].filter(([key]) => key.startsWith(prefix) && (!before || key < prefix + before))
    .sort(([left], [right]) => (right > left) - (right < left)).slice(0, limit)
    .map(([key, bytes]) => [key.slice(prefix.length), Buffer.from(bytes)]);
  return {
    begin() { pending = new Map(committed); },
    commit() { committed.clear(); for (const entry of pending) committed.set(...entry); },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture record');
      pending.set(key, Buffer.from(bytes));
    },
    remove(key) { pending.delete(key); },
    listInbox(prefix, before, limit) {
      return list(prefix, before, limit);
    },
    listConversationTimeline(owner, peer, before, limit) { return list(`timeline.${owner}.${peer}.`, before, limit); },
    countIncomingUnread(owner, peer, after) {
      const prefix = `history.${owner}.${peer}.`;
      const visible = [...pending].filter(([key, bytes]) => key.startsWith(prefix) && Number(key.slice(prefix.length)) > after &&
        !pending.has(`history-deleted.${owner}.${peer}.${bytes.toString('hex')}`));
      return { count: visible.length, firstSequence: visible.length ? Math.min(...visible.map(([key]) => Number(key.slice(prefix.length)))) : null };
    },
    close() {},
  };
}

async function fixture(t, native) {
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-interactive-history-'));
  const database = directory && path.join(directory, 'history.db');
  const dbKey = Buffer.alloc(32, 51);
  const rows = new Map();
  const open = mode => new DMTransactionalState(native ? native.open(database, dbKey, mode) : memoryConnection(rows), profileId);
  let raw = open('initialize');
  let failPublication = false;
  let allowDefinitionV2 = false;
  let outgoingOrigin = binding.recipientAuthorization;
  let commitAllowed = true;
  let retireBeforeCommit = false;
  let encrypted = 0;
  const seals = [];
  const authorizedTarget = new Map([[toPeer.recipientDeviceId, binding.originAuthorization]]);
  const storage = { transaction: (callback, beforeCommit) => raw.transaction(tx => callback(Object.freeze({ ...tx,
    async decryptMessage(address, bytes) {
      assert.deepEqual(address, { ...fromPeer, envelopeId: address.envelopeId });
      assert.equal(bytes[0], 0x7a);
      await tx.putState('test-ratchet', address.envelopeId, Buffer.of(1));
      return Buffer.from(bytes.subarray(1));
    },
    async encryptReceipt() { return Buffer.from([2, 3]); },
    async encryptMessage(address, plaintext) {
      encrypted++;
      seals.push({ address, body: decodeDMInteractiveEnvelope(address, plaintext, { maxPayloadBytes: 4096,
        originAuthorization: outgoingOrigin, recipientAuthorization: authorizedTarget.get(address.recipientDeviceId) }) });
      await tx.putState('test-out-ratchet', 'counter', Buffer.of(encrypted));
      return Buffer.from([2, 4]);
    },
    async publishIncomingInteractiveHistory(...input) {
      const saved = await tx.publishIncomingInteractiveHistory(...input);
      if (failPublication) throw new Error('fixture history write failure');
      return saved;
    },
  })), beforeCommit && (() => {
    if (retireBeforeCommit) commitAllowed = false;
    beforeCommit();
  })) };
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: 60, friendSinceMs: 60,
    requests: [{ requestId: id(60), requestDigest: id(61), senderProfileId: profileId, recipientProfileId: peerId,
      issuedAtMs: 40, expiresAtMs: 500, status: 'accepted' }] };
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair }), true);
  const settings = { profileId, storage, requireCurrent: () => true, resolveObject: () => null };
  const receiver = createDMInteractiveReceiver({ ...settings,
    limits: { maxPayloadBytes: 4096, maxEnvelopeRecords: 20, maxAdmissionBytes: 8192, journal }, authorizePeer: () => binding });
  const outbox = createDMInteractiveOutbox({ ...settings, deviceId: toPeer.senderDeviceId, now: () => 100,
    limits: { maxPayloadBytes: 4096, maxPendingEnvelopes: 8, journal },
    authorizePeer: ({ address }) => ({ originAuthorization: outgoingOrigin,
      recipientAuthorization: authorizedTarget.get(address.recipientDeviceId), allowDefinitionV2 }) });
  t.after(async () => {
    await raw.close();
    dbKey.fill(0);
    if (directory) await fs.rm(directory, { recursive: true, force: true });
  });
  const receive = (address, bytes, reportNewInteractive = false) => acceptDiscoveredDMEnvelope({
    address, ciphertext: wrap(bytes), storage, interactive: receiver, reportNewInteractive,
  });
  const row = tx => tx.readIncomingHistory({ profileId, peerId, cursor: null, limit: 20 });
  return {
    storage, outbox,
    append: (envelopeId, body, reportNewInteractive) => receive(incomingAddress(envelopeId),
      encodeDMInteractiveEnvelope(incomingAddress(envelopeId), body, binding), reportNewInteractive),
    saveText: (text, messageId = rootScope.rootMessageId) => receive(incomingAddress(70), encodeDMText(incomingAddress(70), messageId, text)),
    stage: (body, address = toPeer) => outbox.stage({ address, body, expiresAtMs: 200 }),
    stageAction: (action, overrides) => outbox.stageAction({ peerId, messageId: rootScope.rootMessageId,
      direction: 'incoming', targetDeviceIds: [toPeer.recipientDeviceId], action, expiresAtMs: 200,
      expectedPairRevision: 1, requireCurrent: () => commitAllowed, ...overrides }),
    stageCreate: (creation, overrides) => outbox.stageCreate({ peerId, operationId: '0'.repeat(31) + '1',
      targetDeviceIds: [toPeer.recipientDeviceId], creation, expiresAtMs: 200,
      expectedPairRevision: 1, requireCurrent: () => commitAllowed, ...overrides }),
    retireAtCommit: () => { retireBeforeCommit = true; },
    restoreCommitLease: () => { retireBeforeCommit = false; commitAllowed = true; },
    queue: () => outbox.list({ limit: 8 }),
    seals,
    prepared: (address = toPeer) => raw.transaction(tx => outbox.readPrepared(tx, address)),
    timeline: () => raw.transaction(tx => tx.readConversationTimeline({ profileId, peerId, cursor: null, limit: 20, nowMs: 100 })),
    async snapshot(messageId = rootScope.rootMessageId, transform = item => item) {
      return raw.transaction(async tx => {
        const real = (await row(tx)).items.find(item => item.messageId === messageId);
        return readFriendsInteractiveHistorySnapshot(tx, { profileId, peerId, row: transform(real), limits: journal, requireCurrent: () => true });
      });
    },
    outgoingSnapshot: (messageId, localDeviceId) => raw.transaction(async tx => {
      const row = await tx.readConversationInteractiveItem({ profileId, peerId, messageId, direction: 'outgoing', nowMs: 100 });
      return readFriendsInteractiveHistorySnapshot(tx, { profileId, peerId, row, limits: journal, localDeviceId, requireCurrent: () => true });
    }),
    remove: () => raw.transaction(tx => tx.removeIncomingHistory({ profileId, peerId, messageId: rootScope.rootMessageId })),
    raw: callback => raw.transaction(callback),
    failWrite: value => { failPublication = value; },
    historyService() {
      const service = createFriendsHistoryService({ readIdentity: async () => ({ profileId }),
        openStore: async () => ({ transaction: callback => raw.transaction(callback), close: async () => {} }),
        mayRead: () => true, now: () => 100, messaging: { interactiveHistoryLimits: journal } });
      t.after(() => service.close());
      return service;
    },
    setCapability: value => { allowDefinitionV2 = value; },
    setOutgoingOrigin: value => { outgoingOrigin = value; },
    authorizeTarget: (deviceId, authorization) => authorizedTarget.set(deviceId, authorization),
    encryptions: () => encrypted,
    async reopen() { await raw.close(); raw = open('open'); },
  };
}

async function assertScopedProjection(t, native) {
  const f = await fixture(t, native);
  const body = { ...eventBody(poll), definition };
  const append = (envelopeId, event) => f.append(envelopeId, event, true);
  const message = { profileId, peerId, messageId: rootScope.rootMessageId };
  const isUnread = kind => f.raw(tx => tx.hasUnreadIncomingNotification({ ...message, kind }));
  const peerVote = { id: id(72), type: 'poll.vote', parents: [poll.id], actorProfileId: peerId, choiceId: optionB };
  assert.equal(await f.snapshot(), null);
  await assert.rejects(append(73, eventBody(peerVote, 2, poll.id)), definitionError);
  f.failWrite(true);
  await assert.rejects(append(71, body), /fixture history write failure/);
  assert.equal(await isUnread('interactive'), false);
  assert.equal(await f.snapshot(), null);
  assert.deepEqual(await f.raw(tx => tx.readConversationTimelineHead({ profileId, peerId })), { head: 0, inboxHead: 0 });
  assert.equal(await f.raw(tx => tx.getState('test-ratchet', id(71))), null);
  assert.equal(await f.raw(tx => tx.getState('friends-interactive-definition', `${profileId}.${peerId}.${rootScope.objectId}`)), null);
  f.failWrite(false);
  const created = await append(71, body);
  assert.equal(created.historyChanged, true);
  assert.deepEqual(created.notification, { messageId: message.messageId, kind: 'interactive' });
  await f.reopen();
  assert.equal(await isUnread('interactive'), true);
  assert.equal(await isUnread('attachment'), false);
  assert.equal(await f.raw(tx => tx.hasUnreadIncomingText(message)), false);
  assert.equal(await f.raw(tx => tx.markIncomingNotificationRead({ ...message, readReceiptFriendSinceMs: 60 })), false);
  assert.deepEqual(await f.raw(tx => tx.readIncomingUnread({ profileId, peerId })), { head: 1, readThrough: 0 });
  const replay = await append(71, body);
  assert.equal(replay.duplicate, true);
  assert.equal(replay.notification, undefined);
  const copy = await append(93, body);
  assert.equal(copy.historyChanged, undefined, 'the same root from another envelope has only one logical row');
  assert.equal(copy.notification, undefined);
  assert.deepEqual((await f.timeline()).items, [{ messageId: rootScope.rootMessageId, text: title, sequence: 1 }]);

  const voted = await append(73, eventBody(peerVote, 2, poll.id));
  assert.equal(voted.historyChanged, true);
  assert.equal(voted.notification, undefined);
  const ownVote = { id: id(74), type: 'poll.vote', parents: [poll.id], actorProfileId: profileId, choiceId: optionA };
  assert.deepEqual(await f.stage(eventBody(ownVote)), { status: 'staged', historyChanged: true });
  assert.deepEqual(await f.raw(tx => tx.readConversationTimelineHead({ profileId, peerId })), { head: 1, inboxHead: 1 });
  assert.equal(await f.raw(tx => tx.readConversationInteractiveHead({ profileId, peerId })), 2);
  const changes = after => f.raw(tx => tx.readConversationInteractiveUpdates({ profileId, peerId, after, limit: 1, nowMs: 100 }));
  const row = { messageId: rootScope.rootMessageId, text: title, sequence: 1 };
  assert.deepEqual(await changes(0), { items: [row], through: 1, hasMore: true });
  assert.deepEqual(await changes(1), { items: [row], through: 2, hasMore: false });
  const { options: viewOptions } = await f.snapshot();
  assert.deepEqual(viewOptions.map(({ label }) => label), labels.map(({ label }) => label));
  assert.ok(viewOptions.every(({ id }) => /^option-[0-9a-f]{64}$/.test(id)));
  const visible = { kind: 'poll', status: 'open', options: viewOptions, own: { status: 'choice', choiceId: viewOptions[0].id } };
  assert.deepEqual(await f.snapshot(), visible);
  assert.equal(await f.snapshot(rootScope.rootMessageId, row => ({ ...row, direction: 'outgoing' })), null);
  assert.equal(await f.snapshot(rootScope.rootMessageId, row => ({ ...row, text: 'wrong caption' })), null);
  const collisionScope = { ...rootScope, objectId: id(75), rootEventId: id(76) };
  await assert.rejects(f.append(77, { ...eventBody({ ...poll, id: collisionScope.rootEventId }, 1, null, collisionScope), definition }), definitionError);
  await assert.rejects(f.append(78, { ...body, definition: { ...definition, showInterim: true } }), definitionError);
  await assert.rejects(f.append(79, eventBody(poll)), definitionError);
  await assert.rejects(f.saveText(title), /reserved for an interactive event/);
  assert.deepEqual(await f.snapshot(), visible);

  const closed = { id: id(80), type: 'poll.close', actorProfileId: peerId, deviceRef: closeDeviceRef, parents: [peerVote.id, ownVote.id] };
  assert.equal((await append(81, eventBody(closed, 3, peerVote.id))).notification, undefined);
  assert.deepEqual(await f.snapshot(), { ...visible, status: 'closed', tally: { votingProfiles: 2, conflictingProfiles: 0,
    options: viewOptions.map(({ id }) => ({ choiceId: id, votes: 1 })) } });
  assert.equal(await f.remove(), true);
  assert.equal(await f.snapshot(), null);
  assert.deepEqual(await changes(2), { items: [], through: 3, hasMore: false });
  const deletedCopy = await append(94, body);
  assert.equal(deletedCopy.historyChanged, undefined);
  assert.equal(deletedCopy.notification, undefined);
  assert.equal(await isUnread('interactive'), false);
  assert.deepEqual((await f.timeline()).items, []);
}

test('authenticated root, admitted journal and exact directional history row produce only visible fields', t => assertScopedProjection(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('Windows SQLCipher reopens the admitted definition, exact row locator and own ballot', { skip: !nativePath },
  t => assertScopedProjection(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('the protected conversation service updates the exact live poll without appending another message', async t => {
  const f = await fixture(t, nativePath && createRequire(import.meta.url)(path.resolve(nativePath)));
  await f.append(90, { ...eventBody(poll), definition: { ...definition, showInterim: true } });
  const service = f.historyService();
  const initial = await service.conversation({ peerId });
  assert.equal(initial.status, 'ready');
  assert.equal(initial.items.length, 1);
  assert.equal(initial.items[0].messageId, rootScope.rootMessageId);
  assert.equal(initial.items[0].interactive.tally.votingProfiles, 0);
  assert.equal(typeof initial.updateCursor, 'string');

  const vote = { id: id(91), type: 'poll.vote', parents: [poll.id], actorProfileId: peerId, choiceId: optionA };
  await f.append(92, eventBody(vote, 2, poll.id));
  const read = cursor => service.readConversationUpdates({ peerId, token: initial.deliveryToken, cursor });
  const delta = await read(initial.updateCursor);
  assert.equal(delta.status, 'ready');
  assert.deepEqual(delta.items, []);
  assert.equal(delta.changedItems.length, 1);
  assert.equal(delta.changedItems[0].messageId, rootScope.rootMessageId);
  assert.equal(delta.changedItems[0].interactive.tally.votingProfiles, 1);
  assert.equal(delta.hasMore, false);
  assert.equal(delta.unreadFrom, undefined);
  const drained = await read(delta.updateCursor);
  assert.equal(drained.status, 'ready');
  assert.equal(drained.changedItems, undefined);
});

test('outgoing definition v2 requires an exact recipient capability both at stage and retry', async t => {
  const f = await fixture(t);
  const local = { ...poll, actorProfileId: profileId,
    closeDeviceRef: interactiveDeviceRef(toPeer.senderDeviceId, binding.recipientAuthorization) };
  const body = { ...eventBody(local, 1, null, localScope), definition };
  assert.deepEqual(await f.stage(body), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  assert.equal(await f.raw(tx => tx.getOutgoing(toPeer)), null);
  f.setCapability(true);
  assert.deepEqual(await f.stage(body), { status: 'staged', historyChanged: true });
  assert.deepEqual(await f.stage(body), { status: 'already-staged' });
  assert.equal(f.encryptions(), 1);
  assert.ok(await f.prepared());
  const second = { ...toPeer, envelopeId: id(98), recipientDeviceId: id(99) };
  f.authorizeTarget(second.recipientDeviceId, id(101));
  assert.deepEqual(await f.stage(body, second), { status: 'staged' });
  assert.deepEqual((await f.timeline()).items, [{ messageId: rootScope.rootMessageId, text: title,
    direction: 'outgoing', sentAtMs: 100, sequence: null, deliveryStatus: 'queued' }]);
  assert.equal((await f.timeline()).items.some(item => item.messageId === toPeer.envelopeId), false);
  assert.equal(await f.raw(tx => tx.removeOutgoingHistory({ profileId, peerId, messageId: rootScope.rootMessageId })), true);
  const third = { ...toPeer, envelopeId: id(102), recipientDeviceId: id(103) };
  f.authorizeTarget(third.recipientDeviceId, id(104));
  assert.deepEqual(await f.stage(body, third), { status: 'staged' });
  assert.deepEqual((await f.timeline()).items, []);
  f.setCapability(false);
  assert.equal(await f.prepared(), null);
  assert.deepEqual(await f.stage(body), { status: 'unavailable' });
  assert.equal(f.encryptions(), 3);
});

test('authenticated checklist labels and a shared mark conflict project without item or event IDs', async t => {
  const f = await fixture(t);
  const text = 'Shared **literal** checklist';
  const itemId = peerId;
  const create = { id: rootScope.rootEventId, type: 'checklist.create', parents: [], actorProfileId: peerId,
    items: [{ itemId, text: '<b>Checklist label</b>' }] };
  const created = await f.append(82, { ...eventBody(create), definition: { title: text } }, true);
  assert.deepEqual(created.notification, { messageId: rootScope.rootMessageId, kind: 'interactive' });
  const theirs = { id: id(83), type: 'checklist.mark', parents: [create.id], actorProfileId: peerId, itemId, checked: true };
  assert.equal((await f.append(84, eventBody(theirs, 2, create.id), true)).notification, undefined);
  const ours = { id: id(85), type: 'checklist.mark', parents: [create.id], actorProfileId: profileId, itemId, checked: false };
  assert.deepEqual(await f.stage(eventBody(ours)), { status: 'staged', historyChanged: true });
  const added = { id: id(86), type: 'checklist.add', parents: [theirs.id], actorProfileId: peerId, itemId: 'zz-fixture-live', text: 'New item' };
  await f.append(87, eventBody(added, 3, theirs.id));
  const checked = { id: id(88), type: 'checklist.mark', parents: [added.id], actorProfileId: peerId, itemId: added.itemId, checked: true };
  await f.append(89, eventBody(checked, 4, added.id));
  const snapshot = await f.snapshot();
  assert.ok(snapshot.items.every(({ id }) => /^item-[0-9a-f]{64}$/.test(id)));
  assert.deepEqual(snapshot, { kind: 'checklist', status: 'ready', items: [
    { id: snapshot.items[0].id, label: { status: 'value', text: '<b>Checklist label</b>' }, mark: 'conflict' },
    { id: snapshot.items[1].id, label: { status: 'value', text: 'New item' }, mark: 'checked' },
  ] });
});

test('only the admitted immutable interim-result policy permits an open tally', async t => {
  const f = await fixture(t);
  await f.append(90, { ...eventBody(poll), definition: { ...definition, showInterim: true } });
  const vote = { id: id(91), type: 'poll.vote', parents: [poll.id], actorProfileId: peerId, choiceId: optionA };
  await f.append(92, eventBody(vote, 2, poll.id));
  const snapshot = await f.snapshot();
  assert.equal(snapshot.own, undefined);
  assert.deepEqual(snapshot.tally, { options: snapshot.options.map(({ id }, index) => ({ choiceId: id, votes: index === 0 ? 1 : 0 })),
    votingProfiles: 1, conflictingProfiles: 0 });
});

async function authorPollAction(t, native) {
  const f = await fixture(t, native);
  await outgoing.initializeOriginalIndexEra(f.storage, profileId);
  await f.append(130, { ...eventBody(poll), definition });
  const { options: view } = await f.snapshot();
  const vote = { kind: 'vote', choiceId: view[0].id };
  const unavailable = { status: 'unavailable' };
  const staged = { status: 'staged', historyChanged: true };
  assert.deepEqual(await f.stageAction(vote), unavailable, 'legacy peer capability');
  f.setCapability(true);
  assert.deepEqual(await f.stageAction(vote, { direction: 'outgoing' }), unavailable);
  assert.deepEqual(await f.stageAction(vote, { expectedPairRevision: 2 }), unavailable);
  assert.deepEqual(await f.stageAction({ kind: 'vote', choiceId: `option-${id(80)}` }), unavailable);
  await assert.rejects(f.stageAction({ ...vote, eventId: id(80) }), { code: 'DM_INTERACTIVE_OUTBOX_INVALID' });
  assert.equal(f.encryptions(), 0);

  const alternate = id(131);
  f.authorizeTarget(alternate, id(132));
  const targetDeviceIds = [toPeer.recipientDeviceId, alternate];
  const guarded = { targetDeviceIds, requireCurrent: () => f.encryptions() < 2 };
  assert.deepEqual(await f.stageAction(vote, guarded), unavailable);
  assert.equal(f.encryptions(), 2);
  assert.equal((await f.snapshot()).own, undefined);
  assert.deepEqual(await f.queue(), { items: [], nextCursor: null });
  assert.equal(await f.raw(tx => tx.getState('test-out-ratchet', 'counter')), null);
  assert.equal(await f.raw(tx => tx.readConversationInteractiveHead({ profileId, peerId })), 0);

  assert.deepEqual(await f.stageAction(vote, { targetDeviceIds }), staged);
  const seals = f.seals.slice(-2);
  assert.deepEqual(seals[0].body, seals[1].body);
  assert.notEqual(seals[0].address.envelopeId, seals[1].address.envelopeId);
  assert.equal(seals[0].body.writerSequence, 1);
  assert.deepEqual(seals[0].body.event.parents, [poll.id]);
  assert.equal(seals[0].body.event.choiceId, optionA);
  assert.deepEqual((await f.snapshot()).own, { status: 'choice', choiceId: view[0].id });
  assert.equal((await f.queue()).items.length, 2);
  assert.equal(await f.raw(tx => tx.readConversationInteractiveHead({ profileId, peerId })), 1);
  const originals = () => f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
    { peerId, category: 'poll' }));
  assert.equal((await originals()).sources[0].source.body.event.id, seals[0].body.event.id,
    'a locally authored vote on the authenticated incoming root remains an indexed transfer source');

  await f.reopen();
  assert.deepEqual(await f.stageAction({ kind: 'vote', choiceId: null }), staged);
  const prior = seals[0].body.event.id;
  const withdrawal = f.seals.at(-1).body;
  assert.equal(withdrawal.writerSequence, 2);
  assert.equal(withdrawal.previousWriterEventId, prior);
  assert.deepEqual(withdrawal.event.parents, [poll.id, prior].sort());
  assert.deepEqual((await f.snapshot()).own, { status: 'withdrawn' });
  assert.equal(await f.remove(), true);
  assert.equal((await originals()).sources.length, 0, 'deleting the peer root hides its local vote sources');
  assert.equal(await f.raw(tx => f.outbox.readLocalAuthoredSource(tx,
    { peerId, objectId: rootScope.objectId, eventId: prior })), null,
  'an already queued sibling job loses its source after local deletion');
  assert.deepEqual(await f.stageAction(vote), unavailable);
  assert.equal(f.encryptions(), 5);
}

test('a user vote fans out once and rolls back journal, history and every seal on late lease loss', t => authorPollAction(t));
test('native SQLCipher preserves protected vote fanout and withdrawal after reopen', { skip: !nativePath },
  t => authorPollAction(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('the protected writer rejects a vote after the displayed poll acquires a missing dependency', async t => {
  const f = await fixture(t);
  f.setCapability(true);
  await f.append(160, { ...eventBody(poll), definition });
  const action = { kind: 'vote', choiceId: (await f.snapshot()).options[0].id };
  const early = { id: id(161), type: 'poll.vote', parents: [poll.id, id(162)], actorProfileId: peerId, choiceId: optionA };
  const incomplete = await f.append(163, eventBody(early, 2, poll.id), true);
  assert.equal(incomplete.notification, undefined);
  assert.equal((await f.snapshot()).partial, true);
  assert.deepEqual(await f.stageAction(action), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
});

test('native SQLCipher rolls back a vote if selection retires after the protected callback settles', { skip: !nativePath }, async t => {
  const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)));
  f.setCapability(true);
  await f.append(164, { ...eventBody(poll), definition });
  f.retireAtCommit();
  assert.deepEqual(await f.stageAction({ kind: 'vote', choiceId: (await f.snapshot()).options[0].id }), { status: 'unavailable' });
  assert.equal(f.encryptions(), 1);
  assert.deepEqual(await f.queue(), { items: [], nextCursor: null });
  assert.equal(await f.raw(tx => tx.getState('test-out-ratchet', 'counter')), null);
  assert.equal((await f.snapshot()).own, undefined);
});

test('the author can vote on the exact outgoing history row until it is deleted', async t => {
  const f = await fixture(t);
  f.setCapability(true);
  const local = { ...poll, actorProfileId: profileId,
    closeDeviceRef: interactiveDeviceRef(toPeer.senderDeviceId, binding.recipientAuthorization) };
  await f.stage({ ...eventBody(local, 1, null, localScope), definition });
  const snapshot = () => f.raw(async tx => {
    const row = await tx.readConversationInteractiveItem({ profileId, peerId, messageId: localScope.rootMessageId,
      direction: 'outgoing', nowMs: 100 });
    return readFriendsInteractiveHistorySnapshot(tx, { profileId, peerId, row, limits: journal, requireCurrent: () => true });
  });
  const vote = { kind: 'vote', choiceId: (await snapshot()).options[1].id };
  assert.deepEqual(await f.stageAction(vote), { status: 'unavailable' });
  assert.deepEqual(await f.stageAction(vote, { direction: 'outgoing' }), { status: 'staged', historyChanged: true });
  assert.deepEqual((await snapshot()).own, { status: 'choice', choiceId: vote.choiceId });
  assert.equal(f.seals.at(-1).body.previousWriterEventId, local.id);
  assert.equal(f.seals.at(-1).body.writerSequence, 2);
  assert.equal(await f.raw(tx => tx.removeOutgoingHistory({ profileId, peerId, messageId: localScope.rootMessageId })), true);
  assert.deepEqual(await f.stageAction(vote, { direction: 'outgoing' }), { status: 'unavailable' });
  assert.equal(f.encryptions(), 2);
});

test('a checklist mark resolves the exact item incarnation and its observed conflict heads', async t => {
  const f = await fixture(t);
  await outgoing.initializeOriginalIndexEra(f.storage, profileId);
  f.setCapability(true);
  const a = 'item-a';
  const b = 'item-b';
  const root = { id: rootScope.rootEventId, type: 'checklist.create', parents: [], actorProfileId: peerId,
    items: [{ itemId: a, text: 'A' }, { itemId: b, text: 'B' }] };
  await f.append(141, { ...eventBody(root), definition: { title: 'Checklist' } });
  const { items: original } = await f.snapshot();
  const theirs = { id: id(143), type: 'checklist.mark', parents: [root.id], actorProfileId: peerId, itemId: b, checked: true };
  await f.append(142, eventBody(theirs, 2, root.id));
  const ours = { id: id(144), type: 'checklist.mark', parents: [root.id], actorProfileId: profileId, itemId: b, checked: false };
  await f.stage(eventBody(ours));
  assert.equal((await f.snapshot()).items[1].mark, 'conflict');
  const remove = { id: id(146), type: 'checklist.remove', parents: [theirs.id], actorProfileId: peerId, itemId: a };
  await f.append(147, eventBody(remove, 3, theirs.id));
  assert.deepEqual((await f.snapshot()).items.map(item => item.id), [original[1].id]);
  assert.deepEqual(await f.stageAction({ kind: 'mark', itemId: original[0].id, checked: true }), { status: 'unavailable' });
  assert.deepEqual(await f.stageAction({ kind: 'mark', itemId: original[1].id, checked: true }), { status: 'staged', historyChanged: true });
  const marked = f.seals.at(-1).body;
  assert.equal(marked.previousWriterEventId, ours.id);
  assert.deepEqual(marked.event.parents, [root.id, ours.id, theirs.id].sort());
  assert.equal(marked.event.itemId, b);
  assert.equal((await f.snapshot()).items[0].mark, 'checked');
  const saved = await f.raw(tx => f.outbox.listLocalAuthoredSourcesFromTransaction(tx,
    { peerId, category: 'checklist' }));
  assert.deepEqual(saved.sources.map(entry => entry.source.body.event.type), ['checklist.mark', 'checklist.mark'],
    'local marks on the original peer checklist remain exact indexed transfer sources');
});

async function assertAtomicCreate(t, native) {
  const f = await fixture(t, native);
  const draft = { kind: 'poll', title: 'Lunch?', options: ['Now', 'Later'], showInterim: false };
  const alternate = id(170);
  f.authorizeTarget(alternate, id(171));
  const targetDeviceIds = [toPeer.recipientDeviceId, alternate];
  assert.deepEqual(await f.stageCreate(draft, { targetDeviceIds }), { status: 'unavailable' });
  f.setCapability(true);
  f.retireAtCommit();
  assert.deepEqual(await f.stageCreate(draft, { targetDeviceIds }), { status: 'unavailable' });
  assert.equal(f.encryptions(), 2);
  assert.equal(await f.timeline(), null);
  assert.deepEqual((await f.queue()).items, []);
  assert.equal(await f.raw(tx => tx.getState('test-out-ratchet', 'counter')), null);
  f.restoreCommitLease();
  assert.deepEqual(await Promise.all([f.stageCreate(draft, { targetDeviceIds }), f.stageCreate(draft, { targetDeviceIds })]),
    [{ status: 'staged', historyChanged: true }, { status: 'already-staged' }]);
  const [left, right] = f.seals.slice(-2);
  assert.notEqual(left.address.envelopeId, right.address.envelopeId);
  assert.deepEqual(left.body, right.body);
  const { body } = left;
  assert.equal(body.event.id, body.rootEventId);
  assert.equal(body.event.closeDeviceRef, interactiveDeviceRef(toPeer.senderDeviceId, binding.recipientAuthorization));
  assert.deepEqual(body.event.options, body.definition.labels.map(({ optionId }) => optionId));
  const { items } = await f.timeline();
  assert.equal(items.length, 1);
  assert.equal(items[0].messageId, body.rootMessageId);
  assert.equal(items[0].text, draft.title);

  await f.reopen();
  assert.deepEqual(await f.stageCreate(draft, { expiresAtMs: 300 }), { status: 'already-staged' });
  assert.deepEqual(await f.stageCreate({ ...draft, showInterim: true }), { status: 'unavailable' });
  assert.equal(await f.raw(tx => tx.removeOutgoingHistory({ profileId, peerId, messageId: body.rootMessageId })), true);
  assert.deepEqual(await f.stageCreate(draft), { status: 'already-staged' });
  assert.deepEqual((await f.timeline()).items, []);
  assert.equal(f.encryptions(), 4);
}

test('creating one poll commits all device copies and an exact durable replay decision', t => assertAtomicCreate(t));
test('native SQLCipher rolls back creation at commit and reopens its accepted operation', { skip: !nativePath },
  t => assertAtomicCreate(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('a poll author closes the observed ballot cut only with the designated writer incarnation', async t => {
  const f = await fixture(t);
  f.setCapability(true);
  const draft = { kind: 'poll', title: 'Lunch?', options: ['Now', 'Later'], showInterim: false };
  await f.stageCreate(draft);
  const { event, objectId, rootMessageId, rootEventId, authorProfileId } = f.seals[0].body;
  const scope = { objectId, rootMessageId, rootEventId, authorProfileId };
  const selection = { messageId: rootMessageId, direction: 'outgoing' };
  const own = await f.outgoingSnapshot(rootMessageId, toPeer.senderDeviceId);
  assert.equal(own.canClose, true);
  assert.equal((await f.outgoingSnapshot(rootMessageId, id(172))).canClose, undefined);
  assert.equal((await f.outgoingSnapshot(rootMessageId)).canClose, undefined);
  await f.stageAction({ kind: 'vote', choiceId: own.options[0].id }, selection);
  const ownVote = f.seals.at(-1).body.event;
  const peerVote = { id: id(173), type: 'poll.vote', parents: [rootEventId], actorProfileId: peerId, choiceId: event.options[1] };
  await f.append(174, eventBody(peerVote, 1, null, scope));

  f.setOutgoingOrigin(id(175));
  assert.deepEqual(await f.stageAction({ kind: 'close' }, selection), { status: 'unavailable' });
  f.setOutgoingOrigin(binding.recipientAuthorization);
  assert.deepEqual(await f.stageAction({ kind: 'close' }, selection), { status: 'staged', historyChanged: true });
  const close = f.seals.at(-1).body;
  assert.deepEqual(close.event.parents, [rootEventId, ownVote.id, peerVote.id].sort());
  assert.equal(close.event.deviceRef, event.closeDeviceRef);
  const closed = await f.outgoingSnapshot(rootMessageId, toPeer.senderDeviceId);
  assert.equal(closed.status, 'closed');
  assert.equal(closed.canClose, undefined);
  assert.equal(closed.tally.votingProfiles, 2);
  assert.deepEqual(await f.stageAction({ kind: 'close' }, selection), { status: 'unavailable' });
});

test('a checklist author adds, renames, and removes exact items with stable local handles', async t => {
  const f = await fixture(t);
  f.setCapability(true);
  const entered = ['Coat', 'Phone', 'Tent'];
  assert.deepEqual(await f.stageCreate({ kind: 'checklist', title: 'Packing', items: entered }),
    { status: 'staged', historyChanged: true });
  const { rootMessageId: messageId } = f.seals[0].body;
  const selection = { messageId, direction: 'outgoing' };
  assert.equal((await f.outgoingSnapshot(messageId)).canEdit, true);
  assert.deepEqual((await f.outgoingSnapshot(messageId)).items.map(item => item.label.text), entered);
  await f.stageAction({ kind: 'add', text: 'Boots' }, selection);
  assert.deepEqual((await f.outgoingSnapshot(messageId)).items.map(item => item.label.text), [...entered, 'Boots']);
  const added = f.seals.at(-1).body.event;
  const itemId = (await f.outgoingSnapshot(messageId)).items.find(item => item.label.text === 'Boots').id;
  await f.stageAction({ kind: 'rename', itemId, text: 'Walking boots' }, selection);
  const renamed = f.seals.at(-1).body.event;
  assert.equal(renamed.itemId, added.itemId);
  assert.ok(renamed.parents.includes(added.id));
  assert.equal((await f.outgoingSnapshot(messageId)).items.find(item => item.id === itemId).label.text, 'Walking boots');
  await f.stageAction({ kind: 'remove', itemId }, selection);
  const removed = f.seals.at(-1).body.event;
  assert.deepEqual(removed.parents, [added.id, renamed.id].sort());
  assert.deepEqual(await f.stageAction({ kind: 'rename', itemId, text: 'Wrong item' }, selection), { status: 'unavailable' });
  assert.deepEqual((await f.outgoingSnapshot(messageId)).items.map(item => item.label.text), entered);

  const incomingChecklist = { id: rootScope.rootEventId, type: 'checklist.create', parents: [], actorProfileId: peerId,
    items: [{ itemId: 'their item', text: 'Their item' }] };
  await f.append(176, { ...eventBody(incomingChecklist), definition: { title: 'Their checklist' } });
  const incoming = await f.snapshot();
  assert.equal(incoming.canEdit, undefined);
  assert.deepEqual(await f.stageAction({ kind: 'add', text: 'Unauthorized item' }), { status: 'unavailable' });
  assert.deepEqual(await f.stageAction({ kind: 'remove', itemId: incoming.items[0].id }), { status: 'unavailable' });
  assert.equal(f.encryptions(), 4);
});

test('creation bounds and canonical payload limits reject oversized protected drafts', async t => {
  const f = await fixture(t);
  const draft = { kind: 'checklist', title: 'Packing', items: ['Coat'] };
  f.setCapability(true);
  const invalid = { code: 'DM_INTERACTIVE_OUTBOX_INVALID' };
  await assert.rejects(f.stageCreate(draft, { operationId: '1'.repeat(32) + '\n' }), invalid);
  await assert.rejects(f.stageCreate({ ...draft, title: 'x'.repeat(301) }), invalid);
  await assert.rejects(f.stageCreate({ ...draft, items: Array(101).fill('Coat') }), invalid);
  const poll = { kind: 'poll', title: 'Lunch?', options: ['Now', '🍎'.repeat(101)], showInterim: false };
  await assert.rejects(f.stageCreate(poll), invalid);
  assert.deepEqual(await f.stageCreate({ ...draft, items: Array(12).fill('木'.repeat(300)) }), { status: 'unavailable' });
  assert.deepEqual(await f.stageCreate({ ...poll, options: ['Now', '🍎'.repeat(100)] }), { status: 'staged', historyChanged: true });
  assert.equal(f.encryptions(), 1);
});
