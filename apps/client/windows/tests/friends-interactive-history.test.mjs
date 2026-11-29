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

const { acceptDiscoveredDMEnvelope, encodeDMText } = delivery;
const { encodeDMInteractiveEnvelope, decodeDMInteractiveEnvelope, interactiveDeviceRef } = frame;
const { createDMInteractiveReceiver } = incoming;
const { createDMInteractiveOutbox } = outgoing;
const { readFriendsInteractiveHistorySnapshot } = history;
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
      return [...pending].filter(([key]) => key.startsWith(prefix) && (!before || key < prefix + before))
        .sort(([left], [right]) => (right > left) - (right < left)).slice(0, limit)
        .map(([key, bytes]) => [key.slice(prefix.length), Buffer.from(bytes)]);
    },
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
  let failReservation = false;
  let allowDefinitionV2 = false;
  let encrypted = 0;
  const storage = { transaction: callback => raw.transaction(tx => callback(Object.freeze({ ...tx,
    async decryptMessage(address, bytes) {
      assert.deepEqual(address, { ...fromPeer, envelopeId: address.envelopeId });
      assert.equal(bytes[0], 0x7a);
      await tx.putState('test-ratchet', address.envelopeId, Buffer.of(1));
      return Buffer.from(bytes.subarray(1));
    },
    async encryptReceipt() { return Buffer.from([2, 3]); },
    async encryptMessage() { encrypted++; return Buffer.from([2, 4]); },
    async reserveIncomingInteractive(...input) {
      if (failReservation) throw new Error('fixture reservation failure');
      await tx.reserveIncomingInteractive(...input);
    },
  }))) };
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
    authorizePeer: () => ({ originAuthorization: binding.recipientAuthorization,
      recipientAuthorization: binding.originAuthorization, allowDefinitionV2 }) });
  t.after(async () => {
    await raw.close();
    dbKey.fill(0);
    if (directory) await fs.rm(directory, { recursive: true, force: true });
  });
  const receive = (address, bytes) => acceptDiscoveredDMEnvelope({ address, ciphertext: wrap(bytes), storage, interactive: receiver });
  const row = tx => tx.readIncomingHistory({ profileId, peerId, cursor: null, limit: 20 });
  return {
    append: (envelopeId, body) => receive(incomingAddress(envelopeId), encodeDMInteractiveEnvelope(incomingAddress(envelopeId), body, binding)),
    saveText: (text, messageId = rootScope.rootMessageId) => receive(incomingAddress(70), encodeDMText(incomingAddress(70), messageId, text)),
    stage: (body, address = toPeer) => outbox.stage({ address, body, expiresAtMs: 200 }),
    prepared: (address = toPeer) => raw.transaction(tx => outbox.readPrepared(tx, address)),
    async snapshot(messageId = rootScope.rootMessageId, transform = item => item) {
      return raw.transaction(async tx => {
        const real = (await row(tx)).items.find(item => item.messageId === messageId);
        return readFriendsInteractiveHistorySnapshot(tx, { profileId, peerId, row: transform(real), limits: journal, requireCurrent: () => true });
      });
    },
    remove: () => raw.transaction(tx => tx.removeIncomingHistory({ profileId, peerId, messageId: rootScope.rootMessageId })),
    raw: callback => raw.transaction(callback),
    failWrite: value => { failReservation = value; },
    setCapability: value => { allowDefinitionV2 = value; },
    encryptions: () => encrypted,
    async reopen() { await raw.close(); raw = open('open'); },
  };
}

async function assertScopedProjection(t, native) {
  const f = await fixture(t, native);
  const body = { ...eventBody(poll), definition };
  await f.saveText(title);
  assert.equal(await f.snapshot(), null);
  f.failWrite(true);
  await assert.rejects(f.append(71, body), /fixture reservation failure/);
  assert.equal(await f.snapshot(), null);
  assert.equal(await f.raw(tx => tx.getState('test-ratchet', id(71))), null);
  assert.equal(await f.raw(tx => tx.getState('friends-interactive-definition', `${profileId}.${peerId}.${rootScope.objectId}`)), null);
  f.failWrite(false);
  await f.append(71, body);
  await f.reopen();

  const peerVote = { id: id(72), type: 'poll.vote', parents: [poll.id], actorProfileId: peerId, choiceId: optionB };
  await f.append(73, eventBody(peerVote, 2, poll.id));
  const ownVote = { id: id(74), type: 'poll.vote', parents: [poll.id], actorProfileId: profileId, choiceId: optionA };
  assert.deepEqual(await f.stage(eventBody(ownVote)), { status: 'staged' });
  const viewOptions = labels.map(({ label }, index) => ({ id: `option-${index}`, label }));
  const visible = { kind: 'poll', status: 'open', options: viewOptions, own: { status: 'choice', choiceId: 'option-0' } };
  assert.deepEqual(await f.snapshot(), visible);
  assert.equal(await f.snapshot(rootScope.rootMessageId, row => ({ ...row, direction: 'outgoing' })), null);
  assert.equal(await f.snapshot(rootScope.rootMessageId, row => ({ ...row, text: 'wrong caption' })), null);
  const collisionScope = { ...rootScope, objectId: id(75), rootEventId: id(76) };
  await assert.rejects(f.append(77, { ...eventBody({ ...poll, id: collisionScope.rootEventId }, 1, null, collisionScope), definition }), definitionError);
  await assert.rejects(f.append(78, { ...body, definition: { ...definition, showInterim: true } }), definitionError);
  await assert.rejects(f.append(79, eventBody(poll)), definitionError);
  assert.deepEqual(await f.snapshot(), visible);

  const closed = { id: id(80), type: 'poll.close', actorProfileId: peerId, deviceRef: closeDeviceRef, parents: [peerVote.id, ownVote.id] };
  await f.append(81, eventBody(closed, 3, peerVote.id));
  assert.deepEqual(await f.snapshot(), { ...visible, status: 'closed', tally: { votingProfiles: 2, conflictingProfiles: 0,
    options: [{ choiceId: 'option-0', votes: 1 }, { choiceId: 'option-1', votes: 1 }] } });
  assert.equal(await f.remove(), true);
  assert.equal(await f.snapshot(), null);
}

test('authenticated root, admitted journal and exact directional history row produce only visible fields', t => assertScopedProjection(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('Windows SQLCipher reopens the admitted definition, exact row locator and own ballot', { skip: !nativePath },
  t => assertScopedProjection(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('outgoing definition v2 requires an exact recipient capability both at stage and retry', async t => {
  const f = await fixture(t);
  const local = { ...poll, actorProfileId: profileId,
    closeDeviceRef: interactiveDeviceRef(toPeer.senderDeviceId, binding.recipientAuthorization) };
  const body = { ...eventBody(local, 1, null, localScope), definition };
  assert.deepEqual(await f.stage(body), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  assert.equal(await f.raw(tx => tx.getOutgoing(toPeer)), null);
  f.setCapability(true);
  assert.deepEqual(await f.stage(body), { status: 'staged' });
  assert.deepEqual(await f.stage(body), { status: 'already-staged' });
  assert.equal(f.encryptions(), 1);
  assert.ok(await f.prepared());
  f.setCapability(false);
  assert.equal(await f.prepared(), null);
  assert.deepEqual(await f.stage(body), { status: 'unavailable' });
  assert.equal(f.encryptions(), 1);
});

test('authenticated checklist labels and a shared mark conflict project without item or event IDs', async t => {
  const f = await fixture(t);
  const text = 'Shared **literal** checklist';
  const itemId = peerId;
  const create = { id: rootScope.rootEventId, type: 'checklist.create', parents: [], actorProfileId: peerId,
    items: [{ itemId, text: '<b>Checklist label</b>' }] };
  await f.saveText(text);
  await f.append(82, { ...eventBody(create), definition: { title: text } });
  const theirs = { id: id(83), type: 'checklist.mark', parents: [create.id], actorProfileId: peerId, itemId, checked: true };
  await f.append(84, eventBody(theirs, 2, create.id));
  const ours = { id: id(85), type: 'checklist.mark', parents: [create.id], actorProfileId: profileId, itemId, checked: false };
  assert.deepEqual(await f.stage(eventBody(ours)), { status: 'staged' });
  const added = { id: id(86), type: 'checklist.add', parents: [theirs.id], actorProfileId: peerId, itemId: 'zz-fixture-live', text: 'New item' };
  await f.append(87, eventBody(added, 3, theirs.id));
  const checked = { id: id(88), type: 'checklist.mark', parents: [added.id], actorProfileId: peerId, itemId: added.itemId, checked: true };
  await f.append(89, eventBody(checked, 4, added.id));
  assert.deepEqual(await f.snapshot(), { kind: 'checklist', status: 'ready', items: [
    { id: 'item-0', label: { status: 'value', text: '<b>Checklist label</b>' }, mark: 'conflict' },
    { id: 'item-1', label: { status: 'value', text: 'New item' }, mark: 'checked' },
  ] });
});

test('only the admitted immutable interim-result policy permits an open tally', async t => {
  const f = await fixture(t);
  await f.saveText(title);
  await f.append(90, { ...eventBody(poll), definition: { ...definition, showInterim: true } });
  const vote = { id: id(91), type: 'poll.vote', parents: [poll.id], actorProfileId: peerId, choiceId: optionA };
  await f.append(92, eventBody(vote, 2, poll.id));
  const snapshot = await f.snapshot();
  assert.equal(snapshot.own, undefined);
  assert.deepEqual(snapshot.tally, { options: [{ choiceId: 'option-0', votes: 1 }, { choiceId: 'option-1', votes: 0 }],
    votingProfiles: 1, conflictingProfiles: 0 });
});
