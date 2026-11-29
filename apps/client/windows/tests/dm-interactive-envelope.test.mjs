import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import envelope from '../electron/dm-interactive-envelope.cjs';
import admission from '../electron/dm-interactive-receive.cjs';
import transaction from '../electron/dm-transactional-state.cjs';
import delivery from '../electron/dm-message-delivery.cjs';

const { encodeDMInteractiveEnvelope, decodeDMInteractiveEnvelope, interactiveDeviceRef } = envelope;
const { createDMInteractiveReceiver } = admission;
const { DMTransactionalState } = transaction;
const { acceptDiscoveredDMEnvelope, encodeDMText, receiveDMText, acceptDMReceipt } = delivery;
const id = value => value.toString(16).padStart(64, '0');
const profileId = id(1);
const peerId = id(2);
const address = { envelopeId: id(3), senderProfileId: peerId, senderDeviceId: id(4), recipientProfileId: profileId, recipientDeviceId: id(5) };
const scope = { profileId, peerId, objectId: id(6), rootMessageId: id(7), rootEventId: id(8), authorProfileId: peerId };
const binding = { originAuthorization: id(9), recipientAuthorization: id(10), maxPayloadBytes: 4096 };
const alternate = { ...address, senderDeviceId: id(11) };
const alternateBinding = { ...binding, originAuthorization: id(12) };
const closeDeviceRef = interactiveDeviceRef(address.senderDeviceId, binding.originAuthorization);
const root = { id: scope.rootEventId, type: 'poll.create', parents: [], actorProfileId: peerId, options: ['x', 'y'], closeDeviceRef };
const payloadError = { code: 'DM_INTERACTIVE_ENVELOPE_INVALID' };
const admissionError = { code: 'DM_INTERACTIVE_ADMISSION_INVALID' };
const limits = { maxPayloadBytes: binding.maxPayloadBytes, maxEnvelopeRecords: 20, maxAdmissionBytes: 8192,
  journal: { maxEventBytes: 2048, maxEvents: 32, maxJournalBytes: 8192 } };

const vote = (eventId, choiceId, parents = [root.id]) => ({ id: eventId, type: 'poll.vote', parents, actorProfileId: peerId, choiceId });
const body = (event, writerSequence = 1, previousWriterEventId = null) => ({ objectId: scope.objectId,
  rootMessageId: scope.rootMessageId, rootEventId: scope.rootEventId, authorProfileId: scope.authorProfileId,
  writerSequence, previousWriterEventId, event });
const addressed = (envelopeId, sender = address) => ({ ...sender, envelopeId: id(envelopeId) });
const encode = (target, input, authorization = binding) => encodeDMInteractiveEnvelope(target, input, authorization);
const wrap = bytes => Buffer.concat([Buffer.of(0x7a), bytes]);

test('interactive codec enforces versioned canonical bytes, exact address and verified authentications', () => {
  const input = body(root);
  const encoded = encode(address, input);
  const raw = JSON.parse(encoded);
  assert.equal(raw.kind, 'friends-interactive');
  assert.equal(raw.version, 1);
  assert.deepEqual(decodeDMInteractiveEnvelope(address, encoded, binding), input);
  assert.throws(() => decodeDMInteractiveEnvelope({ ...address, envelopeId: id(20) }, encoded, binding), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(alternate, encoded, binding), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(address, encoded, alternateBinding), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(address, encoded, { ...binding, recipientAuthorization: id(20) }), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(address, encoded, { ...binding, maxPayloadBytes: encoded.length - 1 }), payloadError);
  assert.throws(() => encodeDMInteractiveEnvelope(address, input, { ...binding, maxPayloadBytes: encoded.length - 1 }), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(address, Buffer.from(`{"version":1,${encoded.toString().slice(1)}`), binding), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(address, Buffer.from(JSON.stringify({ ...raw, extra: 1 })), binding), payloadError);
  assert.throws(() => decodeDMInteractiveEnvelope(address, Buffer.from(JSON.stringify({ ...raw, version: 2 })), binding), payloadError);
  assert.throws(() => encodeDMInteractiveEnvelope(address, { ...input, event: { ...root, extra: 1 } }, binding), payloadError);
});

test('codec binds the event actor, writer predecessor, root and close incarnation', () => {
  const choice = vote(id(20), 'x');
  assert.throws(() => encode(address, body({ ...choice, actorProfileId: profileId })), payloadError);
  assert.throws(() => encode(address, body(choice, 2, id(21))), payloadError);
  assert.throws(() => encode(address, body(choice, 1, root.id)), payloadError);
  assert.throws(() => encode(address, body({ ...choice, parents: [choice.id] })), payloadError);
  assert.throws(() => encode(address, { ...body(root), rootEventId: id(21) }), payloadError);
  const closer = { id: id(22), parents: [root.id], type: 'poll.close', actorProfileId: peerId, deviceRef: closeDeviceRef };
  assert.throws(() => encode(alternate, body(closer), alternateBinding), payloadError);
  assert.deepEqual(decodeDMInteractiveEnvelope(address, encode(address, body(closer, 2, root.id)), binding).event, closer);
});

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

async function fixture(t, native, caps = limits) {
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-interactive-admission-'));
  const database = directory && path.join(directory, 'journal.db');
  const key = Buffer.alloc(32, 51);
  const rows = new Map();
  const open = mode => new DMTransactionalState(native ? native.open(database, key, mode) : memoryConnection(rows), profileId);
  let store = open('initialize');
  let decryptions = 0;
  let validPeer = true;
  let current = true;
  let failWrite = false;
  let definition = { scope, kind: 'poll', options: root.options, closeDeviceRef };
  const storage = { transaction: work => store.transaction(tx => work(Object.freeze({ ...tx,
    async decryptMessage(target, bytes) {
      if (target.senderProfileId !== peerId || bytes[0] !== 0x7a) throw new Error('fixture authenticated session rejected wire');
      await tx.putState('test-ratchet', target.envelopeId, Buffer.of(1));
      decryptions++;
      return Buffer.from(bytes.subarray(1));
    },
    async reserveIncomingInteractive(target, marker) {
      if (failWrite) throw new Error('fixture envelope write failed');
      await tx.reserveIncomingInteractive(target, marker);
    },
  }))) };
  const receiver = createDMInteractiveReceiver({ profileId, limits: caps, requireCurrent: () => current,
    authorizePeer: async ({ address: target }) => {
      if (!validPeer || target.senderProfileId !== peerId || target.recipientDeviceId !== address.recipientDeviceId) return null;
      if (target.senderDeviceId === address.senderDeviceId) return binding;
      if (target.senderDeviceId === alternate.senderDeviceId) return alternateBinding;
      return null;
    },
    resolveObject: async ({ profileId, peerId, objectId }) => profileId === scope.profileId && peerId === scope.peerId &&
      objectId === scope.objectId ? definition : null,
    storage,
  });
  const receive = (target, ciphertext, handlers = { interactive: receiver }) =>
    acceptDiscoveredDMEnvelope({ address: target, ciphertext, storage, ...handlers });
  t.after(async () => {
    await store.close();
    key.fill(0);
    if (directory) await fs.rm(directory, { recursive: true, force: true });
  });
  return { ...receiver, receive, storage, decryptions: () => decryptions, transaction: work => store.transaction(work),
    revoke: () => { current = false; }, denyPeer: () => { validPeer = false; }, setFailWrite: value => { failWrite = value; },
    setDefinition: value => { definition = value; },
    async reopen() { await store.close(); store = open('open'); },
    ratchet: target => store.transaction(tx => tx.getState('test-ratchet', target.envelopeId)),
    append: (target, input, authorization = binding) => receive(target, wrap(encode(target, input, authorization))),
  };
}

async function atomicAndReopen(t, native) {
  const f = await fixture(t, native);
  const first = addressed(30);
  const packet = wrap(encode(first, body(root)));
  await assert.rejects(f.receive(first, packet, {}), /no matching message or outgoing receipt/);
  assert.equal(await f.ratchet(first), null);
  f.setFailWrite(true);
  await assert.rejects(f.receive(first, packet), /fixture envelope write failed/);
  assert.equal(await f.read(scope), null);
  assert.equal(await f.ratchet(first), null);
  f.setFailWrite(false);
  assert.equal((await f.receive(first, packet)).projection.status, 'open');
  assert.deepEqual(await f.ratchet(first), Buffer.of(1));
  await f.reopen();
  assert.equal((await f.receive(first, packet)).duplicate, true);
  await assert.rejects(f.receive(first, packet, {}), /interactive envelope/);
  assert.equal(f.decryptions(), 3);
  await assert.rejects(f.receive(first, Buffer.concat([packet, Buffer.of(1)])), admissionError);
  assert.equal(f.decryptions(), 3);
  const text = wrap(encodeDMText(first, id(35), 'conflicting text'));
  const attachment = wrap(Buffer.from('{"kind":"attachment"}'));
  await assert.rejects(f.receive(first, text), admissionError);
  await assert.rejects(f.receive(first, attachment), admissionError);
  await assert.rejects(receiveDMText({ address: first, ciphertext: text, storage: f.storage }), /interactive event/);
  const reverse = { envelopeId: first.envelopeId, senderProfileId: profileId, senderDeviceId: first.recipientDeviceId,
    recipientProfileId: peerId, recipientDeviceId: first.senderDeviceId };
  await assert.rejects(acceptDMReceipt({ address: reverse, ciphertext: packet, storage: f.storage }), /interactive event/);
  await assert.rejects(f.transaction(tx => tx.saveOutgoing(reverse, Buffer.of(1))), /already used by peer/);
  await assert.rejects(f.transaction(tx => tx.reserveIncomingFile(first, {
    messageId: id(36), manifestDigest: id(37), record: Buffer.of(1),
  })), /Conflicting incoming DM file/);
  await assert.rejects(f.transaction(tx => tx.saveIncoming(first, {
    messageId: id(36), digest: id(37), receipt: Buffer.of(1), text: 'collision',
  })), /interactive event/);
  assert.equal(f.decryptions(), 3);
  assert.equal((await f.append(addressed(31), body(root))).projection.status, 'open');
  f.denyPeer();
  await assert.rejects(f.receive(first, packet), admissionError);
}

test('admission, exact replay and ratchet roll back or reopen together', t => atomicAndReopen(t));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('SQLCipher preserves exact admission, replay and transactional rollback across reopening', { skip: !nativePath },
  t => atomicAndReopen(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('admission validates the protected object, known poll definition and current devices', async t => {
  const f = await fixture(t);
  for (const input of [
    { ...body(root), objectId: id(50) },
    { ...body(root), rootMessageId: id(50) },
    body({ ...root, options: ['x', 'z'] }),
    body(vote(id(51), 'not-in-definition')),
  ]) {
    const target = addressed(53);
    await assert.rejects(f.append(target, input), admissionError);
    assert.equal(await f.ratchet(target), null);
  }
  assert.equal(await f.read(scope), null);
  const unknownDevice = { ...addressed(54), senderDeviceId: id(55) };
  await assert.rejects(f.append(unknownDevice, body(root)), admissionError);
  f.revoke();
  await assert.rejects(f.append(addressed(56), body(root)), admissionError);
  assert.equal(await f.ratchet(addressed(56)), null);
});

test('writer gaps remain pending and an authentic incompatible predecessor persists a history fork', async t => {
  const f = await fixture(t);
  await f.append(addressed(60), body(root));
  const predecessor = vote(id(61), 'x');
  const next = vote(id(62), 'y', [id(61)]);
  const future = await f.append(addressed(63), body(next, 3, predecessor.id));
  assert.deepEqual(future.projection.pendingIds, [next.id]);
  assert.deepEqual(future.projection.missingIds, [predecessor.id]);
  const confirmed = await f.append(addressed(64), body(predecessor, 2, root.id));
  assert.equal(confirmed.projection.tally.options[1].votes, 1);
  const fork = { status: 'history-conflict', reason: 'writer-chain' };
  assert.deepEqual((await f.append(addressed(65), body(vote(id(66), 'x'), 2, root.id))).projection, fork);
  await f.reopen();
  assert.deepEqual(await f.read(scope), fork);
  assert.deepEqual(await f.append(addressed(63), body(next, 3, predecessor.id)), { duplicate: true, projection: fork, kind: 'friends-interactive' });

  const other = await fixture(t);
  await other.append(addressed(70), body(root));
  await other.append(addressed(71), body(next, 3, predecessor.id));
  assert.deepEqual((await other.append(addressed(72, alternate), body(predecessor), alternateBinding)).projection, fork);
});

test('known received text, file and reverse outbox ownership refuse interactive admission', async t => {
  const f = await fixture(t);
  const text = addressed(79);
  await f.transaction(tx => tx.saveIncoming(text, { messageId: id(78), digest: id(77), receipt: Buffer.of(1), text: 'existing' }));
  await assert.rejects(f.append(text, body(root)), /DM envelope ciphertext conflict/);
  const file = addressed(80);
  await f.transaction(tx => tx.reserveIncomingFile(file, { messageId: id(81), manifestDigest: id(82), record: Buffer.of(1) }));
  await assert.rejects(f.append(file, body(root)), /Conflicting incoming DM file envelope/);
  assert.equal(f.decryptions(), 0);
  const receipt = addressed(83);
  await f.transaction(tx => tx.saveOutgoing({ envelopeId: receipt.envelopeId, senderProfileId: profileId,
    senderDeviceId: receipt.recipientDeviceId, recipientProfileId: peerId, recipientDeviceId: receipt.senderDeviceId }, Buffer.of(1)));
  await assert.rejects(f.append(receipt, body(root)), /no matching message or outgoing receipt/);
  assert.equal(f.decryptions(), 1);
  assert.equal(await f.ratchet(receipt), null);
  assert.equal(await f.read(scope), null);
});

test('checklist admission waits on the exact authenticated birth and definition', async t => {
  const f = await fixture(t);
  const items = [{ itemId: 'seed', text: 'Buy milk' }];
  const checklist = { id: scope.rootEventId, parents: [], actorProfileId: peerId, type: 'checklist.create', items };
  const definition = { scope, kind: 'checklist', items };
  f.setDefinition(definition);
  await assert.rejects(f.append(addressed(90), body({ ...checklist, items: [] })), admissionError);
  await f.append(addressed(91), body(checklist));
  const born = { id: id(92), parents: [checklist.id], actorProfileId: peerId, type: 'checklist.add', itemId: 'new', text: 'Call' };
  const marked = { id: id(93), parents: [born.id], actorProfileId: peerId, type: 'checklist.mark', itemId: 'new', checked: true };
  await assert.rejects(f.append(addressed(94), body(marked, 3, born.id)), admissionError);
  f.setDefinition({ ...definition, itemBirthEventId: born.id });
  const pending = await f.append(addressed(94), body(marked, 3, born.id));
  assert.deepEqual(pending.projection.missingIds, [born.id]);
  await f.append(addressed(95), body(born, 2, checklist.id));
  assert.equal((await f.read(scope)).items.find(item => item.itemId === 'new').mark.value, true);
  f.setDefinition({ ...definition, items: [] });
  await assert.rejects(f.read(scope), admissionError);
});

test('a protected receipt budget refusal rolls back decryption and preserves exact replay', async t => {
  const f = await fixture(t, undefined, { ...limits, maxEnvelopeRecords: 1 });
  const first = addressed(100);
  await f.append(first, body(root));
  const overflow = addressed(101);
  await assert.rejects(f.append(overflow, body(vote(id(102), 'x'), 2, root.id)), { code: 'DM_INTERACTIVE_ADMISSION_CAPACITY' });
  assert.equal(await f.ratchet(overflow), null);
  assert.equal((await f.append(first, body(root))).duplicate, true);
});
