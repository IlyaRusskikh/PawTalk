import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import transactional from '../electron/dm-transactional-state.cjs';
import pairsModule from '../electron/friends-pair-store.cjs';
import rootPublic from '../electron/friends-root-public.cjs';
import episodeModule from '../electron/friends-accepted-episode.cjs';
import history from '../electron/friends-interactive-history.cjs';
import envelope from '../electron/dm-interactive-envelope.cjs';
import authorJobs from '../electron/friends-own-interactive-author-jobs.cjs';
import importerModule from '../electron/friends-own-interactive-author-import.cjs';
import receiverModule from '../electron/dm-interactive-receive.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1');
const peerRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const peerId = rootPublic.friendsProfileIdForRoot(peerRoot);
const authorDeviceId = id('2');
const recipientDeviceId = id('3');
const originAuthorization = id('4');
const scope = { profileId, peerId, objectId: id('5'), rootMessageId: id('6'),
  rootEventId: id('7'), authorProfileId: profileId };
const options = [id('8'), id('9')];
const closeDeviceRef = envelope.interactiveDeviceRef(authorDeviceId, originAuthorization);
const root = { id: scope.rootEventId, parents: [], actorProfileId: profileId, type: 'poll.create', options, closeDeviceRef };
const body = { objectId: scope.objectId, rootMessageId: scope.rootMessageId, rootEventId: scope.rootEventId,
  authorProfileId: profileId, writerSequence: 1, previousWriterEventId: null, event: root,
  definition: { title: 'Original poll', labels: [{ optionId: options[0], label: 'A' },
    { optionId: options[1], label: 'B' }], showInterim: false } };
const approval = { profileId, deviceId: authorDeviceId, peerDeviceId: recipientDeviceId, category: 'poll',
  consentDigest: id('a'), rosterHead: id('b'), relayId: id('c'), generationId: id('d'), expiresAtMs: 20000 };
const recipientApproval = { ...approval, deviceId: recipientDeviceId, peerDeviceId: authorDeviceId,
  consentDigest: id('0') };
const limits = { maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 };
const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
  revision: 1, changedAtMs: 1000, friendSinceMs: 1000,
  requests: [{ requestId: id('e'), requestDigest: id('f'), senderProfileId: profileId,
    recipientProfileId: peerId, issuedAtMs: 500, expiresAtMs: 20000, status: 'accepted' }] };
const episodeId = episodeModule.acceptedFriendsEpisode(pair, profileId, peerId);
const definitionDigest = history.digestDMInteractiveDefinition({ kind: 'poll', options, closeDeviceRef });
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function connection(rows) {
  let pending;
  return {
    begin() { pending = new Map(rows); },
    commit() { rows.clear(); for (const entry of pending) rows.set(...entry); },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes, insertOnly) {
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture row');
      pending.set(key, Buffer.from(bytes));
    },
    remove(key) { pending.delete(key); }, close() {},
    listInbox() { return []; },
    listConversationTimeline() { return []; },
    countIncomingUnread() { return 0; },
  };
}

async function fixture(t, native, kind = 'poll', peerAction = false) {
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-own-interactive-'));
  const database = directory && path.join(directory, 'import.db');
  const key = Buffer.alloc(32, 63);
  const rows = new Map();
  const open = mode => new transactional.DMTransactionalState(native ? native.open(database, key, mode) : connection(rows), profileId);
  let raw = open('initialize');
  const storage = { transaction: work => raw.transaction(work) };
  const pairs = new pairsModule.FriendsPairStore({ storage, localProfileId: profileId });
  await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair });
  const importer = importerModule.createOwnInteractiveAuthorImporter({ storage, profileId, limits,
    requireCurrent: () => true, resolveObject: () => null });
  const authorApproval = kind === 'poll' ? approval : { ...approval, category: 'checklist' };
  const receiverApproval = kind === 'poll' ? recipientApproval : { ...recipientApproval, category: 'checklist' };
  const itemId = id('a');
  const original = kind === 'poll' ? body : { ...body,
    event: { id: scope.rootEventId, parents: [], actorProfileId: profileId, type: 'checklist.create',
      items: [{ itemId, text: 'First task' }] },
    definition: { title: 'Original checklist' } };
  let originalDefinitionDigest = kind === 'poll' ? definitionDigest :
    history.digestDMInteractiveDefinition({ kind: 'checklist', items: original.event.items });
  let transferScope = scope;
  let transferBody = original;
  if (peerAction) {
    transferScope = { ...scope, authorProfileId: peerId };
    const peerCreate = { ...original.event, actorProfileId: peerId,
      ...(kind === 'poll' && { closeDeviceRef: envelope.interactiveDeviceRef(id('a'), id('b')) }) };
    const peerBody = { ...original, authorProfileId: peerId, event: peerCreate };
    originalDefinitionDigest = history.digestDMInteractiveDefinition(kind === 'poll'
      ? { kind, options, closeDeviceRef: peerCreate.closeDeviceRef }
      : { kind, items: peerCreate.items });
    const address = { senderProfileId: peerId, senderDeviceId: id('a'),
      recipientProfileId: profileId, recipientDeviceId: recipientDeviceId, envelopeId: id('c') };
    const binding = { originAuthorization: id('b'), recipientAuthorization: id('d'), maxPayloadBytes: 4096 };
    const receiver = receiverModule.createDMInteractiveReceiver({ storage, profileId,
      limits: { maxPayloadBytes: 4096, maxEnvelopeRecords: 20, maxAdmissionBytes: 8192, journal: limits },
      requireCurrent: () => true, authorizePeer: () => binding, resolveObject: () => null });
    const plaintext = envelope.encodeDMInteractiveEnvelope(address, peerBody, binding);
    try { await storage.transaction(tx => receiver.stage(tx, address, plaintext, id('e'))); }
    finally { plaintext.fill(0); }
    transferBody = { ...peerBody, writerSequence: 1, previousWriterEventId: null,
      event: kind === 'poll'
        ? { id: id('0'), type: 'poll.vote', actorProfileId: profileId, parents: [scope.rootEventId], choiceId: options[0] }
        : { id: id('0'), type: 'checklist.mark', actorProfileId: profileId, parents: [scope.rootEventId],
          itemId, checked: true } };
    delete transferBody.definition;
  }
  const job = { approval: authorApproval, peerId, episodeId, scope: transferScope, body: transferBody, originAuthorization,
    definitionDigest: originalDefinitionDigest,
    pairRevision: 1, friendSinceMs: 1000, bodyDigest: digest(transferBody),
    operationId: authorJobs.ownInteractiveAuthorOperationId(authorApproval, peerId, episodeId, transferBody.event.id),
    createdAtMs: 2000, expiresAtMs: 9000 };
  const accepted = { job: { role: 'recipient', peerId, episodeId, approval: receiverApproval },
    transferId: '1'.repeat(32), eventId: transferBody.event.id };
  t.after(async () => { await raw.close(); key.fill(0); if (directory) await fs.rm(directory, { recursive: true, force: true }); });
  return { job, accepted, storage, pairs, title: original.definition.title,
    apply: (candidate = job, extras = {}) => storage.transaction(tx => importer.apply(tx,
    candidate, { approval: receiverApproval, accepted, authorDeviceId, nowMs: 3000, current: () => true, ...extras })),
  async reopen() { await raw.close(); raw = open('open'); },
  async history() { return storage.transaction(tx => tx.readConversationInteractiveItem({ profileId, peerId,
    messageId: scope.rootMessageId, direction: peerAction ? 'incoming' : 'outgoing', nowMs: 3000 })); },
  async deleteRoot() { return storage.transaction(tx => tx.deleteConversationHistory?.({ profileId, peerId,
    direction: 'outgoing', messageId: scope.rootMessageId })); },
  async removePeerRoot() { return storage.transaction(tx => tx.removeIncomingHistory({ profileId, peerId,
    messageId: scope.rootMessageId })); } };
}

async function verifyImport(t, native, kind = 'poll') {
  const f = await fixture(t, native, kind);
  assert.equal(await f.apply(f.job, { authorDeviceId: id('0') }).then(() => 'accepted', () => 'rejected'), 'rejected');
  assert.equal(await f.apply({ ...f.job, episodeId: id('0') }).then(() => 'accepted', () => 'rejected'), 'rejected');
  assert.equal(await f.apply(f.job, { accepted: { ...f.accepted, eventId: id('0') } })
    .then(() => 'accepted', () => 'rejected'), 'rejected');
  assert.equal(await f.apply(), 'applied');
  assert.equal((await f.history())?.text, f.title);
  assert.deepEqual(await f.storage.transaction(tx => tx.readIncomingUnread({ profileId, peerId })),
    { head: 0, readThrough: 0 }, 'author import does not create an incoming notification');
  assert.equal(await f.apply(), 'duplicate');
  await f.reopen();
  assert.equal(await f.apply(), 'duplicate');
  assert.equal((await f.history())?.text, f.title);
}

test('deleted original remains deleted and a local block rejects a fresh import', async t => {
  const deleted = await fixture(t);
  assert.equal(await deleted.apply(), 'applied');
  assert.equal(await deleted.storage.transaction(tx => tx.removeOutgoingHistory({ profileId, peerId,
    messageId: scope.rootMessageId })), true);
  assert.equal(await deleted.apply(), 'deleted');
  assert.equal(await deleted.history(), null);
  const blocked = await fixture(t);
  const first = { peerRoot, peerTrust: 'tofu', pair };
  const closed = { ...first, pair: { ...pair, revision: 2, blocked: true, friendSinceMs: null,
    changedAtMs: 2500, closedThroughMs: 2500,
    requests: pair.requests.map(request => ({ ...request, status: 'closed' })) } };
  assert.equal(await blocked.pairs.compareAndSetPair(profileId, peerId, first, closed), true);
  assert.equal(await blocked.apply().then(() => 'accepted', () => 'rejected'), 'rejected');
  assert.equal(await blocked.history(), null);
});

test('original Signal author import is atomic and idempotent', t => verifyImport(t));
test('original checklist author import is atomic and idempotent', t => verifyImport(t, null, 'checklist'));
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
for (const kind of ['poll', 'checklist']) {
  test(`own ${kind} action on an original peer root imports only after that root was received`, async t => {
    const f = await fixture(t, null, kind, true);
    assert.equal((await f.history())?.text, f.title);
    assert.equal(await f.apply(), 'applied');
    assert.equal(await f.apply(), 'duplicate');
    await f.reopen();
    assert.equal(await f.apply(), 'duplicate');
    assert.equal((await f.history())?.text, f.title);
    const missing = await fixture(t, null, kind, true);
    assert.equal(await missing.removePeerRoot(), true);
    await assert.rejects(missing.apply(), { code: 'DM_OWN_INTERACTIVE_IMPORT_INVALID' });
    assert.equal(await missing.history(), null);
    for (const namespace of ['friends-interactive-definition', 'friends-interactive-journal']) {
      const damaged = await fixture(t, null, kind, true);
      const key = `${profileId}.${peerId}.${damaged.job.scope.objectId}`;
      await damaged.storage.transaction(tx => tx.removeState(namespace, key));
      assert.equal((await damaged.history())?.text, damaged.title,
        'the visible incoming row alone is insufficient authority for an imported action');
      await assert.rejects(damaged.apply(), error =>
        ['DM_OWN_INTERACTIVE_IMPORT_INVALID', 'DM_INTERACTIVE_ADMISSION_INVALID'].includes(error?.code));
    }
  });
  test(`SQLCipher reopens the authenticated ${kind} action on an incoming root`, { skip: !nativePath }, async t => {
    const f = await fixture(t, createRequire(import.meta.url)(path.resolve(nativePath)), kind, true);
    assert.equal(await f.apply(), 'applied');
    await f.reopen();
    assert.equal(await f.apply(), 'duplicate');
    assert.equal((await f.history())?.text, f.title);
  });
}
test('SQLCipher reopens the authenticated original author import', { skip: !nativePath },
  t => verifyImport(t, createRequire(import.meta.url)(path.resolve(nativePath))));
test('SQLCipher reopens the authenticated original checklist import', { skip: !nativePath },
  t => verifyImport(t, createRequire(import.meta.url)(path.resolve(nativePath)), 'checklist'));
