'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('../electron/friends-accepted-episode.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { enqueueOwnTransferJobFromTransaction, listCurrentOwnTransferJobsFromTransaction } =
  require('../electron/friends-own-transfer-jobs.cjs');
const { ownTransferOfferFromJob, acceptOwnTransferOfferFromTransaction,
  readAcceptedOwnTransferOfferFromTransaction } = require('../electron/friends-own-transfer-jobs.cjs');
const { ownTransferOperationId } = require('../electron/friends-own-transfer-dispatch.cjs');
const { enqueueOwnInteractiveAuthorJobFromTransaction, listOwnInteractiveAuthorJobsFromTransaction,
  readCompletedOriginalFromTransaction, completeOwnInteractiveAuthorJobFromTransaction,
  readOwnInteractiveBackfillFromTransaction, saveOwnInteractiveBackfillFromTransaction } =
  require('../electron/friends-own-interactive-author-jobs.cjs');

const id = digit => digit.repeat(64);
const profileId = id('1');
const peerRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
const peerId = friendsProfileIdForRoot(peerRoot);
const approval = Object.freeze({ profileId, deviceId: id('3'), peerDeviceId: id('4'), category: 'text-history',
  consentDigest: id('5'), rosterHead: id('6'), relayId: id('7'), generationId: id('8'), expiresAtMs: 20000 });

function store() {
  const rows = new Map();
  const tx = {
    async getState(space, key) { const row = rows.get(`${space}.${key}`); return row ? Buffer.from(row) : null; },
    async putState(space, key, bytes) { rows.set(`${space}.${key}`, Buffer.from(bytes)); },
    async insertState(space, key, bytes) {
      assert(!rows.has(`${space}.${key}`)); rows.set(`${space}.${key}`, Buffer.from(bytes));
    },
    async removeState(space, key) { rows.delete(`${space}.${key}`); },
    async readInboxActivityHead() { return null; },
  };
  return { transaction: work => work(tx), tx, rows };
}

function pair(revision = 1, blocked = false) {
  return { localProfileId: profileId, peerProfileId: peerId, revision, blocked, closedThroughMs: 0,
    friendSinceMs: blocked ? null : 1000, changedAtMs: revision === 1 ? 1000 : 1200,
    requests: [{ requestId: id('9'), requestDigest: id('a'), senderProfileId: profileId,
      recipientProfileId: peerId, issuedAtMs: 500, expiresAtMs: 10000, status: blocked ? 'closed' : 'accepted' }] };
}

test('own transfer job is tied to current consent, device pair, category, dialogue and episode', async () => {
  const storage = store();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const first = { peerRoot, peerTrust: 'tofu', pair: pair() };
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, null, first), true);
  const reviewedText = { snapshotDigest: id('c'), rowCount: 1, expiresAtMs: 9000,
    selectedKeys: [`incoming.${id('d')}`] };
  const input = { storage, approval, role: 'sender', peerId, reviewedText, nowMs: 2000, expiresAtMs: 9000 };
  const job = await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx, input));
  assert.equal(job.episodeId, acceptedFriendsEpisode(first.pair, profileId, peerId));
  const list = (current = approval) => storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval: current, nowMs: 3000 }));
  assert.deepEqual(await list(), [job]);
  assert.deepEqual(await list({ ...approval, consentDigest: id('e') }), []);
  assert.deepEqual(await list({ ...approval, peerDeviceId: id('e') }), []);
  assert.deepEqual(await list({ ...approval, category: 'thumbnail' }), []);
  assert.deepEqual(await list({ ...approval, relayId: id('e') }), []);
  assert.equal(await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { ...input, reviewedText: { ...reviewedText, snapshotDigest: id('e') } })), null);
  assert.equal(await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { ...input, peerId: id('e') })), null);
  assert.equal(await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { ...input, expectedEpisodeId: id('e') })), null, 'a stale dialogue episode cannot create a job');
  const changed = { ...first, pair: { ...first.pair, revision: 2, changedAtMs: 2500 } };
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, first, changed), true);
  assert.deepEqual(await list(), [], 'later pair revision retires the grant');
  assert.equal(await pairs.compareAndSetPair(profileId, peerId, changed,
    { ...changed, pair: { ...changed.pair, revision: 3, blocked: true, friendSinceMs: null,
      closedThroughMs: 2600, changedAtMs: 2600,
      requests: changed.pair.requests.map(row => ({ ...row, status: 'closed' })) } }), true);
  assert.deepEqual(await list(), [], 'block cannot restore an old job');
  assert.deepEqual(await list({ ...approval, expiresAtMs: 2000 }), [], 'expired consent cannot list jobs');
});

test('own transfer job storage rejects conflicting or corrupt protected rows', async () => {
  const storage = store();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: pair() });
  await assert.rejects(() => storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: { ...approval, category: 'poll' }, peerId, nowMs: 2000, expiresAtMs: 9000 })),
  { code: 'DM_OWN_TRANSFER_JOB_INVALID' });
  const thumbnail = { ...approval, category: 'thumbnail' };
  await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: thumbnail, role: 'sender', peerId, messageId: id('f'), nowMs: 2000, expiresAtMs: 9000 }));
  const key = `friends-own-transfer-jobs.${profileId}`;
  const corrupt = JSON.parse(storage.rows.get(key).toString('utf8'));
  corrupt.jobs[0].operationId = 'e'.repeat(32);
  storage.rows.set(key, Buffer.from(JSON.stringify(corrupt)));
  await assert.rejects(() => storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval: thumbnail, nowMs: 3000 })), { code: 'DM_OWN_TRANSFER_JOB_INVALID' });
});

test('poll and checklist offers bind category, dialogue, episode and original event', async () => {
  const storage = store();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: pair() });
  for (const category of ['poll', 'checklist']) {
    const scoped = { ...approval, category, consentDigest: category === 'poll' ? id('b') : id('d') };
    const recipientStorage = store();
    const recipientPairs = new FriendsPairStore({ storage: recipientStorage, localProfileId: profileId });
    await recipientPairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: pair() });
    const sender = await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
      { storage, approval: scoped, role: 'sender', peerId, nowMs: 2000, expiresAtMs: 9000 }));
    const recipient = await recipientStorage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, role: 'recipient', peerId, nowMs: 2000, expiresAtMs: 9000 }));
    assert.ok(sender);
    assert.ok(recipient);
    const offer = ownTransferOfferFromJob(sender, 1, id('1'));
    assert.deepEqual(Object.keys(offer), ['category', 'peerId', 'episodeId', 'transferId', 'eventId']);
    assert.notEqual(ownTransferOfferFromJob(sender, 1, id('2')).transferId, offer.transferId);
    assert.equal(await recipientStorage.transaction(tx => acceptOwnTransferOfferFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, offer: { ...offer, category: category === 'poll' ? 'checklist' : 'poll' },
        expiresAtMs: 9000, revision: 1, nowMs: 3000 })), null);
    assert.equal(await recipientStorage.transaction(tx => acceptOwnTransferOfferFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, offer: { ...offer, episodeId: id('e') },
        expiresAtMs: 9000, revision: 1, nowMs: 3000 })), null);
    assert.equal(await recipientStorage.transaction(tx => acceptOwnTransferOfferFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, offer, expiresAtMs: 5000, revision: 1, nowMs: 3000 })), 'applied');
    assert.equal((await recipientStorage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, peerId, nowMs: 3000 }))).transferId, offer.transferId);
    await assert.rejects(recipientStorage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, peerId, nowMs: 6000 })),
    { code: 'DM_OWN_TRANSFER_JOB_INVALID' });
    assert.equal((await recipientStorage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage: recipientStorage, approval: scoped, peerId, nowMs: 6000,
        allowExpiredCompletion: true }))).eventId, offer.eventId,
    'a durable application completion can follow packet expiry while the category job remains current');
  }
});

test('new original author event queues only with exact category job and current consent', async () => {
  const storage = store();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const currentPair = pair();
  await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: currentPair });
  const episodeId = acceptedFriendsEpisode(currentPair, profileId, peerId);
  const scoped = { ...approval, category: 'poll' };
  const scope = { profileId, peerId, objectId: id('a'), rootMessageId: id('b'),
    rootEventId: id('c'), authorProfileId: profileId };
  const body = { objectId: scope.objectId, rootMessageId: scope.rootMessageId, rootEventId: scope.rootEventId,
    authorProfileId: profileId, writerSequence: 1, previousWriterEventId: null,
    event: { id: scope.rootEventId, type: 'poll.create', actorProfileId: profileId, parents: [] } };
  let live = true;
  const enqueue = () => storage.transaction(tx => enqueueOwnInteractiveAuthorJobFromTransaction(tx,
    { storage, approval: scoped, scope, body, episodeId, originAuthorization: id('d'),
      definitionDigest: id('e'), pairRevision: 1, friendSinceMs: 1000, nowMs: 2000,
      requireConsent: async (_tx, supplied) => live && supplied.consentDigest === scoped.consentDigest }));
  assert.equal(await enqueue(), null, 'category approval without a dialogue job cannot copy an event');
  await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: scoped, role: 'sender', peerId, nowMs: 1500, expiresAtMs: 9000 }));
  live = false;
  assert.equal(await enqueue(), null, 'revoked category consent cannot stage a job');
  live = true;
  const saved = await enqueue();
  assert.ok(saved);
  assert.equal(saved.body.event.id, body.event.id);
  assert.equal(saved.approval.category, 'poll');
  assert.deepEqual(await storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, nowMs: 2001 })), [saved]);
  assert.deepEqual(await enqueue(), saved, 'same original event cannot create a second job');
  let consentReads = 0;
  await assert.rejects(storage.transaction(tx => enqueueOwnInteractiveAuthorJobFromTransaction(tx,
    { storage, approval: scoped, scope, body: { ...body, writerSequence: 2,
      previousWriterEventId: body.event.id, event: { id: id('f'), type: 'poll.vote',
        actorProfileId: profileId, parents: [body.event.id] } }, episodeId, originAuthorization: id('d'),
      definitionDigest: id('e'), pairRevision: 1, friendSinceMs: 1000, nowMs: 2000,
      requireConsent: async () => ++consentReads === 1 })), { code: 'DM_OWN_INTERACTIVE_JOB_INVALID' });
  assert.equal(consentReads, 2, 'late consent loss rolls back an obligatory exact event job');
  assert.deepEqual(await storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, nowMs: 2001 })), [saved]);
  assert.equal(await storage.transaction(tx => enqueueOwnInteractiveAuthorJobFromTransaction(tx,
    { storage, approval: { ...scoped, category: 'checklist' }, scope, body, episodeId,
      originAuthorization: id('d'), definitionDigest: id('e'), pairRevision: 1, friendSinceMs: 1000,
      nowMs: 2000, requireConsent: async () => true })), null);
  assert.deepEqual(await storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, nowMs: 9000 })), []);
  await storage.transaction(tx => saveOwnInteractiveBackfillFromTransaction(tx, scoped, peerId, episodeId,
    { cursor: 0, scannedThrough: 2, pending: [{ index: 2, operationId: saved.operationId }],
      consentDigest: scoped.consentDigest, hasMore: true }));
  await storage.transaction(tx => completeOwnInteractiveAuthorJobFromTransaction(tx, saved));
  assert.deepEqual(await storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, nowMs: 2001 })), []);
  assert.equal(await storage.transaction(tx => readCompletedOriginalFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, peerDeviceId: scoped.peerDeviceId,
      peerId, episodeId, eventId: body.event.id })), saved.bodyDigest);
  assert.deepEqual(await storage.transaction(tx => readOwnInteractiveBackfillFromTransaction(tx,
    scoped, peerId, episodeId)), { version: 1, cursor: 2, scannedThrough: 2,
    pending: [], consentDigest: scoped.consentDigest, hasMore: true });
  assert.equal((await storage.transaction(tx => readOwnInteractiveBackfillFromTransaction(tx,
    { ...scoped, consentDigest: id('f') }, peerId, episodeId))).cursor, 2,
  'a new exact consent resumes only after the verified checkpoint');
  assert.equal(await storage.transaction(tx => readCompletedOriginalFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, peerDeviceId: id('f'), peerId, episodeId,
      eventId: body.event.id })), null, 'a second sibling never inherits the first sibling receipt');
  await storage.transaction(tx => completeOwnInteractiveAuthorJobFromTransaction(tx, saved));
  const key = `friends-own-int-backfill-v1.${profileId}.${scoped.deviceId}.${scoped.peerDeviceId}.${peerId}.poll.${episodeId}`;
  const malformed = JSON.parse(storage.rows.get(key).toString('utf8'));
  malformed.pending = [{ index: 2, operationId: saved.operationId },
    { index: 2, operationId: saved.operationId }];
  storage.rows.set(key, Buffer.from(JSON.stringify(malformed)));
  await assert.rejects(storage.transaction(tx => readOwnInteractiveBackfillFromTransaction(tx,
    scoped, peerId, episodeId)), { code: 'DM_OWN_INTERACTIVE_JOB_INVALID' });
});

test('a local vote on an incoming peer root is an exact category job, never a transferred root', async () => {
  const storage = store();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const currentPair = pair();
  await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: currentPair });
  const scoped = { ...approval, category: 'poll' };
  const episodeId = acceptedFriendsEpisode(currentPair, profileId, peerId);
  const scope = { profileId, peerId, objectId: id('a'), rootMessageId: id('b'),
    rootEventId: id('c'), authorProfileId: peerId };
  await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: scoped, role: 'sender', peerId, nowMs: 1500, expiresAtMs: 9000 }));
  const event = { id: id('d'), type: 'poll.vote', actorProfileId: profileId,
    parents: [scope.rootEventId], choiceId: id('e') };
  const body = { objectId: scope.objectId, rootMessageId: scope.rootMessageId,
    rootEventId: scope.rootEventId, authorProfileId: peerId, writerSequence: 1,
    previousWriterEventId: null, event };
  const input = { storage, approval: scoped, scope, body, episodeId, originAuthorization: id('f'),
    definitionDigest: id('1'), pairRevision: 1, friendSinceMs: 1000, nowMs: 2000,
    requireConsent: async () => true };
  const enqueue = candidate => storage.transaction(tx => enqueueOwnInteractiveAuthorJobFromTransaction(tx, candidate));
  const saved = await enqueue(input);
  assert.equal(saved.scope.authorProfileId, peerId);
  assert.equal(saved.body.event.id, event.id);
  assert.deepEqual(await storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
    { profileId, deviceId: scoped.deviceId, nowMs: 2001 })), [saved]);
  await assert.rejects(enqueue({ ...input, body: { ...body, event: { ...event, id: scope.rootEventId } } }),
    { code: 'DM_OWN_INTERACTIVE_JOB_INVALID' });
  await assert.rejects(enqueue({ ...input, body: { ...body, event: { ...event, type: 'poll.close' } } }),
    { code: 'DM_OWN_INTERACTIVE_JOB_INVALID' });
  await assert.rejects(enqueue({ ...input, body: { ...body, definition: { title: 'retold root' } } }),
    { code: 'DM_OWN_INTERACTIVE_JOB_INVALID' });
});

test('queuing one consent preserves other live category and device-pair jobs', async () => {
  const storage = store();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: pair() });
  const review = expiresAtMs => ({ snapshotDigest: id('c'), rowCount: 1, expiresAtMs,
    selectedKeys: [`incoming.${id('d')}`] });
  const first = await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval, role: 'sender', peerId, reviewedText: review(9000), nowMs: 2000, expiresAtMs: 9000 }));
  const thumbnail = { ...approval, category: 'thumbnail', consentDigest: id('e'),
    deviceId: id('f'), peerDeviceId: id('a') };
  const second = await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: thumbnail, role: 'sender', peerId, messageId: id('b'), nowMs: 2000, expiresAtMs: 15000 }));
  assert.deepEqual(await storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval, nowMs: 3000 })), [first]);
  assert.deepEqual(await storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval: thumbnail, nowMs: 3000 })), [second]);
  const another = { ...approval, consentDigest: id('f') };
  const third = await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: another, role: 'sender', peerId, reviewedText: review(12000), nowMs: 3000,
      expiresAtMs: 12000 }));
  assert.ok(third);
  assert.deepEqual(await storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval, nowMs: 4000 })), [first]);
  assert.deepEqual(await storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval: thumbnail, nowMs: 4000 })), [second]);
  assert.deepEqual(await storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval: another, nowMs: 4000 })), [third]);
  assert.equal(await storage.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage, approval: another, role: 'sender', peerId, reviewedText: review(13000), nowMs: 4000,
      expiresAtMs: 13000 })), null, 'the exact approval still rejects a conflicting active job');
});

test('reviewed text offer is accepted only for an exact recipient job and survives store reopen', async () => {
  const sender = store();
  const recipient = store();
  const snapshot = { peerRoot, peerTrust: 'tofu', pair: pair() };
  for (const storage of [sender, recipient]) {
    const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
    await pairs.compareAndSetPair(profileId, peerId, null, snapshot);
  }
  const reviewedText = { snapshotDigest: id('c'), rowCount: 1, expiresAtMs: 9000,
    selectedKeys: [`incoming.${id('d')}`] };
  const sendJob = await sender.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage: sender, approval, role: 'sender', peerId, reviewedText, nowMs: 2000, expiresAtMs: 9000 }));
  const reverse = { ...approval, deviceId: approval.peerDeviceId, peerDeviceId: approval.deviceId };
  await recipient.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage: recipient, approval: reverse, role: 'recipient', peerId, nowMs: 2000, expiresAtMs: 9000 }));
  const offer = ownTransferOfferFromJob(sendJob, 1);
  const accept = (binding, proposal = offer, revision = 1) => recipient.transaction(tx => acceptOwnTransferOfferFromTransaction(tx,
    { storage: recipient, approval: binding, offer: proposal, expiresAtMs: 9000, revision, nowMs: 3000 }));
  assert.equal(await accept(reverse, { ...offer, episodeId: id('e') }), null);
  assert.equal(await accept({ ...reverse, consentDigest: id('e') }), null);
  assert.equal(await accept(reverse), 'applied');
  assert.equal(await accept(reverse), 'duplicate');
  assert.equal(await accept(reverse, { ...offer, snapshotDigest: id('e') }), null,
    'same revision cannot replace a different reviewed snapshot');
  const newer = { ...offer, transferId: ownTransferOfferFromJob(sendJob, 2).transferId,
    snapshotDigest: id('e') };
  const skipped = { ...offer, transferId: ownTransferOfferFromJob(sendJob, 3).transferId,
    snapshotDigest: id('f') };
  assert.equal(await accept(reverse, skipped, 3), null, 'exported acceptance helper rejects revision gaps');
  assert.equal(await accept(reverse, newer, 2), 'applied');
  assert.equal(await accept(reverse, { ...skipped, transferId: ownTransferOfferFromJob(sendJob, 4).transferId }, 4), null,
    'a newer revision must not skip the next protected offer');
  assert.equal(await accept(reverse, offer, 1), null, 'older offer cannot roll back accepted review');
  assert.equal(await accept(reverse, offer, 2), null, 'same revision cannot fork accepted review');
  assert.deepEqual(await recipient.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage: recipient, approval: { ...reverse, expiresAtMs: 9000 }, nowMs: 3000 })), [],
  'packet deadline must not replace the exact consent expiry in the protected approval');
  const reopened = { ...recipient, transaction: work => work(recipient.tx) };
  const accepted = await reopened.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
    { storage: reopened, approval: reverse, peerId, nowMs: 3000 }));
  assert.deepEqual(accepted.reviewedText, { snapshotDigest: newer.snapshotDigest, rowCount: 1, expiresAtMs: 9000 });
  assert.equal(accepted.transferId, newer.transferId);
  assert.notEqual(ownTransferOfferFromJob(sendJob, 2).transferId, offer.transferId,
    'a newer offer cannot authorize an older transfer ID');
  assert.notEqual(accepted.reviewedText.snapshotDigest, reviewedText.snapshotDigest,
    'an older in-flight history page no longer matches the current accepted offer');
  const pairs = new FriendsPairStore({ storage: recipient, localProfileId: profileId });
  await pairs.compareAndSetPair(profileId, peerId, snapshot,
    { ...snapshot, pair: { ...snapshot.pair, revision: 2, changedAtMs: 4000 } });
  assert.equal(await recipient.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
    { storage: recipient, approval: reverse, peerId, nowMs: 5000 })), null);
});

test('thumbnail offer binds the selected message to the exact recipient job and current episode', async () => {
  const sender = store();
  const recipient = store();
  const snapshot = { peerRoot, peerTrust: 'tofu', pair: pair() };
  for (const storage of [sender, recipient]) {
    const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
    await pairs.compareAndSetPair(profileId, peerId, null, snapshot);
  }
  const selected = id('d');
  const thumbnail = { ...approval, category: 'thumbnail' };
  const reverse = { ...thumbnail, deviceId: thumbnail.peerDeviceId, peerDeviceId: thumbnail.deviceId };
  const sending = await sender.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage: sender, approval: thumbnail, role: 'sender', peerId, messageId: selected, nowMs: 2000, expiresAtMs: 9000 }));
  await recipient.transaction(tx => enqueueOwnTransferJobFromTransaction(tx,
    { storage: recipient, approval: reverse, role: 'recipient', peerId, nowMs: 2000, expiresAtMs: 9000 }));
  const offer = ownTransferOfferFromJob(sending, 1);
  const firstPage = ownTransferOperationId(sending, offer.transferId, 'page', 1);
  assert.equal(firstPage, ownTransferOperationId(sending, offer.transferId, 'page', 1),
    'same selected page retains its operation ID for an exact retry');
  assert.notEqual(firstPage, ownTransferOperationId(sending, offer.transferId, 'page', 2),
    'page two must advance the protected writer');
  assert.notEqual(firstPage, ownTransferOperationId(sending, ownTransferOfferFromJob(sending, 2).transferId, 'page', 1),
    'a renewed offer cannot replay a page under the old transfer');
  assert.notEqual(firstPage, ownTransferOperationId(sending, offer.transferId, 'offer', 1));
  const accept = (binding, proposal = offer) => recipient.transaction(tx => acceptOwnTransferOfferFromTransaction(tx,
    { storage: recipient, approval: binding, offer: proposal, expiresAtMs: 9000, revision: 1, nowMs: 3000 }));
  assert.equal(offer.category, 'thumbnail');
  assert.equal(offer.messageId, selected);
  assert.equal(await accept(reverse, { ...offer, episodeId: id('e') }), null);
  assert.equal(await accept({ ...reverse, category: 'text-history' }), null);
  assert.equal(await accept({ ...reverse, consentDigest: id('e') }), null);
  assert.equal(await accept(reverse), 'applied');
  assert.equal(await accept(reverse), 'duplicate');
  assert.equal(await accept(reverse, { ...offer, messageId: id('e') }), null);
  const held = await recipient.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
    { storage: recipient, approval: reverse, peerId, nowMs: 3000 }));
  assert.equal(held.messageId, selected);
  assert.equal(held.transferId, offer.transferId);
  const pairs = new FriendsPairStore({ storage: recipient, localProfileId: profileId });
  await pairs.compareAndSetPair(profileId, peerId, snapshot,
    { ...snapshot, pair: { ...snapshot.pair, revision: 2, changedAtMs: 4000 } });
  assert.equal(await recipient.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
    { storage: recipient, approval: reverse, peerId, nowMs: 5000 })), null);
});
