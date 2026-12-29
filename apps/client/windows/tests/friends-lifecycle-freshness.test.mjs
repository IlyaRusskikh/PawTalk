import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { friendsRosterWriterFrame, friendsRosterRecordFrame } from '../../../../shared/friends-device-roster.mjs';
import freshness from '../electron/friends-lifecycle-freshness.cjs';
import pairs from '../electron/friends-pair-store.cjs';
import episodes from '../electron/friends-accepted-episode.cjs';
import roots from '../electron/friends-root-public.cjs';
import journal from '../electron/friends-lifecycle-journal.cjs';
import originProvider from '../electron/friends-lifecycle-origin-provider.cjs';
import originReceive from '../electron/friends-lifecycle-origin-receive.cjs';
import challengeReceive from '../electron/friends-lifecycle-challenge-receive.cjs';
import evidenceReceive from '../electron/friends-lifecycle-evidence-receive.cjs';
import controlPolicy from '../electron/friends-lifecycle-control-policy.cjs';

const { createLifecycleFreshness, captureLifecycleAuthorsFromTransaction,
  advanceLifecycleAuthorsFromTransaction, readLifecycleAuthorsFromTransaction,
  stageLocalLifecycleOriginFromTransaction, readLifecycleOriginFromTransaction,
  importLifecycleOriginFromTransaction,
  recordSignedLifecycleClosureFromTransaction, createLifecycleResponseFromTransaction,
  invalidateLifecycleFreshness, proofFrame } = freshness;
const { FriendsPairStore } = pairs;
const { acceptedFriendsEpisode } = episodes;
const { friendsProfileIdForRoot } = roots;
const id = character => character.repeat(64);
const digest = (frame, signature) => createHash('sha256').update(frame).update(Buffer.from(signature, 'base64url')).digest('hex');

test('control freshness follows the open protected store across scoped delivery facades', () => {
  const policy = controlPolicy.createLifecycleControlPolicy({
    deviceIdentity: { signLifecycleFreshness() {} }, rosters: { readStoredProof() {} },
    readIdentity() {}, clock: () => 200,
  });
  const opened = { transaction() {} };
  const reopened = { transaction() {} };
  const first = policy.forStorage(opened);
  assert.equal(policy.forStorage(opened), first, 'all scoped deliveries of one store use the requester instance');
  assert.notEqual(policy.forStorage(reopened), first, 'a reopened store cannot reuse live proof');
  let current = true;
  const operation = { profileId: id('a'), peerId: id('b'), episodeId: id('c'),
    category: 'poll', operationId: id('d'), senderDeviceId: id('e'), recipientDeviceId: id('f'),
    route: { relayId: id('1'), generationId: id('2') }, role: 'sender', requireCurrent: () => current };
  const challenge = first.start(operation);
  assert.ok(challenge?.current());
  current = false;
  assert.equal(challenge.current(), false, 'revocation closes an already issued challenge');
  assert.equal(policy.forStorage(reopened).start({ ...operation, requireCurrent: () => false }), null);
});

function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}

function signedRoster(root, devices) {
  const writer = devices[0];
  const approval = { writerDevice: writer.deviceId, writerKey: writer.deviceKey, afterRevision: 0,
    afterDigest: null, formerAuthority: null, validUntilMs: 200_000 };
  const approvalFrame = friendsRosterWriterFrame(root.deviceKey, approval);
  approval.signature = sign(null, approvalFrame, root.privateKey).toString('base64url');
  const record = { revision: 1, predecessor: null, expiresAtMs: 100_000,
    devices: devices.map(({ deviceId, deviceKey }) => ({ deviceId, deviceKey }))
      .sort((left, right) => left.deviceId < right.deviceId ? -1 : 1) };
  const recordFrame = friendsRosterRecordFrame(root.deviceKey, digest(approvalFrame, approval.signature), record);
  record.signature = sign(null, recordFrame, writer.privateKey).toString('base64url');
  return { proof: { version: 2, root: root.deviceKey, approval, record },
    head: digest(recordFrame, record.signature) };
}

function nextRoster(previous, writer, devices) {
  const approval = previous.proof.approval;
  const record = { revision: previous.proof.record.revision + 1, predecessor: previous.head,
    expiresAtMs: previous.proof.record.expiresAtMs,
    devices: devices.map(({ deviceId, deviceKey }) => ({ deviceId, deviceKey }))
      .sort((left, right) => left.deviceId < right.deviceId ? -1 : 1) };
  const authorityId = digest(friendsRosterWriterFrame(previous.proof.root, approval), approval.signature);
  const frame = friendsRosterRecordFrame(previous.proof.root, authorityId, record);
  record.signature = sign(null, frame, writer.privateKey).toString('base64url');
  return { proof: { version: 2, root: previous.proof.root, approval, record },
    head: digest(frame, record.signature) };
}

function origin(scope, roster, signer) {
  const record = { version: 1, ...scope, rosterHead: roster.head,
    rosterRevision: roster.proof.record.revision, authorDeviceId: signer.deviceId,
    authorsDigest: createHash('sha256').update(JSON.stringify(roster.proof.record.devices)).digest('hex') };
  return { ...record, signature: sign(null, freshness.originFrame(record), signer.privateKey).toString('base64url') };
}

function storage() {
  const rows = new Map();
  const tx = {
    getState: async (space, key) => rows.has(`${space}.${key}`) ? Buffer.from(rows.get(`${space}.${key}`)) : null,
    putState: async (space, key, value) => { rows.set(`${space}.${key}`, Buffer.from(value)); },
    insertState: async (space, key, value) => {
      assert(!rows.has(`${space}.${key}`)); rows.set(`${space}.${key}`, Buffer.from(value));
    },
    removeState: async (space, key) => { rows.delete(`${space}.${key}`); },
  };
  return { transaction: work => work(tx), tx, rows };
}

test('all captured lifecycle authors must answer the exact live challenge; closure wins and restart loses positive state', async () => {
  const root = identity();
  const authors = [identity(), identity()];
  const peerId = friendsProfileIdForRoot(root.deviceKey);
  const profileId = id('a');
  const roster = signedRoster(root, authors);
  const db = storage();
  const pair = { localProfileId: profileId, peerProfileId: peerId, revision: 1, blocked: false,
    closedThroughMs: 0, friendSinceMs: 100, changedAtMs: 100,
    requests: [{ requestId: id('1'), requestDigest: id('2'), senderProfileId: profileId,
      recipientProfileId: peerId, issuedAtMs: 50, expiresAtMs: 1000, status: 'accepted' }] };
  const store = new FriendsPairStore({ storage: db, localProfileId: profileId });
  assert.equal(await store.compareAndSetPair(profileId, peerId, null,
    { peerRoot: root.deviceKey, peerTrust: 'tofu', pair }), true);
  const episodeId = acceptedFriendsEpisode(pair, profileId, peerId);
  assert.ok(episodeId);
  const scope = { profileId, peerId, episodeId };
  assert.equal(await db.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
    { ...scope, rosterProof: roster.proof, origin: { ...origin(scope, roster, authors[0]),
      authorsDigest: id('0') }, expectedRosterHead: roster.head, nowMs: 200,
      requireCurrent: () => true })), false, 'a substituted origin author set cannot seed the ledger');
  assert.equal(await db.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
    { ...scope, rosterProof: roster.proof, origin: origin(scope, roster, authors[0]),
      expectedRosterHead: roster.head, nowMs: 200,
      requireCurrent: () => true })), true);
  let wall = 200;
  let tick = 0;
  const selected = { ...scope, category: 'shared-unpin', operationId: id('3'),
    senderDeviceId: id('4'), recipientDeviceId: id('5'), role: 'recipient',
    route: { relayId: id('6'), generationId: id('7') } };
  const create = () => createLifecycleFreshness({ storage: db, clock: () => wall,
    monotonic: () => tick, maxAgeMs: 1000 });
  const service = create();
  const challenge = service.start({ ...selected, requireCurrent: () => true });
  assert.ok(challenge);
  const bound = await db.transaction(tx => service.bindRoster(tx, challenge, scope));
  assert.equal(bound.rosterHead, roster.head);
  const authorize = () => db.transaction(tx => service.authorizeEpisode(tx, { ...selected, nowMs: wall }));
  assert.equal(await authorize(), null);
  const answer = (author, state = 'open', sequence = 0) => {
    const response = { version: 1, ...scope, deviceId: author.deviceId, rosterHead: roster.head,
      challengeId: challenge.id, contextDigest: challenge.contextDigest, sequence, state,
      stateDigest: id(state === 'open' ? '8' : '9') };
    return { ...response, signature: sign(null, proofFrame(response), author.privateKey).toString('base64url') };
  };
  assert.equal(await db.transaction(tx => service.recordResponse(tx,
    { response: answer(authors[0]), nowMs: wall, requireCurrent: () => true })), true);
  assert.equal(await authorize(), null, 'one of two author replies is insufficient');
  assert.equal(await db.transaction(tx => service.recordResponse(tx,
    { response: answer(authors[1]), nowMs: wall, requireCurrent: () => true })), true);
  const fence = await authorize();
  assert.equal(typeof fence, 'function');
  assert.equal(fence(), true);
  assert.equal(await db.transaction(tx => create().authorizeEpisode(tx, { ...selected, nowMs: wall })), null,
    'a new process has no positive challenge');
  tick = 1100; wall = 1300;
  assert.equal(fence(), false);
  tick = 0; wall = 200;
  assert.equal(await db.transaction(tx => service.recordResponse(tx,
    { response: answer(authors[0], 'block', 0), nowMs: wall, requireCurrent: () => true })), true,
  'an authentic closure takes precedence even after a positive response');
  assert.equal(await authorize(), null);
});

test('authenticated control challenge stages an exact signed reply and imports it only for the live nonce', async () => {
  const root = identity();
  const requesterRoot = identity();
  const author = identity();
  const profileId = friendsProfileIdForRoot(requesterRoot.deviceKey);
  const peerId = friendsProfileIdForRoot(root.deviceKey);
  const roster = signedRoster(root, [author]);
  const requester = storage();
  const responder = storage();
  const pair = { localProfileId: profileId, peerProfileId: peerId, revision: 1, blocked: false,
    closedThroughMs: 0, friendSinceMs: 100, changedAtMs: 100,
    requests: [{ requestId: id('1'), requestDigest: id('2'), senderProfileId: profileId,
      recipientProfileId: peerId, issuedAtMs: 50, expiresAtMs: 1000, status: 'accepted' }] };
  assert.equal(await new FriendsPairStore({ storage: requester, localProfileId: profileId })
    .compareAndSetPair(profileId, peerId, null, { peerRoot: root.deviceKey, peerTrust: 'tofu', pair }), true);
  assert.equal(await new FriendsPairStore({ storage: responder, localProfileId: peerId })
    .compareAndSetPair(peerId, profileId, null, { peerRoot: requesterRoot.deviceKey, peerTrust: 'tofu',
      pair: { ...pair, localProfileId: peerId, peerProfileId: profileId } }), true);
  const episodeId = acceptedFriendsEpisode(pair, profileId, peerId);
  const scope = { profileId, peerId, episodeId };
  assert.equal(await requester.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
    { ...scope, rosterProof: roster.proof, origin: origin(scope, roster, author),
      expectedRosterHead: roster.head, nowMs: 200, requireCurrent: () => true })), true);
  const operation = { ...scope, category: 'poll', operationId: id('3'), senderDeviceId: id('4'),
    recipientDeviceId: author.deviceId, role: 'sender', route: { relayId: id('6'), generationId: id('7') } };
  const freshnessService = createLifecycleFreshness({ storage: requester, clock: () => 200,
    monotonic: () => 0, maxAgeMs: 1000 });
  const started = freshnessService.start({ ...operation, requireCurrent: () => true });
  const bound = await requester.transaction(tx => freshnessService.bindRoster(tx, started, scope));
  const challenge = { version: 1, scope, id: bound.id, rosterHead: bound.rosterHead,
    contextDigest: bound.contextDigest, issuedAtMs: 200, expiresAtMs: 1200,
    category: operation.category, operationId: operation.operationId,
    senderDeviceId: operation.senderDeviceId, recipientDeviceId: operation.recipientDeviceId,
    role: operation.role, route: operation.route };
  const address = { envelopeId: id('8'), senderProfileId: profileId, senderDeviceId: id('4'),
    recipientProfileId: peerId, recipientDeviceId: author.deviceId };
  let answer;
  responder.tx.encryptMessage = async (_address, bytes) => {
    answer = Buffer.from(bytes);
    return Buffer.of(1, 2);
  };
  const signed = input => input.preview === true ? { ...author, rosterHead: roster.head } :
    { ...author, rosterHead: roster.head,
      signature: sign(null, proofFrame(input), author.privateKey).toString('base64url') };
  const incoming = challengeReceive.createLifecycleChallengeReceiver({ storage: responder, address,
    verifyPair: async () => true, requireCurrent: () => true, clock: () => 200, signResponse: signed,
    encryptResponse: (tx, replyAddress, bytes) => tx.encryptMessage(replyAddress, bytes) });
  const packet = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-challenge', challenge }));
  await assert.rejects(responder.transaction(tx => incoming.stage(tx, address,
    Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-challenge', challenge: { ...challenge,
      contextDigest: id('f') } })), id('9'))));
  assert.deepEqual(await responder.transaction(tx => incoming.stage(tx, address, packet, id('9'))),
    { kind: 'friends-lifecycle-challenge', duplicate: false });
  const saved = await responder.transaction(tx => challengeReceive.readLifecycleReplyOutbox(tx,
    { senderProfileId: peerId, senderDeviceId: author.deviceId,
      recipientProfileId: profileId, recipientDeviceId: address.senderDeviceId }));
  assert.equal(saved.challengeId, bound.id);
  const receipt = await responder.transaction(tx => challengeReceive.readChallengeReceipt(tx, address));
  assert.deepEqual(await responder.transaction(tx => incoming.retry(tx, address, receipt, id('9'))),
    { kind: 'friends-lifecycle-challenge', duplicate: true });
  await assert.rejects(responder.transaction(tx => incoming.retry(tx, address, receipt, id('a'))));
  const reverse = saved.address;
  const response = challengeReceive.createLifecycleResponseReceiver({ freshness: freshnessService,
    address: reverse, verifyPair: async () => true, requireCurrent: () => true, clock: () => 200 });
  assert.deepEqual(await requester.transaction(tx => response.stage(tx, reverse, answer, id('b'))),
    { kind: 'friends-lifecycle-response', duplicate: false });
  assert.equal(typeof await requester.transaction(tx => freshnessService.authorizeEpisode(tx,
    { ...operation, nowMs: 200 })), 'function');
  await assert.rejects(requester.transaction(tx => response.stage(tx, reverse,
    Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-response', response: {
      ...JSON.parse(answer.toString('utf8')).response, challengeId: id('c') } })), id('c'))));
});

test('authenticated closure is retained before predecessor reconciliation and blocks later positive proof', async () => {
  const root = identity();
  const author = identity();
  const profileId = id('a');
  const peerId = friendsProfileIdForRoot(root.deviceKey);
  const roster = signedRoster(root, [author]);
  const db = storage();
  const scope = { profileId, peerId, episodeId: id('b') };
  assert.equal(await db.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
    { ...scope, rosterProof: roster.proof, origin: origin(scope, roster, author),
      expectedRosterHead: roster.head, nowMs: 200,
      requireCurrent: () => true })), true);
  const closure = { profileId: peerId, peerId: profileId, episodeId: scope.episodeId,
    deviceId: author.deviceId, deviceKey: author.deviceKey, rosterHead: roster.head,
    action: 'block', pairRevision: 7, sequence: 4, predecessor: id('c'), changedAtMs: 300 };
  const entry = { ...closure, signature: sign(null, journal.closureFrame(closure), author.privateKey).toString('base64url') };
  const address = { envelopeId: id('3'), senderProfileId: peerId, senderDeviceId: author.deviceId,
    recipientProfileId: profileId, recipientDeviceId: id('4') };
  const receiver = evidenceReceive.createLifecycleEvidenceReceiver({ address,
    verifyPair: async () => true, requireCurrent: () => true, clock: () => 400 });
  const packet = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-evidence', episodeId: scope.episodeId,
    evidence: { kind: 'closure', entry } }));
  assert.deepEqual(await db.transaction(tx => receiver.stage(tx, address, packet, id('5'))),
    { kind: 'friends-lifecycle-evidence', duplicate: false });
  const receipt = await db.transaction(tx => evidenceReceive.readLifecycleEvidenceReceipt(tx, address));
  await assert.rejects(db.transaction(tx => receiver.retry(tx, address, receipt, id('6'))));
  assert.equal(await db.transaction(tx => recordSignedLifecycleClosureFromTransaction(tx, { scope, entry })), true);
  const service = createLifecycleFreshness({ storage: db, clock: () => 400, monotonic: () => 1 });
  const selected = { ...scope, category: 'shared-unpin', operationId: id('d'), senderDeviceId: id('e'),
    recipientDeviceId: id('f'), role: 'recipient', route: { relayId: id('1'), generationId: id('2') } };
  const challenge = service.start({ ...selected, requireCurrent: () => true });
  await db.transaction(tx => service.bindRoster(tx, challenge, scope));
  assert.equal(await db.transaction(tx => service.authorizeEpisode(tx, { ...selected, nowMs: 400 })), null);
});

test('issuer reads its protected pair and closure journal immediately before signing', async () => {
  const root = identity();
  const author = identity();
  const peerId = friendsProfileIdForRoot(root.deviceKey);
  const requesterRoot = identity();
  const profileId = friendsProfileIdForRoot(requesterRoot.deviceKey);
  const db = storage();
  const pair = { localProfileId: peerId, peerProfileId: profileId, revision: 1, blocked: false,
    closedThroughMs: 0, friendSinceMs: 100, changedAtMs: 100,
    requests: [{ requestId: id('1'), requestDigest: id('2'), senderProfileId: profileId,
      recipientProfileId: peerId, issuedAtMs: 50, expiresAtMs: 1000, status: 'accepted' }] };
  const store = new FriendsPairStore({ storage: db, localProfileId: peerId });
  assert.equal(await store.compareAndSetPair(peerId, profileId, null,
    { peerRoot: requesterRoot.deviceKey, peerTrust: 'tofu', pair }), true);
  const scope = { profileId, peerId, episodeId: acceptedFriendsEpisode(pair, peerId, profileId) };
  const authorRoster = signedRoster(root, [author]);
  const stagedOrigin = await db.transaction(tx => stageLocalLifecycleOriginFromTransaction(tx,
    { storage: db, localProfileId: peerId, peerProfileId: profileId, episodeId: scope.episodeId,
      rosterProof: authorRoster.proof, nowMs: 200, requireCurrent: () => true,
      sign: async input => input.preview === true ? { ...author, rosterHead: authorRoster.head } :
        { ...author, rosterHead: authorRoster.head,
          signature: sign(null, freshness.originFrame(input), author.privateKey).toString('base64url') } }));
  assert.ok(stagedOrigin?.origin);
  assert.deepEqual(await db.transaction(tx => readLifecycleOriginFromTransaction(tx, scope)), stagedOrigin,
    'the complete signed origin packet is durable in the accepted episode transaction');
  let held = false;
  const provider = originProvider.createLocalLifecycleOriginProvider({ storage: db,
    rosters: { readStoredProof: async () => { if (held) throw new Error('checkpoint reentry'); return authorRoster.proof; } },
    deviceIdentity: { async signLifecycleOrigin(input, options) {
      assert.equal(options.rosterProof, authorRoster.proof);
      return input.preview === true ? { ...author, rosterHead: authorRoster.head } :
        { ...author, rosterHead: authorRoster.head,
          signature: sign(null, freshness.originFrame(input), author.privateKey).toString('base64url') };
    } },
    readIdentity: async () => ({ profileId: peerId, profileKey: root.deviceKey }),
    localDeviceId: author.deviceId });
  held = true;
  try {
    assert.equal(await Promise.race([
      db.transaction(tx => provider(tx, { localProfileId: peerId, peerProfileId: profileId,
        pair, nowMs: 200, requireCurrent: () => true,
        rosterProof: authorRoster.proof, expectedRosterHead: authorRoster.head })),
      new Promise((_, reject) => setTimeout(() => reject(new Error('checkpoint reentry timeout')), 250)),
    ]), true);
  } finally { held = false; }
  const receiver = storage();
  const receiverPairs = new FriendsPairStore({ storage: receiver, localProfileId: profileId });
  assert.equal(await receiverPairs.compareAndSetPair(profileId, peerId, null,
    { peerRoot: root.deviceKey, peerTrust: 'tofu', pair: { ...pair,
      localProfileId: profileId, peerProfileId: peerId } }), true);
  const importPacket = packet => receiver.transaction(tx => importLifecycleOriginFromTransaction(tx,
    { storage: receiver, scope, packet, nowMs: 150_000, requireCurrent: () => true }));
  assert.equal(await importPacket({ ...stagedOrigin, origin: { ...stagedOrigin.origin,
    authorsDigest: id('0') } }), null);
  assert.equal(await importPacket(stagedOrigin), 'applied', 'historical signed genesis imports after roster expiry');
  assert.equal(await importPacket(stagedOrigin), 'duplicate');
  const address = { senderProfileId: peerId, senderDeviceId: author.deviceId,
    recipientProfileId: profileId, recipientDeviceId: id('a'), envelopeId: id('b') };
  const incoming = originReceive.createLifecycleOriginReceiver({ storage: receiver, address,
    verifyPair: async () => true, requireCurrent: () => true, clock: () => 150_000 });
  const wire = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-origin', packet: stagedOrigin }));
  assert.deepEqual(await receiver.transaction(tx => incoming.stage(tx, address, wire, id('c'))),
    { kind: 'friends-lifecycle-origin', duplicate: false });
  const receipt = await receiver.transaction(tx => originReceive.readLifecycleOriginEnvelopeReceipt(tx, address));
  assert.equal(receipt.digest, id('c'));
  assert.deepEqual(await receiver.transaction(tx => incoming.retry(tx, address, receipt, id('c'))),
    { kind: 'friends-lifecycle-origin', duplicate: true });
  await assert.rejects(receiver.transaction(tx => incoming.retry(tx, address, receipt, id('d'))));
  await assert.rejects(receiver.transaction(tx => incoming.stage(tx, address,
    Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-origin', packet: { ...stagedOrigin,
      origin: { ...stagedOrigin.origin, authorsDigest: id('0') } } })), id('e'))));
  const rosterHead = id('c');
  const challenge = { id: id('d'), contextDigest: id('e'), rosterHead };
  const signer = async input => input.preview === true ? { ...author, rosterHead } :
    { ...author, rosterHead, signature: sign(null, proofFrame(input), author.privateKey).toString('base64url') };
  const create = () => db.transaction(tx => createLifecycleResponseFromTransaction(tx,
    { storage: db, scope, challenge, nowMs: 200, sign: signer, requireCurrent: () => true }));
  const open = await create();
  assert.equal(open.state, 'open');
  assert.equal(open.sequence, 0);
  assert.equal(await db.transaction(tx => journal.appendLocalSignedLifecycleClosureFromTransaction(tx,
    { profileId: peerId, peerId: profileId, episodeId: scope.episodeId, action: 'block',
      pairRevision: 2, changedAtMs: 201,
      sign: async input => input.preview === true ? { ...author, rosterHead } :
        { ...author, rosterHead, signature: sign(null, journal.closureFrame(input), author.privateKey).toString('base64url') } })), true);
  const closed = await create();
  assert.equal(closed.state, 'block');
  assert.equal(closed.sequence, 1);
  assert.notEqual(closed.stateDigest, open.stateDigest);
});

test('live challenge slots are bounded and closure invalidates an already returned handoff fence', () => {
  let wall = 100;
  let tick = 0;
  const service = createLifecycleFreshness({ storage: storage(), clock: () => wall,
    monotonic: () => tick, maxAgeMs: 1000 });
  const request = { profileId: id('a'), peerId: id('b'), episodeId: id('c'),
    category: 'shared-unpin', senderDeviceId: id('d'), recipientDeviceId: id('e'),
    role: 'sender', route: { relayId: id('f'), generationId: id('1') }, requireCurrent: () => true };
  const challenges = Array.from({ length: 32 }, (_, index) => service.start({ ...request,
    operationId: index.toString(16).padStart(64, '0') }));
  assert.ok(challenges.every(Boolean));
  assert.equal(service.start({ ...request, operationId: id('2') }), null);
  const fence = challenges[0].current;
  assert.equal(fence(), true);
  invalidateLifecycleFreshness();
  assert.equal(fence(), false);
  tick = 1500; wall = 1600;
  assert.ok(service.start({ ...request, operationId: id('2') }), 'expired slots are pruned');
});

test('author ledger spans more than sixteen roster revisions and removal without retirement stays required', async () => {
  const root = identity();
  const writer = identity();
  const offline = identity();
  const db = storage();
  const scope = { profileId: id('a'), peerId: friendsProfileIdForRoot(root.deviceKey), episodeId: id('b') };
  let roster = signedRoster(root, [writer, offline]);
  assert.equal(await db.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
    { ...scope, rosterProof: roster.proof, origin: origin(scope, roster, writer),
      expectedRosterHead: roster.head, nowMs: 200,
      requireCurrent: () => true })), true);
  for (let revision = 2; revision <= 18; revision++) {
    const next = nextRoster(roster, writer, revision === 18 ? [writer] : [writer, offline]);
    if (revision === 2) {
      const address = { envelopeId: id('e'), senderProfileId: scope.peerId,
        senderDeviceId: writer.deviceId, recipientProfileId: scope.profileId,
        recipientDeviceId: id('f') };
      const receiver = evidenceReceive.createLifecycleEvidenceReceiver({ address,
        verifyPair: async () => true, requireCurrent: () => true, clock: () => 150_000 });
      const packet = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-evidence', episodeId: scope.episodeId,
        evidence: { kind: 'transition', previousProof: roster.proof,
          nextProof: next.proof, retirements: [] } }));
      assert.deepEqual(await db.transaction(tx => receiver.stage(tx, address, packet, id('1'))),
        { kind: 'friends-lifecycle-evidence', duplicate: false },
      'a signed historical step imports after its publication expires');
      const receipt = await db.transaction(tx => evidenceReceive.readLifecycleEvidenceReceipt(tx, address));
      assert.deepEqual(await db.transaction(tx => receiver.retry(tx, address, receipt, id('1'))),
        { kind: 'friends-lifecycle-evidence', duplicate: true });
      await assert.rejects(db.transaction(tx => receiver.retry(tx, address, receipt, id('2'))));
    } else {
      assert.equal(await db.transaction(tx => advanceLifecycleAuthorsFromTransaction(tx,
        { ...scope, previousProof: roster.proof, nextProof: next.proof,
          nowMs: 300, requireCurrent: () => true })), true);
    }
    roster = next;
  }
  const ledger = await db.transaction(tx => readLifecycleAuthorsFromTransaction(tx, scope));
  assert.equal(ledger.rosterRevision, 18);
  assert.equal(ledger.authors.length, 2);
  assert.equal(ledger.authors.find(author => author.deviceId === offline.deviceId).retired, false,
    'a missing terminal retirement keeps the removed offline author mandatory');
});

test('durable roster archive stays pending until the exact current checkpoint is confirmed', async () => {
  const root = identity();
  const author = identity();
  const db = storage();
  const scope = { profileId: id('a'), peerId: friendsProfileIdForRoot(root.deviceKey), episodeId: id('b') };
  const before = signedRoster(root, [author]);
  const after = nextRoster(before, author, [author]);
  assert.equal(await db.transaction(tx => captureLifecycleAuthorsFromTransaction(tx,
    { ...scope, rosterProof: before.proof, origin: origin(scope, before, author),
      expectedRosterHead: before.head, nowMs: 200, requireCurrent: () => true })), true);
  const archive = () => db.transaction(tx => freshness.archiveLifecycleRosterChainFromTransaction(tx,
    { scope, proofs: [before.proof, after.proof], nowMs: 300, requireCurrent: () => true }));
  assert.equal(await archive(), 'archived');
  assert.equal((await db.transaction(tx => readLifecycleAuthorsFromTransaction(tx, scope))).checkpointConfirmed, false);
  assert.equal(await archive(), 'unchanged', 'restart replay of the exact archived step is idempotent');
  assert.equal(await db.transaction(tx => freshness.confirmLifecycleRosterArchiveFromTransaction(tx,
    { scope, currentRosterHead: before.head, requireCurrent: () => true })), false);
  assert.equal(await db.transaction(tx => freshness.confirmLifecycleRosterArchiveFromTransaction(tx,
    { scope, currentRosterHead: after.head, requireCurrent: () => true })), true);
  assert.equal((await db.transaction(tx => readLifecycleAuthorsFromTransaction(tx, scope))).checkpointConfirmed, true);
});
