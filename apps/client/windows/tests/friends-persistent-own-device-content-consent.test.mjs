import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-persistent-own-device-content-consent.cjs';
import contentVotes from '../electron/friends-persistent-own-device-content-votes.cjs';
import { createPersistentOwnPreviewInbox } from '../electron/friends-persistent-own-preview-inbox.cjs';
import { splitPersistentOwnPreviewPages } from '../electron/friends-persistent-own-preview-pages.cjs';
import { enqueuePersistentOwnTransferJobFromTransaction } from '../electron/friends-persistent-own-device-transfer-gate.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { acceptedFriendsEpisode } from '../electron/friends-accepted-episode.cjs';
import { preparePrivateFriendRequest, verifyPrivateFriendRequest } from '../electron/friends-request-proof.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { buildFriendsFileManifest } from '../electron/friends-file-manifest.cjs';
import { createOwnPreviewTransfer } from '../electron/friends-own-preview-transfer.cjs';
import { jpeg } from './fixtures/dm-attachment-preview.mjs';

const id = value => createHash('sha256').update(value).digest('hex');
const keyed = ['device-a', 'device-b'].map(name => ({ deviceId: id(name), pair: generateKeyPairSync('ed25519') }))
  .sort((left, right) => left.deviceId.localeCompare(right.deviceId));
const keys = keyed.map(value => value.pair);
const deviceIds = keyed.map(value => value.deviceId);
const deviceKeys = keys.map((pair, index) => ({ deviceId: deviceIds[index],
  deviceKey: pair.publicKey.export({ format: 'jwk' }).x }));
const terms = Object.freeze({ profileId: id('profile'), deviceIds, relayId: id('relay'), generationId: id('generation'),
  origin: 'https://relay.example', tlsFingerprint: id('certificate'), rosterHead: id('roster'),
  transportDigest: id('separate-host-approved-pair'), permissionRevisions: [4, 4], category: 'thumbnail',
  peerId: id('friend'), episodeId: id('episode'), nonce: randomBytes(32).toString('hex'), expiresAtMs: 2000 });
const digest = consent.persistentOwnDeviceContentConsentDigest(terms);
const votes = keys.map((pair, index) => ({ deviceId: deviceIds[index], signature: sign(null,
  consent.persistentOwnDeviceContentVoteFrame(digest, deviceIds[index]), pair.privateKey).toString('base64url') }));

function store() {
  const states = new Map();
  const imports = [];
  return { states, imports, async transaction(work, fence) {
    if (fence && !fence()) return null;
    const tx = { async readInboxActivityHead() { return null; },
      async getState(space, key) { const data = states.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
      async putState(space, key, value) { states.set(`${space}.${key}`, Buffer.from(value)); },
      async insertState(space, key, value) {
        if (states.has(`${space}.${key}`)) return false;
        states.set(`${space}.${key}`, Buffer.from(value));
        return true;
      }, async removeState(space, key) { states.delete(`${space}.${key}`); },
      async importFriendsHistoryPreview(input) { imports.push(input); } };
    const result = await work(tx);
    return fence && !fence() ? null : result;
  } };
}

test('protected permanent JPEG inbox assembles only the exact consent, manifest and page set', async () => {
  const storage = store();
  const person = generateKeyPairSync('ed25519');
  const peerRoot = person.publicKey.export({ format: 'jwk' }).x;
  const peerId = friendsProfileIdForRoot(peerRoot);
  const request = preparePrivateFriendRequest({ requestId: id('request'), senderProfileId: peerId,
    senderRoot: peerRoot, recipientProfileId: terms.profileId,
    issuedAtMs: 200, expiresAtMs: 1800 });
  const checked = await verifyPrivateFriendRequest({ proof: { ...request.proof,
    signature: sign(null, request.frame, person.privateKey).toString('base64url') },
  expectedSenderProfileId: peerId, expectedRecipientProfileId: terms.profileId,
  pinnedSenderRoot: peerRoot, nowMs: 1000 });
  assert.equal(checked.status, 'verified');
  const pair = { localProfileId: terms.profileId, peerProfileId: peerId, blocked: false,
    closedThroughMs: 0, revision: 1, changedAtMs: 500, friendSinceMs: 500,
    requests: [{ ...checked.request, expiresAtMs: 1800, status: 'accepted' }] };
  const pairs = new FriendsPairStore({ storage, localProfileId: terms.profileId });
  assert.equal(await storage.transaction(tx => pairs.compareAndSetPairFromTransaction(tx,
    terms.profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair })), true);
  const episodeId = acceptedFriendsEpisode(pair, terms.profileId, peerId);
  const contentTerms = { ...terms, peerId, episodeId, nonce: randomBytes(32).toString('hex') };
  const approvalDigest = consent.persistentOwnDeviceContentConsentDigest(contentTerms);
  const signedVotes = keys.map((key, index) => ({ deviceId: deviceIds[index],
    signature: sign(null, consent.persistentOwnDeviceContentVoteFrame(approvalDigest, deviceIds[index]),
      key.privateKey).toString('base64url') }));
  const localDeviceId = deviceIds[1];
  const scope = { storage, localDeviceId, terms: contentTerms, deviceKeys,
    nowMs: 1000, requireCurrent: () => true };
  assert.ok(await consent.activatePersistentOwnDeviceContentConsent({ ...scope, votes: signedVotes }));
  const messageId = id('photo-message');
  assert.ok(await storage.transaction(tx => enqueuePersistentOwnTransferJobFromTransaction(tx,
    { ...scope, role: 'recipient', peerId, expectedEpisodeId: episodeId,
      messageId, expiresAtMs: 1500 })));
  const manifest = buildFriendsFileManifest({ fileId: id('photo-file'), messageId,
    originProfileId: peerId, originDeviceId: id('photo-device'), originAuthorization: id('authorization'),
    peerProfileId: terms.profileId, plaintextBytes: 1234, kind: 'image', mediaType: 'image/jpeg',
    originalName: 'photo.jpg' },
  { plaintextBytes: 1234, ciphertextBytes: 1250, key: Buffer.alloc(32, 8), nonce: Buffer.alloc(12, 9),
    blobDigest: Buffer.alloc(32, 10) });
  const record = createOwnPreviewTransfer({ profileId: terms.profileId, peerId, episodeId,
    direction: 'incoming', messageId, manifest, preview: { mediaType: 'image/jpeg',
      width: 8, height: 6, byteLength: jpeg.length, digest: createHash('sha256').update(jpeg).digest('hex'),
      originalEnvelopeDigest: id('original-envelope'), bytes: jpeg.toString('base64') },
  sourcePacketDigest: id('source-packet'), timeMs: 1000 });
  const transferId = 'c'.repeat(32);
  const split = splitPersistentOwnPreviewPages(record, approvalDigest, transferId);
  const inbox = createPersistentOwnPreviewInbox({ ...scope, approvalDigest, clock: () => 1000 });
  const offer = { d: approvalDigest, t: transferId, s: split.snapshotDigest,
    n: split.pages.length, m: messageId };
  const body = (kind, payload) => ({ kind, payload, expiresAtMs: 1500 });
  assert.equal(await storage.transaction(tx => inbox.authorized(tx, body('transfer-offer', offer))), true);
  assert.equal(await storage.transaction(tx => inbox.apply(tx, body('transfer-offer', offer))), 'applied');
  assert.equal(await storage.transaction(tx => inbox.apply(tx, body('transfer-offer', offer))), 'duplicate');
  assert.equal(await storage.transaction(tx => inbox.apply(tx, body('transfer-page',
    { ...split.pages[0], d: id('wrong-consent') }))), null);
  for (const page of split.pages) assert.equal(await storage.transaction(tx =>
    inbox.apply(tx, body('transfer-page', page))), 'applied');
  assert.equal(storage.imports.length, 1);
  assert.deepEqual(storage.imports[0].transfer, record);
  assert.equal(await storage.transaction(tx => inbox.apply(tx, body('transfer-page', split.pages.at(-1)))), 'duplicate');
  assert.equal(storage.imports.length, 1);
});

test('requires both exact current roster signatures and does not inherit transport consent', async () => {
  const storage = store();
  const args = { storage, localDeviceId: deviceIds[0], terms, votes, deviceKeys, nowMs: 1000,
    requireCurrent: () => true };
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, args)), false);
  assert.equal(await consent.activatePersistentOwnDeviceContentConsent({ ...args, votes: [votes[0]] }), null);
  assert.equal(await consent.activatePersistentOwnDeviceContentConsent({ ...args,
    votes: [votes[0], { ...votes[1], signature: votes[0].signature }] }), null);
  assert.equal(storage.states.size, 0);
  assert.equal((await consent.activatePersistentOwnDeviceContentConsent(args))?.status, 'active');
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, args)), true);
  for (const change of [{ category: 'text-history' }, { peerId: id('other-friend') },
    { episodeId: id('other-episode') }, { relayId: id('other-relay') }, { generationId: id('other-generation') },
    { tlsFingerprint: id('other-cert') }, { rosterHead: id('new-roster') },
    { transportDigest: id('new-pair') }, { permissionRevisions: [5, 5] }]) {
    assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
      { ...args, terms: { ...terms, ...change } })), false);
  }
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
    { ...args, requireCurrent: () => false })), false);
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
    { ...args, nowMs: terms.expiresAtMs })), false);
});

test('revocation survives restart and cannot be reversed by an old pair of votes', async () => {
  const storage = store();
  const args = { storage, localDeviceId: deviceIds[1], terms, votes, deviceKeys, nowMs: 1000,
    requireCurrent: () => true };
  assert.equal((await consent.activatePersistentOwnDeviceContentConsent(args))?.status, 'active');
  assert.equal((await consent.revokePersistentOwnDeviceContentConsent({ ...args, expectedDigest: digest }))?.status, 'revoked');
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, args)), false);
  assert.equal(await consent.activatePersistentOwnDeviceContentConsent(args), null);
  assert.equal(storage.states.size, 1);
});

test('one protected local category vote retries and the exact remote vote activates consent in one transaction', async () => {
  const storage = store();
  const scope = { localDeviceId: deviceIds[0], terms, deviceKeys, nowMs: 1000, requireCurrent: () => true };
  const stage = tx => contentVotes.stagePersistentOwnDeviceContentVoteInTransaction(tx, scope, votes[0]);
  assert.ok(await storage.transaction(stage));
  assert.ok(await storage.transaction(stage));
  assert.deepEqual(await storage.transaction(tx => contentVotes.listPersistentOwnDeviceContentVotesFromTransaction(tx,
    { ...scope, profileId: terms.profileId })), [terms]);
  assert.deepEqual(await storage.transaction(tx => contentVotes.capturePersistentOwnDeviceContentVoteInTransaction(tx, scope)), votes[0]);
  assert.equal(await storage.transaction(tx => contentVotes.applyPersistentOwnDeviceContentVoteInTransaction(tx,
    scope, { ...votes[1], signature: votes[0].signature })), null);
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, scope)), false);
  assert.equal(await storage.transaction(tx => contentVotes.applyPersistentOwnDeviceContentVoteInTransaction(tx,
    scope, votes[1])), 'applied');
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, scope)), true);
  assert.equal(await storage.transaction(tx => contentVotes.applyPersistentOwnDeviceContentVoteInTransaction(tx,
    scope, votes[1])), 'duplicate');
  assert.deepEqual(await storage.transaction(tx => contentVotes.capturePersistentOwnDeviceContentVoteInTransaction(tx, scope)), votes[0]);
  assert.equal((await consent.revokePersistentOwnDeviceContentConsent({ storage, ...scope,
    expectedDigest: digest }))?.status, 'revoked');
  assert.equal(await storage.transaction(tx => contentVotes.capturePersistentOwnDeviceContentVoteInTransaction(tx, scope)), null);
  assert.deepEqual(await storage.transaction(tx => contentVotes.listPersistentOwnDeviceContentVotesFromTransaction(tx,
    { ...scope, profileId: terms.profileId })), []);
  assert.equal(await storage.transaction(tx => contentVotes.applyPersistentOwnDeviceContentVoteInTransaction(tx,
    scope, votes[1])), null);
});

test('parallel category digests remain separate in the protected pending index', async () => {
  const storage = store();
  const second = { ...terms, category: 'text-history', peerId: id('another-friend'),
    nonce: randomBytes(32).toString('hex') };
  const secondDigest = consent.persistentOwnDeviceContentConsentDigest(second);
  const secondVotes = keys.map((pair, index) => ({ deviceId: deviceIds[index], signature: sign(null,
    consent.persistentOwnDeviceContentVoteFrame(secondDigest, deviceIds[index]),
    pair.privateKey).toString('base64url') }));
  const base = { localDeviceId: deviceIds[0], deviceKeys, nowMs: 1000, requireCurrent: () => true };
  const firstScope = { ...base, terms };
  const secondScope = { ...base, terms: second };
  assert.ok(await storage.transaction(tx => contentVotes.stagePersistentOwnDeviceContentVoteInTransaction(tx,
    firstScope, votes[0])));
  assert.ok(await storage.transaction(tx => contentVotes.stagePersistentOwnDeviceContentVoteInTransaction(tx,
    secondScope, secondVotes[0])));
  const listed = await storage.transaction(tx => contentVotes.listPersistentOwnDeviceContentVotesFromTransaction(tx,
    { ...base, profileId: terms.profileId }));
  assert.deepEqual(new Set(listed.map(value => consent.persistentOwnDeviceContentConsentDigest(value))),
    new Set([digest, secondDigest]));
  assert.equal(await storage.transaction(tx => contentVotes.applyPersistentOwnDeviceContentVoteInTransaction(tx,
    firstScope, secondVotes[1])), null);
  assert.equal(await storage.transaction(tx => contentVotes.applyPersistentOwnDeviceContentVoteInTransaction(tx,
    secondScope, secondVotes[1])), 'applied');
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, firstScope)), false);
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, secondScope)), true);
});
