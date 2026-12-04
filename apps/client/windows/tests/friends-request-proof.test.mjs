import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import verifier from '../electron/friends-request-proof.cjs';
import service from '../electron/friends-proof-service.cjs';
import episode from '../electron/friends-accepted-episode.cjs';
import relationshipProof from '../electron/friends-relationship-proof.cjs';
import contactCards from '../electron/friends-contact-card.cjs';
import contactExchange from '../electron/friends-contact-exchange.cjs';
import { signatureFrame } from '../../../../shared/framing.mjs';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';

const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = verifier;
const day = 24 * 60 * 60 * 1000;

function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const id = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  return { root, id, privateKey };
}

function signedBytes(proof, domain = 'pawtalk-friends-private-request-proof-prototype-v1') {
  return signatureFrame(domain, proof.requestId, proof.senderProfileId, proof.senderRoot,
    proof.recipientProfileId, String(proof.issuedAtMs), String(proof.expiresAtMs));
}

const cardRoutes = [
  { relayId: '1'.repeat(64), generationId: 'generation-1',
    origin: 'https://relay-one.pawtalk.dev', tlsFingerprint: 'b'.repeat(64) },
  { relayId: '2'.repeat(64), generationId: 'generation-2',
    origin: 'https://relay-two.pawtalk.dev', tlsFingerprint: 'c'.repeat(64) },
];

function signCard(owner, nowMs, changes = {}, domain = 'pawtalk-friends-contact-card-prototype-v1') {
  const card = { version: 1, profileId: owner.id, profileRoot: owner.root,
    issuedAtMs: nowMs - 1, expiresAtMs: nowMs + day - 1, purpose: 'friend-request',
    routes: cardRoutes, ...changes };
  const frame = signatureFrame(domain, String(card.version), card.profileId, card.profileRoot,
    String(card.issuedAtMs), String(card.expiresAtMs), card.purpose, String(card.routes.length),
    ...card.routes.flatMap(route => [route.relayId, route.generationId, route.origin, route.tlsFingerprint]));
  return { ...card, signature: sign(null, frame, owner.privateKey).toString('base64url') };
}

function fixture() {
  const sender = identity();
  const recipient = identity();
  const proof = {
    requestId: 'a'.repeat(64),
    senderProfileId: sender.id,
    senderRoot: sender.root,
    recipientProfileId: recipient.id,
    issuedAtMs: 1_700_000_000_000,
    expiresAtMs: 1_700_000_000_000 + day,
  };
  const resign = (change, signingKey = sender.privateKey, domain) => {
    const candidate = { ...proof, ...change };
    candidate.signature = sign(null, signedBytes(candidate, domain), signingKey).toString('base64url');
    return candidate;
  };
  const input = {
    proof: resign(),
    expectedSenderProfileId: sender.id,
    expectedRecipientProfileId: recipient.id,
    pinnedSenderRoot: sender.root,
    nowMs: proof.issuedAtMs,
  };
  return { sender, recipient, input, resign };
}

test('an exact signed request yields immutable pinned or explicitly unconfirmed metadata', async () => {
  const { input } = fixture();
  input.proof.unverifiedExtra = 'discarded';
  const { signature: _signature, unverifiedExtra: _extra, ...fields } = input.proof;
  const requestDigest = createHash('sha256').update(signedBytes(input.proof)).digest('hex');
  const pinned = await verifyPrivateFriendRequest(input);
  assert.deepEqual(pinned, { status: 'verified', request: { ...fields, requestDigest, trust: 'pinned' } });
  assert.ok(Object.isFrozen(pinned.request));
  assert.deepEqual(await verifyPrivateFriendRequest({ ...input, pinnedSenderRoot: null }), {
    status: 'verified', request: { ...fields, requestDigest, trust: 'unconfirmed' },
  });
  input.proof.requestId = 'b'.repeat(64);
  assert.equal(pinned.request.requestId, fields.requestId);
});

test('the signed digest distinguishes distinct authenticated contents reusing an opaque request ID', async () => {
  const { input, resign } = fixture();
  const a = await verifyPrivateFriendRequest(input);
  const replay = await verifyPrivateFriendRequest(input);
  const b = await verifyPrivateFriendRequest({
    ...input, proof: resign({ expiresAtMs: input.proof.expiresAtMs + 1 }),
  });
  assert.equal(a.status, 'verified');
  assert.equal(b.status, 'verified');
  assert.equal(replay.request.requestDigest, a.request.requestDigest);
  assert.equal(a.request.requestId, b.request.requestId);
  assert.notEqual(a.request.requestDigest, b.request.requestDigest);
});

test('one signed bilateral acceptance identifies the same current friendship across local revisions and clocks', async () => {
  const { sender, recipient, input } = fixture();
  const { request } = await verifyPrivateFriendRequest(input);
  const acceptedAt = request.issuedAtMs + 10;
  const signedResolution = verifier.preparePrivateFriendResolution({ request, kind: 'accept', actorProfileId: recipient.id,
    actorRoot: recipient.root, issuedAtMs: acceptedAt });
  const verified = await verifyPrivateFriendResolution({ request, pinnedActorRoot: recipient.root,
    proof: { ...signedResolution.proof, signature: sign(null, signedResolution.frame, recipient.privateKey).toString('base64url') },
    nowMs: acceptedAt + 1 });
  assert.equal(verified.status, 'verified');
  function apply(localProfileId, peerProfileId, previous, event, nowMs) {
    return applyFriendshipEvent({ localProfileId, peerProfileId, previous, event, nowMs, policy: 'codes-only', maximumRequests: 8 });
  }
  function accepted(local, peer, offset) {
    const pending = apply(local, peer, null, { kind: 'request', actorProfileId: sender.id, request, proofKind: 'targeted-friend-code' }, acceptedAt - 1);
    assert.equal(pending.decision, 'pending');
    const durable = apply(local, peer, pending.nextState, verified.event, acceptedAt + offset);
    assert.equal(durable.decision, 'friends');
    return durable.nextState;
  }
  const onSender = accepted(sender.id, recipient.id, 13);
  const onRecipient = accepted(recipient.id, sender.id, 2);
  const expected = episode.acceptedFriendsEpisode(onSender, sender.id, recipient.id);
  assert.match(expected, /^[a-f0-9]{64}$/);
  assert.equal(episode.acceptedFriendsEpisode(onRecipient, recipient.id, sender.id), expected);
  assert.equal(episode.acceptedFriendsEpisode({ ...onRecipient, revision: 9 }, recipient.id, sender.id), expected);
  const closed = apply(sender.id, recipient.id, onSender,
    { kind: 'remove', actorProfileId: sender.id, expectedRevision: onSender.revision }, acceptedAt + 14);
  assert.equal(closed.decision, 'removed');
  assert.equal(episode.acceptedFriendsEpisode(closed.nextState, sender.id, recipient.id), null);
  const replacement = { ...onSender, requests: [{ ...onSender.requests[0], requestDigest: 'f'.repeat(64) }] };
  assert.notEqual(episode.acceptedFriendsEpisode(replacement, sender.id, recipient.id), expected);
});

test('relationship evidence follows the exact accepted request and cannot reopen closed friendship', async () => {
  const { sender, recipient, input, resign } = fixture();
  const { request } = await verifyPrivateFriendRequest(input);
  const records = new Map();
  const tx = {
    async getState(namespace, key) {
      const bytes = records.get(namespace + '/' + key);
      return bytes ? Buffer.from(bytes) : null;
    },
    async putState(namespace, key, bytes) { records.set(namespace + '/' + key, Buffer.from(bytes)); },
    async removeState(namespace, key) { records.delete(namespace + '/' + key); },
  };
  const scope = { localProfileId: sender.id, peerProfileId: recipient.id };
  const start = request.issuedAtMs;
  const effective = { ...request, expiresAtMs: start + 60 };
  const apply = (previous, event, nowMs) => applyFriendshipEvent({
    ...scope, previous, event, nowMs, policy: 'codes-only', maximumRequests: 8,
  }).nextState;
  const pending = apply(null, { kind: 'request', actorProfileId: sender.id, request: effective, proofKind: 'targeted-friend-code' }, start);
  const issue = verifier.preparePrivateFriendResolution({ request: effective, kind: 'accept', actorProfileId: recipient.id,
    actorRoot: recipient.root, issuedAtMs: start + 1 });
  const acceptance = { ...issue.proof, signature: sign(null, issue.frame, recipient.privateKey).toString('base64url') };
  const accepted = apply(pending, { ...acceptance }, start + 2);
  const {
    saveFriendsRelationshipRequestFromTransaction: saveRequest, saveFriendsRelationshipAcceptanceFromTransaction: saveAcceptance,
    readFriendsRelationshipEvidenceFromTransaction: readEvidence, clearFriendsRelationshipProofFromTransaction: clearProof,
  } = relationshipProof;
  assert.equal(await saveAcceptance(tx, { ...scope, pair: accepted, proof: acceptance, nowMs: start + 2 }), null);
  assert.equal(await saveRequest(tx, { ...scope, pair: pending, proof: resign({ expiresAtMs: request.expiresAtMs + 1 }), nowMs: start }), false);
  assert.equal(await saveRequest(tx, { ...scope, pair: pending, proof: input.proof, nowMs: start }), true);
  assert.equal(await readEvidence(tx, { ...scope, pair: accepted, nowMs: start + 2 }), null);
  assert.equal(await saveAcceptance(tx, { ...scope, pair: accepted,
    proof: { ...acceptance, signature: Buffer.alloc(64).toString('base64url') }, nowMs: start + 2 }), false);
  assert.equal(await saveAcceptance(tx, { ...scope, pair: accepted, proof: acceptance, nowMs: start + 2 }), true);
  assert.deepEqual(await readEvidence(tx, { ...scope, pair: accepted, nowMs: request.expiresAtMs + 1 }), {
    episodeId: episode.acceptedFriendsEpisode(accepted, sender.id, recipient.id),
    requests: [{ request: input.proof, acceptance }],
  });
  const closed = apply(accepted, { kind: 'block', actorProfileId: sender.id, expectedRevision: accepted.revision }, start + 3);
  assert.equal(await readEvidence(tx, { ...scope, pair: closed, nowMs: start + 4 }), null);
  await clearProof(tx, scope);
  assert.equal(records.size, 0);
});

test('crossed requests identify the same episode only when the exact accepted set is present', () => {
  const { sender, recipient, input } = fixture();
  const { issuedAtMs, expiresAtMs } = input.proof;
  const first = { requestId: '4'.repeat(64), requestDigest: '5'.repeat(64), senderProfileId: sender.id,
    recipientProfileId: recipient.id, issuedAtMs, expiresAtMs, status: 'accepted' };
  const second = { ...first, requestId: '6'.repeat(64), requestDigest: '7'.repeat(64), senderProfileId: recipient.id,
    recipientProfileId: sender.id };
  const pair = { localProfileId: sender.id, peerProfileId: recipient.id, blocked: false, revision: 2, closedThroughMs: 0,
    changedAtMs: issuedAtMs + 2, friendSinceMs: issuedAtMs + 1, requests: [first, second] };
  const bilateral = episode.acceptedFriendsEpisode(pair, sender.id, recipient.id);
  assert.match(bilateral, /^[a-f0-9]{64}$/);
  assert.equal(episode.acceptedFriendsEpisode({ ...pair, requests: [second, first] }, sender.id, recipient.id), bilateral);
  assert.notEqual(episode.acceptedFriendsEpisode({ ...pair, requests: [first] }, sender.id, recipient.id), bilateral);
  assert.equal(episode.acceptedFriendsEpisode({ ...pair, requests: [first, { ...second, status: 'pending' }] }, sender.id, recipient.id), null);
});

test('the verifier binds the derived sender and exact recipient to trusted context and pin', async () => {
  const { input, resign } = fixture();
  const foreign = identity();
  const expect = async (change, status) => assert.deepEqual(
    await verifyPrivateFriendRequest({ ...input, ...change }), { status },
  );
  await expect({ expectedSenderProfileId: foreign.id }, 'identity-mismatch');
  await expect({ expectedRecipientProfileId: foreign.id }, 'identity-mismatch');
  await expect({ proof: resign({ senderRoot: foreign.root }, foreign.privateKey) }, 'identity-mismatch');
  await expect({ proof: resign({ recipientProfileId: foreign.id }) }, 'identity-mismatch');
  await expect({ pinnedSenderRoot: foreign.root }, 'pin-mismatch');
  await expect({ pinnedSenderRoot: undefined }, 'malformed');
});

test('a different key, transcript domain or altered signed field cannot verify', async () => {
  const { input, resign } = fixture();
  const wrongKey = identity();
  const proofs = [
    resign({}, wrongKey.privateKey),
    resign({}, undefined, 'pawtalk-friends-profile-id-v1'),
    { ...input.proof, requestId: 'b'.repeat(64) },
    { ...input.proof, issuedAtMs: input.proof.issuedAtMs - 1 },
    { ...input.proof, expiresAtMs: input.proof.expiresAtMs + 1 },
  ];
  for (const proof of proofs) {
    assert.deepEqual(await verifyPrivateFriendRequest({ ...input, proof }), { status: 'invalid-signature' });
  }
});

test('invalid encodings and noncanonical IDs are rejected before attribution', async () => {
  const { input } = fixture();
  const signature = input.proof.signature;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const aliased = signature.slice(0, -1) + alphabet[alphabet.indexOf(signature.at(-1)) + 1];
  assert.deepEqual(Buffer.from(aliased, 'base64url'), Buffer.from(signature, 'base64url'));
  for (const change of [
    { requestId: 'A'.repeat(64) },
    { recipientProfileId: 'c'.repeat(63) + '\n' },
    { senderRoot: input.proof.senderRoot + '=' },
    { signature: aliased },
    { signature: signature + '==' },
    { issuedAtMs: String(input.proof.issuedAtMs) },
    { expiresAtMs: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    assert.deepEqual(await verifyPrivateFriendRequest({ ...input, proof: { ...input.proof, ...change } }),
      { status: 'malformed' });
  }
  assert.deepEqual(await verifyPrivateFriendRequest({ ...input, proof: null }), { status: 'malformed' });
  assert.deepEqual(await verifyPrivateFriendRequest(null), { status: 'malformed' });
});

test('the signed window is bounded to 30 days with an exclusive expiration', async () => {
  const { input, resign } = fixture();
  const { issuedAtMs, expiresAtMs } = input.proof;
  const expectStatus = async (change, status) => {
    assert.equal((await verifyPrivateFriendRequest({ ...input, ...change })).status, status);
  };
  await expectStatus({ nowMs: issuedAtMs - 1 }, 'not-yet-valid');
  await expectStatus({ nowMs: issuedAtMs }, 'verified');
  await expectStatus({ nowMs: expiresAtMs - 1 }, 'verified');
  await expectStatus({ nowMs: expiresAtMs }, 'expired');
  await expectStatus({ proof: resign({ expiresAtMs: issuedAtMs }) }, 'malformed');
  await expectStatus({ proof: resign({ expiresAtMs: issuedAtMs + 30 * day }) }, 'verified');
  await expectStatus({ proof: resign({ expiresAtMs: issuedAtMs + 30 * day + 1 }) }, 'malformed');
  await expectStatus({ nowMs: 0 }, 'malformed');
});

function signResolution(request, actor, issuedAtMs, overrides = {}) {
  const proof = { kind: 'accept', requestId: request.requestId, requestDigest: request.requestDigest,
    actorProfileId: actor.id, actorRoot: actor.root, issuedAtMs, ...overrides };
  const frame = signatureFrame('pawtalk-friends-private-resolution-proof-prototype-v1',
    proof.kind, proof.requestId, proof.requestDigest, request.senderProfileId, request.recipientProfileId,
    proof.actorProfileId, proof.actorRoot, String(proof.issuedAtMs));
  return { ...proof, signature: sign(null, frame, actor.privateKey).toString('base64url') };
}

test('two independent roots can verify and apply the same signed request and acceptance', async () => {
  const { sender, recipient, input } = fixture();
  const verified = await verifyPrivateFriendRequest(input);
  assert.equal(verified.status, 'verified');
  const { request } = verified;
  const nowMs = request.issuedAtMs + 10;
  const proof = signResolution(request, recipient, nowMs);
  const resolved = await verifyPrivateFriendResolution({ request, proof, pinnedActorRoot: recipient.root, nowMs });
  assert.equal(resolved.status, 'verified');

  for (const [local, peer] of [[sender, recipient], [recipient, sender]]) {
    const context = { localProfileId: local.id, peerProfileId: peer.id, nowMs,
      policy: 'community-members', maximumRequests: 8 };
    const pending = applyFriendshipEvent({ ...context, previous: null,
      event: { kind: 'request', actorProfileId: sender.id, proofKind: 'targeted-friend-code', request } });
    assert.equal(pending.decision, 'pending');
    const accepted = applyFriendshipEvent({ ...context, previous: JSON.parse(JSON.stringify(pending.nextState)),
      event: resolved.event });
    assert.equal(accepted.decision, 'friends');
    assert.equal(accepted.nextState.friendSinceMs, nowMs);
    assert.deepEqual(applyFriendshipEvent({ ...context, previous: accepted.nextState, event: resolved.event }),
      { decision: 'duplicate' });
  }
});

test('signed resolution binds the request digest, actor, action and effective request deadline', async () => {
  const { sender, recipient, input } = fixture();
  const { request } = await verifyPrivateFriendRequest(input);
  const nowMs = request.issuedAtMs + 5;
  const acceptance = signResolution(request, recipient, nowMs);
  const verifyResolution = (proof, overrides = {}) => verifyPrivateFriendResolution({
    request, proof, pinnedActorRoot: recipient.root, nowMs, ...overrides,
  });
  assert.deepEqual(await verifyResolution({ ...acceptance, kind: 'decline' }), { status: 'invalid-signature' });
  assert.deepEqual(await verifyResolution(signResolution(request, sender, nowMs)), { status: 'identity-mismatch' });
  assert.deepEqual(await verifyResolution(acceptance, { pinnedActorRoot: sender.root }), { status: 'pin-mismatch' });
  assert.deepEqual(await verifyResolution(signResolution(request, recipient, nowMs, { requestDigest: 'e'.repeat(64) })),
    { status: 'request-mismatch' });
  assert.deepEqual(await verifyResolution(signResolution(request, recipient, request.issuedAtMs - 1)),
    { status: 'stale-resolution' });
  assert.deepEqual(await verifyResolution(signResolution(request, recipient, nowMs + 1)),
    { status: 'not-yet-valid' });
  assert.deepEqual(await verifyResolution(acceptance, { request: { ...request, expiresAtMs: nowMs } }),
    { status: 'expired' });
  const withdrawal = signResolution(request, sender, nowMs, { kind: 'withdraw' });
  assert.equal((await verifyResolution(withdrawal, { pinnedActorRoot: sender.root })).event.kind, 'withdraw');
});


function sqlitePairStore(filename) {
  const db = new DatabaseSync(filename);
  db.exec(`
    CREATE TABLE IF NOT EXISTS pairs (
      local TEXT NOT NULL, peer TEXT NOT NULL, state TEXT NOT NULL,
      PRIMARY KEY (local, peer)
    ) STRICT;
  `);
  const read = db.prepare('SELECT state FROM pairs WHERE local = ? AND peer = ?');
  const insert = db.prepare('INSERT INTO pairs VALUES (?, ?, ?) ON CONFLICT DO NOTHING');
  const update = db.prepare('UPDATE pairs SET state = ? WHERE local = ? AND peer = ? AND state = ?');
  return {
    db,
    readPair(local, peer) {
      const row = read.get(local, peer);
      return row === undefined ? null : JSON.parse(row.state);
    },
    compareAndSetPair(local, peer, previous, next) {
      const nextState = JSON.stringify(next);
      const result = previous === null ? insert.run(local, peer, nextState)
        : update.run(nextState, local, peer, JSON.stringify(previous));
      return result.changes === 1;
    },
  };
}

test('private verified request and acceptance survive reopening and contend on an exact SQLite state', async () => {
  const { sender, recipient, input } = fixture();
  const { request } = await verifyPrivateFriendRequest(input);
  const { processPrivateFriendProof } = service;
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-friendship-'));
  try {
    for (const [local, peer] of [[sender, recipient], [recipient, sender]]) {
      const path = join(directory, local.id + '.db');
      const context = { localProfileId: local.id, localRoot: local.root, peerProfileId: peer.id, nowMs: input.nowMs,
        policy: 'community-members', maximumRequests: 8 };
      const expiresAtMs = input.nowMs + 100;
      const admission = { proofKind: 'targeted-friend-code', issuedNotBeforeMs: input.nowMs, expiresAtMs,
        senderProfileId: sender.id, recipientProfileId: recipient.id };
      const inbound = { ...context, type: 'request', proof: input.proof, admission,
        peerCard: signCard(peer, input.nowMs), maxCardLifetimeMs: day, actorProfileId: sender.id };
      let store = sqlitePairStore(path);
      try {
        assert.deepEqual(await processPrivateFriendProof({ ...inbound, store, peerCard: undefined }),
          { status: 'unconfirmed-actor' });
        assert.deepEqual(await processPrivateFriendProof({ ...inbound, store, actorProfileId: recipient.id }),
          { status: 'admission-mismatch' });
        const raced = await Promise.all([
          processPrivateFriendProof({ ...inbound, store }),
          processPrivateFriendProof({ ...inbound, store }),
        ]);
        assert.deepEqual(raced.map(result => result.status).sort(), ['pending', 'storage-conflict']);
        assert.deepEqual(await processPrivateFriendProof({
          ...inbound, store, admission: { ...admission, expiresAtMs: expiresAtMs + 1 },
        }), { status: 'duplicate' });
        assert.equal(store.readPair(local.id, peer.id).pair.requests[0].expiresAtMs, expiresAtMs);
      } finally {
        store.db.close();
      }

      store = sqlitePairStore(path);
      try {
        const nowMs = input.nowMs + 5;
        const resolution = { ...context, nowMs, store, type: 'resolution',
          actorProfileId: recipient.id,
          proof: signResolution(request, recipient, nowMs) };
        assert.deepEqual(await processPrivateFriendProof(resolution), { status: 'pending-admission-required' });
        assert.deepEqual(await processPrivateFriendProof({
          ...resolution, nowMs: expiresAtMs, authorizePending: () => true,
        }), { status: 'expired' });
        store.db.exec("CREATE TRIGGER reject_update BEFORE UPDATE ON pairs BEGIN SELECT RAISE(ABORT, 'test abort'); END;");
        const permitted = { ...resolution, authorizePending: pending => pending.requestId === request.requestId };
        await assert.rejects(processPrivateFriendProof(permitted), /test abort/);
        assert.equal(store.readPair(local.id, peer.id).pair.requests[0].status, 'pending');
        store.db.exec('DROP TRIGGER reject_update;');
        assert.deepEqual(await processPrivateFriendProof(permitted), { status: 'friends' });
        assert.deepEqual(await processPrivateFriendProof(resolution), { status: 'duplicate' });
      } finally {
        store.db.close();
      }

      const reopened = sqlitePairStore(path);
      try {
        const stored = reopened.readPair(local.id, peer.id);
        assert.equal(stored.peerRoot, peer.root);
        assert.equal(stored.peerTrust, 'tofu');
        assert.equal(stored.pair.revision, 2);
        assert.equal(stored.pair.requests[0].status, 'accepted');
      } finally {
        reopened.db.close();
      }
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('first-contact root is pinned only with a valid admitted transition and survives a declined request', async () => {
  const { sender, recipient, input } = fixture();
  const { request } = await verifyPrivateFriendRequest(input);
  const { processPrivateFriendProof } = service;
  const store = sqlitePairStore(':memory:');
  const local = recipient;
  const peer = sender;
  const nowMs = input.nowMs;
  const context = { store, localProfileId: local.id, localRoot: local.root, peerProfileId: peer.id,
    nowMs, policy: 'community-members', maximumRequests: 8 };
  const inbound = { ...context, type: 'request', proof: input.proof, actorProfileId: peer.id,
    peerCard: signCard(peer, nowMs), maxCardLifetimeMs: day,
    admission: { issuedNotBeforeMs: nowMs, senderProfileId: peer.id, recipientProfileId: local.id,
      expiresAtMs: nowMs + 100, proofKind: 'targeted-friend-code' } };
  const expectedPair = () => store.readPair(local.id, peer.id);
  try {
    for (const [change, status] of [
      [{ peerCard: signCard(local, nowMs) }, 'card-identity-mismatch'],
      [{ admission: { ...inbound.admission, recipientProfileId: peer.id } }, 'admission-mismatch'],
      [{ localRoot: peer.root }, 'identity-mismatch'],
      [{ peerProfileId: peer.id.toUpperCase() }, 'identity-mismatch'],
      [{ proof: { ...inbound.proof, signature: 'A'.repeat(86) } }, 'invalid-signature'],
      [{ policy: 'nobody' }, 'policy-denied'],
      [{ admission: undefined }, 'admission-required'],
      [{ admission: { ...inbound.admission, proofKind: 'unverified' } }, 'admission-required'],
    ]) {
      assert.deepEqual(await processPrivateFriendProof({ ...inbound, ...change }), { status });
      assert.equal(expectedPair(), null);
    }

    store.db.exec("CREATE TRIGGER reject_pin BEFORE INSERT ON pairs BEGIN SELECT RAISE(ABORT, 'test pin abort'); END;");
    await assert.rejects(processPrivateFriendProof(inbound), /test pin abort/);
    assert.equal(expectedPair(), null);
    store.db.exec('DROP TRIGGER reject_pin;');

    assert.deepEqual(await processPrivateFriendProof(inbound), { status: 'pending' });
    const pending = expectedPair();
    assert.equal(pending.peerRoot, peer.root);
    assert.equal(pending.peerTrust, 'tofu');
    assert.deepEqual(await processPrivateFriendProof({ ...inbound, peerCard: signCard(local, nowMs) }),
      { status: 'card-identity-mismatch' });
    assert.deepEqual(expectedPair(), pending);

    const decline = signResolution(request, local, nowMs, { kind: 'decline' });
    assert.deepEqual(await processPrivateFriendProof({
      ...context, type: 'resolution', proof: decline, actorProfileId: local.id,
    }), { status: 'declined' });
    const declined = expectedPair();
    assert.equal(declined.peerRoot, peer.root);
    assert.equal(declined.pair.requests[0].status, 'declined');

    store.db.prepare('UPDATE pairs SET state = ? WHERE local = ? AND peer = ?')
      .run(JSON.stringify({ ...declined, peerRoot: local.root }), local.id, peer.id);
    assert.deepEqual(await processPrivateFriendProof(inbound), { status: 'invalid-state' });
    assert.equal(expectedPair().peerRoot, local.root);
  } finally {
    store.db.close();
  }
});

test('a contact card binds identity, purpose and the ordered route declarations to its signature', () => {
  const owner = identity();
  const other = identity();
  const nowMs = 1_700_000_000_000;
  const card = signCard(owner, nowMs);
  const { verifyPrivateContactCard } = contactCards;
  const verify = (candidate, contexts = {}) => verifyPrivateContactCard({
    card: candidate, expectedProfileId: owner.id, pinnedRoot: null, nowMs, maxLifetimeMs: day, ...contexts,
  });
  const verified = verify(card);
  assert.equal(verified.status, 'verified-card');
  assert.deepEqual(verified.identity, { profileId: owner.id, profileRoot: owner.root,
    purpose: 'friend-request', routes: cardRoutes, trust: 'first-use' });
  assert.ok(Object.isFrozen(verified.identity) && Object.isFrozen(verified.identity.routes));
  assert.ok(verified.identity.routes.every(Object.isFrozen));
  assert.equal(verify(card, { pinnedRoot: owner.root }).identity.trust, 'pinned');
  assert.equal(verify(card, { expectedProfileId: other.id }).status, 'card-identity-mismatch');
  assert.equal(verify({ ...card, profileRoot: other.root }).status, 'card-identity-mismatch');
  for (const change of [
    { issuedAtMs: card.issuedAtMs + 1 }, { expiresAtMs: card.expiresAtMs - 1 }, { purpose: 'identity-only' },
    { routes: cardRoutes.slice().reverse() }, { routes: cardRoutes.slice(0, 1) },
    ...Object.entries({
      relayId: '3'.repeat(64), generationId: 'changed-generation',
      tlsFingerprint: 'd'.repeat(64), origin: 'https://replaced.pawtalk.dev',
    }).map(([key, value]) => ({ routes: [{ ...cardRoutes[0], [key]: value }, cardRoutes[1]] })),
  ]) {
    assert.equal(verify({ ...card, ...change }).status, 'invalid-card-signature');
  }
  assert.equal(verify(signCard(owner, nowMs, {}, 'unrelated-domain')).status, 'invalid-card-signature');
  assert.equal(verify(card, { nowMs: card.expiresAtMs }).status, 'card-expired');
  assert.equal(verify(card, { nowMs: card.issuedAtMs - 1 }).status, 'card-not-yet-valid');
  assert.equal(verify(card, { maxLifetimeMs: day - 1 }).status, 'malformed-card');
  assert.equal(verify({ ...card, bearer: 'must-not-enter-card' }).status, 'malformed-card');
});

test('signed cards with unsafe, ambiguous or excessive route declarations are rejected', () => {
  const owner = identity();
  const nowMs = 1_700_000_000_000;
  const card = signCard(owner, nowMs);
  const verify = candidate => contactCards.verifyPrivateContactCard({
    card: candidate, expectedProfileId: owner.id, pinnedRoot: null, nowMs, maxLifetimeMs: day,
  });
  const first = cardRoutes[0];
  for (const origin of [
    'https://127.0.0.1', 'https://169.254.1.1', 'https://0x7f000001',
    'https://relay-one.pawtalk.dev:443', 'https://Relay-one.pawtalk.dev',
    'https://relay-one.pawtalk.dev/', 'https://relay-one.pawtalk.dev/dm', 'http://relay-one.pawtalk.dev',
  ]) {
    assert.equal(verify(signCard(owner, nowMs, { routes: [{ ...first, origin }] })).status, 'invalid-card-routes');
  }
  for (const routes of [
    [first, { ...cardRoutes[1], relayId: first.relayId }],
    [first, { ...cardRoutes[1], origin: first.origin }],
    [{ ...first, secret: 'must-not-enter-a-route' }],
    [{ ...first, tlsFingerprint: 'A'.repeat(64) }],
    Array.from({ length: 9 }, (_, index) => ({ ...first,
      relayId: String(index).repeat(64), origin: 'https://relay-' + index + '.pawtalk.dev' })),
  ]) {
    assert.equal(verify(signCard(owner, nowMs, { routes })).status, 'invalid-card-routes');
  }
  assert.deepEqual(verify(signCard(owner, nowMs, { purpose: 'identity-only', routes: [] })).identity.routes, []);
  assert.equal(verify({ ...card, signature: card.signature.slice(1) + '=' }).status, 'malformed-card');
});

test('clipboard exchange previews a canonical signed card without returning routes or the root', () => {
  const owner = identity();
  const nowMs = 1_700_000_000_000;
  const card = signCard(owner, nowMs);
  const { inspectContactCard, serializeContactCard } = contactExchange;
  const text = serializeContactCard(card);
  assert.deepEqual(inspectContactCard(' ' + text + '\n', nowMs),
    { status: 'verified-card', profileId: owner.id });
  assert.deepEqual(inspectContactCard(text, card.expiresAtMs), { status: 'card-expired' });

  const prefix = 'pawtalk-friends:v1:';
  const encoded = text.slice(prefix.length);
  const json = Buffer.from(encoded, 'base64url').toString('utf8');
  const pack = value => prefix + Buffer.from(value).toString('base64url');
  for (const rejected of [
    null, {}, text.replace(':v1:', ':v2:'), text + '=', text + ' '.repeat(500), prefix + 'a'.repeat(12_000),
    pack(Buffer.from([0xff, 0xfe])), pack(json.replace('"version":1', '"version":1,"version":1')),
    pack(' ' + json), pack(JSON.stringify({ bearer: 'unexpected', ...card })),
    serializeContactCard({ ...card, purpose: 'identity-only' }),
    serializeContactCard({ ...card, routes: [{ ...card.routes[0], origin: 'https://127.0.0.1' }] }),
  ]) {
    assert.deepEqual(inspectContactCard(rejected, nowMs), { status: 'invalid-card' });
  }
});
