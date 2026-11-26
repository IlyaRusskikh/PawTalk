import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import verifier from '../electron/friends-request-proof.cjs';
import service from '../electron/friends-proof-service.cjs';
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
      const admission = { proofKind: 'targeted-friend-code', issuedNotBeforeMs: input.nowMs, expiresAtMs };
      const inbound = { ...context, type: 'request', proof: input.proof, admission,
        observedPeerRoot: peer.root, actorProfileId: sender.id };
      let store = sqlitePairStore(path);
      try {
        assert.deepEqual(await processPrivateFriendProof({ ...inbound, store, observedPeerRoot: undefined }),
          { status: 'unconfirmed-actor' });
        assert.deepEqual(await processPrivateFriendProof({ ...inbound, store, actorProfileId: recipient.id }),
          { status: 'identity-mismatch' });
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
    observedPeerRoot: peer.root, admission: { issuedNotBeforeMs: nowMs,
      expiresAtMs: nowMs + 100, proofKind: 'targeted-friend-code' } };
  const expectedPair = () => store.readPair(local.id, peer.id);
  try {
    for (const [change, status] of [
      [{ observedPeerRoot: local.root }, 'identity-mismatch'],
      [{ localRoot: peer.root }, 'identity-mismatch'],
      [{ peerProfileId: peer.id.toUpperCase() }, 'identity-mismatch'],
      [{ proof: { ...inbound.proof, signature: 'A'.repeat(86) } }, 'invalid-signature'],
      [{ policy: 'nobody' }, 'policy-denied'],
      [{ admission: undefined }, 'admission-required'],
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
    assert.deepEqual(await processPrivateFriendProof({ ...inbound, observedPeerRoot: local.root }),
      { status: 'pin-mismatch' });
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
