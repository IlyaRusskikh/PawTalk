import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import responseSend from '../electron/friends-first-contact-resolution-send.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import requestProtocol from '../electron/friends-request-proof.cjs';
import identity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { stageFirstContactResolution, readStagedFirstContactResolution } = responseSend;
const { saveFirstContactReturnFromTransaction } = returnState;
const { FriendsPairStore } = pairStore;
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = requestProtocol;
const { friendsProfileIdForRoot } = identity;
const { DMTransactionalState } = transactional;
const now = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const sessionNamespace = 'test-session';
const api = {
  CiphertextMessageType: { Whisper: 2, PreKey: 3 },
  PublicKey: { deserialize: bytes => ({ serialize: () => Buffer.from(bytes) }) },
};

function profile(deviceNumber) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const profileId = friendsProfileIdForRoot(root);
  return { root, privateKey, profileId, deviceId: id(deviceNumber), registrationId: 15 };
}

function signProof(prepared, key) {
  return { ...prepared.proof, signature: sign(null, prepared.frame, key).toString('base64url') };
}

function openStorage(profileId, persisted) {
  let working;
  return new DMTransactionalState({
    begin() { working = new Map(persisted); },
    commit() {
      persisted.clear();
      for (const [key, value] of working) persisted.set(key, value);
      working = undefined;
    },
    rollback() { working = undefined; },
    get(key) { return working.has(key) ? Buffer.from(working.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && working.has(key)) throw new Error('duplicate fixture key');
      working.set(key, Buffer.from(value));
    },
    remove(key) { working.delete(key); },
    close() {},
  }, profileId);
}

async function fixture(t, { encryption = 'whisper' } = {}) {
  const accepting = profile(1);
  const sender = profile(2);
  const local = { profileId: accepting.profileId, deviceId: accepting.deviceId, registrationId: accepting.registrationId };
  const requestId = id(3);
  const prepared = preparePrivateFriendRequest({ requestId, senderProfileId: sender.profileId, senderRoot: sender.root,
    recipientProfileId: accepting.profileId, issuedAtMs: now - 10, expiresAtMs: now + 120_000 });
  const verified = await verifyPrivateFriendRequest({ proof: signProof(prepared, sender.privateKey),
    expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: accepting.profileId, pinnedSenderRoot: sender.root, nowMs: now });
  assert.equal(verified.status, 'verified');
  const { decision, nextState: pair } = applyFriendshipEvent({ localProfileId: accepting.profileId, peerProfileId: sender.profileId,
    previous: null, nowMs: now, policy: 'community-members', maximumRequests: 8,
    event: { kind: 'request', actorProfileId: sender.profileId, proofKind: 'targeted-friend-code', request: verified.request } });
  assert.equal(decision, 'pending');
  const snapshot = { peerRoot: sender.root, peerTrust: 'tofu', pair };
  const locator = { direction: 'incoming', localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: sender.profileId,
    peerDeviceId: sender.deviceId, requestId, requestDigest: verified.request.requestDigest, expiresAtMs: now + 60_000,
    peerRoot: sender.root, peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'),
    route: { relayId: id(4), generationId: id(5), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(6) } };
  const persisted = new Map();
  const storage = openStorage(local.profileId, persisted);
  t.after(() => storage.close());
  const pairs = new FriendsPairStore({ storage, localProfileId: local.profileId });
  assert.equal(await storage.transaction(async tx => {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, locator), true);
    await tx.insertState(sessionNamespace, requestId, Buffer.of(0));
    return pairs.compareAndSetPairFromTransaction(tx, local.profileId, sender.profileId, null, snapshot);
  }), true);
  let signCount = 0;
  let encryptCount = 0;
  let signed;
  let plaintext;
  const ciphertext = Buffer.from([encryption === 'prekey' ? 3 : 2, 9, 12, 18]);
  const selection = { local, peerProfileId: sender.profileId, requestId };
  const args = { storage, ...selection, api, localRoot: accepting.root, expectedPairRevision: 1,
    policy: 'community-members', maximumRequests: 8, authorityExpiresAtMs: now + 45_000, now: () => now,
    requireCurrent(context) { assert.deepEqual(context, locator); return true; },
    authorizePending(pending) { assert.deepEqual(pending, pair.requests[0]); return true; },
    issueResolution({ expectedProfileId, request, kind, issuedAtMs }) {
      signCount++;
      assert.equal(expectedProfileId, accepting.profileId);
      assert.deepEqual(request, pair.requests[0]);
      assert.equal(issuedAtMs, now);
      const preparedResolution = preparePrivateFriendResolution({
        request, kind, actorProfileId: accepting.profileId, actorRoot: accepting.root, issuedAtMs,
      });
      signed = signProof(preparedResolution, accepting.privateKey);
      return { status: 'issued-resolution', proof: signed };
    },
    bindSignal(identities) {
      assert.equal(identities.api, api);
      assert.deepEqual(identities.local, local);
      assert.equal(identities.peer.profileId, sender.profileId);
      assert.equal(identities.peer.deviceId, sender.deviceId);
      assert.equal(identities.peer.publicKey.serialize().toString('base64url'), locator.peerSignalPublicKey);
      return tx => ({
        async encryptMessage(address, bytes) {
          encryptCount++;
          plaintext = bytes;
          assert.deepEqual(address, { senderProfileId: local.profileId, senderDeviceId: local.deviceId,
            recipientProfileId: sender.profileId, recipientDeviceId: sender.deviceId, envelopeId: requestId });
          assert.deepEqual(JSON.parse(bytes.toString()), { version: 1, kind: 'friend-resolution', proof: signed });
          assert.deepEqual(await tx.getState(sessionNamespace, requestId), Buffer.of(0));
          await tx.putState(sessionNamespace, requestId, Buffer.of(1));
          if (encryption === 'error') throw new Error('test Signal write interrupted');
          return ciphertext;
        },
      });
    },
  };
  return { args, selection, storage, persisted, locator, pair, ciphertext, snapshot,
    readSession: () => storage.transaction(tx => tx.getState(sessionNamespace, requestId)),
    readPair: () => pairs.readPair(local.profileId, sender.profileId), counts: () => ({ signCount, encryptCount }),
    checkPlaintextWiped() { assert(plaintext?.every(byte => byte === 0)); } };
}

test('accepts or declines through the exact addressed Signal session and reuses the sealed result after reopen', async t => {
  for (const kind of ['accept', 'decline']) {
    await t.test(kind, async subtest => {
      const f = await fixture(subtest);
      const { locator, selection, ciphertext } = f;
      assert.deepEqual(await stageFirstContactResolution({ ...f.args, kind }), { status: 'staged', envelopeId: locator.requestId });
      const saved = await f.readPair();
      assert.equal(saved.pair.revision, 2);
      assert.equal(saved.pair.requests[0].status, kind === 'accept' ? 'accepted' : 'declined');
      assert.equal(saved.pair.friendSinceMs, kind === 'accept' ? now : null);
      assert.deepEqual(await f.readSession(), Buffer.of(1));
      assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
      f.checkPlaintextWiped();

      await f.storage.close();
      const reopened = openStorage(selection.local.profileId, f.persisted);
      subtest.after(() => reopened.close());
      const read = options => readStagedFirstContactResolution({ storage: reopened, ...selection, now: () => now, ...options });
      const packet = await read();
      assert.equal(packet.envelopeId, locator.requestId);
      assert.deepEqual(packet.ciphertext, ciphertext);
      assert.deepEqual(packet.locator, locator);
      packet.ciphertext.fill(0);
      assert.deepEqual((await read()).ciphertext, ciphertext);
      assert.equal(await read({ now: () => locator.expiresAtMs }), null);
      assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
    });
  }
});

test('a sibling device or unavailable authority cannot sign or seal a response', async t => {
  const f = await fixture(t);
  const args = { ...f.args, kind: 'accept' };
  assert.deepEqual(await stageFirstContactResolution({ ...args, local: { ...args.local, deviceId: id(7) } }),
    { status: 'route-unavailable' });
  assert.deepEqual(await stageFirstContactResolution({ ...args, now: () => f.locator.expiresAtMs,
    authorityExpiresAtMs: f.locator.expiresAtMs + 1 }), { status: 'route-unavailable' });
  assert.deepEqual(await stageFirstContactResolution({ ...args, authorityExpiresAtMs: now }), { status: 'authority-expired' });
  assert.deepEqual(await stageFirstContactResolution({ ...args, requireCurrent: () => false }), { status: 'authority-expired' });
  assert.deepEqual(f.counts(), { signCount: 0, encryptCount: 0 });
  assert.deepEqual(await f.readPair(), f.snapshot);
  assert.deepEqual(await f.readSession(), Buffer.of(0));
  assert.equal(await readStagedFirstContactResolution({ storage: f.storage, ...f.selection, now: () => now }), null);
});

test('Signal write failure and attempted PreKey output roll back the response, pair, and session together', async t => {
  for (const encryption of ['error', 'prekey']) {
    await t.test(encryption, async subtest => {
      const f = await fixture(subtest, { encryption });
      await assert.rejects(stageFirstContactResolution({ ...f.args, kind: 'accept' }),
        encryption === 'error' ? /test Signal write interrupted/ : /requires an established Signal session/);
      assert.deepEqual(await f.readPair(), f.snapshot);
      assert.deepEqual(await f.readSession(), Buffer.of(0));
      assert.equal(await readStagedFirstContactResolution({ storage: f.storage, ...f.selection, now: () => now }), null);
      assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
      f.checkPlaintextWiped();
    });
  }
});
