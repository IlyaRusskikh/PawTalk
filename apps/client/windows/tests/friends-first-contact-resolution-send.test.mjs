import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import acceptedConsent from '../electron/friends-accepted-consent.cjs';
import temporaryConsent from '../electron/friends-temporary-consent.cjs';
import responseSend from '../electron/friends-first-contact-resolution-send.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import proofOutbox from '../electron/friends-proof-outbox.cjs';
import relaySelections from '../electron/friends-relay-selections.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { changeFriendsRelayDenylist, setFriendsRelayAutoAddFromTransaction } from '../electron/friends-relay-policy.cjs';
import requestProtocol from '../electron/friends-request-proof.cjs';
import identity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import relationshipProof from '../electron/friends-relationship-proof.cjs';

const { stageFirstContactResolution, readStagedFirstContactResolution, markStagedFirstContactResolutionRelayAccepted } = responseSend;
const { firstContactReturnBinding, loadFirstContactReturn, saveFirstContactReturnFromTransaction } = returnState;
const { listPendingFriendResolutions } = proofOutbox;
const { listPendingAcceptedConsentsFromTransaction, stageAcceptedConsentFromTransaction } = acceptedConsent;
const { listTemporaryConsentsFromTransaction } = temporaryConsent;
const { FriendsPairStore } = pairStore;
const { FriendsRelaySelections } = relaySelections;
const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } = requestProtocol;
const { friendsProfileIdForRoot } = identity;
const { DMTransactionalState } = transactional;
const { saveFriendsRelationshipRequestFromTransaction, readFriendsRelationshipEvidenceFromTransaction } = relationshipProof;
const now = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const sessionNamespace = 'test-session';
const api = {
  CiphertextMessageType: { Whisper: 2, PreKey: 3 },
  PublicKey: { deserialize: bytes => ({ serialize: () => Buffer.from(bytes) }) },
};

async function storeShortenedDeadline(f, expiresAtMs, observedAtMs = now) {
  const { localProfileId, peerProfileId, requestId } = f.locator;
  const key = createHash('sha256').update('pawtalk-friends-preaccept-receive-state-v1\x00')
    .update('deadline').update('\x00').update(JSON.stringify([localProfileId, peerProfileId, requestId]))
    .digest('hex');
  await f.storage.transaction(tx => tx.putState('friends-preaccept-deadline-v1', key,
    Buffer.from(JSON.stringify({ version: 1, requestDigest: f.locator.requestDigest, revision: 1,
      expiresAtMs, observedAtMs }))));
}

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
    listFriendsPairPeers(owner, before, limit) {
      const prefix = `state.friends-pair.${owner}.`;
      return [...working.keys()].filter(key => key.startsWith(prefix) && key < prefix + (before || 'g'))
        .sort().reverse().slice(0, limit).map(key => key.slice(prefix.length));
    },
    put(key, value, insertOnly) {
      if (insertOnly && working.has(key)) throw new Error('duplicate fixture key');
      working.set(key, Buffer.from(value));
    },
    remove(key) { working.delete(key); },
    close() {},
  }, profileId);
}

async function fixture(t, { encryption = 'whisper', temporary = false, retainRequest = false } = {}) {
  const accepting = profile(1);
  const sender = profile(2);
  const local = { profileId: accepting.profileId, deviceId: accepting.deviceId, registrationId: accepting.registrationId };
  const requestId = id(3);
  const prepared = preparePrivateFriendRequest({ requestId, senderProfileId: sender.profileId, senderRoot: sender.root,
    recipientProfileId: accepting.profileId, issuedAtMs: now - 10, expiresAtMs: now + 120_000 });
  const requestProof = signProof(prepared, sender.privateKey);
  const verified = await verifyPrivateFriendRequest({ proof: requestProof,
    expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: accepting.profileId, pinnedSenderRoot: sender.root, nowMs: now });
  assert.equal(verified.status, 'verified');
  const { decision, nextState: pair } = applyFriendshipEvent({ localProfileId: accepting.profileId, peerProfileId: sender.profileId,
    previous: null, nowMs: now, policy: 'community-members', maximumRequests: 8,
    event: { kind: 'request', actorProfileId: sender.profileId, proofKind: 'targeted-friend-code', request: verified.request } });
  assert.equal(decision, 'pending');
  const snapshot = { peerRoot: sender.root, peerTrust: 'tofu', pair };
  const routeBinding = temporary ? { temporaryRoom: { serverId: 'a'.repeat(32), authorityId: id(7), relayId: id(4), generationId: id(5) } }
    : { route: { relayId: id(4), generationId: id(5), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(6) } };
  const locator = { direction: 'incoming', localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: sender.profileId,
    peerDeviceId: sender.deviceId, requestId, requestDigest: verified.request.requestDigest, expiresAtMs: now + 60_000,
    peerRoot: sender.root, peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url'),
    ...routeBinding };
  const persisted = new Map();
  const storage = openStorage(local.profileId, persisted);
  t.after(() => storage.close());
  const pairs = new FriendsPairStore({ storage, localProfileId: local.profileId });
  assert.equal(await storage.transaction(async tx => {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, locator), true);
    await tx.insertState(sessionNamespace, requestId, Buffer.of(0));
    if (!await pairs.compareAndSetPairFromTransaction(tx, local.profileId, sender.profileId, null, snapshot)) return false;
    return !retainRequest || saveFriendsRelationshipRequestFromTransaction(tx, { localProfileId: local.profileId,
      peerProfileId: sender.profileId, pair, proof: requestProof, nowMs: now });
  }), true);
  let signCount = 0;
  let encryptCount = 0;
  let signed;
  let plaintext;
  const ciphertext = Buffer.from([encryption === 'prekey' ? 3 : 2, 9, 12, 18]);
  const selection = { local, peerProfileId: sender.profileId, requestId, ...(temporary && routeBinding) };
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
  return { args, selection, storage, persisted, locator, pair, ciphertext, snapshot, requestProof, signed: () => signed,
    readSession: () => storage.transaction(tx => tx.getState(sessionNamespace, requestId)),
    readPair: () => pairs.readPair(local.profileId, sender.profileId), counts: () => ({ signCount, encryptCount }),
    checkPlaintextWiped() { assert(plaintext?.every(byte => byte === 0)); } };
}

test('outgoing acceptance retains the exact signed relationship evidence in the response writer', async t => {
  const f = await fixture(t, { retainRequest: true });
  assert.deepEqual(await stageFirstContactResolution({ ...f.args, kind: 'accept' }), { status: 'staged', envelopeId: f.locator.requestId });
  const { localProfileId, peerProfileId } = f.locator;
  const { pair } = await f.readPair();
  const evidence = await f.storage.transaction(tx => readFriendsRelationshipEvidenceFromTransaction(tx, {
    localProfileId, peerProfileId, pair, nowMs: now,
  }));
  assert.deepEqual(evidence.requests, [{ request: f.requestProof, acceptance: f.signed() }]);
  assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
});

test('a received shorter deadline closes stock acceptance before signing', async t => {
  const f = await fixture(t, { retainRequest: true });
  await storeShortenedDeadline(f, now + 10_000);
  const result = await stageFirstContactResolution({ ...f.args, kind: 'accept', now: () => now + 10_000 });
  assert.equal(result.status, 'authority-expired');
  assert.deepEqual(f.counts(), { signCount: 0, encryptCount: 0 });
  assert.equal((await f.readPair()).pair.friendSinceMs, null);
});

test('a shorter deadline arriving after signature is rechecked in the protected acceptance writer', async t => {
  const f = await fixture(t, { retainRequest: true });
  const issue = f.args.issueResolution;
  const result = await stageFirstContactResolution({ ...f.args, kind: 'accept',
    async issueResolution(input) {
      const signed = await issue(input);
      await storeShortenedDeadline(f, now - 1);
      return signed;
    },
  });
  assert.equal(result.status, 'pending-admission-required');
  assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 0 });
  assert.equal((await f.readPair()).pair.friendSinceMs, null);
});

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

test('a temporary explicit response stages and discovers exact bytes across restart without a public selection', async t => {
  for (const kind of ['accept', 'decline']) {
    await t.test(kind, async subtest => {
      const f = await fixture(subtest, { temporary: true });
      const { selection, locator } = f;
      const args = { ...f.args, kind };
      const replaced = { ...locator.temporaryRoom, generationId: id(8) };
      assert.deepEqual(await stageFirstContactResolution({ ...args, temporaryRoom: undefined }), { status: 'route-unavailable' });
      assert.deepEqual(await stageFirstContactResolution({ ...args, temporaryRoom: replaced }), { status: 'route-unavailable' });
      assert.deepEqual(await stageFirstContactResolution({ ...args, requireSelectedConsentRoute: true }), { status: 'invalid-resolution' });
      assert.deepEqual(await stageFirstContactResolution({ ...args, crossed: true }), { status: 'invalid-resolution' });
      assert.deepEqual(f.counts(), { signCount: 0, encryptCount: 0 });
      assert.deepEqual(await stageFirstContactResolution(args), { status: 'staged', envelopeId: locator.requestId });
      assert.equal((await f.readPair()).pair.requests[0].status, kind === 'accept' ? 'accepted' : 'declined');
      const consent = await f.storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx, {
        storage: f.storage, localProfileId: selection.local.profileId, nowMs: now,
      }));
      assert.deepEqual(consent, []);
      await f.storage.close();
      const reopened = openStorage(selection.local.profileId, f.persisted);
      subtest.after(() => reopened.close());
      const read = overrides => readStagedFirstContactResolution({ storage: reopened, ...selection, now: () => now, ...overrides });
      assert.equal(await read({ temporaryRoom: undefined }), null);
      assert.equal(await read({ temporaryRoom: replaced }), null);
      const packet = await read();
      assert.deepEqual(packet?.ciphertext, f.ciphertext);
      assert.deepEqual(packet?.locator, locator);
      const jobs = await reopened.transaction(tx => listTemporaryConsentsFromTransaction(tx, {
        localProfileId: selection.local.profileId, nowMs: now,
      }));
      assert.equal(jobs.length, kind === 'accept' ? 1 : 0);
      if (jobs.length) {
        assert.equal(jobs[0].job.requestId, locator.requestId);
        assert.equal(jobs[0].job.direction, 'incoming');
        assert.equal(jobs[0].offer, undefined);
      }
      assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
      const pending = () => listPendingFriendResolutions({ storage: reopened, localProfileId: selection.local.profileId,
        localDeviceId: selection.local.deviceId, nowMs: now, includeCrossed: true });
      assert.deepEqual(await pending(), { items: [{ peerProfileId: selection.peerProfileId, requestId: selection.requestId,
        expiresAtMs: packet.expiresAtMs }], nextCursor: null });
      assert.equal(await markStagedFirstContactResolutionRelayAccepted({ storage: reopened,
        locator: { ...packet.locator, temporaryRoom: replaced } }), false);
      assert.equal(await markStagedFirstContactResolutionRelayAccepted({ storage: reopened, locator: packet.locator }), true);
      assert.deepEqual(await pending(), { items: [], nextCursor: null });
    });
  }
});

test('local signed acceptance stages restart-safe consent for the independently selected exact Relay', async t => {
  for (const [label, kind, selection, expected] of [
    ['exact opt-in', 'accept', route => ({ ...route }), true],
    ['no opt-in', 'accept', () => undefined, false],
    ['retired generation', 'accept', route => ({ ...route, generationId: id(18) }), false],
    ['changed certificate', 'accept', route => ({ ...route, tlsFingerprint: id(19) }), false],
    ['decline', 'decline', route => route, false],
  ]) {
    await t.test(label, async subtest => {
      const f = await fixture(subtest);
      const { locator } = f;
      const args = { ...f.args, kind, directConsentRoute: selection(locator.route) };
      assert.deepEqual(await stageFirstContactResolution(args), { status: 'staged', envelopeId: locator.requestId });
      await f.storage.close();
      const storage = openStorage(locator.localProfileId, f.persisted);
      subtest.after(() => storage.close());
      const readJobs = time => storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
        { storage, localProfileId: locator.localProfileId, nowMs: time }));
      const jobs = await readJobs(now);
      assert.equal(jobs.length, expected ? 1 : 0);
      if (!expected) return;
      assert.deepEqual(jobs[0], { peerProfileId: locator.peerProfileId, localDeviceId: locator.localDeviceId,
        peerDeviceId: locator.peerDeviceId, requestId: locator.requestId, requestDigest: locator.requestDigest,
        acceptanceDigest: jobs[0].acceptanceDigest,
        returnBinding: firstContactReturnBinding(await loadFirstContactReturn({ storage, ...locator, nowMs: now })), pairRevision: 2,
        friendSinceMs: now, expiresAtMs: locator.expiresAtMs, direction: 'incoming', route: locator.route });
      assert.match(jobs[0].acceptanceDigest, /^[a-f0-9]{64}$/);
      assert.deepEqual(await readJobs(locator.expiresAtMs), []);

      const pairs = new FriendsPairStore({ storage, localProfileId: locator.localProfileId });
      await storage.transaction(async tx => {
        const previous = await pairs.readPairFromTransaction(tx, locator.localProfileId, locator.peerProfileId);
        const { nextState } = applyFriendshipEvent({ localProfileId: locator.localProfileId, peerProfileId: locator.peerProfileId,
          previous: previous.pair, event: { kind: 'remove', actorProfileId: locator.localProfileId, expectedRevision: 2 },
          nowMs: now + 1, maximumRequests: 8 });
        assert.ok(await pairs.compareAndSetPairFromTransaction(tx, locator.localProfileId, locator.peerProfileId,
          previous, { ...previous, pair: nextState }));
      });
      assert.deepEqual(await readJobs(now + 1), []);
    });
  }
});

test('local acceptance snapshots the exact selection at staging or skips consent after its revocation', async t => {
  for (const [label, renew, expected] of [['revoked', false, []], ['reselected before acceptance', true, [3]]]) {
    await t.test(label, async subtest => {
      const f = await fixture(subtest);
      const { localProfileId, localDeviceId, peerProfileId, route } = f.locator;
      const selections = new FriendsRelaySelections({ storage: f.storage, localProfileId });
      const choose = { localDeviceId, peerProfileId, route, requireCurrent: () => true };
      assert.equal((await selections.select({ ...choose, expectedRevision: 0 })).status, 'selected');
      const result = await stageFirstContactResolution({ ...f.args, kind: 'accept', requireSelectedConsentRoute: true,
        directConsentRoute: route,
        async issueResolution(input) {
          const signed = f.args.issueResolution(input);
          assert.equal((await selections.revoke({ ...choose, expectedRevision: 1 })).status, 'revoked');
          if (renew) assert.equal((await selections.select({ ...choose, expectedRevision: 2 })).status, 'selected');
          return signed;
        } });
      assert.deepEqual(result, { status: 'staged', envelopeId: f.locator.requestId });
      assert.equal((await f.readPair()).pair.revision, 2);
      const jobs = await f.storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
        { storage: f.storage, localProfileId, nowMs: now }));
      assert.deepEqual(jobs.map(job => job.selectionRevision), expected);
    });
  }
});

test('authenticated first acceptance binds only an admitted exact return Relay and never backfills on replay', async t => {
  for (const mode of ['initial', 'opted-out', 'removed', 'different-choice', 'denied', 'wrong-pin', 'expired-admission', 'missing-admission']) {
    await t.test(mode, async subtest => {
      const f = await fixture(subtest);
      const { localProfileId, localDeviceId, peerProfileId, route } = f.locator;
      const scope = { localDeviceId, peerProfileId };
      const requireCurrent = () => true;
      const selections = new FriendsRelaySelections({ storage: f.storage, localProfileId });
      const admissions = new FriendsRelayAdmissions({ storage: f.storage, profileId: localProfileId, clock: () => now - 1 });
      if (mode !== 'missing-admission') {
        assert.equal((await admissions.save({ expectedRevision: 0, requireCurrent, result: { origin: route.origin,
          relayId: route.relayId, generationId: route.generationId, fingerprint: mode === 'wrong-pin' ? id(900) : route.tlsFingerprint,
          profileId: localProfileId, deviceId: localDeviceId, grantId: 'fixture-admission',
          expiresAtMs: mode === 'expired-admission' ? now : now + 60_000 } })).status, 'saved');
      }
      if (mode === 'opted-out') {
        assert.equal(await f.storage.transaction(tx => setFriendsRelayAutoAddFromTransaction(tx, localProfileId, false)), 'updated');
      }
      const different = { ...route, relayId: id(901) };
      if (mode === 'different-choice' || mode === 'removed') {
        assert.equal((await selections.select({ ...scope, route: different, expectedRevision: 0, requireCurrent })).status, 'selected');
      }
      if (mode === 'removed') {
        assert.equal((await selections.revoke({ ...scope, expectedRevision: 1, requireCurrent })).status, 'revoked');
      }
      if (mode === 'denied') {
        assert.equal(await changeFriendsRelayDenylist({ storage: f.storage, profileId: localProfileId,
          relayId: route.relayId, denied: true, requireCurrent }), 'updated');
      }
      const args = { ...f.args, kind: 'accept', requireSelectedConsentRoute: true, allowInitialReturnSelection: true };
      assert.deepEqual(await stageFirstContactResolution(args), { status: 'staged', envelopeId: f.locator.requestId });
      const expectedRoute = mode === 'initial' ? route : mode === 'different-choice' ? different : null;
      const expectedRevision = mode === 'initial' || mode === 'different-choice' ? 1 : mode === 'removed' ? 2 : 0;
      const expected = { localProfileId, ...scope, route: expectedRoute, revision: expectedRevision };
      assert.deepEqual(await selections.read(scope), expected);
      assert.equal((await f.readPair()).pair.friendSinceMs, now);
      const jobs = await f.storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx, {
        storage: f.storage, localProfileId, nowMs: now }));
      assert.deepEqual(jobs.map(job => job.selectionRevision), mode === 'initial' ? [1] : []);
      if (mode === 'opted-out') {
        await f.storage.transaction(tx => setFriendsRelayAutoAddFromTransaction(tx, localProfileId, true));
      }
      assert.equal((await stageFirstContactResolution(args)).status, 'storage-conflict');
      assert.deepEqual((await readStagedFirstContactResolution({ storage: f.storage, ...f.selection, now: () => now })).ciphertext, f.ciphertext);
      assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
      assert.deepEqual(await selections.read(scope), expected);
    });
  }
});

test('a consent intent write failure rolls back the automatic selection and authenticated acceptance together', async t => {
  const f = await fixture(t);
  const { localProfileId, localDeviceId, peerProfileId, route } = f.locator;
  const scope = { localDeviceId, peerProfileId };
  const requireCurrent = () => true;
  const selections = new FriendsRelaySelections({ storage: f.storage, localProfileId });
  const admissions = new FriendsRelayAdmissions({ storage: f.storage, profileId: localProfileId, clock: () => now });
  assert.equal((await admissions.save({ expectedRevision: 0, requireCurrent, result: { origin: route.origin,
    relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint,
    profileId: localProfileId, deviceId: localDeviceId, grantId: 'fixture-admission', expiresAtMs: now + 60_000 } })).status, 'saved');
  const args = { ...f.args, kind: 'accept', requireSelectedConsentRoute: true, allowInitialReturnSelection: true };
  const failingStore = { transaction: (work, beforeCommit) => f.storage.transaction(tx => work({ ...tx,
    putState(namespace, key, value) {
      if (namespace === 'friends-accepted-consent') throw new Error('test consent write failed');
      return tx.putState(namespace, key, value);
    },
  }), beforeCommit) };
  await assert.rejects(stageFirstContactResolution({ ...args, storage: failingStore }), /test consent write failed/);
  assert.deepEqual(await selections.read(scope), { localProfileId, ...scope, route: null, revision: 0 });
  assert.deepEqual(await f.readPair(), f.snapshot);
  assert.deepEqual(await f.readSession(), Buffer.of(0));
  assert.equal(await readStagedFirstContactResolution({ storage: f.storage, ...f.selection, now: () => now }), null);
  assert.equal((await stageFirstContactResolution(args)).status, 'staged');
  assert.equal((await selections.read(scope)).revision, 1);
});

test('pending consent is bounded per profile and expired jobs leave space for a new acceptance', async t => {
  const localProfileId = id(1000);
  const storage = openStorage(localProfileId, new Map());
  t.after(() => storage.close());
  const route = { relayId: id(4), generationId: id(5), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(6) };
  function stage(tx, peerNumber, nowMs, expiresAtMs) {
    const peerProfileId = id(peerNumber);
    const requestId = id(3);
    const requestDigest = id(9);
    const locator = { direction: 'incoming', localProfileId, localDeviceId: id(1), peerProfileId, peerDeviceId: id(2),
      requestId, requestDigest, expiresAtMs, route };
    const proof = { kind: 'accept', actorProfileId: localProfileId, requestId, requestDigest };
    const pair = { localProfileId, peerProfileId, blocked: false, revision: 2, friendSinceMs: nowMs,
      requests: [{ requestId, requestDigest, status: 'accepted', recipientProfileId: localProfileId, expiresAtMs }] };
    return stageAcceptedConsentFromTransaction(tx, { selectedRoute: route, locator, proof, pair, nowMs, expiresAtMs });
  }
  async function storedPeerIds(tx) {
    const raw = await tx.getState('friends-accepted-consent', localProfileId);
    return JSON.parse(raw.toString()).jobs.map(job => job.peerProfileId);
  }
  await storage.transaction(async tx => {
    for (let n = 100; n < 165; n++) await stage(tx, n, now, now + 10);
    assert.deepEqual(await storedPeerIds(tx), Array.from({ length: 64 }, (_, i) => id(100 + i)));
    await stage(tx, 165, now + 10, now + 20);
    assert.deepEqual(await storedPeerIds(tx), [id(165)]);
  });
});

test('Signal write failure and attempted PreKey output roll back the response, pair, and session together', async t => {
  for (const encryption of ['error', 'prekey']) {
    await t.test(encryption, async subtest => {
      const f = await fixture(subtest, { encryption });
      await assert.rejects(stageFirstContactResolution({ ...f.args, kind: 'accept', directConsentRoute: f.locator.route }),
        encryption === 'error' ? /test Signal write interrupted/ : /requires an established Signal session/);
      assert.deepEqual(await f.readPair(), f.snapshot);
      assert.deepEqual(await f.readSession(), Buffer.of(0));
      assert.equal(await readStagedFirstContactResolution({ storage: f.storage, ...f.selection, now: () => now }), null);
      assert.deepEqual(await f.storage.transaction(tx => listPendingAcceptedConsentsFromTransaction(tx,
        { storage: f.storage, localProfileId: f.locator.localProfileId, nowMs: now })), []);
      assert.deepEqual(f.counts(), { signCount: 1, encryptCount: 1 });
      f.checkPlaintextWiped();
    });
  }
});
