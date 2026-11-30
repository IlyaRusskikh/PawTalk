import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import alternate from '../electron/friends-alternate-device-requests.cjs';
import consentIndex from '../electron/friends-consent-revocations.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import identityApi from '../electron/friends-signal-identity.cjs';
import prekeyApi from '../electron/friends-signal-prekey.cjs';
import signalLocalApi from '../electron/friends-signal-local-setup.cjs';
import directMessagingApi from '../electron/friends-native-direct-messaging.cjs';
import outgoing from '../electron/dm-outgoing-text.cjs';
import pendingText from '../electron/friends-pending-text.cjs';
import friendsRoots from '../electron/friends-root-public.cjs';
import friendsPairs from '../electron/friends-pair-store.cjs';

const id = digit => digit.repeat(64);
const namespace = 'friends-alt-device-requests';
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const { DMTransactionalState } = transactional;

async function verifyRequestRecovery(t, native, scenario, signalApi) {
  const profileId = id('1');
  const peerRoot = Buffer.alloc(32, 2).toString('base64url');
  const peerId = friendsRoots.friendsProfileIdForRoot(peerRoot);
  const anchorDigest = id('3');
  const { privateKey: devicePrivateKey, publicKey: devicePublicKey } = generateKeyPairSync('ed25519');
  const deviceKey = devicePublicKey.export({ format: 'jwk' }).x;
  const newDevice = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  let newDigest = id('4');
  const expiresAtMs = 30_000;
  let nowMs = 10_000;
  const job = { peerProfileId: peerId, localDeviceId: id('5'), peerDeviceId: id('6'), requestId: id('7'),
    requestDigest: id('8'), acceptanceDigest: id('9'), returnBinding: id('a'), pairRevision: 1,
    friendSinceMs: 8000, expiresAtMs, direction: 'outgoing',
    route: { relayId: id('b'), generationId: id('c'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('d') }, selectionRevision: 1 };
  const oldAuthority = { grantId: 'relay-grant', grantRevision: 1, localRosterHead: id('a'), peerRosterHead: id('b') };
  const binding = consentIndex.acceptedConsentBinding(profileId, job);
  let saved = new Map();
  let pending;
  const directory = native && await mkdtemp(join(tmpdir(), 'pawtalk-alt-request-'));
  const open = mode => new DMTransactionalState(native ? native.open(join(directory, 'friends.db'), Buffer.alloc(32, 17), mode) : {
    begin() { pending = new Map(saved); },
    commit() { saved = pending; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes) { pending.set(key, Buffer.from(bytes)); },
    remove(key) { pending.delete(key); },
    close() {},
  }, profileId);
  let storage = open('initialize');
  t.after(async () => {
    await storage.close();
    if (directory) await rm(directory, { recursive: true, force: true });
  });
  await storage.transaction(async tx => {
    assert.equal(await consentIndex.trackFriendsConsentFromTransaction(tx, {
      localProfileId: profileId, job, digest: anchorDigest, routeExpiresAtMs: expiresAtMs, nowMs: nowMs - 1,
      direct: { context: { localProfileId: profileId, ...job }, binding, authority: oldAuthority,
        pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32)]).toString('base64url') },
    }), true);
    assert.equal(await consentIndex.noteFriendsDirectRouteFromTransaction(tx, {
      localProfileId: profileId, digest: anchorDigest, binding, sendRevision: 1, receiveRevision: 1, expiresAtMs, observedAtMs: nowMs - 1,
    }), true);
  });
  const attempts = [];
  const peerRosterHead = id('e');
  let pairCurrent = true;
  let beforeHandoff = () => {};
  let reply = { state: 'pending', expiresAtMs: nowMs + 3000 };
  const currentAuthority = { ...oldAuthority, peerRosterHead };
  const peerDevice = { peerProfileId: peerId, deviceId: newDevice, rosterHead: peerRosterHead, deviceKey, expiresAtMs };
  const signalPrivateKey = signalApi?.PrivateKey.generate();
  const signalPublicKey = Buffer.from(signalPrivateKey?.getPublicKey().serialize() ??
    Buffer.concat([Buffer.of(5), Buffer.alloc(32, 9)])).toString('base64url');
  const proofScope = { profileId: peerId, deviceId: newDevice, rosterHead: peerRosterHead, signalPublicKey, devicePrivateKey };
  const identityProof = identityApi.signFriendsSignalIdentityProof(proofScope);
  const signed = Buffer.from(signalApi?.PrivateKey.generate().getPublicKey().serialize() ?? Buffer.from(signalPublicKey, 'base64url'));
  const oneTime = Buffer.from(signalApi?.PrivateKey.generate().getPublicKey().serialize() ?? Buffer.from(signalPublicKey, 'base64url'));
  const pq = Buffer.from(signalApi?.KEMKeyPair.generate().getPublicKey().serialize() ??
    Buffer.concat([Buffer.of(8), Buffer.alloc(1568, 4)]));
  const signature = publicKey => Buffer.from(signalPrivateKey?.sign(publicKey) ?? Buffer.alloc(64, 6)).toString('base64url');
  const preKeyProof = prekeyApi.signFriendsSignalPreKeyProof({ relayId: job.route.relayId, generationId: job.route.generationId,
    ...proofScope, expiresAtMs: expiresAtMs - 10,
    registrationId: 123, signedPreKeyId: 1, signedPreKeyPublic: signed.toString('base64url'), signedPreKeySignature: signature(signed),
    ecPreKeyId: 2, ecPreKeyPublic: oneTime.toString('base64url'), pqPreKeyId: 3,
    pqPreKeyPublic: pq.toString('base64url'), pqPreKeySignature: signature(pq), classification: 'ordinary' });
  const serialized = { deserialize: bytes => ({ serialize: () => bytes }) };
  const api = signalApi ?? { PublicKey: serialized, KEMPublicKey: serialized, PreKeyBundle: { new: () => ({}) } };
  const calls = [];
  let active = false;
  let statusDenied = false;
  let loseRenewalReply = false;
  let currentIdentityProof = identityProof;
  const consent = { async authorizeAlternate(input, discover) {
    assert.equal(input.previousAuthority.peerRosterHead, oldAuthority.peerRosterHead);
    return {
      binding, authority: currentAuthority, expiresAtMs, alternateDeviceIds: [newDevice], requireCurrent: () => true,
      verifyPair: () => pairCurrent, withCurrent: work => work(),
      mailbox: { supportsAlternateConsent: true,
        supportsAlternateConsentRoster: false,
        supportsAlternateConsentLookup: true,
        async lookupAlternateConsentRequest(input, { withSend }) {
          assert.deepEqual(input, { anchorDigest, siblingDeviceId: newDevice, attemptId: attempts[0] });
          await withSend(() => calls.push('issue-lookup'));
          return reply;
        },
        async requestAlternateConsent(input, { withSend }) {
          assert.equal(discover, false);
          assert.equal(input.anchorDigest, anchorDigest);
          assert.equal(input.siblingDeviceId, newDevice);
          await beforeHandoff();
          await withSend(() => attempts.push(input.attemptId));
          if (attempts.length === 1 || loseRenewalReply) throw new Error('reply lost');
          return reply;
        },
      },
    };
  }, async authorize(input) {
    assert.equal(input.context.kind, 'sibling');
    assert.equal(input.context.requestId, attempts[0]);
    assert.equal(input.context.peerDeviceId, newDevice);
    assert.deepEqual(input.expectedAuthority, currentAuthority);
    return { binding: input.binding, authority: currentAuthority, peerDevice, expiresAtMs, requireCurrent: input.requireCurrent,
      verifyPair: () => pairCurrent, withCurrent: work => work(), mailbox: {
        supportsAlternateConsent: true, supportsConsentPreKey: true,
        async confirmAlternateConsent(payload, { withSend }) {
          assert.deepEqual(payload, { digest: newDigest });
          await withSend(() => calls.push('confirm'));
          assert.equal(await storage.transaction(tx => consentIndex.readFriendsTrackedConsentFromTransaction(tx, {
            localProfileId: profileId, digest: newDigest, nowMs,
          }).then(tracked => tracked?.offerRequestId)), attempts[0]);
          active = true;
          throw Object.assign(new Error('lost confirmation response'), { code: 'DM_RELAY_MAILBOX_CLOSED' });
        },
        async lookupDirectConsent(payload, { withSend }) {
          assert.deepEqual(payload, { digest: newDigest });
          await withSend(() => calls.push('active-lookup'));
          if (statusDenied) throw Object.assign(new Error('offer retired'), { code: 'DM_RELAY_MAILBOX_DENIED' });
          return { active, expiresAtMs, sendRevision: 1, receiveRevision: 1 };
        },
        async fetchConsentSignalIdentity(payload, { withSend }) {
          assert.deepEqual(payload, { digest: newDigest, peerProfileId: peerId, peerDeviceId: newDevice, peerRosterHead });
          await withSend(() => calls.push('identity'));
          return currentIdentityProof;
        },
        async claimConsentSignalPreKey(payload, { withSend }) {
          assert.deepEqual(payload, { digest: newDigest, attemptId: attempts[0],
            peerProfileId: peerId, peerDeviceId: newDevice, peerRosterHead });
          await withSend(() => calls.push('prekey'));
          return preKeyProof;
        },
      } };
  } };
  const input = { profileId, peerId, storage, requireCurrent: () => true,
    friendSinceMs: job.friendSinceMs, pairRevision: job.pairRevision, signal: new AbortController().signal };
  const create = () => alternate.createFriendsAlternateDeviceRequests({ consent, api, clock: () => nowMs });
  const service = create();
  const eligible = await service.list(input);
  assert.deepEqual(eligible.deviceIds, [newDevice]);
  assert.deepEqual(attempts, []);
  const selection = { ...eligible, deviceId: newDevice };
  await assert.rejects(service.request(input, selection), /reply lost/);
  await storage.close();
  storage = open('open');
  input.storage = storage;
  const ready = { state: 'ready', ...currentAuthority, digest: newDigest, peerProfileId: peerId, peerDeviceId: newDevice,
    challengeExpiresAtMs: nowMs + 1, routeExpiresAtMs: expiresAtMs };
  if (scenario) {
    const originalBootstrapKey = profileId + '.' + anchorDigest;
    const originalBootstrap = Buffer.from(JSON.stringify({ messageId: id('f'), expiresAtMs: nowMs - 1, expiredAtMs: nowMs }));
    await storage.transaction(tx => tx.putState('friends-sibling-bootstrap', originalBootstrapKey, originalBootstrap));
    reply = ready;
    if (scenario === 'expired-unconfirmed') nowMs = ready.challengeExpiresAtMs;
    assert.deepEqual(await create().advance(input), { committed: 0 });
    assert.equal(attempts.length, 1, 'advancement must use the read-only exact invitation status');
    if (scenario === 'expired-unconfirmed') {
      assert.deepEqual(calls, ['issue-lookup']);
      return;
    }
    assert.deepEqual(calls, ['issue-lookup', 'confirm']);
    nowMs = ready.challengeExpiresAtMs + 1;
    if (scenario === 'renewed-half') {
      const attemptKey = profileId + '.' + peerId;
      const readAttempt = () => storage.transaction(async tx =>
        JSON.parse((await tx.getState(namespace, attemptKey)).toString()));
      const dispatched = await readAttempt();
      assert.equal(await create().request(input, selection), true, 'a positive exact route stays available');
      assert.equal(attempts.length, 1, 'an active route must not request renewal');
      assert.deepEqual(await readAttempt(), dispatched);

      active = false;
      assert.equal(await create().request(input, selection), true, 'unchanged ready terms do not retire the old offer');
      assert.deepEqual(await readAttempt(), dispatched);
      reply = { state: 'pending', expiresAtMs: nowMs + 1000 };
      loseRenewalReply = true;
      await assert.rejects(create().request(input, selection), /reply lost/);
      assert.deepEqual(await readAttempt(), dispatched, 'a lost renewal reply is ambiguous');
      loseRenewalReply = false;
      statusDenied = true;
      assert.equal(await create().request(input, selection), true);
      statusDenied = false;
      const renewed = await readAttempt();
      assert.equal(renewed.attemptId, dispatched.attemptId);
      assert.equal(renewed.offer, undefined);
      assert.equal(renewed.dispatchedAtMs, undefined);
      assert.deepEqual(renewed.retiredOfferDigests, [ready.digest]);

      reply = { ...ready, challengeExpiresAtMs: nowMs + 100 };
      assert.deepEqual(await create().advance(input), { committed: 0 });
      assert.deepEqual(await readAttempt(), renewed, 'an old digest cannot reinstall a retired offer');
      newDigest = id('f');
      reply = { ...reply, digest: newDigest };
      assert.deepEqual(await create().advance(input), { committed: 0 });
      assert.equal((await readAttempt()).offer.digest, newDigest);
      assert.equal(await create().advance(input).then(result => result.committed), 1);
      assert.equal(attempts.length, 4, 'only explicit requests may create a new invitation');
      assert.equal(new Set(attempts).size, 1);
      return;
    }
    if (scenario === 'revoked') await storage.transaction(tx => consentIndex.queueFriendsConsentRevocationsFromTransaction(tx, {
      localProfileId: profileId, peerProfileId: peerId, nowMs,
    }));
    if (scenario === 'revoked') {
      assert.deepEqual(await create().advance(input), { committed: 0 });
      assert.deepEqual(calls, ['issue-lookup', 'confirm']);
      return;
    }
    await storage.close();
    storage = open('open');
    input.storage = storage;
    currentIdentityProof = { ...identityProof, signature: Buffer.alloc(64).toString('base64url') };
    assert.deepEqual(await create().advance(input), { committed: 0 });
    assert.deepEqual(calls, ['issue-lookup', 'confirm', 'active-lookup', 'identity']);
    currentIdentityProof = identityProof;
    assert.deepEqual(await create().advance(input), { committed: 1 });
    assert.deepEqual(await create().advance(input), { committed: 0 });
    assert.deepEqual(calls, ['issue-lookup', 'confirm', 'active-lookup', 'identity', 'active-lookup', 'identity', 'prekey']);
    await storage.transaction(async tx => {
      const fresh = await consentIndex.readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: newDigest, nowMs });
      const original = await consentIndex.readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: anchorDigest, nowMs });
      assert.equal(fresh.direct.pin, signalPublicKey);
      assert.equal(fresh.direct.bootstrapRole, 'initiator');
      assert.equal(fresh.direct.context.requestId, attempts[0]);
      assert.equal(fresh.peerDeviceId, newDevice);
      assert.equal(original.direct.binding, binding);
      assert.deepEqual(await tx.getState('friends-sibling-bootstrap', originalBootstrapKey), originalBootstrap);
      assert.equal(JSON.parse((await tx.getState('friends-sibling-bootstrap', profileId + '.' + newDigest)).toString()).peerDevice.deviceId,
        newDevice);
    });
    if (signalApi) {
      const local = { profileId, deviceId: job.localDeviceId };
      const pairs = new friendsPairs.FriendsPairStore({ storage, localProfileId: profileId });
      assert(await pairs.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu',
        pair: { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: job.pairRevision,
          changedAtMs: job.friendSinceMs, friendSinceMs: job.friendSinceMs,
          requests: [{ requestId: job.requestId, requestDigest: job.requestDigest, senderProfileId: profileId, recipientProfileId: peerId,
            issuedAtMs: job.friendSinceMs - 1, expiresAtMs, status: 'accepted' }] } }));
      await signalLocalApi.ensureFriendsSignalIdentity({ api, storage, ...local, requireCurrent: input.requireCurrent, allowCreate: true });
      const roster = { authority: currentAuthority, localDeviceId: local.deviceId, rosterHead: peerRosterHead,
        route: job.route, selectionRevision: job.selectionRevision, pairRevision: job.pairRevision, friendSinceMs: job.friendSinceMs,
        expiresAtMs, deviceIds: [job.peerDeviceId, newDevice].sort(), requireCurrent: () => pairCurrent,
        verifyPair: () => pairCurrent };
      const messaging = directMessagingApi.createNativeFriendsDirectMessaging({ api, devices: { get: () => local },
        consent: { ...consent, resolveTextRoster: () => roster, withTextRoster: (_input, work) => work(roster) },
        requireCompleteTextRoster: true, textTTL: 5000, clock: () => nowMs });
      const fresh = await storage.transaction(tx =>
        consentIndex.readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: newDigest, nowMs }));
      await messaging.acceptedConsent.onActiveSnapshot({
        snapshot: { digest: fresh.digest, context: fresh.direct.context, binding: fresh.direct.binding },
        storage, leaseSignal: input.signal, requireCurrent: input.requireCurrent,
      });
      const target = await messaging.alternateDevices.listSendTarget(input);
      assert.deepEqual(target, { deviceId: newDevice, digest: newDigest, expiresAtMs });
      const send = { store: storage, profileId, peerId, friendSinceMs: job.friendSinceMs, expectedPairRevision: job.pairRevision,
        signal: input.signal, requireCurrent: input.requireCurrent, messageId: id('0'), text: 'Alternate device Signal test' };
      const queue = () => outgoing.listStagedOutgoingDMText({ storage, senderProfileId: profileId, senderDeviceId: local.deviceId, nowMs });
      assert.deepEqual(await messaging.stage(send), { status: 'unavailable' }, 'the former signed device is still in the strict roster');
      assert.deepEqual((await queue()).items, []);
      for (const changed of [{ deviceId: job.peerDeviceId }, { digest: anchorDigest }, { expiresAtMs: target.expiresAtMs - 1 }]) {
        assert.deepEqual(await messaging.stageAlternate({ ...send, target: { ...target, ...changed } }), { status: 'unavailable' });
      }
      assert.deepEqual(await messaging.stageAlternate({ ...send, target }), { status: 'staged' });
      const { items } = await queue();
      assert.equal(items.length, 1);
      assert.equal(items[0].messageId, send.messageId);
      assert.equal(items[0].address.recipientDeviceId, newDevice);
      const read = () => storage.transaction(tx =>
        outgoing.readStagedOutgoingDMTextFromTransaction(tx, { storage, address: items[0].address, nowMs }));
      const packet = await read();
      assert.equal(packet.ciphertext[0], api.CiphertextMessageType.PreKey);
      assert.deepEqual(await messaging.stageAlternate({ ...send, target }), { status: 'already-staged' });
      assert.deepEqual(await read(), packet);
      assert.deepEqual(await messaging.stageAlternate({ ...send, target, messageId: id('f') }), { status: 'unavailable' },
        'another fresh message waits until the independent initial packet is acknowledged');
      assert.deepEqual(await storage.transaction(tx => pendingText.listPendingFriendsTextFromTransaction(tx, {
        localProfileId: profileId,
      })), []);
      pairCurrent = false;
      assert.equal(await messaging.alternateDevices.listSendTarget(input), null);
      assert.deepEqual(await messaging.stageAlternate({ ...send, target }), { status: 'unavailable' });
      assert.deepEqual((await queue()).items, items);
    }
    return;
  }
  assert.equal(await create().request(input, selection), true);
  assert.match(attempts[0], /^[a-f0-9]{64}$/);
  assert.equal(attempts[0], attempts[1]);

  for (const invalid of [{ peerProfileId: profileId }, { routeExpiresAtMs: expiresAtMs + 1 }]) {
    reply = { ...ready, ...invalid };
    assert.equal(await service.request(input, selection), false);
  }
  reply = ready;
  assert.equal(await service.request(input, selection), true);
  assert.equal(await service.request({ ...input, anchorDigest: id('f') }, selection), false);
  beforeHandoff = () => storage.transaction(tx => tx.removeState(namespace, profileId + '.' + peerId));
  await assert.rejects(service.request(input, selection));
  assert.equal(attempts.length, 5);
  assert.equal(new Set(attempts).size, 1);

  pairCurrent = false;
  await assert.rejects(service.request(input, selection));
  assert.equal(attempts.length, 5);
  pairCurrent = true;
  await storage.transaction(tx => consentIndex.queueFriendsConsentRevocationsFromTransaction(tx, {
    localProfileId: profileId, peerProfileId: peerId, nowMs,
  }));
  assert.equal(await service.request(input, selection), false);
  assert.equal(await service.list(input), null);
  assert.equal(attempts.length, 5);
}

test('alternate requests preserve their exact attempt after a lost reply and recheck the archived pair', t => verifyRequestRecovery(t));
test('native SQLCipher reopens the exact alternate invitation attempt', { skip: !nativePath },
  t => verifyRequestRecovery(t, createRequire(import.meta.url)(nativePath)));
for (const scenario of ['lost-confirmation', 'expired-unconfirmed', 'revoked', 'renewed-half']) {
  test('alternate initiator advancement checks ' + scenario, t => verifyRequestRecovery(t, undefined, scenario));
}
test('native alternate send uses a distinct libsignal PreKey packet while the old device remains in the roster', {
  skip: !signalPath || !nativePath,
}, t => verifyRequestRecovery(t, createRequire(import.meta.url)(nativePath), 'lost-confirmation', createRequire(import.meta.url)(signalPath)));
