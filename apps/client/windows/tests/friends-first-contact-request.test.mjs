import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import cardProtocol from '../electron/friends-contact-card.cjs';
import firstContact from '../electron/friends-first-contact-request.cjs';
import intentStore from '../electron/friends-first-contact-intent.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import returnStore from '../electron/friends-first-contact-return.cjs';
import { readFriendsRelationshipRequestFromTransaction } from '../electron/friends-relationship-proof.cjs';
import { stagePendingFriendWithdrawal, readPendingWithdrawalFromTransaction } from '../electron/friends-request-withdraw-pending.cjs';
import { readOutgoingFriendPacket } from '../electron/friends-proof-outbox.cjs';
import admissionStore from '../electron/friends-relay-admissions.cjs';
import requestProtocol from '../electron/friends-request-proof.cjs';
import requestV2 from '../electron/friends-request-v2.cjs';
import publicIdentity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { preparePrivateContactCard } = cardProtocol;
const { createFirstContactRequestWorker, queueFirstContactRequest } = firstContact;
const { listFirstContactIntents, clearFirstContactIntent, cancelUnstagedFirstContactIntent } = intentStore;
const { FriendsPairStore } = pairStore;
const { loadFirstContactReturn, saveFirstContactReturnFromTransaction } = returnStore;
const { FriendsRelayAdmissions } = admissionStore;
const { preparePrivateFriendRequest } = requestProtocol;
const { friendsProfileIdForRoot } = publicIdentity;
const { DMTransactionalState } = transactional;
const now = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const peerSignalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 27)]).toString('base64url');

function identity() {
  const keys = generateKeyPairSync('ed25519');
  const root = keys.publicKey.export({ format: 'jwk' }).x;
  return { keys, root, profileId: friendsProfileIdForRoot(root) };
}

function signedCard(identity, route, purpose = route ? 'friend-request' : 'identity-only') {
  const { card, frame } = preparePrivateContactCard({
    profileId: identity.profileId, profileRoot: identity.root,
    purpose, routes: route ? [route] : [],
    expiresAtMs: now + 600_000, maxLifetimeMs: 86400_000, clock: () => now,
    readRouteDisclosure: () => ({ profileId: identity.profileId, observedAtMs: now,
      routes: [{ route, disclose: true, use: true, validUntilMs: now + 600_000 }] }),
  });
  return { ...card, signature: sign(null, Buffer.from(frame), identity.keys.privateKey).toString('base64url') };
}

function example(temporary = false) {
  const sender = identity();
  const recipient = identity();
  const local = { profileId: sender.profileId, deviceId: id(1), registrationId: 17 };
  const route = { relayId: id(2), generationId: id(3), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(4) };
  if (temporary) route.origin = 'https://192.168.10.2:8443';
  const card = temporary ? signedCard(recipient, undefined, 'friend-request') : signedCard(recipient, route);
  const senderCard = signedCard(sender);
  const { proof, frame } = preparePrivateFriendRequest({
    requestId: id(5), senderProfileId: sender.profileId, senderRoot: sender.root, recipientProfileId: recipient.profileId,
    issuedAtMs: now, expiresAtMs: now + 500_000,
  });
  const intent = {
    localProfileId: sender.profileId, localDeviceId: local.deviceId,
    peerProfileId: recipient.profileId, peerDeviceId: id(6),
    relayId: route.relayId, generationId: route.generationId, friendCode: Buffer.alloc(32, 39).toString('base64url'),
    proof: { ...proof, signature: sign(null, Buffer.from(frame), sender.keys.privateKey).toString('base64url') },
    peerCard: card, expectedPairRevision: 0, admissionExpiresAtMs: now + 480_000, issuedNotBeforeMs: now - 500,
    ...(temporary && { temporaryRoom: { serverId: 'b'.repeat(32), endpointId: id(10), authorityId: id(11) } }),
  };
  const device = { peerProfileId: recipient.profileId, deviceId: intent.peerDeviceId,
    rosterHead: id(7), deviceKey: recipient.root, expiresAtMs: now + 30_000 };
  return { intent, route, local, device, senderCard, senderPrivateKey: sender.keys.privateKey };
}

function openStorage(profileId, path) {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) {
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    put(key, value, insertOnly) { (insertOnly ? insert : put).run(key, value); },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, profileId);
}

function transport(setup, native = false, injectedPriorAuthority = true) {
  const { route, local, device, senderCard, intent } = setup;
  const { peerProfileId: _scope, ...rosterDevice } = device;
  const counts = { claim: 0, seal: 0, submit: 0, close: 0, release: 0 };
  const packets = [];
  const sealedCrossings = [];
  let hasPreKey = false;
  let temporaryClaimPause = false;
  let lostAck = false;
  let temporaryPause = false;
  let revoked = false;
  let rosterMismatch = false;
  let rosterAdvanced = false;
  let failSeal = false;
  let beforeClaim;
  let beforeLookup;
  let beforeLocalCommit;
  let beforeSenderProof;
  let time = now + 1;
  let lookupExpiry = now + 40_000;
  let leaseAuthority = true;
  let localHeld = false;
  let peerHeld = false;
  const trace = [];
  const rosterProof = Object.freeze({ fixture: 'signed roster verification is exercised in its own suite' });
  const signedPreKey = Object.freeze({ expiresAtMs: now + 25_000 });

  function worker(storage, overrides = {}) {
    return createFirstContactRequestWorker({
      api: {}, local, storage, policy: 'community-members', maximumRequests: 8, now: () => time,
      acquireRoute({ route: selected, local: acting, peerProfileId }) {
        assert.deepEqual(selected, route);
        assert.deepEqual(acting, local);
        assert.equal(peerProfileId, intent.peerProfileId);
        return { rosterHead: id(8), expiresAtMs: now + 50_000, requireCurrent: () => !revoked,
          signChallenge() { assert.equal(localHeld || peerHeld, false); },
          ...(native && { async withCurrent(work) {
            if (!leaseAuthority) return null;
            assert.equal(localHeld || peerHeld, false);
            localHeld = true;
            try { return await work(() => leaseAuthority && localHeld); }
            finally { localHeld = false; }
          } }),
          release() { counts.release++; } };
      },
      async readRosterProof({ route: selected, pinnedRoot, mailbox, peerDeviceId, requestId, friendCode, issuedNotBeforeMs, withSend }) {
        assert.deepEqual(selected, route);
        assert.equal(pinnedRoot, intent.peerCard.profileRoot);
        assert.equal(typeof mailbox.claimSignalPreKey, 'function');
        assert.equal(peerDeviceId, intent.peerDeviceId);
        assert.equal(requestId, intent.proof.requestId);
        assert.equal(friendCode, intent.friendCode);
        assert.equal(issuedNotBeforeMs, intent.issuedNotBeforeMs);
        if (!native) return { proof: rosterProof };
        await beforeLookup?.();
        await withSend(() => {
          assert.equal(localHeld, true);
          assert.equal(peerHeld, false);
          trace.push('lookup');
        });
        assert.equal(localHeld, false);
        return { proof: rosterProof, chain: ['fixture ancestry'], expiresAtMs: lookupExpiry };
      },
      rosters: {
        async observe({ proof, pinnedRoot, deviceId }) {
          assert.equal(native, false);
          assert.equal(proof, rosterProof);
          assert.equal(pinnedRoot, intent.peerCard.profileRoot);
          assert.equal(deviceId, intent.peerDeviceId);
          return { decision: 'accepted' };
        },
        async observeChain({ proof, pinnedRoot, deviceId, chain }) {
          assert.equal(native, true);
          assert.equal(proof, rosterProof);
          assert.equal(pinnedRoot, intent.peerCard.profileRoot);
          assert.equal(deviceId, intent.peerDeviceId);
          assert.deepEqual(chain, ['fixture ancestry']);
          assert.equal(localHeld || peerHeld, false);
          trace.push('chain');
          return { decision: 'accepted' };
        },
        async readCurrentDevice({ proof }) {
          assert.equal(proof, rosterProof);
          if (rosterMismatch) return { ...rosterDevice, deviceId: id(9) };
          return rosterAdvanced ? { ...rosterDevice, rosterHead: id(10) } : rosterDevice;
        },
        async useCurrentDevice({ proof }, action) {
          assert.equal(proof, rosterProof);
          if (!native) return action(rosterDevice);
          assert.equal(localHeld, true);
          assert.equal(peerHeld, false);
          peerHeld = true;
          try { return await action(rosterDevice); }
          finally { peerHeld = false; }
        },
      },
      readSenderCard() { assert.equal(localHeld || peerHeld, false); return senderCard; },
      ...(injectedPriorAuthority && { verifyPending(request) {
        assert.equal(request.senderProfileId, intent.peerProfileId);
        assert.equal(localHeld || peerHeld, false);
        trace.push('verify-pending');
        return true;
      } }),
      readSenderSignalProof({ local: sender, rosterHead }) {
        assert.equal(localHeld || peerHeld, false);
        beforeSenderProof?.();
        return { profileId: sender.profileId, deviceId: sender.deviceId, rosterHead };
      },
      createSealer({ preKeyProof, device: selected, route: selectedRoute }) {
        assert.equal(localHeld || peerHeld, false);
        assert.equal(preKeyProof, signedPreKey);
        assert.deepEqual(selected, device);
        assert.deepEqual(selectedRoute, route);
        const seal = async ({ tx, envelopeId, crossing }) => {
          if (native) {
            assert.equal(localHeld && peerHeld, true);
            trace.push('seal');
          }
          counts.seal++;
          sealedCrossings.push(crossing);
          assert.equal(envelopeId, intent.proof.requestId);
          await tx.insertState('fixture-signal', 'prepared', Buffer.from('staged session'));
          beforeLocalCommit?.();
          if (failSeal) throw new Error('fixture sealer interrupted');
          return Buffer.from('exact fixture ciphertext');
        };
        return Object.assign(seal, { peerSignalPublicKey });
      },
      async openMailbox({ origin, expected, signChallenge, withHandshakeSend, openTLS }) {
        assert.equal(origin, route.origin);
        assert.deepEqual(expected, { relayId: route.relayId, generationId: route.generationId,
          fingerprint: route.tlsFingerprint, profileId: local.profileId, deviceId: local.deviceId, rosterHead: id(8), scopes: 1 });
        if (native) {
          const write = phase => withHandshakeSend(() => {
            assert.equal(localHeld, true);
            assert.equal(peerHeld, false);
            trace.push(phase);
          });
          await write('begin');
          assert.equal(localHeld, false);
          await signChallenge({});
          await write('finish');
          assert.equal(localHeld, false);
        } else if (intent.temporaryRoom) {
          assert.equal(typeof openTLS, 'function');
          await withHandshakeSend(() => { trace.push('temporary-handshake'); });
          await signChallenge({});
        } else assert.equal(withHandshakeSend, undefined);
        return {
          async claimSignalPreKey(args, { withSend }) {
            await beforeClaim?.(storage);
            await withSend(() => {
              if (native) { assert.equal(localHeld && peerHeld, true); trace.push('claim'); }
              counts.claim++;
            });
            assert.equal(localHeld || peerHeld, false);
            assert.deepEqual(args, { recipientId: intent.peerProfileId, recipientDeviceId: intent.peerDeviceId,
              requestId: intent.proof.requestId, friendCode: intent.friendCode });
            if (temporaryClaimPause) throw Object.assign(new Error('fixture Relay claim limited'), { code: 'DM_RELAY_MAILBOX_BUSY' });
            return hasPreKey ? signedPreKey : null;
          },
          async submitDeviceFriendRequest(args, { withSend }) {
            await withSend(() => {
              if (native) { assert.equal(localHeld && peerHeld, true); trace.push('submit'); }
              counts.submit++;
            });
            assert.equal(localHeld || peerHeld, false);
            assert.equal(args.recipientId, intent.peerProfileId);
            assert.equal(args.recipientDeviceId, intent.peerDeviceId);
            assert.deepEqual(args.senderProof, { profileId: local.profileId, deviceId: local.deviceId, rosterHead: id(8) });
            assert.equal(args.requestId, intent.proof.requestId);
            assert.equal(args.friendCode, intent.friendCode);
            assert.equal(args.expiresAtMs, intent.admissionExpiresAtMs);
            packets.push(Buffer.from(args.ciphertext));
            if (temporaryPause) throw Object.assign(new Error('fixture Relay ingress paused'), { code: 'DM_RELAY_MAILBOX_BUSY' });
            if (lostAck) throw new Error('fixture lost Relay acknowledgment');
            return { expiresAtMs: args.expiresAtMs };
          },
          close() { counts.close++; },
        };
      },
      ...overrides,
    });
  }
  return { worker, counts, packets, sealedCrossings, trace, publish: () => { hasPreKey = true; },
    setClaimPaused(value) { temporaryClaimPause = value; },
    pause: () => { temporaryPause = true; }, resumeIngress: () => { temporaryPause = false; },
    loseAck: () => { lostAck = true; }, restoreAck: () => { lostAck = false; },
    revoke: () => { revoked = true; }, resumeRoute: () => { revoked = false; },
    mismatchRoster: () => { rosterMismatch = true; }, advanceRoster: () => { rosterAdvanced = true; },
    failSeal: () => { failSeal = true; },
    clearBeforeClaim: () => { beforeClaim = storage => clearFirstContactIntent({ storage, intent }); },
    cancelBeforeClaim: () => { beforeClaim = storage => cancelUnstagedFirstContactIntent({ storage,
      localProfileId: intent.localProfileId, localDeviceId: intent.localDeviceId,
      peerProfileId: intent.peerProfileId, requestId: intent.proof.requestId }); },
    clearBeforeLookup(storage) { beforeLookup = () => clearFirstContactIntent({ storage, intent }); },
    setLookupExpiry(value) { lookupExpiry = value; },
    retireBeforeCommit(callback) { beforeLocalCommit = callback; },
    retireAuthority() { leaseAuthority = false; },
    beforeSenderProof(callback) { beforeSenderProof = callback; },
    setTime(value) { time = value; } };
}

test('v2 intent signs only after roster verification and reuses exact packet after lost reply', async t => {
  const setup = example();
  const senderDevice = generateKeyPairSync('ed25519');
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex');
  setup.local.deviceId = senderDeviceId;
  setup.intent.localDeviceId = senderDeviceId;
  const deviceId = createHash('sha256').update(Buffer.from(setup.device.deviceKey, 'base64url')).digest('hex');
  setup.device.deviceId = deviceId;
  setup.intent.peerDeviceId = deviceId;
  const { signature, ...unsigned } = setup.intent.proof;
  setup.intent.proof = { version: 2, requestId: unsigned.requestId,
    senderProfileId: unsigned.senderProfileId, senderRoot: unsigned.senderRoot,
    recipientProfileId: unsigned.recipientProfileId, decisionFloor: 'decision-epoch-v2',
    issuedAtMs: unsigned.issuedAtMs, expiresAtMs: unsigned.expiresAtMs };
  const storage = openStorage(setup.intent.localProfileId, ':memory:');
  t.after(() => storage.close());
  assert.equal((await queueFirstContactRequest({ storage, intent: setup.intent, now: () => now + 1 })).status, 'saved');
  const channel = transport(setup);
  const worker = channel.worker(storage, {
    readLocalSenderDevice: () => ({ authoritative: true, deviceId: senderDeviceId,
      deviceKey: senderDeviceKey, rosterHead: id(8) }),
    issueRequestV2(input) {
    const fields = { ...input,
      senderProfileId: setup.local.profileId, senderRoot: setup.intent.proof.senderRoot };
    const deviceFrame = requestV2.preparePrivateFriendRequestDeviceV2(fields);
    const prepared = requestV2.preparePrivateFriendRequestV2({ ...fields,
      deviceSignature: sign(null, deviceFrame, senderDevice.privateKey).toString('base64url') });
    return { status: 'issued-request', proof: { ...prepared.proof,
      signature: sign(null, prepared.frame, setup.senderPrivateKey).toString('base64url') } };
  } });
  channel.publish();
  channel.loseAck();
  await assert.rejects(worker.resume({ requestId: setup.intent.proof.requestId }), /lost Relay acknowledgment/);
  channel.restoreAck();
  assert.equal((await worker.resume({ requestId: setup.intent.proof.requestId })).status, 'relay-accepted');
  assert.equal(channel.counts.seal, 1);
  assert.equal(channel.counts.submit, 2);
});

test('a temporary request uses only its explicit route lease and preserves the exact retry', async t => {
  const setup = example(true);
  const { intent, route, local } = setup;
  const requestId = intent.proof.requestId;
  const storage = openStorage(intent.localProfileId, ':memory:');
  t.after(() => storage.close());
  const relay = transport(setup);
  const signal = new AbortController().signal;
  const openTLS = () => assert.fail('transport fixture must not open a real socket');
  let generationId = id(20);
  const { serverId, endpointId, authorityId } = intent.temporaryRoom;
  const select = {
    acquireRoute() { assert.fail('temporary requests must never select a public route'); },
    acquireTemporaryRoute(args) {
      assert.deepEqual(args, { serverId, expected: { endpointId, authorityId, relayId: route.relayId, generationId: route.generationId },
        local, peerProfileId: intent.peerProfileId, signal });
      return { route: { ...route, generationId }, endpointId, authorityId, rosterHead: id(8),
        expiresAtMs: now + 50_000, requireCurrent: () => true, signal, openTLS,
        signChallenge() {}, withAuthority: work => work(() => true), release() {} };
    },
  };
  assert.deepEqual(await queueFirstContactRequest({ storage, intent, now: () => now + 1 }), { status: 'saved', requestId });
  assert.deepEqual(await relay.worker(storage, { acquireRoute: select.acquireRoute }).resume({ requestId, signal }),
    { status: 'route-unavailable' });
  const worker = relay.worker(storage, select);
  assert.deepEqual(await worker.resume({ requestId, signal }), { status: 'route-unavailable' });
  assert.equal(relay.counts.claim, 0);
  generationId = route.generationId;
  relay.publish();
  relay.pause();
  assert.deepEqual(await worker.resume({ requestId, signal }), { status: 'retry', requestId, phase: 'request-submit' });
  const scope = { storage, direction: 'outgoing', localProfileId: local.profileId, localDeviceId: local.deviceId,
    peerProfileId: intent.peerProfileId, requestId, nowMs: now + 1 };
  assert.equal(await loadFirstContactReturn(scope), null);
  const temporaryRoom = { serverId, authorityId, relayId: route.relayId, generationId };
  assert.deepEqual((await loadFirstContactReturn({ ...scope, temporaryRoom })).temporaryRoom, temporaryRoom);
  relay.resumeIngress();
  assert.equal((await worker.resume({ requestId, signal })).status, 'relay-accepted');
  assert.equal(relay.counts.claim, 1);
  assert.equal(relay.counts.seal, 1);
  assert.deepEqual(relay.packets[0], relay.packets[1]);
});

test('a busy prekey claim keeps the first-contact intent eligible without committing Signal state', async () => {
  const setup = example();
  const { intent } = setup;
  const requestId = intent.proof.requestId;
  const relay = transport(setup);
  const storage = openStorage(intent.localProfileId, ':memory:');
  try {
    await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
    relay.publish();
    relay.setClaimPaused(true);
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), { status: 'retry', requestId, phase: 'prekey-claim' });
    assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'prepared')), null);
    assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
    relay.setClaimPaused(false);
    assert.deepEqual(await relay.worker(storage).resume({ requestId }),
      { status: 'relay-accepted', requestId, expiresAtMs: intent.admissionExpiresAtMs });
    assert.deepEqual(relay.counts, { claim: 2, seal: 1, submit: 1, close: 2, release: 2 });
  } finally {
    await storage.close();
  }
});

test('persisted waiting can resume after a temporary hold and lost Relay ACK with the exact saved ciphertext', async () => {
  const setup = example();
  const { intent } = setup;
  const requestId = intent.proof.requestId;
  const locatorScope = { direction: 'outgoing', localProfileId: intent.localProfileId,
    localDeviceId: intent.localDeviceId, peerProfileId: intent.peerProfileId, requestId, nowMs: now + 1 };
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-first-contact-worker-'));
  const path = join(directory, 'test.sqlite');
  const relay = transport(setup);
  let storage = openStorage(intent.localProfileId, path);
  const readProof = () => storage.transaction(tx => readFriendsRelationshipRequestFromTransaction(tx, locatorScope));
  try {
    assert.deepEqual(await queueFirstContactRequest({ storage, intent, now: () => now + 1 }), { status: 'saved', requestId });
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), { status: 'waiting-for-prekeys', requestId });
    assert.deepEqual(await listFirstContactIntents({ storage, localProfileId: intent.localProfileId }), [{
      requestId, peerProfileId: intent.peerProfileId, peerDeviceId: intent.peerDeviceId, expiresAtMs: intent.admissionExpiresAtMs,
    }]);
    assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'prepared')), null);
    assert.equal(await loadFirstContactReturn({ storage, ...locatorScope }), null);
    assert.equal(await readProof(), null);
    await storage.close();
    storage = openStorage(intent.localProfileId, path);

    relay.publish();
    relay.pause();
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), { status: 'retry', requestId, phase: 'request-submit' });
    assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
    relay.resumeIngress();
    relay.loseAck();
    await assert.rejects(relay.worker(storage).resume({ requestId }), /lost Relay acknowledgment/);
    const locator = await loadFirstContactReturn({ storage, ...locatorScope });
    const pair = await new FriendsPairStore({ storage, localProfileId: intent.localProfileId })
      .readPair(intent.localProfileId, intent.peerProfileId);
    assert.equal(locator.requestDigest, pair.pair.requests[0].requestDigest);
    assert.equal(locator.peerSignalPublicKey, peerSignalPublicKey);
    assert.equal(locator.peerDeviceId, intent.peerDeviceId);
    assert.deepEqual(locator.route, setup.route);
    assert.equal(Object.hasOwn(locator, 'friendCode'), false);
    assert.deepEqual(await readProof(), intent.proof);
    assert.deepEqual(await storage.transaction(tx => tx.getState('fixture-signal', 'prepared')), Buffer.from('staged session'));
    assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
    await storage.close();
    storage = openStorage(intent.localProfileId, path);

    relay.restoreAck();
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), {
      status: 'relay-accepted', requestId, expiresAtMs: intent.admissionExpiresAtMs,
    });
    assert.deepEqual(relay.packets, Array.from({ length: 3 }, () => Buffer.from('exact fixture ciphertext')));
    assert.deepEqual(relay.counts, { claim: 2, seal: 1, submit: 3, close: 4, release: 4 });
    assert.deepEqual(await listFirstContactIntents({ storage, localProfileId: intent.localProfileId }), []);
    assert.deepEqual(await loadFirstContactReturn({ storage, ...locatorScope }), locator);
    assert.deepEqual(await readProof(), intent.proof);
  } finally {
    await storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('a prepared sender cancellation persists a signed local pending marker and suppresses exact retries', async t => {
  const setup = example();
  const { intent, senderPrivateKey } = setup;
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-withdraw-pending-'));
  const path = join(directory, 'test.sqlite');
  let storage = openStorage(intent.localProfileId, path);
  t.after(async () => { await storage.close(); unlinkSync(path); rmdirSync(directory); });
  const relay = transport(setup);
  relay.publish();
  relay.loseAck();
  const requestId = intent.proof.requestId;
  await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
  await assert.rejects(relay.worker(storage).resume({ requestId }), /lost Relay acknowledgment/);
  const scope = { localProfileId: intent.localProfileId, peerProfileId: intent.peerProfileId,
    type: 'request', requestId };
  const routeBinding = await storage.transaction(async tx => {
    const raw = await tx.getState('friends-proof-outbox', [scope.localProfileId, scope.peerProfileId,
      scope.type, scope.requestId].join('.'));
    assert.ok(raw);
    const value = JSON.parse(raw.toString('utf8'));
    raw.fill(0);
    return value.routeBinding;
  });
  const prepared = await readOutgoingFriendPacket({ storage, scope, envelopeId: requestId,
    routeBinding, now: () => now + 2 });
  assert.ok(prepared?.ciphertext);
  const result = await stagePendingFriendWithdrawal({ storage, localProfileId: intent.localProfileId,
    localRoot: intent.proof.senderRoot, peerProfileId: intent.peerProfileId, requestId,
    requireCurrent: () => true, now: () => now + 2,
    issueResolution({ request, kind, issuedAtMs }) {
      const signed = requestProtocol.preparePrivateFriendResolution({ request, kind,
        actorProfileId: intent.localProfileId, actorRoot: intent.proof.senderRoot, issuedAtMs });
      assert.ok(signed);
      return { status: 'issued-resolution', proof: { ...signed.proof,
        signature: sign(null, signed.frame, senderPrivateKey).toString('base64url') } };
    },
  });
  assert.deepEqual(result, { status: 'cancelling', requestId });
  await storage.close();
  storage = openStorage(intent.localProfileId, path);
  assert.equal(await readOutgoingFriendPacket({ storage, scope, envelopeId: requestId, routeBinding,
    now: () => now + 2 }), null);
  const marker = await storage.transaction(tx => readPendingWithdrawalFromTransaction(tx, scope));
  assert.equal(marker.withdrawalProof.kind, 'withdraw');
  assert.equal(marker.requestProof.requestId, requestId);
  assert.equal(marker.requestDigest, marker.withdrawalProof.requestDigest);
  assert.equal(relay.packets.length, 1);
  await storage.transaction(tx => tx.putState('friends-withdraw-pending',
    [scope.localProfileId, scope.peerProfileId, requestId].join('.'), Buffer.from(JSON.stringify({ ...marker,
      withdrawalProof: { ...marker.withdrawalProof, signature: 'A'.repeat(86) } }))));
  await assert.rejects(readOutgoingFriendPacket({ storage, scope, envelopeId: requestId,
    routeBinding, now: () => now + 2 }), /Invalid protected Friends withdrawal state/);
});

test('route and roster checks run before requesting a prekey or touching Signal state', async () => {
  const setup = example();
  const { intent } = setup;
  const requestId = intent.proof.requestId;
  const storage = openStorage(intent.localProfileId, ':memory:');
  const relay = transport(setup);
  try {
    assert.deepEqual(await queueFirstContactRequest({ storage, intent: { ...intent, generationId: id(22) }, now: () => now + 1 }),
      { status: 'route-unavailable' });
    assert.deepEqual(await listFirstContactIntents({ storage, localProfileId: intent.localProfileId }), []);
    await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
    relay.publish();
    relay.revoke();
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), { status: 'authority-expired' });
    relay.resumeRoute();
    relay.mismatchRoster();
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), { status: 'device-unavailable' });
    assert.deepEqual(relay.counts, { claim: 0, seal: 0, submit: 0, close: 1, release: 2 });
  } finally {
    await storage.close();
  }
});

test('failed sealing rolls back the session and pending pair while retaining the waiting intent', async () => {
  const setup = example();
  const { intent } = setup;
  const requestId = intent.proof.requestId;
  const storage = openStorage(intent.localProfileId, ':memory:');
  const relay = transport(setup);
  try {
    await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
    relay.publish();
    relay.failSeal();
    await assert.rejects(relay.worker(storage).resume({ requestId }), /sealer interrupted/);
    assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'prepared')), null);
    assert.equal(await storage.transaction(tx => readFriendsRelationshipRequestFromTransaction(tx, {
      localProfileId: intent.localProfileId, peerProfileId: intent.peerProfileId, requestId,
    })), null);
    const pairs = new FriendsPairStore({ storage, localProfileId: intent.localProfileId });
    assert.equal(await pairs.readPair(intent.localProfileId, intent.peerProfileId), null);
    assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
    assert.deepEqual(relay.counts, { claim: 1, seal: 1, submit: 0, close: 1, release: 1 });
  } finally {
    await storage.close();
  }
});

test('a changed roster head cannot replay the saved ciphertext on the renewed authority', async () => {
  const setup = example();
  const { intent } = setup;
  const requestId = intent.proof.requestId;
  const storage = openStorage(intent.localProfileId, ':memory:');
  const relay = transport(setup);
  try {
    await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
    relay.publish();
    relay.loseAck();
    const worker = relay.worker(storage);
    await assert.rejects(worker.resume({ requestId }), /lost Relay acknowledgment/);
    relay.advanceRoster();
    relay.restoreAck();
    assert.deepEqual(await worker.resume({ requestId }), { status: 'authority-expired' });
    assert.deepEqual(relay.counts, { claim: 1, seal: 1, submit: 1, close: 2, release: 2 });
    assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
  } finally {
    await storage.close();
  }
});

test('cancelling an unstaged loaded request before handoff prevents reserving any keys', async () => {
  const setup = example();
  const { intent } = setup;
  const requestId = intent.proof.requestId;
  const storage = openStorage(intent.localProfileId, ':memory:');
  const relay = transport(setup);
  try {
    await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
    relay.cancelBeforeClaim();
    assert.deepEqual(await relay.worker(storage).resume({ requestId }), { status: 'authority-expired' });
    assert.equal(relay.counts.claim, 0);
    assert.equal(relay.counts.seal, 0);
    assert.equal(relay.counts.submit, 0);
    assert.deepEqual(await listFirstContactIntents({ storage, localProfileId: intent.localProfileId }), []);
  } finally {
    await storage.close();
  }
});

test('native worker fences lookups before peer proof and exact claim, stage and submit under both authorities', async t => {
  const setup = example();
  const { intent } = setup;
  const storage = openStorage(intent.localProfileId, ':memory:');
  t.after(() => storage.close());
  const relay = transport(setup, true);
  relay.publish();
  await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
  const outcome = await relay.worker(storage).resume({ requestId: intent.proof.requestId });
  assert.deepEqual(outcome, { status: 'relay-accepted', requestId: intent.proof.requestId, expiresAtMs: intent.admissionExpiresAtMs });
  assert.deepEqual(relay.trace, ['begin', 'finish', 'lookup', 'chain', 'claim', 'seal', 'submit']);
  assert.deepEqual(await listFirstContactIntents({ storage, localProfileId: intent.localProfileId }), []);
});

test('native crossing checks prior admission outside both gates before a guarded write', async t => {
  const setup = example();
  const { intent } = setup;
  intent.expectedPairRevision = 1;
  const storage = openStorage(intent.localProfileId, ':memory:');
  t.after(() => storage.close());
  const pairs = new FriendsPairStore({ storage, localProfileId: intent.localProfileId });
  const snapshot = { peerRoot: intent.peerCard.profileRoot, peerTrust: 'tofu', pair: {
    localProfileId: intent.localProfileId, peerProfileId: intent.peerProfileId, blocked: false,
    friendSinceMs: null, closedThroughMs: 0, revision: 1, changedAtMs: now,
    requests: [{ requestId: id(73), requestDigest: id(74), senderProfileId: intent.peerProfileId,
      recipientProfileId: intent.localProfileId, issuedAtMs: now - 400, expiresAtMs: now + 500_000, status: 'pending' }],
  } };
  assert.equal(await pairs.compareAndSetPair(intent.localProfileId, intent.peerProfileId, null, snapshot), true);
  const relay = transport(setup, true);
  relay.publish();
  await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
  assert.equal((await relay.worker(storage).resume({ requestId: intent.proof.requestId })).status, 'relay-accepted');
  assert.deepEqual(relay.trace, ['begin', 'finish', 'lookup', 'chain', 'claim', 'verify-pending', 'seal', 'submit']);
  assert.ok((await pairs.readPair(intent.localProfileId, intent.peerProfileId)).pair.friendSinceMs);
});

test('native outgoing crossing revalidates the received half after queueing without replacing its proof', async t => {
  const setup = example();
  const { intent, route } = setup;
  const storage = openStorage(intent.localProfileId, ':memory:');
  t.after(() => storage.close());
  const pairs = new FriendsPairStore({ storage, localProfileId: intent.localProfileId });
  const pending = { requestId: id(73), requestDigest: id(74), senderProfileId: intent.peerProfileId,
    recipientProfileId: intent.localProfileId, issuedAtMs: now - 400, expiresAtMs: now + 500_000, status: 'pending' };
  const snapshot = { peerRoot: intent.peerCard.profileRoot, peerTrust: 'tofu', pair: {
    localProfileId: intent.localProfileId, peerProfileId: intent.peerProfileId, blocked: false,
    friendSinceMs: null, closedThroughMs: 0, revision: 1, changedAtMs: now + 1, requests: [pending],
  } };
  await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
  await storage.transaction(async tx => {
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, intent.localProfileId, intent.peerProfileId, null, snapshot), true);
    assert.equal(await saveFirstContactReturnFromTransaction(tx, {
      localProfileId: intent.localProfileId, localDeviceId: intent.localDeviceId, peerProfileId: intent.peerProfileId,
      peerDeviceId: intent.peerDeviceId, direction: 'incoming', route: { ...route, relayId: id(75) },
      requestId: pending.requestId, requestDigest: pending.requestDigest, expiresAtMs: pending.expiresAtMs,
      peerRoot: snapshot.peerRoot, peerSignalPublicKey,
    }), true);
  });
  const relay = transport(setup, true, false);
  relay.publish();
  const resume = () => relay.worker(storage).resume({ requestId: intent.proof.requestId });
  assert.deepEqual(await resume(), { status: 'pending-admission-required' });
  assert.deepEqual(await pairs.readPair(intent.localProfileId, intent.peerProfileId), snapshot);
  assert.equal(relay.counts.seal, 0);
  const expiresAtMs = now + 20_000;
  const grants = new FriendsRelayAdmissions({ storage, profileId: intent.localProfileId, clock: () => now + 1 });
  assert.equal((await grants.save({ expectedRevision: 0, requireCurrent: () => true, result: {
    profileId: intent.localProfileId, deviceId: intent.localDeviceId, grantId: id(76), relayId: id(75),
    origin: route.origin, generationId: route.generationId, fingerprint: route.tlsFingerprint, expiresAtMs,
  } })).status, 'saved');

  relay.retireBeforeCommit(() => relay.setTime(expiresAtMs));
  await assert.rejects(resume(), /Friends authority expired before staging completed/);
  assert.deepEqual(await pairs.readPair(intent.localProfileId, intent.peerProfileId), snapshot);
  assert.equal(await storage.transaction(tx => tx.getState('fixture-signal', 'prepared')), null);
  assert.equal(relay.counts.submit, 0);

  relay.retireBeforeCommit(undefined);
  relay.setTime(now + 2);
  assert.equal((await resume()).status, 'relay-accepted');
  assert.deepEqual(relay.sealedCrossings, [true, true]);
  const { pair } = await pairs.readPair(intent.localProfileId, intent.peerProfileId);
  assert.equal(pair.revision, 2);
  assert.deepEqual(pair.requests.map(row => row.status), ['accepted', 'accepted']);
  assert.equal(pair.requests.find(row => row.requestId === pending.requestId).requestDigest, pending.requestDigest);
});

test('native lookup cannot send a code for an intent cleared after handshake', async t => {
  const setup = example();
  const { intent } = setup;
  const storage = openStorage(intent.localProfileId, ':memory:');
  t.after(() => storage.close());
  const relay = transport(setup, true);
  await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
  relay.clearBeforeLookup(storage);
  assert.deepEqual(await relay.worker(storage).resume({ requestId: intent.proof.requestId }), { status: 'authority-expired' });
  assert.deepEqual(relay.trace, ['begin', 'finish']);
});

test('native target deadline fences proof admission and a later ciphertext submit', async t => {
  for (const [label, advanceAfterSeal, expected] of [
    ['already expired at lookup', false, ['begin', 'finish', 'lookup']],
    ['expires before submit', true, ['begin', 'finish', 'lookup', 'chain', 'claim', 'seal']],
  ]) await t.test(label, async sub => {
    const setup = example();
    const { intent } = setup;
    const storage = openStorage(intent.localProfileId, ':memory:');
    sub.after(() => storage.close());
    const relay = transport(setup, true);
    relay.publish();
    const deadline = now + (advanceAfterSeal ? 100 : 1);
    relay.setLookupExpiry(deadline);
    if (advanceAfterSeal) relay.beforeSenderProof(() => relay.setTime(deadline));
    await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
    assert.deepEqual(await relay.worker(storage).resume({ requestId: intent.proof.requestId }), { status: 'authority-expired' });
    assert.deepEqual(relay.trace, expected);
    assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
  });
});

test('native authority loss at protected commit rolls back the ratchet and pair before submission', async t => {
  const setup = example();
  const { intent } = setup;
  const raw = openStorage(intent.localProfileId, ':memory:');
  t.after(() => raw.close());
  const relay = transport(setup, true);
  relay.publish();
  let staged = false;
  relay.retireBeforeCommit(() => { staged = true; });
  const storage = { transaction: (work, beforeCommit) => raw.transaction(work, beforeCommit && (() => {
    if (staged) relay.retireAuthority();
    beforeCommit();
  })) };
  await queueFirstContactRequest({ storage, intent, now: () => now + 1 });
  assert.deepEqual(await relay.worker(storage).resume({ requestId: intent.proof.requestId }), { status: 'authority-expired' });
  assert.deepEqual(relay.trace, ['begin', 'finish', 'lookup', 'chain', 'claim', 'seal']);
  assert.equal(await raw.transaction(tx => tx.getState('fixture-signal', 'prepared')), null);
  assert.equal(await raw.transaction(tx => readFriendsRelationshipRequestFromTransaction(tx, {
    localProfileId: intent.localProfileId, peerProfileId: intent.peerProfileId, requestId: intent.proof.requestId,
  })), null);
  assert.equal(await new FriendsPairStore({ storage, localProfileId: intent.localProfileId }).readPair(intent.localProfileId, intent.peerProfileId), null);
  assert.equal((await listFirstContactIntents({ storage, localProfileId: intent.localProfileId })).length, 1);
});
