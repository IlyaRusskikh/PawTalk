import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import directOutbox from '../electron/friends-native-direct-outbox.cjs';
import outgoingText from '../electron/dm-outgoing-text.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';
import binding from '../electron/dm-signal-binding.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { createNativeFriendsDirectOutbox } = directOutbox;
const { listStagedOutgoingDMText, readStagedOutgoingDMTextFromTransaction } = outgoingText;
const { FriendsPairStore } = pairStore;
const { friendsProfileIdForRoot } = identity;
const { provisionDMSignalIdentity } = binding;
const { DMTransactionalState } = transactional;
const id = value => value.repeat(64);
const profileId = id('1');
const localDeviceId = id('2');
const peerRoot = Buffer.alloc(32, 4).toString('base64url');
const peerId = friendsProfileIdForRoot(peerRoot);
const peerDeviceId = id('3');
const siblingId = id('b');
const messageId = id('4');
const sessionFor = deviceId => [profileId, localDeviceId].join('.') + ':' + [peerId, deviceId].join('.');
const sessionKey = sessionFor(peerDeviceId);
const baseTime = 1_800_000_000_000;
const friendSinceMs = baseTime - 100;
const textTTL = 15_000;
const address = { senderProfileId: profileId, senderDeviceId: localDeviceId, recipientProfileId: peerId,
  recipientDeviceId: peerDeviceId, envelopeId: messageId };
const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]);
const bindingNamespace = 'dm-native-text-consent';
const bindingKey = [profileId, peerId, messageId].join('.');

class Record {
  constructor(bytes) { this.bytes = Buffer.from(bytes); }
  serialize() { return Buffer.from(this.bytes); }
  static deserialize(bytes) { return new this(bytes); }
  equals(other) { return this.bytes.equals(other.bytes); }
}

async function fixture(t, { withSession = true, packetType = 2, expiresAtMs = baseTime + 40_000, multi = false, missingSiblingSession = false } = {}) {
  let saved = new Map();
  let pending;
  const db = new DMTransactionalState({
    begin() { pending = new Map(saved); },
    commit() { saved = pending; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      assert(!insertOnly || !pending.has(key));
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    listInbox() { return []; },
    listConversationTimeline() { return []; },
    close() {},
  }, profileId);
  t.after(() => db.close());
  const pairs = new FriendsPairStore({ storage: db, localProfileId: profileId });
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
    changedAtMs: friendSinceMs, friendSinceMs, requests: [{ requestId: id('5'), requestDigest: id('6'), senderProfileId: profileId,
      recipientProfileId: peerId, issuedAtMs: friendSinceMs - 1, expiresAtMs: baseTime + 10_000, status: 'accepted' }] };
  const snapshot = { peerRoot, peerTrust: 'tofu', pair };
  assert(await pairs.compareAndSetPair(profileId, peerId, null, snapshot));
  await db.transaction(async tx => {
    await provisionDMSignalIdentity(tx, { profileId, deviceId: localDeviceId, registrationId: 123 }, new Record(Buffer.alloc(32, 2)));
    if (withSession) {
      await tx.putState('session', sessionKey, Buffer.of(7));
      await tx.putState('identity-peer', sessionKey, pin);
      if (multi && !missingSiblingSession) {
        await tx.putState('session', sessionFor(siblingId), Buffer.of(7));
        await tx.putState('identity-peer', sessionFor(siblingId), pin);
      }
    }
  });

  const controller = new AbortController();
  const state = { revision: 1, peerDeviceId, pin: pin.toString('base64url'), time: baseTime, current: true, dropBeforeCommit: false,
    routeBinding: { digest: id('9'), sendRevision: 17, receiveRevision: 18 } };
  const mailbox = {};
  let held = false;
  const api = {
    PublicKey: Record, PrivateKey: Record, SessionRecord: Record,
    SessionStore: class {}, IdentityKeyStore: class {},
    PreKeyStore: class {}, SignedPreKeyStore: class {}, KyberPreKeyStore: class {},
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
    CiphertextMessageType: { Whisper: 2, PreKey: 3 },
    processPreKeyBundle: () => assert.fail('ordinary text created a Signal session'),
    signalEncrypt: t.mock.fn(async (plaintext, remote, _local, sessions, identities) => {
      assert(held);
      assert.equal(await identities.getLocalRegistrationId(), 123);
      const session = await sessions.getSession(remote);
      if (!session) throw new Error('Existing Signal session is missing');
      const decoded = JSON.parse(plaintext.toString());
      const target = multi ? remote.name().split('.').at(-1) : peerDeviceId;
      if (multi) {
        assert.match(decoded.envelopeId, /^[0-9a-f]{64}$/);
        assert.notEqual(decoded.envelopeId, messageId);
      }
      assert.deepEqual(decoded, {
        version: 1, kind: 'text', ...address, recipientDeviceId: target, envelopeId: multi ? decoded.envelopeId : messageId,
        messageId, text: 'обычный текст',
      });
      await sessions.saveSession(remote, new Record(Buffer.of(8)));
      if (state.expireDuringEncryption) state.time = baseTime + textTTL;
      return { type: () => packetType, serialize: () => createHash('sha256').update(plaintext).digest() };
    }),
  };
  const release = t.mock.fn();
  const acquireRoute = t.mock.fn(async ({ profileId: local, peerId: peer, requireCurrent, localOnly }) => {
    assert.equal(local, profileId);
    assert.equal(peer, peerId);
    const context = { localProfileId: local, localDeviceId, peerProfileId: peer, peerDeviceId: state.peerDeviceId,
      pairRevision: state.revision, friendSinceMs };
    return { context, ...(!localOnly && { mailbox }), expiresAtMs, pin: state.pin, routeBinding: state.routeBinding,
      requireCurrent: () => state.current && requireCurrent(), release,
      async withCurrent(work) {
        if (!state.current || !requireCurrent()) return null;
        assert.equal(held, false);
        held = true;
        try { return await work(); } finally { held = false; }
      } };
  });
  const devices = { get: async () => ({ profileId, deviceId: localDeviceId }) };
  const store = {
    transaction: (work, guard) => db.transaction(work, guard),
    delivery(bind) {
      const delivery = db.delivery(bind);
      return { transaction: (work, guard) => delivery.transaction(work, () => {
        if (state.dropBeforeCommit) state.current = false;
        if (state.expireBeforeCommit) state.time = baseTime + textTTL;
        guard?.();
      }) };
    },
  };
  const deps = { api, devices, acquireRoute, textTTL, clock: () => state.time };
  const { stage, outbox } = createNativeFriendsDirectOutbox(deps);
  const input = { store, profileId, peerId, friendSinceMs, expectedPairRevision: 1, messageId, text: 'обычный текст',
    signal: controller.signal, requireCurrent: () => true };
  const read = () => db.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, { storage: db, address, nowMs: state.time }));
  const readSession = () => db.transaction(tx => tx.getState('session', sessionKey));
  const targets = [peerDeviceId, siblingId].map((peerDeviceId, index) => ({
    peerDeviceId, pin: state.pin, expiresAtMs,
    routeBinding: index === 0 ? state.routeBinding : { digest: id('c'), sendRevision: 24, receiveRevision: 25 },
  }));
  const guardedSet = { localDeviceId, rosterHead: id('d'), targets,
    requireCurrent: () => held && state.current, verifyTargets: () => held && state.current };
  const guarded = t.mock.fn(async (_scope, work) => {
    assert.equal(held, false);
    held = true;
    try { return await work(guardedSet); } finally { held = false; }
  });
  return { stage, outbox, deps, input, store, db, snapshot, pairs, mailbox, state, controller, acquireRoute, release, read, readSession,
    guarded, guardedSet,
    encryptions: () => api.signalEncrypt.mock.callCount() };
}

test('native stage binds the selected roster device and exact consent before changing a ratchet', async t => {
  const f = await fixture(t);
  const target = { peerDeviceId, digest: id('a') };
  const resolution = { status: 'partial', targets: [target] };
  const resolveTextRecipients = t.mock.fn(async () => resolution);
  assert.throws(() => createNativeFriendsDirectOutbox({ ...f.deps, requireCompleteTextRoster: true }), /Invalid native Friends direct outbox/);
  const { stage } = createNativeFriendsDirectOutbox({ ...f.deps, resolveTextRecipients, requireCompleteTextRoster: true });
  assert.deepEqual(await stage(f.input), { status: 'unavailable' });
  assert.equal(f.acquireRoute.mock.callCount(), 0);
  resolution.status = 'ready';
  resolution.targets.push({ peerDeviceId: id('f'), digest: id('b') });
  assert.deepEqual(await stage(f.input), { status: 'unavailable' });
  assert.equal(f.acquireRoute.mock.callCount(), 0);
  resolution.targets.pop();
  assert.deepEqual(await stage(f.input), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  assert.equal(f.acquireRoute.mock.calls[0].arguments[0].peerDeviceId, peerDeviceId);
  assert.equal(await f.read(), null);
  target.digest = f.state.routeBinding.digest;
  assert.deepEqual(await stage(f.input), { status: 'staged' });
  assert.equal(f.encryptions(), 1);
});

test('native outbox stages an existing Whisper session and retries with the original bytes and deadline', async t => {
  const f = await fixture(t);
  assert.throws(() => createNativeFriendsDirectOutbox({ ...f.deps, textTTL: undefined }), /Invalid native Friends direct outbox/);
  assert.deepEqual(await f.stage(f.input), { status: 'staged' });
  assert.equal(f.acquireRoute.mock.calls[0].arguments[0].localOnly, true);
  const first = await f.read();
  assert.equal(first.ciphertext[0], 2);
  assert.equal(first.expiresAtMs, baseTime + textTTL);
  f.state.time += 1;
  assert.deepEqual(await f.stage(f.input), { status: 'already-staged' });
  assert.deepEqual(await f.read(), first);
  assert.deepEqual(await f.readSession(), Buffer.of(8));
  const history = await f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: f.state.time }));
  assert.equal(history.text, f.input.text);
  assert.equal(history.deliveryStatus, 'queued');
  assert.equal(f.encryptions(), 1);
  assert.equal(f.release.mock.callCount(), 2);
});

test('stage requires the exact protected pair and rejects replies and an invalid Signal pin', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.stage({ ...f.input, replyTo: {} }), { status: 'unavailable' });
  assert.equal(f.acquireRoute.mock.callCount(), 0);
  f.state.revision = 2;
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
  assert.deepEqual(await f.stage({ ...f.input, expectedPairRevision: 2 }), { status: 'unavailable' });
  f.state.revision = 1;
  f.state.pin = Buffer.alloc(33).toString('base64url');
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
  assert.equal(await f.read(), null);
  assert.equal(f.encryptions(), 0);
});

test('PreKey output, missing session, and a commit-time retirement leave no queued text or ratchet advance', async t => {
  for (const options of [{ packetType: 3 }, { withSession: false }, { expiry: true }, {}]) {
    const f = await fixture(t, options);
    if (options.packetType === 3) await assert.rejects(f.stage(f.input), /requires an established Signal session/);
    else if (options.withSession === false) await assert.rejects(f.stage(f.input), /session is missing/);
    else {
      if (options.expiry) f.state.expireDuringEncryption = true;
      else f.state.dropBeforeCommit = true;
      assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
    }
    assert.equal(await f.read(), null);
    assert.deepEqual(await f.readSession(), options.withSession === false ? null : Buffer.of(7));
    assert.equal(await f.db.transaction(tx => tx.getState(bindingNamespace, bindingKey)), null);
    assert.equal(f.release.mock.callCount(), 1);
  }
});

test('outbox resolves only the exact addressed devices and ceases to authorize at lease expiry', async t => {
  const f = await fixture(t, { expiresAtMs: baseTime + 200 });
  const scope = { storage: f.store, requireCurrent: () => true };
  assert.equal(await f.outbox.getDeviceId({ profileId, signal: f.controller.signal }), localDeviceId);
  assert.equal(await f.outbox.resolveRoute({ ...address, senderDeviceId: id('9') }, f.controller.signal, scope), null);
  assert.equal(await f.outbox.resolveRoute({ ...address, recipientDeviceId: id('9') }, f.controller.signal, scope), null);
  const route = await f.outbox.resolveRoute(address, f.controller.signal, scope);
  assert.equal(f.acquireRoute.mock.calls.at(-1).arguments[0].localOnly, false);
  assert.equal(f.acquireRoute.mock.calls.at(-1).arguments[0].peerDeviceId, peerDeviceId);
  assert.equal(route.mailbox, f.mailbox);
  assert.equal(route.routeRevision, f.state.routeBinding.sendRevision);
  assert.equal(route.requireCurrent(), true);
  assert.deepEqual(await f.stage(f.input), { status: 'staged' });
  assert.equal((await f.read()).expiresAtMs, baseTime + 200);
  f.state.time += 200;
  assert.equal(route.requireCurrent(), false);
  assert.equal(await route.withCurrent(() => assert.fail('expired route reached delivery')), null);
  await route.release();
  f.controller.abort();
  assert.equal(await f.outbox.getDeviceId({ profileId, signal: f.controller.signal }), null);
});

test('only the exact staged consent digest and both route revisions can reach the send writer', async t => {
  const f = await fixture(t);
  const scope = { storage: f.store, requireCurrent: () => true };
  assert.deepEqual(await f.stage(f.input), { status: 'staged' });
  const originalPacket = await f.read();
  const originalBinding = f.state.routeBinding;
  async function readUnderRoute() {
    const route = await f.outbox.resolveRoute(address, f.controller.signal, scope);
    try {
      return await route.withCurrent(() => f.db.transaction(route.checkRouteBinding));
    } finally {
      await route.release();
    }
  }
  assert.equal(await readUnderRoute(), true);
  for (const change of [{ digest: id('8') }, { sendRevision: 19 }, { receiveRevision: 20 }]) {
    f.state.routeBinding = { ...originalBinding, ...change };
    assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
    assert.equal(await readUnderRoute(), false);
    assert.deepEqual(await f.read(), originalPacket);
  }
  f.state.routeBinding = originalBinding;
  // Existing bytes without the binding are preserved and never auto-enrolled.
  await f.db.transaction(tx => tx.removeState(bindingNamespace, bindingKey));
  assert.equal(await readUnderRoute(), false);
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
  assert.deepEqual(await f.read(), originalPacket);
  assert.equal(f.encryptions(), 1);
});

function stageStrictText(f) {
  return createNativeFriendsDirectOutbox({
    ...f.deps, requireCompleteTextRoster: true, resolveTextRecipients: () => assert.fail('unguarded roster read'),
    withTextRecipients: f.guarded,
  }).stage(f.input);
}

function listCopies(f) {
  return listStagedOutgoingDMText({ storage: f.store, senderProfileId: profileId, senderDeviceId: localDeviceId, nowMs: f.state.time });
}

test('strict text stages and retries two independently addressed packets as one logical message', async t => {
  const f = await fixture(t, { multi: true });
  assert.deepEqual(await stageStrictText(f), { status: 'staged' });
  assert.equal(f.acquireRoute.mock.callCount(), 0);
  const { items } = await listCopies(f);
  assert.equal(items.length, 2);
  assert.deepEqual(items.map(item => [item.messageId, item.address.recipientDeviceId]), [
    [messageId, peerDeviceId], [messageId, siblingId],
  ]);
  assert.notEqual(items[0].address.envelopeId, items[1].address.envelopeId);
  const read = () => f.db.transaction(tx => Promise.all(items.map(({ address }) =>
    readStagedOutgoingDMTextFromTransaction(tx, { storage: f.store, address, nowMs: f.state.time }))));
  const copies = await read();
  assert(!copies[0].ciphertext.equals(copies[1].ciphertext));
  f.state.time++;
  assert.deepEqual(await stageStrictText(f), { status: 'already-staged' });
  assert.deepEqual(await read(), copies);
  assert.equal(f.encryptions(), 2);
  const history = await f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: f.state.time }));
  assert.equal(history.text, f.input.text);
  assert.equal(history.deliveryStatus, 'queued');
  f.guardedSet.targets.pop();
  assert.deepEqual(await stageStrictText(f), { status: 'unavailable' });
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' }, 'compatibility cannot extend an existing set');
  assert.equal(f.encryptions(), 2);
  assert.deepEqual((await listCopies(f)).items, items);
  await f.db.transaction(tx => tx.markDelivered(items[0].address, id('e')));
  assert.deepEqual((await listCopies(f)).items, [items[1]], 'a receipt settles only its physical copy');
  const delivered = await f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: f.state.time }));
  assert.equal(delivered.deliveryStatus, 'device-delivered');
});

test('strict single recipient recognizes a committed compatibility copy without re-encrypting it', async t => {
  const f = await fixture(t);
  f.guardedSet.targets.pop();
  assert.deepEqual(await f.stage(f.input), { status: 'staged' });
  const original = await f.read();
  assert.deepEqual(await stageStrictText(f), { status: 'already-staged' });
  assert.deepEqual(await f.read(), original);
  assert.equal(f.encryptions(), 1);
});

test('second-device failure, expiry or revocation rolls back every prepared copy', async t => {
  for (const failure of ['missing session', 'expiry', 'revocation']) {
    const missingSiblingSession = failure === 'missing session';
    const f = await fixture(t, { multi: true, missingSiblingSession });
    if (missingSiblingSession) await assert.rejects(stageStrictText(f), /session is missing/);
    else {
      if (failure === 'expiry') f.state.expireBeforeCommit = true;
      else f.state.dropBeforeCommit = true;
      assert.deepEqual(await stageStrictText(f), { status: 'unavailable' });
    }
    assert.deepEqual((await listCopies(f)).items, []);
    assert.deepEqual(await f.readSession(), Buffer.of(7));
    const session = await f.db.transaction(tx => tx.getState('session', sessionFor(siblingId)));
    assert.deepEqual(session, missingSiblingSession ? null : Buffer.of(7));
    assert.equal(await f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: f.state.time })), null);
  }
});
