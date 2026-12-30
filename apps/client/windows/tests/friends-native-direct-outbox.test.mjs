import assert from 'node:assert/strict';
import test from 'node:test';
import { temporaryTextWireDigest } from '../electron/dm-temporary-text-packet.cjs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import directOutbox from '../electron/friends-native-direct-outbox.cjs';
import history from '../electron/friends-history-service.cjs';
import outgoingText from '../electron/dm-outgoing-text.cjs';
import outgoingHistory from '../electron/dm-outgoing-history.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import identity from '../electron/friends-root-public.cjs';
import binding from '../electron/dm-signal-binding.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import pendingText from '../electron/friends-pending-text.cjs';
import ownSharedUnpinJobs from '../electron/friends-own-shared-unpin-jobs.cjs';
import acceptedEpisode from '../electron/friends-accepted-episode.cjs';
import sharedPinState from '../electron/dm-shared-pin-state.cjs';
import standbyPacket from '../electron/dm-standby-packet.cjs';
import { temporarySiblingSignalState } from '../electron/friends-temporary-sibling-signal.cjs';

const { createNativeFriendsDirectOutbox, readTemporaryTextPacketBindingFromTransaction } = directOutbox;
const { listStagedOutgoingDMText, readStagedOutgoingDMTextFromTransaction, readOutgoingDMTextEvidenceFromTransaction } = outgoingText;
const { markTextDispatch, recordOutgoingAcceptance } = outgoingHistory;
const { FriendsPairStore } = pairStore;
const { friendsProfileIdForRoot } = identity;
const { provisionDMSignalIdentity } = binding;
const { DMTransactionalState } = transactional;
const { readStandbyPacketDigest } = standbyPacket;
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
const original = { senderProfileId: peerId, senderDeviceId: peerDeviceId, recipientProfileId: profileId,
  recipientDeviceId: localDeviceId, envelopeId: id('7') };
const recoverySource = { address: original, messageId, manifestDigest: id('a') };
const recoveryMetadata = { name: 'fixture.bin', bytes: 4, kind: 'file', mediaType: 'application/octet-stream' };
const relayRoute = Object.freeze({ origin: 'https://trusted.invalid', relayId: id('d'), generationId: id('e'), tlsFingerprint: id('f') });
const temporaryRoom = Object.freeze({ serverId: 'a'.repeat(32), authorityId: id('a'), relayId: id('d'), generationId: id('e') });
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]);
const bindingNamespace = 'dm-native-text-consent';
const bindingKey = [profileId, peerId, messageId].join('.');

class Record {
  constructor(bytes) { this.bytes = Buffer.from(bytes); }
  serialize() { return Buffer.from(this.bytes); }
  static deserialize(bytes) { return new this(bytes); }
  equals(other) { return this.bytes.equals(other.bytes); }
}

async function fixture(t, { withSession = true, packetType = 2, expiresAtMs = baseTime + 40_000,
  messageDeadlineMs = expiresAtMs, preflight = true, multi = false, missingSiblingSession = false,
  fileRecovery = false, native, temporary = false, sharedPin = false, standby = false } = {}) {
  let saved = new Map();
  let pending;
  let failUnpinWrite = false;
  const directory = native && await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-file-recovery-outbox-'));
  const open = mode => new DMTransactionalState(native ? native.open(path.join(directory, 'messenger.db'), Buffer.alloc(32, 18), mode) : {
    begin() { pending = new Map(saved); },
    commit() { saved = pending; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value, insertOnly) {
      if (failUnpinWrite && key === 'state.friends-own-shared-unpin-jobs.' + profileId) throw new Error('test shared-unpin write failure');
      assert(!insertOnly || !pending.has(key));
      pending.set(key, Buffer.from(value));
    },
    remove(key) { pending.delete(key); },
    listInbox() { return []; },
    listConversationTimeline(owner, peer, before, limit) {
      const prefix = 'timeline.' + owner + '.' + peer + '.';
      return [...pending.keys()].filter(key => key.startsWith(prefix)).map(key => key.slice(prefix.length))
        .filter(sequence => !before || sequence < before).sort().reverse().slice(0, limit)
        .map(sequence => [sequence, Buffer.from(pending.get(prefix + sequence))]);
    },
    close() {},
  }, profileId);
  let db = open('initialize');
  t.after(async () => {
    await db.close();
    if (directory) {
      for (const name of await fs.readdir(directory)) await fs.unlink(path.join(directory, name));
      await fs.rmdir(directory);
    }
  });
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
    preflight,
    routeBinding: { digest: id('9'), sendRevision: 17, receiveRevision: 18 }, ...(temporary && { temporaryRoom }),
    ...(sharedPin && { sharedPinEvents: [] }) };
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
      if (multi || fileRecovery || state.retrying) {
        assert.match(decoded.envelopeId, /^[0-9a-f]{64}$/);
        assert.notEqual(decoded.envelopeId, messageId);
      }
      if (fileRecovery) {
        assert.deepEqual(decoded, { version: 1, kind: 'friends-file-recovery', ...address, envelopeId: decoded.envelopeId,
          originalEnvelopeId: original.envelopeId, messageId, manifestDigest: recoverySource.manifestDigest,
          expiresAtMs: Math.min(baseTime + textTTL, expiresAtMs) });
      } else if (sharedPin) {
        assert.equal(decoded.kind, 'friends-shared-pin');
        assert.equal(decoded.messageId, messageId);
        assert.equal(decoded.authorProfileId, peerId);
        assert.equal(decoded.recipientDeviceId, target);
        assert.equal(decoded.actorDeviceId, localDeviceId);
        state.sharedPinEvents.push(decoded.eventId);
      } else {
        const temporaryPacket = temporary && !state.retrying;
        const temporaryBinding = multi ? guardedSet.targets.find(item => item.peerDeviceId === target) : state;
        assert.deepEqual(decoded, { version: temporaryPacket ? 4 : standby ? 3 : 1, kind: 'text', ...address, recipientDeviceId: target,
          envelopeId: multi || state.retrying ? decoded.envelopeId : messageId, messageId, text: 'обычный текст',
          ...(standby && { standbyDigest: state.routeBinding.digest }),
          ...(temporaryPacket && { temporaryWireDigest: temporaryTextWireDigest(temporaryBinding) }) });
      }
      await sessions.saveSession(remote, new Record(Buffer.of(8)));
      if (state.expireDuringEncryption) state.time = baseTime + textTTL;
      return { type: () => packetType, serialize: () => createHash('sha256').update(plaintext).digest() };
    }),
  };
  const release = t.mock.fn();
  const acquireRoute = t.mock.fn(async ({ profileId: local, peerId: peer, requireCurrent, localOnly, peerDeviceId: requestedPeer }) => {
    assert.equal(local, profileId);
    assert.equal(peer, peerId);
    const target = temporary && multi && requestedPeer ? guardedSet.targets.find(item => item.peerDeviceId === requestedPeer) : state;
    if (!target) return null;
    const context = { localProfileId: local, localDeviceId, peerProfileId: peer, peerDeviceId: target.peerDeviceId,
      pairRevision: state.revision, friendSinceMs, ...(fileRecovery && { route: relayRoute }) };
    return { context, ...(!localOnly && { mailbox }), expiresAtMs, messageDeadlineMs,
      pin: target.pin, routeBinding: target.routeBinding,
      ...(temporary && { temporaryRoom: target.temporaryRoom, peerDeviceCount: state.peerDeviceCount ?? 1 }),
      requireCurrent: () => state.current && requireCurrent(), release,
      async withCurrent(work) {
        if (!state.current || !requireCurrent()) return null;
        assert.equal(held, false);
        held = true;
        try { return await work(() => held && state.current && requireCurrent()); } finally { held = false; }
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
  const deps = { api, devices, acquireRoute, textTTL, clock: () => state.time,
    preflightTextRecipients: async () => state.preflight, ...(temporary && { temporaryRoute: true }) };
  const { stage, outbox } = createNativeFriendsDirectOutbox(deps);
  const input = { store, profileId, peerId, friendSinceMs, expectedPairRevision: 1, messageId, text: 'обычный текст',
    signal: controller.signal, requireCurrent: () => true };
  const read = () => db.transaction(tx => readStagedOutgoingDMTextFromTransaction(tx, { storage: db, address, nowMs: state.time }));
  const readSession = () => db.transaction(tx => tx.getState('session', sessionKey));
  const targets = [peerDeviceId, siblingId].map((peerDeviceId, index) => ({
    peerDeviceId, pin: state.pin, expiresAtMs,
    routeBinding: index === 0 ? state.routeBinding : { digest: id('c'), sendRevision: 24, receiveRevision: 25 },
    ...(temporary && { temporaryRoom }),
  }));
  const guardedSet = { localDeviceId, rosterHead: id('d'), targets,
    ...(temporary && { localRosterHead: id('1'), peerDeviceIds: [peerDeviceId, siblingId] }),
    requireCurrent: () => held && state.current, verifyTargets: () => held && state.current };
  const guarded = t.mock.fn(async (_scope, work) => {
    assert.equal(held, false);
    held = true;
    try { return await work(guardedSet); } finally { held = false; }
  });
  return { stage, outbox, deps, input, store, get db() { return db; }, snapshot, pairs, mailbox, state, controller, acquireRoute, release, read, readSession,
    async reopen() { await db.close(); db = open('open'); },
    failUnpinWrite(value) { failUnpinWrite = value; },
    guarded, guardedSet,
    encryptions: () => api.signalEncrypt.mock.callCount() };
}

test('one-pair standby writer binds B digest under the already held roster gate', async t => {
  const f = await fixture(t, { standby: true });
  const { stageStandby } = createNativeFriendsDirectOutbox({ ...f.deps, enableStandbyText: true });
  const result = await f.guarded({}, scope => stageStandby({ store: f.store, profileId, peerId, messageId,
    friendSinceMs, text: 'обычный текст' }, { ...scope, route: relayRoute,
    targets: [{ ...scope.targets[0], messageDeadlineMs: scope.targets[0].expiresAtMs }] }));
  assert.equal(result.status, 'staged');
  assert.equal(f.encryptions(), 1);
  assert(await f.read());
  assert.equal(await f.db.transaction(tx => readStandbyPacketDigest(tx, address)), f.state.routeBinding.digest);
});

test('standby first encryption uses its own 12-minute ceiling and legacy B stays closed', async t => {
  const deadline = baseTime + 12 * 60_000 - 1000;
  const f = await fixture(t, { standby: true, expiresAtMs: baseTime + 15 * 60_000 });
  const { stageStandby } = createNativeFriendsDirectOutbox({ ...f.deps,
    textTTL: 30 * 24 * 60 * 60_000, enableStandbyText: true });
  const request = { store: f.store, profileId, peerId, messageId, friendSinceMs, text: 'обычный текст' };
  const legacy = await f.guarded({}, scope => stageStandby(request, { ...scope, route: relayRoute,
    targets: [scope.targets[0]] }));
  assert.equal(legacy.status, 'unavailable');
  assert.equal(f.encryptions(), 0);
  const result = await f.guarded({}, scope => stageStandby(request, { ...scope, route: relayRoute,
    targets: [{ ...scope.targets[0], messageDeadlineMs: deadline }] }));
  assert.equal(result.status, 'staged');
  const rows = await listStagedOutgoingDMText({ storage: f.db, senderProfileId: profileId,
    senderDeviceId: localDeviceId, nowMs: baseTime });
  assert.equal(rows.items[0].expiresAtMs, deadline);
});

test('effective-route record commits with B packet and rejection rolls back packet and Signal state', async t => {
  for (const allow of [false, true]) {
    await t.test(String(allow), async child => {
      const f = await fixture(child, { standby: true });
      const { stageStandby } = createNativeFriendsDirectOutbox({ ...f.deps, enableStandbyText: true });
      const result = await f.guarded({}, scope => stageStandby({ store: f.store, profileId, peerId, messageId,
        friendSinceMs, text: 'обычный текст', async onStandbyStaged(tx) {
          assert.equal(await readStandbyPacketDigest(tx, address), f.state.routeBinding.digest);
          if (!allow) return false;
          await tx.putState('fixture-effective-route', messageId, Buffer.from('B'));
          return true;
        } }, { ...scope, route: relayRoute,
        targets: [{ ...scope.targets[0], messageDeadlineMs: scope.targets[0].expiresAtMs }] }));
      assert.equal(result.status, allow ? 'staged' : 'unavailable');
      assert.equal(Boolean(await f.read()), allow);
      assert.deepEqual(await f.readSession(), Buffer.of(allow ? 8 : 7));
      assert.equal(await f.db.transaction(tx => readStandbyPacketDigest(tx, address)),
        allow ? f.state.routeBinding.digest : null);
      assert.equal((await f.db.transaction(tx => tx.getState('fixture-effective-route', messageId)))?.toString() ?? null,
        allow ? 'B' : null);
    });
  }
});

async function announceRecoveryFixture(f) {
  const { messageId, manifestDigest } = recoverySource;
  await f.db.transaction(async tx => {
    await tx.reserveIncomingFile(original, { messageId, manifestDigest, record: Buffer.of(1) });
    await tx.publishIncomingFileHistory(original, { messageId, manifestDigest, pending: true, expiresAtMs: baseTime - 1,
      metadata: recoveryMetadata });
  });
}

function recoveryInput(f) {
  const { store, profileId, peerId, friendSinceMs, expectedPairRevision, signal, requireCurrent } = f.input;
  return { store, profileId, peerId, friendSinceMs, expectedPairRevision, signal, requireCurrent, source: recoverySource };
}

async function stageExactRecovery(t, native) {
  const f = await fixture(t, { fileRecovery: true, expiresAtMs: baseTime + 5000, native });
  await announceRecoveryFixture(f);
  assert.equal(createNativeFriendsDirectOutbox(f.deps).stageFileRecovery, undefined);
  let supported = false;
  const capability = t.mock.fn(scope => {
    assert.deepEqual(scope, { localProfileId: profileId, localDeviceId, peerProfileId: peerId, peerDeviceId,
      route: relayRoute, consentDigest: f.state.routeBinding.digest });
    return supported;
  });
  const { stageFileRecovery, outbox } = createNativeFriendsDirectOutbox({ ...f.deps, supportsFileRecovery: capability });
  const input = recoveryInput(f);
  assert.deepEqual(await stageFileRecovery(input), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  supported = true;
  const expected = { status: 'recovering', expiresAtMs: baseTime + 5000 };
  assert.deepEqual(await stageFileRecovery(input), expected);
  await f.reopen();
  f.state.time += 1;
  assert.deepEqual(await stageFileRecovery(input), expected);
  assert.deepEqual(await stageFileRecovery({ ...input, source: { ...recoverySource,
    address: { ...original, recipientDeviceId: siblingId } } }), { status: 'unavailable' });
  assert.equal(f.encryptions(), 1);
  assert.ok(f.acquireRoute.mock.calls.every(call => call.arguments[0].peerDeviceId === peerDeviceId));
  assert.ok(f.acquireRoute.mock.calls.some(call => call.arguments[0].localOnly === false));
  assert.ok(f.acquireRoute.mock.calls.some(call => call.arguments[0].localOnly === true));
  const list = () => listStagedOutgoingDMText({ storage: f.db, senderProfileId: profileId, senderDeviceId: localDeviceId, nowMs: f.state.time });
  const { items } = await list();
  assert.equal(items.length, 1);
  const [staged] = items;
  assert.equal(staged.messageId, messageId);
  assert.equal(staged.expiresAtMs, expected.expiresAtMs);
  assert.equal(staged.address.recipientDeviceId, peerDeviceId);
  assert.equal((await f.db.transaction(tx => readOutgoingDMTextEvidenceFromTransaction(tx, staged.address))), null);
  assert.equal((await f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: f.state.time }))), null);

  const route = await outbox.resolveRoute(staged.address, input.signal, { storage: f.db, requireCurrent: input.requireCurrent });
  assert.equal(await f.db.transaction(route.checkRouteBinding), true);
  supported = false;
  assert.equal(await f.db.transaction(route.checkRouteBinding), false);
  supported = true;
  const legacy = createNativeFriendsDirectOutbox(f.deps);
  const disabled = await legacy.outbox.resolveRoute(staged.address, input.signal, { storage: f.db, requireCurrent: input.requireCurrent });
  assert.equal(await f.db.transaction(disabled.checkRouteBinding), false);
  await route.release();
  await disabled.release();

  if (native) await f.db.transaction(tx => tx.removeIncomingHistory({ profileId, peerId, messageId }));
  else await f.db.transaction(tx => tx.publishIncomingFileHistory(original, { messageId,
    manifestDigest: recoverySource.manifestDigest, metadata: recoveryMetadata }));
  assert.deepEqual((await list()).items, []);
  assert.ok(await f.db.transaction(tx => tx.getOutgoing(staged.address)), 'no previously staged ciphertext is replaced');
}

test('file recovery stages one exact Whisper envelope offline without adding message history', t => stageExactRecovery(t));
test('file recovery does not reserve or encrypt on a legacy Relay without a TTL', async t => {
  const f = await fixture(t, { fileRecovery: true, messageDeadlineMs: null });
  await announceRecoveryFixture(f);
  const { stageFileRecovery } = createNativeFriendsDirectOutbox({ ...f.deps, supportsFileRecovery: () => true });
  assert.deepEqual(await stageFileRecovery(recoveryInput(f)), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  assert.deepEqual(await f.readSession(), Buffer.of(7));
});
test('native SQLCipher reopens the exact recovery packet and blocks handoff after deletion', { skip: !nativePath }, t =>
  stageExactRecovery(t, createRequire(import.meta.url)(path.resolve(nativePath))));

test('a pre-key result or revoked commit rolls back both the recovery permit and ratchet', async t => {
  for (const packetType of [2, 3]) {
    const f = await fixture(t, { fileRecovery: true, packetType });
    await announceRecoveryFixture(f);
    const { stageFileRecovery } = createNativeFriendsDirectOutbox({ ...f.deps, supportsFileRecovery: () => true });
    if (packetType === 2) {
      f.state.dropBeforeCommit = true;
      assert.deepEqual(await stageFileRecovery(recoveryInput(f)), { status: 'unavailable' });
    } else {
      await assert.rejects(stageFileRecovery(recoveryInput(f)), /established Signal session/);
    }
    assert.deepEqual(await f.readSession(), Buffer.of(7));
    const pending = await f.db.transaction(tx => tx.readIncomingFileDownloadHistoryItem({ profileId, peerId, messageId, nowMs: baseTime }));
    assert.equal(pending.attachmentDownload, 'expired');
    assert.deepEqual((await listStagedOutgoingDMText({ storage: f.db, senderProfileId: profileId, senderDeviceId: localDeviceId,
      nowMs: baseTime })).items, []);
  }
});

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

test('a 30-day Client policy uses the authenticated 12-minute Relay deadline before Signal encryption', async t => {
  const deadline = baseTime + 12 * 60_000 - 1000;
  const f = await fixture(t, { expiresAtMs: baseTime + 15 * 60_000, messageDeadlineMs: deadline });
  const { stage } = createNativeFriendsDirectOutbox({ ...f.deps, textTTL: 30 * 24 * 60 * 60_000 });
  assert.deepEqual(await stage(f.input), { status: 'staged' });
  const saved = await f.db.transaction(tx => tx.getOutgoing(address));
  assert.ok(saved);
  const rows = await listStagedOutgoingDMText({ storage: f.db, senderProfileId: profileId,
    senderDeviceId: localDeviceId, nowMs: baseTime });
  assert.equal(rows.items[0].expiresAtMs, deadline);
  assert.deepEqual(await stage(f.input), { status: 'already-staged' });
  assert.deepEqual(await f.db.transaction(tx => tx.getOutgoing(address)), saved);
  assert.equal(f.encryptions(), 1);
});

test('a missing TTL preflight leaves a new message unencrypted', async t => {
  const f = await fixture(t, { preflight: false });
  const port = createNativeFriendsDirectOutbox({ ...f.deps, requireCompleteTextRoster: true,
    resolveTextRecipients: () => assert.fail('no unguarded roster read'), withTextRecipients: f.guarded });
  assert.deepEqual(await port.stage(f.input), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  assert.equal(await f.read(), null);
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

test('temporary outbox resumes only the exact persisted room and consent without public fallback', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, { native, temporary: true });
  const scope = { storage: f.store, requireCurrent: () => true };
  assert.equal(await f.outbox.resolveRoute(address, f.controller.signal, scope), null);
  assert.equal(f.acquireRoute.mock.callCount(), 0);
  assert.deepEqual(await f.stage(f.input), { status: 'staged' });
  const first = await f.read();
  const originalBinding = f.state.routeBinding;
  const saved = () => f.db.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, address));
  assert.deepEqual(await saved(), { temporaryRoom, routeBinding: originalBinding });
  await f.reopen();
  const publicOutbox = createNativeFriendsDirectOutbox({ ...f.deps, temporaryRoute: false }).outbox;
  assert.equal(await publicOutbox.resolveRoute(address, f.controller.signal, scope), null);
  assert.equal(f.acquireRoute.mock.callCount(), 1);
  const route = await f.outbox.resolveRoute(address, f.controller.signal, scope);
  assert.equal(route.routeRevision, originalBinding.sendRevision);
  const acquire = f.acquireRoute.mock.calls.at(-1).arguments[0];
  assert.deepEqual(acquire.temporaryRoom, temporaryRoom);
  assert.deepEqual(acquire.expectedRouteBinding, originalBinding);
  assert.equal(await route.withCurrent(() => f.db.transaction(route.checkRouteBinding)), true);
  await route.release();
  assert.deepEqual(await f.stage(f.input), { status: 'already-staged' });
  f.state.temporaryRoom = { ...temporaryRoom, generationId: id('6') };
  assert.equal(await f.outbox.resolveRoute(address, f.controller.signal, scope), null);
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
  f.state.temporaryRoom = temporaryRoom;
  f.state.routeBinding = { ...originalBinding, receiveRevision: originalBinding.receiveRevision + 1 };
  assert.equal(await f.outbox.resolveRoute(address, f.controller.signal, scope), null);
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
  assert.deepEqual(await f.read(), first);
  assert.equal(f.encryptions(), 1);
  assert.deepEqual(await saved(), { temporaryRoom, routeBinding: originalBinding });

  const dials = f.acquireRoute.mock.callCount();
  await f.db.transaction(async tx => {
    const raw = await tx.getState(bindingNamespace, bindingKey);
    await tx.putState(bindingNamespace, bindingKey, raw.subarray(0, -1));
  });
  await assert.rejects(publicOutbox.resolveRoute(address, f.controller.signal, scope));
  await assert.rejects(f.outbox.resolveRoute(address, f.controller.signal, scope));
  assert.equal(f.acquireRoute.mock.callCount(), dials, 'an incomplete temporary marker does not become a public route');
});

test('new temporary text waits if the signed recipient roster has more devices than the consented pair', async t => {
  const f = await fixture(t, { temporary: true });
  f.state.peerDeviceCount = 2;
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  assert.equal(await f.read(), null);
});

test('a temporary outbox cannot rescope a public send or leave its marker after a failed commit', async t => {
  const permanent = await fixture(t);
  const temporary = await fixture(t, { temporary: true });
  assert.deepEqual(await permanent.stage(permanent.input), { status: 'staged' });
  assert.equal(await permanent.db.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, address)), null);
  assert.deepEqual(await temporary.stage({ ...temporary.input, store: permanent.store }), { status: 'unavailable' });
  temporary.state.dropBeforeCommit = true;
  assert.deepEqual(await temporary.stage(temporary.input), { status: 'unavailable' });
  assert.equal(await temporary.read(), null);
  assert.equal(await temporary.db.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, address)), null);
  assert.deepEqual(await temporary.readSession(), Buffer.of(7));
});

test('a verified durable route can replace only an expired temporary logical send with conclusive non-handoff', async t => {
  for (const delivery of ['prepared', 'attempted', 'relay-accepted']) {
    await t.test(delivery, async subtest => {
      const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
      const f = await fixture(subtest, { native, temporary: true });
      assert.deepEqual(await f.stage(f.input), { status: 'staged' });
      const original = await f.read();
      const originalBinding = await f.db.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, address));
      if (delivery !== 'prepared') {
        await f.db.transaction(async tx => {
          assert.equal(await markTextDispatch(tx, address), true);
          if (delivery === 'relay-accepted') await recordOutgoingAcceptance(tx, address, 'volatile');
        });
      }
      await f.reopen();
      f.state.time = original.expiresAtMs;
      const scope = { profileId, peerId, messageId, localDeviceId, friendSinceMs, nowMs: f.state.time };
      const replacement = { digest: id('8'), sendRevision: 31, receiveRevision: 32 };
      let verified = false;
      const publicDelivery = createNativeFriendsDirectOutbox({ ...f.deps, temporaryRoute: false,
        requireCompleteTextRoster: true, resolveTextRecipients: () => assert.fail('retry must use held cohort'),
        withTextRecipients: (input, work) => f.guarded(input, cohort => verified ? work({ ...cohort,
          targets: [{ ...cohort.targets[0], temporaryRoom: undefined, routeBinding: replacement }] }) : null) });
      assert.deepEqual(await publicDelivery.retryExpiredText(f.input), { status: 'unavailable' });
      assert.equal(f.encryptions(), 1);
      const projected = await f.db.transaction(tx => tx.readOutgoingHistoryDelivery(scope));
      assert.equal(projected.canRetryText, delivery === 'prepared' ? true : undefined);
      f.state.retrying = true;
      verified = true;
      const result = await publicDelivery.retryExpiredText(f.input);
      assert.deepEqual(result, { status: delivery === 'prepared' ? 'staged' : 'unavailable' });
      assert.equal(f.encryptions(), delivery === 'prepared' ? 2 : 1);
      const old = await f.db.transaction(tx => tx.getOutgoing(address));
      assert.deepEqual(old.ciphertext, original.ciphertext);
      assert.deepEqual(await f.db.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, address)), originalBinding);
      const pending = await listStagedOutgoingDMText({ storage: f.store, senderProfileId: profileId, senderDeviceId: localDeviceId,
        nowMs: f.state.time });
      assert.equal(pending.items.length, delivery === 'prepared' ? 1 : 0);
      if (delivery === 'prepared') {
        const [copy] = pending.items;
        assert.notEqual(copy.address.envelopeId, address.envelopeId);
        assert.equal(await f.db.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, copy.address)), null);
        assert.equal((await f.db.transaction(tx => tx.readOutgoingHistory(scope))).text, f.input.text);
      }
    });
  }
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

test('strict temporary text commits the complete scoped device cohort and reopens exact addressed packets', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, { multi: true, temporary: true, native });
  const replacementRoom = { ...temporaryRoom, generationId: id('7') };
  const port = createNativeFriendsDirectOutbox({ ...f.deps, requireCompleteTextRoster: true, withTextRecipients: f.guarded });
  const input = { ...f.input, temporaryRoom };
  assert.deepEqual(await port.stage({ ...input, temporaryRoom: replacementRoom }), { status: 'unavailable' });
  assert.deepEqual(f.guarded.mock.calls.at(-1).arguments[0].temporaryRoom, replacementRoom);
  const secondTarget = f.guardedSet.targets[1];
  f.guardedSet.targets[1] = { ...secondTarget, temporaryRoom: replacementRoom };
  assert.deepEqual(await port.stage(input), { status: 'unavailable' });
  f.guardedSet.targets[1] = secondTarget;
  assert.deepEqual(await port.stage({ ...input, expectedPairRevision: 2 }), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);

  assert.deepEqual(await port.stage(input), { status: 'staged' });
  assert.equal(f.acquireRoute.mock.callCount(), 0, 'cohort staging must use the held local provider');
  const { items } = await listCopies(f);
  assert.deepEqual(items.map(item => [item.messageId, item.address.recipientDeviceId]), [[messageId, peerDeviceId], [messageId, siblingId]]);
  assert.notEqual(items[0].address.envelopeId, items[1].address.envelopeId);
  const readCopies = () => f.db.transaction(tx => Promise.all(items.map(item =>
    readStagedOutgoingDMTextFromTransaction(tx, { storage: f.store, address: item.address, nowMs: f.state.time }))));
  const packets = await readCopies();
  assert.notDeepEqual(packets[0].ciphertext, packets[1].ciphertext);
  await f.reopen();
  assert.deepEqual(await port.stage(input), { status: 'already-staged' });
  assert.deepEqual(await readCopies(), packets);
  assert.equal(f.encryptions(), 2);

  const options = { storage: f.store, requireCurrent: () => true };
  for (const [index, item] of items.entries()) {
    const expected = { temporaryRoom, routeBinding: f.guardedSet.targets[index].routeBinding };
    const resolved = await port.outbox.resolveRoute(item.address, f.controller.signal, options);
    assert.ok(resolved);
    const acquisition = f.acquireRoute.mock.calls.at(-1).arguments[0];
    assert.deepEqual(acquisition.temporaryRoom, expected.temporaryRoom);
    assert.deepEqual(acquisition.expectedRouteBinding, expected.routeBinding);
    assert.equal(acquisition.peerDeviceId, item.address.recipientDeviceId);
    assert.equal(await resolved.withCurrent(() => f.db.transaction(resolved.checkRouteBinding)), true);
    await resolved.release();
  }
  f.guardedSet.targets[1] = { ...secondTarget, routeBinding: { ...secondTarget.routeBinding, sendRevision: 56 } };
  assert.equal(await port.outbox.resolveRoute(items[1].address, f.controller.signal, options), null);
  assert.deepEqual(await port.stage(input), { status: 'unavailable' });
  assert.deepEqual(await readCopies(), packets);
  await f.db.transaction(tx => tx.markDelivered(items[0].address, id('9')));
  assert.deepEqual((await listCopies(f)).items, [items[1]]);
});

test('strict temporary staging preserves an incomplete draft and rolls back a failed device in a complete cohort', async t => {
  const f = await fixture(t, { multi: true, temporary: true, missingSiblingSession: true });
  const input = { ...f.input, temporaryRoom };
  const unavailablePort = createNativeFriendsDirectOutbox({ ...f.deps,
    withTextRecipients: () => ({ status: 'temporary-devices-unavailable' }) });
  assert.deepEqual(await unavailablePort.stage(input), { status: 'temporary-devices-unavailable' });
  const port = createNativeFriendsDirectOutbox({ ...f.deps, withTextRecipients: f.guarded });
  const second = f.guardedSet.targets.pop();
  assert.deepEqual(await port.stage(input), { status: 'unavailable' });
  assert.equal(f.encryptions(), 0);
  f.guardedSet.targets.push(second);
  await assert.rejects(port.stage(input), /session is missing/);
  assert.deepEqual((await listCopies(f)).items, []);
  assert.deepEqual(await f.readSession(), Buffer.of(7));
  assert.equal(await f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId, nowMs: f.state.time })), null);
  assert.equal(f.acquireRoute.mock.callCount(), 0);
});

test('a temporary sibling without an authorized prekey leaves the entire cohort unstaged', async t => {
  const f = await fixture(t, { multi: true, temporary: true });
  const sibling = { ...f.guardedSet.targets[1], siblingRole: 'initiator' };
  f.guardedSet.targets[1] = sibling;
  const prepareTemporarySiblingBootstrap = t.mock.fn(async ({ target, requireCurrent }) => {
    assert.equal(f.guardedSet.requireCurrent(), false, 'release the cohort writer before any key lookup');
    assert.equal(requireCurrent(), true);
    assert.deepEqual(target, { peerDeviceId: sibling.peerDeviceId, temporaryRoom, routeBinding: sibling.routeBinding,
      pin: sibling.pin, expiresAtMs: sibling.expiresAtMs });
    return false;
  });
  const port = createNativeFriendsDirectOutbox({ ...f.deps, withTextRecipients: f.guarded, prepareTemporarySiblingBootstrap });
  assert.deepEqual(await port.stage({ ...f.input, temporaryRoom }), { status: 'temporary-devices-unavailable' });
  assert.equal(prepareTemporarySiblingBootstrap.mock.callCount(), 1);
  assert.equal(f.encryptions(), 0);
  assert.deepEqual((await listCopies(f)).items, []);
  assert.deepEqual(await f.readSession(), Buffer.of(7));

  f.guardedSet.targets[1] = { ...sibling, siblingRole: 'receiver' };
  assert.deepEqual(await port.stage({ ...f.input, temporaryRoom }), { status: 'temporary-devices-unavailable' });
  assert.equal(prepareTemporarySiblingBootstrap.mock.callCount(), 1, 'a receiver waits for its peer’s PreKey packet');
  assert.equal(f.encryptions(), 0);
  assert.deepEqual((await listCopies(f)).items, []);
});

async function pendingPermanentFixture(t) {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, { multi: true, native });
  const { enqueuePendingFriendsTextFromTransaction, listPendingFriendsTextFromTransaction } = pendingText;
  const intentScope = { localDeviceId, peerProfileId: peerId, peerRosterHead: f.guardedSet.rosterHead, localRosterHead: id('1'),
    route: { ...relayRoute, origin: 'https://relay.pawtalk.net' }, selectionRevision: 7, grantId: id('a'), grantRevision: 9, pairRevision: 1, friendSinceMs };
  const expiresAtMs = baseTime + 40_000;
  Object.assign(f.guardedSet, { ...intentScope, expiresAtMs, verifyPair: f.guardedSet.verifyTargets,
    authority: { peerRosterHead: intentScope.peerRosterHead, localRosterHead: intentScope.localRosterHead,
      grantId: intentScope.grantId, grantRevision: intentScope.grantRevision } });
  let ready = false;
  const port = createNativeFriendsDirectOutbox({ ...f.deps, requireCompleteTextRoster: true, withPendingTextRoster: f.guarded,
    resolveTextRecipients: () => assert.fail('permanent queue staging must use the guarded roster'),
    withTextRecipients(input, use) {
      if (!ready) return null;
      return f.guarded(input, roster => input.acceptRoster(roster) === true ? use(roster) : null);
    } });
  return { f, port, expiresAtMs, ready() { ready = true; },
    queue: () => f.db.transaction(tx => listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId })),
    read: (id = messageId) => f.db.transaction(tx => tx.readOutgoingHistory({ profileId, peerId, messageId: id, nowMs: f.state.time })),
    seed(intent) {
      return f.db.transaction(tx => enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs: f.state.time,
        intent: { ...intentScope, messageId, text: f.input.text, createdAtMs: baseTime, expiresAtMs, ...intent } }));
    },
    process: () => port.processPendingText({ storage: f.store, profileId, signal: f.controller.signal, requireCurrent: () => true }) };
}

test('permanent WAIT commits queue and timeline together and promotes the same row after reopen', async t => {
  const { f, port, queue, read, ready, process } = await pendingPermanentFixture(t);
  const failingStore = { ...f.store, transaction(work, guard) {
    return f.store.transaction(tx => work({ ...tx, savePendingOutgoingText() { throw new Error('test pending history write failure'); } }), guard);
  } };
  await assert.rejects(port.stage({ ...f.input, store: failingStore }), /test pending history write failure/);
  assert.deepEqual(await queue(), []);
  assert.equal(await read(), null);
  assert.equal(f.encryptions(), 0);

  assert.deepEqual(await port.stage(f.input), { status: 'waiting-for-devices' });
  const [saved] = await queue();
  const posted = await read();
  assert.deepEqual([posted.messageId, posted.text, posted.sentAtMs, posted.deliveryStatus],
    [messageId, f.input.text, saved.createdAtMs, 'queued']);
  await f.reopen();
  f.state.time += 100;
  assert.deepEqual(await port.stage(f.input), { status: 'waiting-for-devices' });
  assert.deepEqual(await queue(), [saved]);
  assert.deepEqual(await read(), posted);
  assert.deepEqual((await listCopies(f)).items, []);
  assert.deepEqual(await f.readSession(), Buffer.of(7));
  assert.equal(f.encryptions(), 0);
  assert.equal(f.acquireRoute.mock.callCount(), 0);

  ready();
  assert.deepEqual(await process(), { committed: 1, after: messageId });
  const promoted = (await listCopies(f)).items;
  assert.equal(promoted.length, 2);
  assert.ok(promoted.every(copy => copy.messageId === messageId));
  assert.deepEqual(await queue(), []);
  const timeline = await f.db.transaction(tx => tx.readConversationTimeline({ profileId, peerId, nowMs: f.state.time }));
  assert.deepEqual(timeline.items.map(item => [item.messageId, item.text, item.sentAtMs, item.deliveryStatus]),
    [[messageId, f.input.text, saved.createdAtMs, 'queued']]);
  assert.equal(f.acquireRoute.mock.callCount(), 0, 'staging the promoted queue does not submit its packets');
});

test('an offline TTL preflight preserves the protected pending intent without ratchet progress', async t => {
  const { f, port, queue, read, ready, process } = await pendingPermanentFixture(t);
  ready();
  f.state.preflight = false;
  assert.deepEqual(await port.stage(f.input), { status: 'waiting-for-devices' });
  assert.equal((await queue()).length, 1);
  assert.equal(f.encryptions(), 0);
  assert.deepEqual(await f.readSession(), Buffer.of(7));
  f.state.preflight = true;
  await process();
  assert.equal(f.encryptions(), 2);
  assert.ok(await read());
});

test('a legacy Relay without authenticated TTL keeps the intent and reports incompatibility', async t => {
  const { f, port, queue } = await pendingPermanentFixture(t);
  f.state.preflight = 'ttl-unsupported';
  assert.deepEqual(await port.stage(f.input), { status: 'relay-ttl-unsupported' });
  assert.equal((await queue()).length, 1);
  assert.equal(f.encryptions(), 0);
  assert.deepEqual(await f.readSession(), Buffer.of(7));
});

test('a permanent waiting text returns to draft only while its exact intent remains unstaged', async t => {
  const { f, port, queue, ready, process } = await pendingPermanentFixture(t);
  assert.deepEqual(await port.stage(f.input), { status: 'waiting-for-devices' });
  await f.reopen();
  let deviceId = localDeviceId;
  const service = history.createFriendsHistoryService({
    readIdentity: async () => ({ profileId }), openStore: async () => ({ ...f.store, close() {} }),
    mayRead: () => true, now: () => f.state.time,
    readRelaySelectionMissing: async () => true,
    messaging: { stage: async () => ({ status: 'unavailable' }), outbox: { getDeviceId: async () => deviceId } },
  });
  t.after(() => service.close());
  const open = await service.conversation({ peerId });
  const pending = open.items.find(item => item.messageId === messageId);
  assert.deepEqual([pending.deliveryStatus, pending.waitingForDevices, pending.canRestoreDraft], ['queued', true, true]);
  const request = { peerId, messageId, token: open.deliveryToken, draftToken: open.draftToken };
  assert.equal((await service.deliveryStatuses({ peerId, token: open.deliveryToken, messageIds: [messageId] }))
    .items[0].canRestoreDraft, true);
  deviceId = id('a');
  assert.equal((await service.deliveryStatuses({ peerId, token: open.deliveryToken, messageIds: [messageId] }))
    .items[0].canRestoreDraft, undefined);
  assert.deepEqual(await service.restorePendingTextDraft(request, () => true), { status: 'unavailable' });
  deviceId = localDeviceId;
  assert.equal((await service.restorePendingTextDraft(request, () => true)).status, 'restored');
  await f.reopen();
  assert.deepEqual(await queue(), []);
  await f.db.transaction(async tx => {
    assert.equal(await f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs), f.input.text);
    assert.equal(await tx.readOutgoingHistoryDelivery({ profileId, peerId, messageId, nowMs: f.state.time }), null);
    assert.equal(await tx.hasRetiredUnstagedText({ profileId, peerId, messageId }), true);
  });
  ready();
  assert.deepEqual(await process(), { committed: 0, after: undefined });
  assert.equal(f.encryptions(), 0);
});

test('a packet prepared after the status was read cannot be returned as an unstaged draft', async t => {
  const { f, port, ready, process } = await pendingPermanentFixture(t);
  assert.deepEqual(await port.stage(f.input), { status: 'waiting-for-devices' });
  const service = history.createFriendsHistoryService({
    readIdentity: async () => ({ profileId }), openStore: async () => ({ ...f.store, close() {} }),
    mayRead: () => true, now: () => f.state.time,
    readRelaySelectionMissing: async () => true,
    messaging: { stage: async () => ({ status: 'unavailable' }), outbox: { getDeviceId: async () => localDeviceId } },
  });
  t.after(() => service.close());
  const open = await service.conversation({ peerId });
  assert.equal(open.items.find(item => item.messageId === messageId).canRestoreDraft, true);
  ready();
  assert.deepEqual(await process(), { committed: 1, after: messageId });
  const result = await service.restorePendingTextDraft({ peerId, messageId, token: open.deliveryToken,
    draftToken: open.draftToken }, () => true);
  assert.deepEqual(result, { status: 'unavailable' });
  await f.db.transaction(async tx => {
    assert.equal(await f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs), null);
    assert.equal(await tx.hasRetiredUnstagedText({ profileId, peerId, messageId }), false);
  });
  assert.equal((await listCopies(f)).items.length, 2);
});

test('the permanent worker projects only exact current legacy intents and keeps the original time on expiry', async t => {
  const { f, seed, queue, read, process, expiresAtMs } = await pendingPermanentFixture(t);
  const older = await seed({ createdAtMs: baseTime - 50 });
  const staleId = id('8');
  const stale = await seed({ messageId: staleId, pairRevision: 2, expiresAtMs: expiresAtMs + 1_000 });
  assert.equal(await read(), null);
  await f.reopen();
  assert.deepEqual(await process(), { committed: 0, updated: 1, after: staleId });
  assert.equal(await read(staleId), null);
  assert.deepEqual(await queue(), [older.intent, stale.intent]);
  const posted = await read();
  assert.deepEqual([posted.messageId, posted.text, posted.sentAtMs, posted.deliveryStatus],
    [messageId, f.input.text, older.intent.createdAtMs, 'queued']);
  assert.deepEqual(await process(), { committed: 0, after: staleId });
  f.state.time = expiresAtMs;
  assert.deepEqual(await process(), { committed: 0, expired: 1, after: staleId });
  assert.deepEqual(await queue(), [stale.intent]);
  const expired = await read();
  assert.deepEqual([expired.messageId, expired.text, expired.sentAtMs, expired.deliveryStatus, expired.canRetryText],
    [messageId, f.input.text, older.intent.createdAtMs, 'expired', true]);
  assert.equal(f.encryptions(), 0);
  assert.equal(f.acquireRoute.mock.callCount(), 0);
});

test('waiting temporary text survives reopen, never claims keys for a different cohort, and expires without retry authority', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, { multi: true, temporary: true, native });
  const sibling = { ...f.guardedSet.targets.pop(), siblingRole: 'initiator' };
  const { listPendingFriendsTextFromTransaction } = pendingText;
  const list = () => f.db.transaction(tx => listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }));
  const timeline = () => f.db.transaction(tx => tx.readConversationTimeline({ profileId, peerId, nowMs: f.state.time,
    downloadPair: { friendSinceMs, pairRevision: 1 } }));
  let claimExpired = false;
  let driftAfterClaim = false;
  const prepareTemporarySiblingBootstrap = t.mock.fn(async () => {
    assert.equal(f.guardedSet.requireCurrent(), false, 'release the cohort writer before claiming a prekey');
    assert.equal((await list()).length, 1, 'commit the whole-cohort intent before requesting a key');
    if (driftAfterClaim) {
      f.guardedSet.targets[1] = { ...sibling, routeBinding: { ...sibling.routeBinding, sendRevision: sibling.routeBinding.sendRevision + 1 } };
    }
    return claimExpired ? 'claim-expired' : false;
  });
  const port = createNativeFriendsDirectOutbox({ ...f.deps, withTextRecipients: f.guarded,
    enableTemporaryPendingText: true, prepareTemporarySiblingBootstrap });
  const input = { ...f.input, temporaryRoom };
  assert.deepEqual(await port.stage(input), { status: 'unavailable' });
  assert.deepEqual(await list(), [], 'an incomplete device cohort leaves the composer draft');
  assert.equal(await timeline(), null);
  f.guardedSet.targets.push(sibling);

  assert.deepEqual(await port.stage(input), { status: 'waiting-for-devices' });
  assert.equal(prepareTemporarySiblingBootstrap.mock.callCount(), 1);
  const [record] = await list();
  assert.deepEqual(record.temporaryRoom, temporaryRoom);
  assert.equal(record.localRosterHead, f.guardedSet.localRosterHead);
  assert.equal(record.peerRosterHead, f.guardedSet.rosterHead);
  assert.equal(record.expiresAtMs, baseTime + textTTL);
  assert.deepEqual((await listCopies(f)).items, []);
  await f.reopen();
  assert.deepEqual(await list(), [record]);
  const queued = (await timeline()).items;
  assert.deepEqual(queued.map(item => [item.messageId, item.text, item.sentAtMs, item.deliveryStatus]),
    [[messageId, input.text, record.createdAtMs, 'queued']]);
  assert.deepEqual(await port.stage({ ...input, text: 'different' }), { status: 'unavailable' });

  const process = () => port.processPendingText({ storage: f.store, profileId, signal: f.controller.signal, requireCurrent: () => true });
  f.guardedSet.targets[1] = { ...sibling, routeBinding: { ...sibling.routeBinding, sendRevision: sibling.routeBinding.sendRevision + 1 } };
  assert.equal((await process()).committed, 0);
  f.guardedSet.targets[1] = sibling;
  f.guardedSet.localRosterHead = id('8');
  assert.equal((await process()).committed, 0);
  f.guardedSet.localRosterHead = record.localRosterHead;
  const replacedRoom = { ...temporaryRoom, generationId: id('8') };
  f.guardedSet.targets = f.guardedSet.targets.map(target => ({ ...target, temporaryRoom: replacedRoom }));
  assert.equal((await process()).committed, 0);
  assert.equal(prepareTemporarySiblingBootstrap.mock.callCount(), 1);
  assert.deepEqual(await list(), [record]);
  assert.equal(f.encryptions(), 0);

  f.guardedSet.targets = f.guardedSet.targets.map(target => ({ ...target, temporaryRoom }));
  claimExpired = true;
  driftAfterClaim = true;
  assert.deepEqual(await process(), { committed: 0, after: messageId });
  assert.equal((await timeline()).items[0].deliveryStatus, 'queued', 'a response for a replaced consent cannot change the pending status');
  f.guardedSet.targets[1] = sibling;
  driftAfterClaim = false;
  assert.deepEqual(await process(), { committed: 0, updated: 1, after: messageId });
  assert.deepEqual(await process(), { committed: 0, after: messageId }, 'the same expiry does not mark a second change');
  await f.reopen();
  assert.deepEqual(await list(), [record], 'the protected intent stays pending while new authorization is needed');
  assert.deepEqual((await timeline()).items.map(item => [item.messageId, item.text, item.sentAtMs, item.deliveryStatus]),
    [[messageId, input.text, record.createdAtMs, 'authorization-required']]);
  assert.deepEqual((await listCopies(f)).items, []);
  assert.equal(f.encryptions(), 0, 'an expiry observation cannot advance either ratchet');

  f.state.time = record.expiresAtMs;
  assert.deepEqual(await process(), { committed: 0, expired: 1, after: messageId });
  assert.deepEqual(await list(), []);
  assert.deepEqual((await timeline()).items.map(item => [item.messageId, item.deliveryStatus, item.canRetryText, item.draftRestoreDeviceId]),
    [[messageId, 'expired', undefined, localDeviceId]]);
  await f.db.transaction(async tx => {
    const origin = { profileId, peerId, messageId, localDeviceId, friendSinceMs, nowMs: f.state.time };
    assert.equal(await tx.hasRetiredUnstagedText(origin), true);
    assert.equal((await tx.readOutgoingHistory(origin))?.text, input.text);
    assert.equal(await tx.prepareExpiredOutgoingTextRetry(origin), null);
  });
});

test('a closed temporary room leaves only proven unsent text recoverable as a draft', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, { multi: true, temporary: true, native });
  const sibling = { ...f.guardedSet.targets.pop(), siblingRole: 'initiator' };
  f.guardedSet.targets.push(sibling);
  let roomOpen = true;
  const prepareTemporarySiblingBootstrap = t.mock.fn(async () => false);
  const port = createNativeFriendsDirectOutbox({ ...f.deps,
    withTextRecipients: (...args) => roomOpen ? f.guarded(...args) : null,
    enableTemporaryPendingText: true, prepareTemporarySiblingBootstrap,
  });
  assert.deepEqual(await port.stage({ ...f.input, temporaryRoom }), { status: 'waiting-for-devices' });
  roomOpen = false;
  f.state.time = baseTime + textTTL;
  assert.deepEqual(await port.processPendingText({ storage: f.store, profileId, signal: f.controller.signal,
    requireCurrent: () => true }), { committed: 0, expired: 1, after: messageId });
  assert.equal(prepareTemporarySiblingBootstrap.mock.callCount(), 1);
  await f.reopen();

  const legacyId = id('8');
  await f.db.transaction(async tx => {
    assert.deepEqual(await pendingText.listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }), []);
    await tx.savePendingOutgoingText({ profileId, peerId, messageId: legacyId, text: f.input.text, sentAtMs: baseTime });
    await tx.saveExpiredOutgoingText({ profileId, peerId, messageId: legacyId, text: f.input.text, sentAtMs: baseTime });
  });
  const stage = t.mock.fn(async () => ({ status: 'unavailable' }));
  let deviceId = localDeviceId;
  const readingDevice = Promise.withResolvers();
  const finishDeviceRead = Promise.withResolvers();
  let pauseDeviceRead = false;
  const service = history.createFriendsHistoryService({
    readIdentity: async () => ({ profileId }),
    openStore: async () => ({ ...f.store, close() {} }),
    mayRead: () => true,
    now: () => f.state.time,
    readRelaySelectionMissing: async () => true,
    messaging: { stage, outbox: { getDeviceId: async () => {
      if (pauseDeviceRead) {
        readingDevice.resolve();
        await finishDeviceRead.promise;
      }
      return deviceId;
    } } },
  });
  t.after(() => service.close());
  const open = await service.conversation({ peerId });
  assert.equal(open.status, 'ready');
  assert.equal(open.deliveryRouteMissing, true);
  const capabilities = items => Object.fromEntries(items.map(item => [item.messageId, item.canRestoreDraft]));
  assert.deepEqual(capabilities(open.items), { [messageId]: true, [legacyId]: undefined });
  assert.equal(Reflect.ownKeys(open.items.find(item => item.messageId === messageId)).some(key =>
    typeof key === 'symbol' || key === 'draftRestoreDeviceId'), false);
  assert.deepEqual(await f.db.transaction(async tx => {
    const read = downloadPair => tx.readConversationTimelineUpdates({
      profileId, peerId, after: 0, nowMs: f.state.time, downloadPair,
    });
    const origin = { friendSinceMs, pairRevision: 1 };
    return [await read(origin), await read({ ...origin, pairRevision: 2 }), await read({ ...origin, friendSinceMs: friendSinceMs + 1 })]
      .map(page => page.items.find(item => item.messageId === messageId)?.draftRestoreDeviceId);
  }), [localDeviceId, undefined, undefined]);
  const delivery = token => service.deliveryStatuses({ peerId, token, messageIds: [messageId, legacyId] });
  assert.deepEqual(capabilities((await delivery(open.deliveryToken)).items), { [messageId]: true, [legacyId]: undefined });
  let request = { peerId, messageId, token: open.deliveryToken, draftToken: open.draftToken };
  assert.deepEqual(await service.restorePendingTextDraft({ ...request, messageId: legacyId }, () => true), { status: 'unavailable' });
  deviceId = id('a');
  assert.deepEqual(await service.restorePendingTextDraft(request, () => true), { status: 'unavailable' });
  assert.deepEqual(capabilities((await delivery(open.deliveryToken)).items), { [messageId]: undefined, [legacyId]: undefined });
  const moved = await service.conversation({ peerId });
  assert.deepEqual(capabilities(moved.items), { [messageId]: undefined, [legacyId]: undefined });
  deviceId = localDeviceId;
  const returned = await service.conversation({ peerId });
  request = { ...request, token: returned.deliveryToken, draftToken: returned.draftToken };
  const restored = await service.restorePendingTextDraft(request, () => true);
  assert.deepEqual([restored.status, restored.draft], ['restored', f.input.text]);
  assert.deepEqual(await service.restorePendingTextDraft(request, () => true), { status: 'unavailable' });
  await f.reopen();
  await f.db.transaction(async tx => {
    assert.equal(await f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs), f.input.text);
    assert.equal(await tx.readOutgoingHistoryDelivery({ profileId, peerId, messageId, nowMs: f.state.time }), null);
    assert.equal(await tx.hasRetiredUnstagedText({ profileId, peerId, messageId }), true);
  });
  assert.deepEqual((await listCopies(f)).items, []);
  assert.equal(stage.mock.callCount(), 0);
  assert.equal(f.encryptions(), 0);

  const racedId = id('9');
  await f.db.transaction(async tx => {
    const text = { profileId, peerId, messageId: racedId, text: f.input.text, sentAtMs: baseTime };
    await tx.savePendingOutgoingText(text);
    await tx.saveExpiredOutgoingText({ ...text, expiredDraftOrigin: { localDeviceId, friendSinceMs, pairRevision: 1 } });
  });
  pauseDeviceRead = true;
  const opening = service.conversation({ peerId });
  await readingDevice.promise;
  try {
    await f.db.transaction(async tx => {
      const snapshot = await f.pairs.readPairFromTransaction(tx, profileId, peerId);
      assert.equal(await f.pairs.compareAndSetPairFromTransaction(tx, profileId, peerId, snapshot, {
        ...snapshot, pair: { ...snapshot.pair, revision: 2, changedAtMs: f.state.time },
      }), true);
    });
  } finally {
    finishDeviceRead.resolve();
  }
  const refreshed = await opening;
  assert.equal(refreshed.status, 'ready');
  assert.deepEqual(capabilities(refreshed.items), { [racedId]: undefined, [legacyId]: undefined });
});

test('moving an exact temporary pending text to the draft retires only its unsent intent and fences the old tokens', async t => {
  const native = nativePath && createRequire(import.meta.url)(path.resolve(nativePath));
  const f = await fixture(t, { multi: true, temporary: true, native });
  const { enqueuePendingFriendsTextFromTransaction, listPendingFriendsTextFromTransaction } = pendingText;
  const nextId = id('8');
  const intent = { localDeviceId, peerProfileId: peerId, peerRosterHead: id('d'), localRosterHead: id('1'),
    temporaryRoom, cohortDigest: id('5'), selectionRevision: 0, pairRevision: 1, friendSinceMs,
    messageId, text: f.input.text, createdAtMs: baseTime, expiresAtMs: baseTime + textTTL };
  await f.db.transaction(async tx => {
    assert.equal((await enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs: baseTime, intent })).status, 'queued');
    await tx.savePendingOutgoingText({ profileId, peerId, messageId, text: intent.text, sentAtMs: baseTime, authorizationRequired: true });
    assert.equal((await enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs: baseTime,
      intent: { ...intent, messageId: nextId } })).status, 'queued');
    await tx.savePendingOutgoingText({ profileId, peerId, messageId: nextId, text: intent.text, sentAtMs: baseTime });
  });
  const stage = t.mock.fn(async () => ({ status: 'unavailable' }));
  let selectedDeviceId = localDeviceId;
  const service = history.createFriendsHistoryService({
    readIdentity: async () => ({ profileId }),
    openStore: async () => ({ ...f.store, close() {} }),
    mayRead: () => true,
    now: () => f.state.time,
    readRelaySelectionMissing: async () => 'temporary-text',
    messaging: { stage, outbox: { getDeviceId: async () => selectedDeviceId } },
  });
  t.after(() => service.close());
  const open = await service.conversation({ peerId });
  assert.equal(open.status, 'ready');
  assert.equal(open.temporaryTextOnly, true);
  const input = { peerId, messageId, token: open.deliveryToken, draftToken: open.draftToken };
  assert.deepEqual(await service.restorePendingTextDraft(input, () => false), { status: 'locked' });
  assert.deepEqual(await service.restorePendingTextDraft({ ...input, text: 'renderer-supplied' }, () => true), { status: 'invalid-request' });
  selectedDeviceId = id('a');
  assert.deepEqual(await service.restorePendingTextDraft(input, () => true), { status: 'unavailable' });
  selectedDeviceId = localDeviceId;
  assert.deepEqual(await service.restorePendingTextDraft({ ...input, messageId: nextId }, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.saveConversationDraft({ peerId, token: open.draftToken, text: 'Preserve this draft' }), { status: 'saved' });
  assert.deepEqual(await service.restorePendingTextDraft(input, () => true), { status: 'draft-exists' });
  await f.db.transaction(async tx => {
    assert.equal(await f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs), 'Preserve this draft');
    assert.equal((await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId })).length, 2);
  });
  assert.deepEqual(await service.saveConversationDraft({ peerId, token: open.draftToken, text: '' }), { status: 'saved' });

  let checks = 0;
  assert.deepEqual(await service.restorePendingTextDraft(input, () => ++checks < 5), { status: 'locked' });
  await f.db.transaction(async tx => {
    assert.equal(await f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs), null);
    assert.equal((await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId })).length, 2);
  });
  await f.db.transaction(tx => f.pairs.writeDraftFromTransaction(tx, profileId, peerId, friendSinceMs - 20, 'Hidden old friendship draft'));
  assert.equal((await f.db.transaction(tx => f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs))), null);
  const result = await service.restorePendingTextDraft(input, () => true);
  assert.equal(result.status, 'restored');
  assert.equal(result.draft, intent.text);
  assert.notEqual(result.draftToken, open.draftToken);
  assert.notEqual(result.sendToken, open.sendToken);
  assert.deepEqual(await service.restorePendingTextDraft(input, () => true), { status: 'unavailable' });
  assert.deepEqual(await service.saveConversationDraft({ peerId, token: open.draftToken, text: '' }), { status: 'invalid-request' });
  assert.equal(stage.mock.callCount(), 0, 'restoring the draft does not ask a relay to send it');
  assert.equal(f.encryptions(), 0);
  assert.deepEqual((await listCopies(f)).items, []);
  await f.reopen();
  await f.db.transaction(async tx => {
    assert.equal(await f.pairs.readDraftFromTransaction(tx, profileId, peerId, friendSinceMs), intent.text);
    assert.deepEqual((await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId })).map(item => item.messageId), [nextId]);
    assert.equal(await tx.readOutgoingHistoryDelivery({ profileId, peerId, messageId, nowMs: baseTime }), null);
    assert.equal(await tx.hasRetiredUnstagedText({ profileId, peerId, messageId }), true);
    assert.equal(await tx.hasCommittedOutgoingIntent({ profileId, peerId, messageId,
      textDigest: createHash('sha256').update(JSON.stringify(intent.text)).digest() }), false);
    assert.equal((await tx.readOutgoingHistoryDelivery({ profileId, peerId, messageId: nextId, nowMs: baseTime })).deliveryStatus, 'queued');
  });
  assert.deepEqual(await f.stage(f.input), { status: 'unavailable' }, 'the compatibility writer cannot stage a retired message ID');
  assert.equal(f.encryptions(), 0);
});

test('an error after fencing the draft requires a fresh protected read of either durable outcome', async t => {
  for (const committed of [false, true]) {
    const f = await fixture(t, { temporary: true });
    const { enqueuePendingFriendsTextFromTransaction, listPendingFriendsTextFromTransaction } = pendingText;
    const intent = { localDeviceId, peerProfileId: peerId, peerRosterHead: id('d'), localRosterHead: id('1'),
      temporaryRoom, cohortDigest: id('5'), selectionRevision: 0, pairRevision: 1, friendSinceMs,
      messageId, text: f.input.text, createdAtMs: baseTime, expiresAtMs: baseTime + textTTL };
    await f.db.transaction(async tx => {
      assert.equal((await enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs: baseTime, intent })).status, 'queued');
      await tx.savePendingOutgoingText({ profileId, peerId, messageId, text: intent.text, sentAtMs: baseTime, authorizationRequired: true });
    });
    let inject = false;
    let closes = 0;
    let opens = 0;
    const stage = t.mock.fn(async () => ({ status: 'unavailable' }));
    const service = history.createFriendsHistoryService({
      readIdentity: async () => ({ profileId }),
      openStore: async () => {
        opens++;
        return {
          async transaction(work, beforeCommit) {
            const fault = inject;
            inject = false;
            const result = await f.store.transaction(work, () => {
              beforeCommit?.();
              if (fault && !committed) throw new Error('test failure just before native commit');
            });
            if (fault) throw new Error('test failure after native commit changed durable state');
            return result;
          },
          async close() { closes++; },
        };
      },
      mayRead: () => true,
      now: () => f.state.time,
      messaging: { stage, outbox: { getDeviceId: async () => localDeviceId } },
    });
    t.after(() => service.close());
    const opened = await service.conversation({ peerId });
    assert.equal(opened.status, 'ready');
    inject = true;
    const args = { peerId, messageId, token: opened.deliveryToken, draftToken: opened.draftToken };
    assert.deepEqual(await service.restorePendingTextDraft(args, () => true), { status: 'reload-required' });
    assert.equal(closes, 1, 'release the store that failed after fencing');
    assert.deepEqual(await service.saveConversationDraft({ peerId, token: opened.draftToken, text: '' }), { status: 'invalid-request' });
    const reloaded = await service.conversation({ peerId });
    assert.equal(reloaded.status, 'ready');
    assert.equal(opens, 2);
    assert.notEqual(reloaded.draftToken, opened.draftToken);
    assert.equal(reloaded.draft, committed ? intent.text : undefined);
    assert.equal(reloaded.items.some(row => row.messageId === messageId), !committed);
    assert.equal(stage.mock.callCount(), 0);
    assert.equal((await f.db.transaction(tx => listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }))).length,
      committed ? 0 : 1);
  }
});

test('a room closing immediately after the pending commit acknowledges the durable text without claiming a key', async t => {
  const f = await fixture(t, { multi: true, temporary: true });
  f.guardedSet.targets[1] = { ...f.guardedSet.targets[1], siblingRole: 'initiator' };
  const stageWithRoom = async (input, work) => {
    await f.guarded(input, work);
    f.state.current = false;
    return null;
  };
  const port = createNativeFriendsDirectOutbox({ ...f.deps, withTextRecipients: stageWithRoom, enableTemporaryPendingText: true,
    prepareTemporarySiblingBootstrap: () => assert.fail('expired room must not request prekeys') });
  assert.deepEqual(await port.stage({ ...f.input, temporaryRoom }), { status: 'waiting-for-devices' });
  const { listPendingFriendsTextFromTransaction } = pendingText;
  assert.equal((await f.db.transaction(tx => listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId })))[0]?.messageId, messageId);
  assert.deepEqual((await listCopies(f)).items, []);
});

test('temporary sibling ratchet storage does not read an ordinary or different-generation Signal session', async t => {
  const f = await fixture(t, { multi: true, temporary: true });
  const digest = f.guardedSet.targets[1].routeBinding.digest;
  const siblingKey = sessionFor(siblingId);
  await f.db.transaction(async tx => {
    const scoped = temporarySiblingSignalState(tx, temporaryRoom, digest);
    assert.equal(await scoped.getState('session', siblingKey), null);
    assert.deepEqual(await scoped.getState('identity-peer', siblingKey), await tx.getState('identity-peer', siblingKey));
    await scoped.putState('session', siblingKey, Buffer.of(9));
    assert.deepEqual(await tx.getState('session', siblingKey), Buffer.of(7));
    assert.deepEqual(await scoped.getState('session', siblingKey), Buffer.of(9));
    assert.equal(await temporarySiblingSignalState(tx, { ...temporaryRoom, generationId: id('8') }, digest).getState('session', siblingKey), null);
    assert.equal(await temporarySiblingSignalState(tx, temporaryRoom, id('7')).getState('session', siblingKey), null);
  });
});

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

const ownUnpinApproval = Object.freeze({ category: 'shared-unpin', profileId, senderDeviceId: localDeviceId, recipientDeviceId: id('a'),
  relayId: relayRoute.relayId, generationId: relayRoute.generationId, rosterHead: id('8'), approvalRevision: 1,
  sendRevision: 31, receiveRevision: 32, expiresAtMs: baseTime + 5000 });
const pinRoom = { profileId, peerId, deviceId: localDeviceId, friendSinceMs };
const pinReference = { authorProfileId: peerId, messageId };

async function prepareSharedPin(t, getApproval, native) {
  const f = await fixture(t, { multi: true, sharedPin: true, native });
  Object.assign(f.guardedSet, { route: relayRoute, localRosterHead: ownUnpinApproval.rosterHead });
  await f.db.transaction(async tx => {
    await tx.saveIncoming(original, { messageId, text: 'pin reference', digest: id('7'), receipt: Buffer.of(1) });
    await tx.allowSharedPinTextReference({ ...pinRoom, ...pinReference });
  });
  const readApproval = t.mock.fn(async (tx, input) => {
    assert.equal(typeof tx.getState, 'function');
    assert.deepEqual(input, { profileId, senderDeviceId: localDeviceId, rosterHead: ownUnpinApproval.rosterHead, nowMs: f.state.time });
    return getApproval();
  });
  const port = createNativeFriendsDirectOutbox({ ...f.deps, requireCompleteTextRoster: true, resolveTextRecipients: () => null,
    withTextRecipients: f.guarded, sharedPins: { supportsPeer: () => true },
    ...(getApproval && { ownSharedUnpins: { readApproval } }) });
  const run = pinned => port.stageSharedPin({ ...f.input, direction: 'incoming', pinned });
  const jobs = (approval = ownUnpinApproval) => f.db.transaction(tx =>
    ownSharedUnpinJobs.listOwnSharedUnpinJobsFromTransaction(tx, { approval, nowMs: f.state.time }));
  const winner = () => f.db.transaction(tx => sharedPinState.readSharedPinWinner(tx, pinRoom, pinReference));
  assert.deepEqual(await run(true), { status: 'staged' });
  assert.equal(readApproval.mock.callCount(), 0, 'pinning is outside the approved category');
  return { f, run, jobs, winner, readApproval };
}

test('ordinary peer unpin stays available without current exact own-device category approval', async t => {
  for (const getApproval of [undefined, () => null, () => ({ ...ownUnpinApproval, category: 'history' }),
    () => ({ ...ownUnpinApproval, rosterHead: id('9') }), () => ({ ...ownUnpinApproval, expiresAtMs: baseTime })]) {
    const { run, jobs, winner } = await prepareSharedPin(t, getApproval);
    assert.deepEqual(await run(false), { status: 'staged' });
    assert.equal((await winner()).pinned, false);
    assert.deepEqual(await jobs(), []);
  }
});

test('approved shared-unpin job, event and all peer packets commit and retry together', async t => {
  const { f, run, jobs, winner, readApproval } = await prepareSharedPin(t, () => ownUnpinApproval);
  const pinned = await winner();
  const before = await listCopies(f);
  f.failUnpinWrite(true);
  assert.deepEqual(await run(false), { status: 'unavailable' });
  assert.deepEqual(await winner(), pinned);
  assert.deepEqual(await listCopies(f), before);
  assert.deepEqual(await jobs(), []);
  const failedEvent = f.state.sharedPinEvents.at(-1);
  f.failUnpinWrite(false);
  assert.deepEqual(await run(false), { status: 'staged' });
  const [unpin] = await jobs();
  assert.deepEqual(unpin, {
    approval: ownUnpinApproval, peerId, episodeId: acceptedEpisode.acceptedFriendsEpisode(f.snapshot.pair, profileId, peerId),
    friendSinceMs, pairRevision: f.snapshot.pair.revision, ...pinReference, eventId: failedEvent,
    operationId: unpin.operationId, createdAtMs: baseTime, expiresAtMs: ownUnpinApproval.expiresAtMs,
  });
  assert.match(unpin.operationId, /^[0-9a-f]{32}$/);
  assert.equal((await winner()).eventId, failedEvent);
  assert.equal((await listCopies(f)).items.length, before.items.length + 2);
  const committedCopies = await listCopies(f);
  await f.reopen();
  assert.deepEqual(await run(false), { status: 'unchanged' });
  assert.equal(readApproval.mock.callCount(), 2);
  assert.deepEqual(await jobs(), [unpin]);
  assert.deepEqual(await listCopies(f), committedCopies);
  assert.deepEqual(await jobs({ ...ownUnpinApproval, approvalRevision: 2 }), []);
  assert.deepEqual(await jobs({ ...ownUnpinApproval, recipientDeviceId: id('b') }), []);
  f.state.time = ownUnpinApproval.expiresAtMs;
  assert.deepEqual(await jobs(), []);
});

test('native SQLCipher reopens the exact own-device unpin job after a guarded commit', { skip: !nativePath }, async t => {
  const native = createRequire(import.meta.url)(path.resolve(nativePath));
  const { f, run, jobs, winner } = await prepareSharedPin(t, () => ownUnpinApproval, native);
  f.state.dropBeforeCommit = true;
  assert.deepEqual(await run(false), { status: 'unavailable' });
  assert.deepEqual(await jobs(), []);
  assert.equal((await winner()).pinned, true);
  f.state.current = true;
  f.state.dropBeforeCommit = false;
  assert.deepEqual(await run(false), { status: 'staged' });
  const staged = await jobs();
  assert.equal(staged.length, 1);
  await f.reopen();
  assert.deepEqual(await jobs(), staged);
  assert.equal((await winner()).eventId, staged[0].eventId);
  assert.deepEqual(await run(false), { status: 'unchanged' });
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
