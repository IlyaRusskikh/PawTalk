import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import binding from '../electron/dm-signal-binding.cjs';
import envelope from '../electron/dm-interactive-envelope.cjs';
import states from '../electron/dm-transactional-state.cjs';
import root from '../electron/friends-root-public.cjs';
import nativeOutbox from '../electron/friends-native-interactive-outbox.cjs';
import nativeScope from '../electron/friends-native-interactive-scope.cjs';
import pairs from '../electron/friends-pair-store.cjs';

const { createNativeFriendsInteractiveOutbox } = nativeOutbox;
const { nativeInteractiveScope } = nativeScope;
const id = digit => digit.repeat(64);
const profileId = id('1');
const deviceId = id('2');
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const peerId = root.friendsProfileIdForRoot(peerRoot);
const peerDeviceId = id('3');
const siblingDeviceId = id('8');
const digest = id('4');
const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 23)]).toString('base64url');
const options = { pageLimit: 2, ttl: 100, limits: { maxPayloadBytes: 4096, maxPendingEnvelopes: 8,
  journal: { maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 } } };
const unavailable = { status: 'unavailable' };

function setup(storage, strict = false) {
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('5'), generationId: id('6'), tlsFingerprint: id('7') };
  const context = { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId, route,
    pairRevision: 1, selectionRevision: 1, friendSinceMs: 60 };
  const routeBinding = { digest, sendRevision: 3, receiveRevision: 4 };
  const mailbox = {};
  const signal = new AbortController().signal;
  const acquisitions = [];
  const capabilities = [];
  const state = { current: true, supported: true, time: 100, expiresAtMs: 400, releases: 0, encryptions: 0 };
  const requireCurrent = () => state.current;
  const lease = { context, routeBinding, pin };
  const sibling = { ...lease, context: { ...context, peerDeviceId: siblingDeviceId },
    routeBinding: { digest: id('a'), sendRevision: 23, receiveRevision: 24 },
    pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url') };
  const leases = new Map([[peerDeviceId, lease], [siblingDeviceId, sibling]]);
  state.bodies = [];
  class PublicKey {
    static deserialize(bytes) { return new PublicKey(bytes); }
    constructor(bytes) { this.bytes = Buffer.from(bytes); }
    serialize() { return Buffer.from(this.bytes); }
  }
  class SignalStore {}
  class PrivateKey {
    serialize() { return Buffer.alloc(32, 21); }
  }
  const api = { PublicKey, PrivateKey,
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
    CiphertextMessageType: { Whisper: 2, PreKey: 3 }, SessionStore: SignalStore, IdentityKeyStore: SignalStore,
    PreKeyStore: SignalStore, SignedPreKeyStore: SignalStore, KyberPreKeyStore: SignalStore,
    async signalEncrypt(plaintext, remote, local, sessions, identity) {
      const remoteDeviceId = remote.name().slice(peerId.length + 1);
      const target = leases.get(remoteDeviceId);
      assert.ok(target && (strict || remoteDeviceId === peerDeviceId));
      assert.equal(remote.name(), `${peerId}.${remoteDeviceId}`);
      assert.equal(local.name(), `${profileId}.${deviceId}`);
      assert.equal(await identity.getLocalRegistrationId(), 7);
      const payload = JSON.parse(plaintext.toString());
      const address = { senderProfileId: profileId, senderDeviceId: deviceId,
        recipientProfileId: peerId, recipientDeviceId: remoteDeviceId, envelopeId: payload.envelopeId };
      const { originAuthorization, recipientAuthorization } = nativeInteractiveScope(target, true);
      state.lastBody = envelope.decodeDMInteractiveEnvelope(address, plaintext,
        { originAuthorization, recipientAuthorization, maxPayloadBytes: options.limits.maxPayloadBytes });
      state.bodies.push(state.lastBody);
      state.encryptions++;
      await sessions.saveSession(remote, { serialize: () => Buffer.of(state.encryptions) });
      const packet = createHash('sha256').update(plaintext).digest();
      return { type: () => state.bootstrapDevice === remoteDeviceId ? 3 : 2, serialize: () => packet };
    },
  };
  const provider = createNativeFriendsInteractiveOutbox({ api, devices: { get: async () => ({ profileId, deviceId }) },
    clock: () => state.time, interactive: { ...options, supportsPeer(permission) {
      capabilities.push(permission);
      return state.supported && permission.peerDeviceId !== state.unsupportedDevice;
    } },
    ...(strict && { async withRecipients({ storage: scoped, expectedPairRevision, friendSinceMs, requireCurrent }, work) {
      assert.equal(scoped, storage);
      assert.equal(expectedPairRevision, context.pairRevision);
      assert.equal(friendSinceMs, context.friendSinceMs);
      if (state.missingDevice || !requireCurrent()) return null;
      return work({ localDeviceId: deviceId, rosterHead: id('b'), route, requireCurrent,
        targets: [...leases.entries()].reverse().map(([peerDeviceId, { routeBinding, pin }]) => ({
          peerDeviceId, routeBinding, pin, expiresAtMs: state.expiresAtMs,
        })),
        verifyTargets: async tx => {
          await tx.readInboxActivityHead({ profileId });
          return state.verifyTargets !== false;
        },
      });
    } }),
    async acquireRoute(input) {
      assert.equal(input.requireCurrent(), true);
      acquisitions.push(input);
      return { ...leases.get(input.peerDeviceId ?? peerDeviceId), expiresAtMs: state.expiresAtMs, mailbox, requireCurrent: () => state.current,
        withCurrent: callback => state.current ? callback() : null,
        release: () => { state.releases++; },
      };
    },
  });
  const outbox = provider.openOutbox({ storage, profileId, deviceId, signal, requireCurrent });
  const preflight = () => provider.resolveActionTargets({ profileId, peerId, pairRevision: 1, signal, requireCurrent,
    ...(strict && { storage, friendSinceMs: context.friendSinceMs }) });
  const author = (target, overrides) => ({ ...target, peerId, expectedPairRevision: 1, requireCurrent, ...overrides });
  const create = (target, overrides) => outbox.stageCreate(author(target, { operationId: '9'.repeat(32),
    creation: { kind: 'poll', title: 'Which one?', options: ['One', 'Two'], showInterim: true }, ...overrides }));
  const resolveRoute = address => provider.resolveRoute(address, signal, { storage, requireCurrent });
  return { api, provider, outbox, preflight, author, create, resolveRoute, context, acquisitions, capabilities, state,
    routeBinding, mailbox, requireCurrent, sibling };
}

test('interactive authoring needs an exact one-use preflight and rejects route, consent and capability changes', async () => {
  const storage = { transaction() { assert.fail('unexpected storage use'); }, delivery() { assert.fail('unexpected delivery'); } };
  const fixture = setup(storage);
  const { provider, preflight, create, context, acquisitions, capabilities, state, routeBinding } = fixture;
  assert.equal(await provider.getDeviceId({ profileId }), deviceId);
  assert.equal(await provider.getDeviceId({ profileId: peerId }), null);
  const target = await preflight();
  assert.deepEqual(target, { targetDeviceIds: [peerDeviceId], expiresAtMs: 200 });
  assert.equal(Object.isFrozen(target.targetDeviceIds), true);
  assert.equal(acquisitions[0].localOnly, true);
  assert.deepEqual(capabilities[0], { localProfileId: profileId, localDeviceId: deviceId,
    peerProfileId: peerId, peerDeviceId, route: context.route, consentDigest: digest });
  assert.deepEqual(await create({ ...target, targetDeviceIds: [peerDeviceId] }), unavailable);
  context.route.tlsFingerprint = id('8');
  assert.deepEqual(await create(target), unavailable);
  assert.equal(acquisitions[1].route.tlsFingerprint, id('7'));
  assert.deepEqual(await create(target), unavailable);
  const oldConsent = await preflight();
  routeBinding.digest = id('b');
  assert.deepEqual(await create(oldConsent), unavailable);
  const allowed = await preflight();
  state.supported = false;
  assert.deepEqual(await create(allowed), unavailable);
  assert.equal(await preflight(), null);
  assert.equal(await fixture.resolveRoute({ senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId,
    recipientDeviceId: peerDeviceId, envelopeId: id('c') }), null);
  assert.equal(state.releases, acquisitions.length);
});

test('strict authoring either stages one logical event for both exact devices or rolls back both copies', async t => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE records (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const put = db.prepare('INSERT OR REPLACE INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  const listing = db.prepare('SELECT key, value FROM records WHERE key >= ? AND key < ? ORDER BY key DESC LIMIT ?');
  const list = (prefix, before, limit) => listing.all(prefix, prefix + (before || '~'), limit)
    .map(({ key, value }) => [key.slice(prefix.length), Buffer.from(value)]);
  const storage = new states.DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); },
    commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, bytes, insertOnly) { (insertOnly ? insert : put).run(key, bytes); },
    remove(key) { remove.run(key); },
    listInbox: list,
    listConversationTimeline: (owner, peer, before, limit) => list(`timeline.${owner}.${peer}.`, before, limit),
    close() { db.close(); },
  }, profileId);
  t.after(() => storage.close());
  const fixture = setup(storage, true);
  const { api, preflight, create, outbox, state, sibling } = fixture;
  await storage.transaction(tx => binding.provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 7 }, new api.PrivateKey()));
  const friends = new pairs.FriendsPairStore({ storage, localProfileId: profileId });
  const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: 60, friendSinceMs: 60, requests: [{ requestId: id('d'), requestDigest: id('e'),
      senderProfileId: profileId, recipientProfileId: peerId, issuedAtMs: 50, expiresAtMs: 480, status: 'accepted' }] };
  assert.equal(await friends.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair }), true);

  state.missingDevice = true;
  assert.equal(await preflight(), null);
  state.missingDevice = false;
  state.unsupportedDevice = siblingDeviceId;
  assert.equal(await preflight(), null);
  state.unsupportedDevice = undefined;
  const changedConsent = await preflight();
  sibling.routeBinding.sendRevision++;
  assert.deepEqual(await create(changedConsent), unavailable);
  const revoked = await preflight();
  state.verifyTargets = false;
  assert.deepEqual(await create(revoked), unavailable);
  state.verifyTargets = true;
  assert.equal(state.encryptions, 0);

  state.bootstrapDevice = siblingDeviceId;
  const first = await preflight();
  assert.deepEqual(first, { targetDeviceIds: [peerDeviceId, siblingDeviceId], expiresAtMs: 200 });
  await assert.rejects(create(first), /Signal session/);
  assert.deepEqual((await outbox.list({ limit: 2 })).items, []);
  for (const id of first.targetDeviceIds) {
    assert.equal(await storage.transaction(tx => tx.getState('session', `${profileId}.${deviceId}:${peerId}.${id}`)), null);
  }

  state.bootstrapDevice = undefined;
  state.bodies.length = 0;
  assert.deepEqual(await create(await preflight()), { status: 'staged', historyChanged: true });
  const queued = (await outbox.list({ limit: 2 })).items;
  assert.deepEqual(queued.map(row => row.address.recipientDeviceId), [peerDeviceId, siblingDeviceId]);
  assert.notEqual(queued[0].address.envelopeId, queued[1].address.envelopeId);
  assert.equal(state.bodies[0].rootMessageId, state.bodies[1].rootMessageId);
  assert.deepEqual(state.bodies[0].event, state.bodies[1].event);
  const page = await storage.transaction(tx => tx.readConversationTimeline({ profileId, peerId, nowMs: 101 }));
  assert.deepEqual(page.items.map(row => row.messageId), [state.bodies[0].rootMessageId]);
  assert.deepEqual(fixture.acquisitions, [], 'authoring never uses the addressless compatibility path');
});

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('interactive route reads only its exact durable envelope and revoked authoring rolls back on native SQLCipher',
  { skip: !nativePath }, async t => {
    const native = createRequire(import.meta.url)(resolve(nativePath));
    const directory = await fs.mkdtemp(join(tmpdir(), 'pawtalk-native-interactive-outbox-'));
    const key = Buffer.alloc(32, 17);
    const database = new states.DMTransactionalState(native.open(join(directory, 'history.db'), key, 'initialize'), profileId);
    t.after(async () => { await database.close(); key.fill(0); await fs.rm(directory, { recursive: true, force: true }); });
    let revokeBeforeCommit = false;
    const storage = { transaction: database.transaction.bind(database), delivery(bindCrypto) {
      const delivery = database.delivery(bindCrypto);
      return { transaction: (work, guard) => delivery.transaction(async tx => {
        const result = await work(tx);
        if (revokeBeforeCommit) fixture.state.supported = false;
        return result;
      }, guard) };
    } };
    const fixture = setup(storage);
    const { api, create, preflight, outbox, state, resolveRoute, mailbox, routeBinding } = fixture;
    await storage.transaction(tx => binding.provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 7 }, new api.PrivateKey()));
    const friends = new pairs.FriendsPairStore({ storage, localProfileId: profileId });
    const pair = { localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0,
      revision: 1, changedAtMs: 60, friendSinceMs: 60, requests: [{ requestId: id('d'), requestDigest: id('e'),
        senderProfileId: profileId, recipientProfileId: peerId, issuedAtMs: 50, expiresAtMs: 480, status: 'accepted' }] };
    assert.equal(await friends.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair }), true);
    assert.deepEqual(await create(await preflight()), { status: 'staged', historyChanged: true });
    const messageId = state.lastBody.rootMessageId;
    const [item] = (await outbox.list({ limit: 2 })).items;
    assert.equal(item.address.recipientDeviceId, peerDeviceId);
    assert.equal(await storage.transaction(tx => outbox.readPrepared(tx, item.address)), null);
    const lease = await resolveRoute(item.address);
    assert.equal(lease.mailbox, mailbox);
    assert.equal(lease.routeRevision, 3);
    assert.equal(fixture.acquisitions.at(-1).localOnly, false);
    const read = address => lease.withCurrent(() => storage.transaction(tx => lease.readPrepared(tx, address)));
    assert.equal(await read({ ...item.address, envelopeId: id('f') }), null);
    const committed = await read(item.address);
    assert.equal(committed.expiresAtMs, 200);
    assert.equal(committed.ciphertext[0], 2);
    await lease.release();
    assert.equal(await read(item.address), null);

    routeBinding.sendRevision = 4;
    const replaced = await resolveRoute(item.address);
    assert.equal(await replaced.withCurrent(() => storage.transaction(tx => replaced.readPrepared(tx, item.address))), null);
    await replaced.release();
    routeBinding.sendRevision = 3;

    const actionTarget = await preflight();
    revokeBeforeCommit = true;
    assert.deepEqual(await outbox.stageAction(fixture.author(actionTarget, { messageId, direction: 'outgoing', action: { kind: 'close' } })), unavailable);
    revokeBeforeCommit = false;
    state.supported = true;
    assert.equal(state.encryptions, 2);
    assert.deepEqual((await outbox.list({ limit: 2 })).items, [item]);
    const sessionRecord = await storage.transaction(tx => tx.getState('session', `${profileId}.${deviceId}:${peerId}.${peerDeviceId}`));
    assert.deepEqual(sessionRecord, Buffer.of(1), 'the uncommitted action did not advance the durable ratchet');
  });
