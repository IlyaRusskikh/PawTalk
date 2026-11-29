import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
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
const digest = id('4');
const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 23)]).toString('base64url');
const options = { pageLimit: 2, ttl: 100, limits: { maxPayloadBytes: 4096, maxPendingEnvelopes: 8,
  journal: { maxEventBytes: 2048, maxEvents: 64, maxJournalBytes: 8192 } } };
const unavailable = { status: 'unavailable' };

function setup(storage) {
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
  const { originAuthorization, recipientAuthorization } = nativeInteractiveScope(lease, true);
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
      assert.equal(remote.name(), `${peerId}.${peerDeviceId}`);
      assert.equal(local.name(), `${profileId}.${deviceId}`);
      assert.equal(await identity.getLocalRegistrationId(), 7);
      const payload = JSON.parse(plaintext.toString());
      const address = { senderProfileId: profileId, senderDeviceId: deviceId,
        recipientProfileId: peerId, recipientDeviceId: peerDeviceId, envelopeId: payload.envelopeId };
      state.lastBody = envelope.decodeDMInteractiveEnvelope(address, plaintext,
        { originAuthorization, recipientAuthorization, maxPayloadBytes: options.limits.maxPayloadBytes });
      state.encryptions++;
      await sessions.saveSession(remote, { serialize: () => Buffer.of(state.encryptions) });
      const packet = createHash('sha256').update(plaintext).digest();
      return { type: () => 2, serialize: () => packet };
    },
  };
  const provider = createNativeFriendsInteractiveOutbox({ api, devices: { get: async () => ({ profileId, deviceId }) },
    clock: () => state.time, interactive: { ...options, supportsPeer(permission) {
      capabilities.push(permission);
      return state.supported;
    } },
    async acquireRoute(input) {
      assert.equal(input.requireCurrent(), true);
      acquisitions.push(input);
      return { ...lease, expiresAtMs: state.expiresAtMs, mailbox, requireCurrent: () => state.current,
        withCurrent: callback => state.current ? callback() : null,
        release: () => { state.releases++; },
      };
    },
  });
  const outbox = provider.openOutbox({ storage, profileId, deviceId, signal, requireCurrent });
  const preflight = () => provider.resolveActionTargets({ profileId, peerId, pairRevision: 1, signal, requireCurrent });
  const author = (target, overrides) => ({ ...target, peerId, expectedPairRevision: 1, requireCurrent, ...overrides });
  const create = (target, overrides) => outbox.stageCreate(author(target, { operationId: '9'.repeat(32),
    creation: { kind: 'poll', title: 'Which one?', options: ['One', 'Two'], showInterim: true }, ...overrides }));
  const resolveRoute = address => provider.resolveRoute(address, signal, { storage, requireCurrent });
  return { api, provider, outbox, preflight, author, create, resolveRoute, context, acquisitions, capabilities, state,
    routeBinding, mailbox, requireCurrent };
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
