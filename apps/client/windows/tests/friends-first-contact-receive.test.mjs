import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import cardProtocol from '../electron/friends-contact-card.cjs';
import checkpoints from '../electron/dm-roster-checkpoint-store.cjs';
import firstContact from '../electron/friends-first-contact-receive.cjs';
import decisionGenesis from '../electron/friends-first-contact-decision-genesis.cjs';
import inbox from '../electron/friends-first-contact-inbox.cjs';
import signalBinding from '../electron/dm-signal-binding.cjs';
import pairStore from '../electron/friends-pair-store.cjs';
import requestProtocol from '../electron/friends-request-proof.cjs';
import publicIdentity from '../electron/friends-root-public.cjs';
import rosterProtocol from '../electron/dm-roster-reader.cjs';
import signalIdentity from '../electron/friends-signal-identity.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { preparePrivateContactCard } = cardProtocol;
const { DMRosterCheckpointStore } = checkpoints;
const { processFirstContactInboxPage } = firstContact;
const { loadFirstContactReceipt } = inbox;
const { DMSignalPacketRejected } = signalBinding;
const { FriendsPairStore } = pairStore;
const { preparePrivateFriendRequest } = requestProtocol;
const { friendsProfileIdForRoot } = publicIdentity;
const { DMRosterReader } = rosterProtocol;
const { signFriendsSignalIdentityProof } = signalIdentity;
const { DMTransactionalState } = transactional;

const at = 1_700_000_000_000;
const now = at + 30_000;
const keyId = value => value.toString(16).padStart(64, '0');
const digest = (...values) => {
  const hash = createHash('sha256');
  for (const value of values) hash.update(value);
  return hash.digest('hex');
};

function ed25519() {
  const keys = generateKeyPairSync('ed25519');
  const root = keys.publicKey.export({ format: 'jwk' }).x;
  const device = { deviceId: digest(Buffer.from(root, 'base64url')), deviceKey: root };
  return { keys, root, device, profileId: friendsProfileIdForRoot(root) };
}

function signed(fields, frame, signer) {
  const signature = sign(null, frame, signer.keys.privateKey);
  return { value: { ...fields, signature: signature.toString('base64url') }, digest: digest(frame, signature) };
}

function example({ initialExpiry = at + 400_000, renewedExpiry = at + 400_000 } = {}) {
  const sender = ed25519();
  const writer = ed25519();
  const senderDevice = ed25519();
  const recipient = ed25519();
  const local = { profileId: recipient.profileId, deviceId: recipient.device.deviceId, registrationId: 17 };
  const approvalFields = { writerDevice: writer.device.deviceId, writerKey: writer.root,
    afterRevision: 0, afterDigest: '', formerAuthority: '', validUntilMs: at + 600_000 };
  const approval = signed(approvalFields, friendsRosterWriterFrame(sender.root, approvalFields), sender);
  function roster(revision, predecessor, devices, expiresAtMs = at + 400_000) {
    const recordFields = { revision, predecessor, expiresAtMs,
      devices: devices.toSorted((left, right) => left.deviceId < right.deviceId ? -1 : 1) };
    const record = signed(recordFields, friendsRosterRecordFrame(sender.root, approval.digest, recordFields), writer);
    return { proof: { version: 2, root: sender.root, approval: approval.value, record: record.value }, head: record.digest };
  }
  const initial = roster(1, '', [writer.device, senderDevice.device], initialExpiry);
  const renewed = roster(2, initial.head, [writer.device, senderDevice.device], renewedExpiry);
  const newest = roster(3, renewed.head, [writer.device, senderDevice.device]);
  const competing = roster(2, initial.head, [writer.device, senderDevice.device], at + 500_000);
  const updated = roster(2, initial.head, [writer.device]);
  const conflicting = roster(2, keyId(90), [writer.device, senderDevice.device]);
  const reference = { senderId: sender.profileId, requestId: keyId(7), expiresAtMs: at + 200_000 };
  const signalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 27)]).toString('base64url');
  const senderIdentity = signFriendsSignalIdentityProof({
    profileId: sender.profileId, deviceId: senderDevice.device.deviceId, rosterHead: initial.head,
    signalPublicKey, devicePrivateKey: senderDevice.keys.privateKey,
  });
  const request = preparePrivateFriendRequest({
    requestId: reference.requestId, senderProfileId: sender.profileId, senderRoot: sender.root,
    recipientProfileId: recipient.profileId, issuedAtMs: at, expiresAtMs: at + 300_000,
  });
  const card = preparePrivateContactCard({
    profileId: sender.profileId, profileRoot: sender.root, purpose: 'identity-only', routes: [],
    expiresAtMs: at + 20_000, maxLifetimeMs: 86400_000, clock: () => at + 1000,
  });
  assert.equal(card.status, 'prepared-card');
  const plaintext = Buffer.from(JSON.stringify({ version: 1, kind: 'friend-request',
    proof: signed(request.proof, request.frame, sender).value,
    senderCard: signed(card.card, card.frame, sender).value,
  }));
  const cipher = Buffer.from([3, 52, 22, 18]);
  return { local, localRoot: recipient.root, localSigner: recipient, sender, senderDevice, signalPublicKey, reference,
    initial, renewed, newest, competing, updated, conflicting, plaintext, cipher,
    metadata: { proof: senderIdentity, roster: initial.proof } };
}

function openStorage(profileId, path) {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key=?');
  const insert = sqlite.prepare('INSERT INTO records VALUES (?, ?)');
  const upsert = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key=?');
  return new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) {
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    put(key, value, insertOnly) { (insertOnly ? insert : upsert).run(key, value); },
    remove(key) { remove.run(key); },
    close() { sqlite.close(); },
  }, profileId);
}

function receiver(setup, guarded = false, supportsPreacceptEvents) {
  const { local, localRoot, sender, senderDevice, reference, plaintext, signalPublicKey, initial, updated } = setup;
  const rosterSlots = new Map();
  const checkpointCredentials = {
    async load(slot) { return rosterSlots.get(slot) ?? null; },
    async save(slot, value) { rosterSlots.set(slot, value); },
  };
  const scope = { localProfileId: local.profileId, pinnedRoot: sender.root };
  const relayCalls = [];
  let ciphertext = setup.cipher;
  let metadata = setup.metadata;
  let packetExpiry = reference.expiresAtMs;
  let opens = 0;
  let rotateWhen;
  let knownHead;
  let chainResponse;
  let loseNextAck = false;
  const badReference = { ...reference, requestId: keyId(19) };
  const badCiphertext = Buffer.of(3, 41, 93);
  const returnedCursor = keyId(23);
  let firstOpenError;
  let failAfterValid;
  let localHeld = false;
  let peerHeld = false;
  let localLive = true;
  let retireBefore;
  let beforeAck;
  let decisionHeadEnabled = false;
  let loseNextGenesisReply = false;
  const genesisCalls = [];
  const notices = [];
  class FixturePublicKey {
    static deserialize(bytes) { return new FixturePublicKey(bytes); }
    constructor(bytes) { this.bytes = Buffer.from(bytes); }
    serialize() { return this.bytes; }
  }
  const api = { PublicKey: FixturePublicKey, CiphertextMessageType: { PreKey: 3 } };

  async function advanceRoster() {
    const observation = await observe({ ...scope, proof: updated.proof, headProof: initial.proof, nowMs: now });
    assert.equal(observation.decision, 'accepted');
  }

  const rosters = new DMRosterReader(new DMRosterCheckpointStore(checkpointCredentials));
  const observe = rosters.observe.bind(rosters);
  if (guarded) {
    const use = rosters.useCurrentDevice.bind(rosters);
    const observeChain = rosters.observeChain.bind(rosters);
    rosters.observe = input => {
      assert.equal(localHeld && !peerHeld, true);
      return observe(input);
    };
    rosters.observeChain = input => {
      assert.equal(localHeld && !peerHeld, true);
      return observeChain(input);
    };
    rosters.useCurrentDevice = (input, callback) => use(input, async device => {
      assert.equal(localHeld, true);
      assert.equal(peerHeld, false);
      peerHeld = true;
      try { return await callback(device); }
      finally { peerHeld = false; }
    });
  }

  async function withLocal(work) {
    if (!localLive) return null;
    assert.equal(localHeld || peerHeld, false);
    localHeld = true;
    try { return await work(() => localHeld && localLive); }
    finally { localHeld = false; }
  }

  async function metadataHandoff(phase, { withSend, beforeSend }) {
    if (phase === retireBefore) localLive = false;
    if (guarded) {
      assert.equal(beforeSend, undefined);
      await withSend(() => {
        assert.equal(localHeld, true);
        assert.equal(peerHeld, false);
        relayCalls.push(phase);
      });
      assert.equal(localHeld || peerHeld, false);
    } else {
      assert.equal(withSend, undefined);
      await beforeSend();
      relayCalls.push(phase);
    }
  }

  async function process(storage, temporaryRoom) {
    const expectedTarget = { senderId: sender.profileId, requestId: reference.requestId };
    const mailbox = {
      get supportsDecisionHead() { return decisionHeadEnabled; },
      async confirmFriendDecisionGenesis(input, { withSend }) {
        await withSend(() => { relayCalls.push('genesis'); });
        genesisCalls.push(JSON.stringify(input));
        if (loseNextGenesisReply) {
          loseNextGenesisReply = false;
          throw Object.assign(new Error('Lost genesis response'), { code: 'DM_RELAY_MAILBOX_CLOSED' });
        }
        return true;
      },
      ...(supportsPreacceptEvents !== undefined && { supportsPreacceptEvents }),
      async pendingFriendRequests(cursor, guard) {
        assert.equal(cursor, null);
        await metadataHandoff('list', guard);
        if (failAfterValid) return { items: [reference, badReference], nextCursor: returnedCursor };
        return firstOpenError ? { items: [badReference, reference], nextCursor: returnedCursor }
          : { items: [reference], nextCursor: null };
      },
      async fetchFriendRequestSender(target, guard) {
        assert.deepEqual(target, firstOpenError && target.requestId === badReference.requestId
          ? { ...expectedTarget, requestId: badReference.requestId } : expectedTarget);
        await metadataHandoff('sender-proof', guard);
        if (retireBefore === 'observe') localLive = false;
        return metadata;
      },
      async fetchFriendRequest(target, { withSend }) {
        const badPacket = firstOpenError && target.requestId === badReference.requestId;
        assert.deepEqual(target, badPacket ? { ...expectedTarget, requestId: badReference.requestId } : expectedTarget);
        if (rotateWhen === 'before') await advanceRoster();
        await withSend(() => {
          if (guarded) assert.equal(localHeld && peerHeld, true);
          relayCalls.push('ciphertext');
        });
        assert.equal(localHeld || peerHeld, false);
        if (rotateWhen === 'after') await advanceRoster();
        return { ciphertext: badPacket ? badCiphertext : ciphertext, expiresAtMs: packetExpiry };
      },
      async acknowledgeFriendRequest(target, { withSend }) {
        assert.deepEqual(target, { ...expectedTarget, digest: digest(setup.cipher) });
        // The writer has released storage and saved the exact request before
        // even attempting the network handoff.
        const pair = await new FriendsPairStore({ storage, localProfileId: local.profileId })
          .readPair(local.profileId, sender.profileId);
        assert.equal(pair?.pair.requests[0]?.requestId, reference.requestId);
        if (rotateWhen === 'ack') await advanceRoster();
        await beforeAck?.();
        await withSend(() => {
          if (guarded) {
            assert.equal(localHeld, true);
            assert.equal(peerHeld, false);
            assert.equal(notices.length, 1);
          }
          relayCalls.push('acknowledge');
        });
        assert.equal(localHeld || peerHeld, false);
        if (loseNextAck) {
          loseNextAck = false;
          throw Object.assign(new Error('Relay mailbox closed'), { code: 'DM_RELAY_MAILBOX_CLOSED' });
        }
        if (target.digest !== digest(ciphertext)) {
          throw Object.assign(new Error('Relay denied request'), { code: 'DM_RELAY_MAILBOX_DENIED' });
        }
      },
    };
    if (chainResponse) {
      mailbox.supportsFriendRosterChain = true;
      mailbox.fetchFriendRequestRosterChain = async (target, guard) => {
        await metadataHandoff('roster-chain', guard);
        return chainResponse(target);
      };
    }
    return processFirstContactInboxPage({
      mailbox, local, localRoot, storage, rosters, api, leaseExpiresAtMs: at + 120_000,
      requireCurrent: () => true, policy: 'community-members', maximumRequests: 8, now: () => now, temporaryRoom,
      ...(guarded && { withLocal, onCommitted(...args) {
        assert.deepEqual(args, []);
        assert.equal(localHeld || peerHeld, false);
        notices.push('committed');
      } }),
      ...(!guarded && decisionHeadEnabled && { onCommitted() { notices.push('committed'); } }),
      readRosterHistory: () => knownHead && { headProof: knownHead },
      bindSignal({ api: supplied, local: recipient, peer }) {
        assert.equal(supplied, api);
        assert.deepEqual(recipient, local);
        assert.equal(peer.profileId, sender.profileId);
        assert.equal(peer.deviceId, senderDevice.device.deviceId);
        assert.equal(peer.publicKey.serialize().toString('base64url'), signalPublicKey);
        return tx => ({
          async decryptMessage(address, bytes) {
            if (guarded) assert.equal(localHeld && peerHeld, true);
            opens++;
            const badPacket = firstOpenError && address.envelopeId === badReference.requestId;
            assert.deepEqual(address, {
              senderProfileId: sender.profileId, recipientProfileId: local.profileId,
              senderDeviceId: senderDevice.device.deviceId, recipientDeviceId: local.deviceId,
              envelopeId: badPacket ? badReference.requestId : reference.requestId,
            });
            assert.deepEqual(bytes, badPacket ? badCiphertext : ciphertext);
            await tx.insertState('fixture-native', address.envelopeId, Buffer.from('session + prekey consumption'));
            if (badPacket) throw firstOpenError;
            return Buffer.from(plaintext);
          },
        });
      },
    });
  }
  return { process, relayCalls, notices, badReference, returnedCursor, openCount: () => opens, checkpointCount: () => rosterSlots.size,
    genesisCalls, enableDecisionHead: () => { decisionHeadEnabled = true; },
    loseGenesisReply: () => { loseNextGenesisReply = true; },
    failFirstOpen: error => { firstOpenError = error; },
    failLaterOpen(error) { firstOpenError = error; failAfterValid = true; },
    retire() { localLive = false; },
    retireBefore(phase) { retireBefore = phase; },
    beforeAck(callback) { beforeAck = callback; },
    seedRoster: (proof, nowMs, headProof) => observe({ ...scope, proof, nowMs, headProof }),
    withKnownHead: value => { knownHead = value; },
    withChain: value => { chainResponse = value; },
    withCiphertext: value => { ciphertext = value; },
    withMetadata: value => { metadata = value; }, withExpiry: value => { packetExpiry = value; },
    rotateRoster: value => { rotateWhen = value; },
    loseAcknowledgement: () => { loseNextAck = true; } };
}

const counts = overrides => ({ committed: 0, duplicate: 0, rejected: 0, deferred: 0, settled: 0, ackDeferred: 0,
  nextCursor: null, ...overrides });

test('ordinary first-contact intake succeeds when the Relay explicitly has no preaccept events', async () => {
  const setup = example();
  const fixture = receiver(setup, false, false);
  const storage = openStorage(setup.local.profileId, ':memory:');
  try {
    assert.deepEqual(await fixture.process(storage), counts({ committed: 1, settled: 1 }));
  } finally { await storage.close(); }
});

test('a rejected native packet cannot hold up the next valid item in the same page', async t => {
  for (const [name, error, disposition] of [
    ['malformed packet', new DMSignalPacketRejected(), 'rejected'],
    ['unavailable Signal session', new DMSignalPacketRejected('Could not open Signal packet', true), 'deferred'],
    ['storage failure', new Error('fixture SQLite write failed'), null],
  ]) {
    await t.test(name, async () => {
      const setup = example();
      const { local, sender, reference } = setup;
      const fixture = receiver(setup);
      const storage = openStorage(local.profileId, ':memory:');
      fixture.failFirstOpen(error);
      try {
        const expectedCalls = ['list', 'sender-proof', 'ciphertext'];
        if (disposition === null) {
          await assert.rejects(fixture.process(storage), failure => failure === error);
          assert.equal(fixture.openCount(), 1);
          assert.equal(await loadFirstContactReceipt({ storage, localProfileId: local.profileId, localDeviceId: local.deviceId,
            senderProfileId: sender.profileId, requestId: reference.requestId }), null);
        } else {
          assert.deepEqual(await fixture.process(storage),
            counts({ [disposition]: 1, committed: 1, settled: 1, nextCursor: fixture.returnedCursor }));
          assert.equal(fixture.openCount(), 2);
          expectedCalls.push('sender-proof', 'ciphertext', 'acknowledge');
        }
        assert.deepEqual(fixture.relayCalls, expectedCalls);
        assert.equal(await storage.transaction(tx => tx.getState('fixture-native', fixture.badReference.requestId)), null);
        assert.equal(await loadFirstContactReceipt({ storage, localProfileId: local.profileId, localDeviceId: local.deviceId,
          senderProfileId: sender.profileId, requestId: fixture.badReference.requestId }), null);
        const saved = await new FriendsPairStore({ storage, localProfileId: local.profileId }).readPair(local.profileId, sender.profileId);
        assert.deepEqual(saved?.pair.requests.map(request => request.requestId) ?? [], disposition ? [reference.requestId] : []);
      } finally {
        await storage.close();
      }
    });
  }
});

test('temporary receiver requires a matching authenticated mailbox before listing or decrypting', async () => {
  const setup = example();
  const fixture = receiver(setup, { guarded: true });
  const storage = openStorage(setup.local.profileId, ':memory:');
  try {
    await assert.rejects(fixture.process(storage, { serverId: 'a'.repeat(32), authorityId: 'b'.repeat(64),
      relayId: 'c'.repeat(64), generationId: 'd'.repeat(64) }), { code: 'FRIENDS_FIRST_CONTACT_STALE' });
    assert.deepEqual(fixture.relayCalls, []);
    assert.equal(fixture.openCount(), 0);
  } finally { await storage.close(); }
});

test('first contact authenticates sender and exact recipient, commits once, and replays safely across SQLite reopen', async () => {
  const setup = example();
  const fixture = receiver(setup);
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-contact-recv-'));
  const path = join(directory, 'recv.sqlite');
  let storage = openStorage(setup.local.profileId, path);
  try {
    fixture.rotateRoster('ack');
    fixture.loseAcknowledgement();
    assert.deepEqual(await fixture.process(storage), counts({ committed: 1, ackDeferred: 1 }));
    const pairs = new FriendsPairStore({ storage, localProfileId: setup.local.profileId });
    const saved = await pairs.readPair(setup.local.profileId, setup.sender.profileId);
    assert.equal(saved.peerRoot, setup.sender.root);
    assert.equal(saved.peerTrust, 'tofu');
    assert.equal(saved.pair.requests.length, 1);
    assert.equal(saved.pair.requests[0].status, 'pending');
    assert.equal(saved.pair.requests[0].requestId, setup.reference.requestId);
    assert.equal(saved.pair.requests[0].expiresAtMs, setup.reference.expiresAtMs);
    await storage.close();
    storage = openStorage(setup.local.profileId, path);

    fixture.rotateRoster(null);
    assert.deepEqual(await fixture.process(storage), counts({ duplicate: 1, settled: 1 }));
    fixture.withCiphertext(Buffer.from([3, 77, 76, 75]));
    assert.deepEqual(await fixture.process(storage), counts({ duplicate: 1, ackDeferred: 1 }));
    assert.equal(fixture.openCount(), 1);
    assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'ciphertext', 'acknowledge',
      'list', 'acknowledge', 'list', 'acknowledge']);
    assert.deepEqual(await storage.transaction(tx => tx.getState('fixture-native', setup.reference.requestId)),
      Buffer.from('session + prekey consumption'));
    assert.deepEqual(await new FriendsPairStore({ storage, localProfileId: setup.local.profileId })
      .readPair(setup.local.profileId, setup.sender.profileId), saved);
  } finally {
    await storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('a protected decision genesis retries identical signed bytes after a lost response and restart before request ACK', async () => {
  const setup = example();
  const fixture = receiver(setup);
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-decision-genesis-retry-'));
  const path = join(directory, 'recv.sqlite');
  let storage = openStorage(setup.local.profileId, path);
  try {
    fixture.loseAcknowledgement();
    assert.deepEqual(await fixture.process(storage), counts({ committed: 1, ackDeferred: 1 }));
    fixture.enableDecisionHead();
    assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
    assert.equal(fixture.genesisCalls.length, 0);
    assert.deepEqual(fixture.notices, []);
    await storage.transaction(tx => decisionGenesis.stageDecisionGenesisFromTransaction(tx, {
      address: { localProfileId: setup.local.profileId, localDeviceId: setup.local.deviceId,
        peerProfileId: setup.sender.profileId, requestId: setup.reference.requestId },
      requestDigest: keyId(43), holderDeviceKey: setup.localSigner.root,
      rosterHead: keyId(44), issuedAtMs: now, expiresAtMs: setup.reference.expiresAtMs,
      signFrame: frame => sign(null, frame, setup.localSigner.keys.privateKey).toString('base64url'),
    }));
    fixture.loseGenesisReply();
    assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
    assert.equal(fixture.relayCalls.filter(call => call === 'acknowledge').length, 1);
    assert.deepEqual(fixture.notices, []);
    await storage.close();
    storage = openStorage(setup.local.profileId, path);
    assert.deepEqual(await fixture.process(storage), counts({ duplicate: 1, settled: 1 }));
    assert.equal(fixture.genesisCalls.length, 2);
    assert.equal(fixture.genesisCalls[0], fixture.genesisCalls[1]);
    assert.equal(fixture.relayCalls.filter(call => call === 'acknowledge').length, 2);
    assert.deepEqual(fixture.notices, ['committed']);
  } finally {
    await storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('an expired sender roster authenticates its queued packet only with a current authorized device', async t => {
  for (const scenario of ['first observation', 'known old head', 'known renewed head', 'revoked', 'fork', 'future capture', 'expired at capture']) {
    await t.test(scenario, async () => {
      const setup = example({ initialExpiry: at + 15_000 });
      const fixture = receiver(setup);
      const storage = openStorage(setup.local.profileId, ':memory:');
      try {
        if (scenario === 'known old head') {
          assert.equal((await fixture.seedRoster(setup.initial.proof, at + 10_000)).decision, 'accepted');
        }
        if (scenario === 'known renewed head') {
          assert.equal((await fixture.seedRoster(setup.renewed.proof, now)).decision, 'accepted');
        }
        const current = scenario === 'revoked' ? setup.updated : scenario === 'fork' ? setup.conflicting : setup.renewed;
        const verifiedAtMs = scenario === 'future capture' ? now + 1 : scenario === 'expired at capture' ? at + 15_000 : at + 5_000;
        fixture.withMetadata({ ...setup.metadata, roster: current.proof, previousRoster: setup.initial.proof, verifiedAtMs });
        if (['revoked', 'fork', 'future capture', 'expired at capture'].includes(scenario)) {
          assert.deepEqual(await fixture.process(storage), counts({ rejected: 1 }));
          assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof']);
          assert.equal(fixture.openCount(), 0);
        } else {
          assert.deepEqual(await fixture.process(storage), counts({ committed: 1, settled: 1 }));
          assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'ciphertext', 'acknowledge']);
          assert.equal(fixture.openCount(), 1);
        }
      } finally {
        await storage.close();
      }
    });
  }
});

test('delayed sender evidence cannot bypass quarantine after a known fork', async () => {
  const setup = example({ initialExpiry: at + 15_000 });
  const fixture = receiver(setup);
  const storage = openStorage(setup.local.profileId, ':memory:');
  try {
    assert.equal((await fixture.seedRoster(setup.renewed.proof, now)).decision, 'accepted');
    fixture.withKnownHead(setup.renewed.proof);
    fixture.withChain(() => assert.fail('known fork requested roster history'));
    const history = { ...setup.metadata, previousRoster: setup.initial.proof, verifiedAtMs: at + 5_000 };
    fixture.withMetadata({ ...history, roster: setup.competing.proof });
    assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
    fixture.withMetadata({ ...history, roster: setup.renewed.proof });
    assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
    assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'list', 'sender-proof']);
    assert.equal(fixture.openCount(), 0);
  } finally {
    await storage.close();
  }
});

test('delayed sender evidence waits for a missing intermediate checkpoint', async () => {
  const setup = example({ initialExpiry: at + 15_000 });
  const fixture = receiver(setup);
  const storage = openStorage(setup.local.profileId, ':memory:');
  try {
    assert.equal((await fixture.seedRoster(setup.initial.proof, at + 10_000)).decision, 'accepted');
    fixture.withMetadata({ ...setup.metadata, roster: setup.newest.proof,
      previousRoster: setup.initial.proof, verifiedAtMs: at + 5_000 });
    assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
    assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof']);
    assert.equal(fixture.openCount(), 0);
    assert.equal((await fixture.seedRoster(setup.renewed.proof, now, setup.initial.proof)).decision, 'accepted');
    fixture.withKnownHead(setup.renewed.proof);
    assert.deepEqual(await fixture.process(storage), counts({ committed: 1, settled: 1 }));
    assert.equal(fixture.openCount(), 1);
  } finally {
    await storage.close();
  }
});

test('first contact obtains the exact missing signed chain without using expired intermediate keys', async t => {
  for (const truncated of [false, true]) {
    await t.test(truncated ? 'missing intermediate' : 'both historical proofs expired', async () => {
      const setup = example({ initialExpiry: at + 15_000, renewedExpiry: at + 20_000 });
      const fixture = receiver(setup);
      const storage = openStorage(setup.local.profileId, ':memory:');
      try {
        assert.equal((await fixture.seedRoster(setup.initial.proof, at + 10_000)).decision, 'accepted');
        fixture.withMetadata({ ...setup.metadata, roster: setup.newest.proof,
          previousRoster: setup.initial.proof, verifiedAtMs: at + 5_000 });
        fixture.withChain(target => {
          assert.deepEqual(target, { senderId: setup.sender.profileId, requestId: setup.reference.requestId,
            knownRevision: 1, knownHead: setup.initial.head, rosterHead: setup.newest.head });
          return truncated ? [setup.initial.proof] : [setup.initial.proof, setup.renewed.proof];
        });
        if (truncated) {
          assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
          assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'roster-chain']);
          assert.equal(fixture.openCount(), 0);
        } else {
          assert.deepEqual(await fixture.process(storage), counts({ committed: 1, settled: 1 }));
          assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'roster-chain', 'ciphertext', 'acknowledge']);
          assert.equal(fixture.openCount(), 1);
        }
      } finally {
        await storage.close();
      }
    });
  }
});

test('native receive fences metadata and both rosters, then ACKs an exact replay without a peer fence', async t => {
  const setup = example({ initialExpiry: at + 15_000, renewedExpiry: at + 20_000 });
  const fixture = receiver(setup, true);
  const storage = openStorage(setup.local.profileId, ':memory:');
  t.after(() => storage.close());
  assert.equal((await fixture.seedRoster(setup.initial.proof, at + 10_000)).decision, 'accepted');
  fixture.withMetadata({ ...setup.metadata, roster: setup.newest.proof, previousRoster: setup.initial.proof, verifiedAtMs: at + 5_000 });
  fixture.withChain(() => [setup.initial.proof, setup.renewed.proof]);
  fixture.loseAcknowledgement();
  assert.deepEqual(await fixture.process(storage), counts({ committed: 1, ackDeferred: 1 }));
  assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'roster-chain', 'ciphertext', 'acknowledge']);
  assert.deepEqual(fixture.notices, ['committed']);
  assert.deepEqual(await fixture.process(storage), counts({ duplicate: 1, settled: 1 }));
  assert.deepEqual(fixture.relayCalls.slice(-2), ['list', 'acknowledge']);
  assert.deepEqual(fixture.notices, ['committed']);
  assert.equal(fixture.openCount(), 1);
});

test('native receive withholds sender metadata on local retirement', async t => {
  const setup = example();
  const fixture = receiver(setup, true);
  const storage = openStorage(setup.local.profileId, ':memory:');
  t.after(() => storage.close());
  fixture.retireBefore('sender-proof');
  assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
  assert.deepEqual(fixture.relayCalls, ['list']);
  assert.equal(fixture.openCount(), 0);
});

test('native receive does not cache sender roster metadata after the local fence is retired', async t => {
  const setup = example();
  const fixture = receiver(setup, true);
  const storage = openStorage(setup.local.profileId, ':memory:');
  t.after(() => storage.close());
  fixture.retireBefore('observe');
  assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
  assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof']);
  assert.equal(fixture.openCount(), 0);
  assert.equal(fixture.checkpointCount(), 0);
});

test('native receive rolls back Signal, pair and receipt after losing local authority at commit', async t => {
  const setup = example();
  const { local, sender, reference } = setup;
  const fixture = receiver(setup, true);
  const raw = openStorage(local.profileId, ':memory:');
  t.after(() => raw.close());
  const storage = { transaction: (work, beforeCommit) => raw.transaction(work, beforeCommit && (() => {
    fixture.retire();
    beforeCommit();
  })) };
  assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
  assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'ciphertext']);
  assert.equal(fixture.openCount(), 1);
  assert.deepEqual(fixture.notices, []);
  assert.equal(await raw.transaction(tx => tx.getState('fixture-native', reference.requestId)), null);
  assert.equal(await new FriendsPairStore({ storage: raw, localProfileId: local.profileId }).readPair(local.profileId, sender.profileId), null);
  assert.equal(await loadFirstContactReceipt({ storage: raw, localProfileId: local.profileId, localDeviceId: local.deviceId,
    senderProfileId: sender.profileId, requestId: reference.requestId }), null);
});

test('a committed item has already been reported when a later page item fails', async t => {
  const setup = example();
  const fixture = receiver(setup, true);
  const storage = openStorage(setup.local.profileId, ':memory:');
  t.after(() => storage.close());
  const failure = new Error('fixture failed on second item');
  fixture.failLaterOpen(failure);
  await assert.rejects(fixture.process(storage), error => error === failure);
  assert.deepEqual(fixture.notices, ['committed']);
  assert.deepEqual(fixture.relayCalls,
    ['list', 'sender-proof', 'ciphertext', 'acknowledge', 'sender-proof', 'ciphertext']);
  assert.ok(await loadFirstContactReceipt({ storage, localProfileId: setup.local.profileId, localDeviceId: setup.local.deviceId,
    senderProfileId: setup.sender.profileId, requestId: setup.reference.requestId }));
});

test('native ACK re-reads the exact durable receipt immediately before sending', async t => {
  const setup = example();
  const { local, sender, reference } = setup;
  const fixture = receiver(setup, true);
  const storage = openStorage(local.profileId, ':memory:');
  t.after(() => storage.close());
  fixture.beforeAck(() => storage.transaction(tx => tx.removeState('friends-first-contact-inbox',
    `${local.profileId}.${sender.profileId}.${reference.requestId}`)));
  assert.deepEqual(await fixture.process(storage), counts({ committed: 1, ackDeferred: 1 }));
  assert.deepEqual(fixture.relayCalls, ['list', 'sender-proof', 'ciphertext']);
  assert.deepEqual(fixture.notices, ['committed']);
});

test('known signed roster update fences fetch and commit', async t => {
  for (const when of ['before', 'after']) {
    await t.test(when, async () => {
      const setup = example();
      const fixture = receiver(setup);
      const storage = openStorage(setup.local.profileId, ':memory:');
      try {
        fixture.rotateRoster(when);
        assert.deepEqual(await fixture.process(storage), counts({ deferred: 1 }));
        assert.deepEqual(fixture.relayCalls, when === 'before' ? ['list', 'sender-proof'] : ['list', 'sender-proof', 'ciphertext']);
        assert.equal(fixture.openCount(), 0);
        assert.equal(await new FriendsPairStore({ storage, localProfileId: setup.local.profileId })
          .readPair(setup.local.profileId, setup.sender.profileId), null);
      } finally {
        await storage.close();
      }
    });
  }
});

test('bad sender proof or mismatched broker expiry does not open ciphertext', async t => {
  for (const fault of ['identity signature', 'expiry']) {
    await t.test(fault, async () => {
      const setup = example();
      const fixture = receiver(setup);
      const storage = openStorage(setup.local.profileId, ':memory:');
      try {
        if (fault === 'identity signature') {
          fixture.withMetadata({ ...setup.metadata, proof: { ...setup.metadata.proof, signature: Buffer.alloc(64).toString('base64url') } });
        } else fixture.withExpiry(setup.reference.expiresAtMs + 1);
        assert.deepEqual(await fixture.process(storage), counts({ rejected: 1 }));
        assert.deepEqual(fixture.relayCalls, fault === 'identity signature'
          ? ['list', 'sender-proof'] : ['list', 'sender-proof', 'ciphertext']);
        assert.equal(fixture.openCount(), 0);
        assert.equal(fixture.checkpointCount(), fault === 'identity signature' ? 0 : 1);
      } finally {
        await storage.close();
      }
    });
  }
});
