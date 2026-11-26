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
  return { local, localRoot: recipient.root, sender, senderDevice, signalPublicKey, reference,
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

function receiver(setup) {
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
  class FixturePublicKey {
    static deserialize(bytes) { return new FixturePublicKey(bytes); }
    constructor(bytes) { this.bytes = Buffer.from(bytes); }
    serialize() { return this.bytes; }
  }
  const api = { PublicKey: FixturePublicKey, CiphertextMessageType: { PreKey: 3 } };

  async function advanceRoster(rosters) {
    const observation = await rosters.observe({ ...scope, proof: updated.proof, headProof: initial.proof, nowMs: now });
    assert.equal(observation.decision, 'accepted');
  }

  const rosters = new DMRosterReader(new DMRosterCheckpointStore(checkpointCredentials));

  async function process(storage) {
    const expectedTarget = { senderId: sender.profileId, requestId: reference.requestId };
    const mailbox = {
      async pendingFriendRequests(cursor, { beforeSend }) {
        assert.equal(cursor, null);
        await beforeSend();
        relayCalls.push('list');
        return firstOpenError ? { items: [badReference, reference], nextCursor: returnedCursor }
          : { items: [reference], nextCursor: null };
      },
      async fetchFriendRequestSender(target, { beforeSend }) {
        assert.deepEqual(target, firstOpenError && target.requestId === badReference.requestId
          ? { ...expectedTarget, requestId: badReference.requestId } : expectedTarget);
        await beforeSend();
        relayCalls.push('sender-proof');
        return metadata;
      },
      async fetchFriendRequest(target, { withSend }) {
        const badPacket = firstOpenError && target.requestId === badReference.requestId;
        assert.deepEqual(target, badPacket ? { ...expectedTarget, requestId: badReference.requestId } : expectedTarget);
        if (rotateWhen === 'before') await advanceRoster(rosters);
        await withSend(() => { relayCalls.push('ciphertext'); });
        if (rotateWhen === 'after') await advanceRoster(rosters);
        return { ciphertext: badPacket ? badCiphertext : ciphertext, expiresAtMs: packetExpiry };
      },
      async acknowledgeFriendRequest(target, { withSend }) {
        assert.deepEqual(target, { ...expectedTarget, digest: digest(setup.cipher) });
        // The writer has released storage and saved the exact request before
        // even attempting the network handoff.
        const pair = await new FriendsPairStore({ storage, localProfileId: local.profileId })
          .readPair(local.profileId, sender.profileId);
        assert.equal(pair?.pair.requests[0]?.requestId, reference.requestId);
        if (rotateWhen === 'ack') await advanceRoster(rosters);
        await withSend(() => { relayCalls.push('acknowledge'); });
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
      mailbox.fetchFriendRequestRosterChain = async (target, { beforeSend }) => {
        await beforeSend();
        relayCalls.push('roster-chain');
        return chainResponse(target);
      };
    }
    return processFirstContactInboxPage({
      mailbox, local, localRoot, storage, rosters, api, leaseExpiresAtMs: at + 120_000,
      requireCurrent: () => true, policy: 'community-members', maximumRequests: 8, now: () => now,
      readRosterHistory: () => knownHead && { headProof: knownHead },
      bindSignal({ api: supplied, local: recipient, peer }) {
        assert.equal(supplied, api);
        assert.deepEqual(recipient, local);
        assert.equal(peer.profileId, sender.profileId);
        assert.equal(peer.deviceId, senderDevice.device.deviceId);
        assert.equal(peer.publicKey.serialize().toString('base64url'), signalPublicKey);
        return tx => ({
          async decryptMessage(address, bytes) {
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
  return { process, relayCalls, badReference, returnedCursor, openCount: () => opens, checkpointCount: () => rosterSlots.size,
    failFirstOpen: error => { firstOpenError = error; },
    seedRoster: (proof, nowMs, headProof) => rosters.observe({ ...scope, proof, nowMs, headProof }),
    withKnownHead: value => { knownHead = value; },
    withChain: value => { chainResponse = value; },
    withCiphertext: value => { ciphertext = value; },
    withMetadata: value => { metadata = value; }, withExpiry: value => { packetExpiry = value; },
    rotateRoster: value => { rotateWhen = value; },
    loseAcknowledgement: () => { loseNextAck = true; } };
}

const counts = overrides => ({ committed: 0, duplicate: 0, rejected: 0, deferred: 0, settled: 0, ackDeferred: 0,
  nextCursor: null, ...overrides });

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
