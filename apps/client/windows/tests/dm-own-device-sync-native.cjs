'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const { mkdtempSync, mkdirSync, readFileSync } = require('node:fs');
const { rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { app, safeStorage } = require('electron');
const { friendsRosterRecordFrame, friendsRosterWriterFrame } = require('../../../../shared/friends-device-roster.mjs');
const { CredentialStore } = require('../electron/credentials.cjs');
const { openOwnDeviceRelayMailbox } = require('../electron/dm-own-device-relay-mailbox.cjs');
const { createDMOwnDeviceSync } = require('../electron/dm-own-device-sync.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { createDMSignalBinding, provisionDMSignalPreKeys } = require('../electron/dm-signal-binding.cjs');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const { createFriendsOwnDeviceSyncAuthority } = require('../electron/friends-own-device-sync-authority.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { ensureFriendsSignalIdentity, readFriendsSignalIdentity } = require('../electron/friends-signal-local-setup.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

const directory = mkdtempSync(path.join(tmpdir(), 'pawtalk-own-device-sync-'));
const userData = path.join(directory, 'electron');
mkdirSync(userData);
app.setPath('userData', userData);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
const id = () => randomBytes(32).toString('hex');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const signFrame = (key, bytes) => sign(null, bytes, key).toString('base64url');
const address = (sender, recipient) => ({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
  recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId, envelopeId: id() });

function identity(seed) {
  let privateKey;
  if (seed === undefined) ({ privateKey } = generateKeyPairSync('ed25519'));
  else {
    assert.match(seed, /^[a-f0-9]{64}$/);
    const key = Buffer.from('302e020100300506032b657004220420' + seed, 'hex');
    try { privateKey = createPrivateKey({ key, format: 'der', type: 'pkcs8' }); }
    finally { key.fill(0); }
  }
  const publicKey = createPublicKey(privateKey);
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: sha(Buffer.from(deviceKey, 'base64url')) };
}

function roster(root, writer, devices, expiresAtMs) {
  const approval = { writerDevice: writer.deviceId, writerKey: writer.deviceKey, afterRevision: 0,
    afterDigest: null, formerAuthority: null, validUntilMs: expiresAtMs };
  const frame = friendsRosterWriterFrame(root.deviceKey, approval);
  approval.signature = signFrame(root.privateKey, frame);
  const authorityId = createHash('sha256').update(frame).update(Buffer.from(approval.signature, 'base64url')).digest('hex');
  const record = { revision: 1, predecessor: null, expiresAtMs,
    devices: devices.map(({ deviceId, deviceKey }) => ({ deviceId, deviceKey })).sort((a, b) => a.deviceId < b.deviceId ? -1 : 1) };
  record.signature = signFrame(writer.privateKey, friendsRosterRecordFrame(root.deviceKey, authorityId, record));
  return { version: 2, root: root.deviceKey, approval, record };
}

async function initializeParty({ name, native, api, device, profile, proof, clock }) {
  const home = path.join(directory, name);
  mkdirSync(home);
  const credentials = new CredentialStore(path.join(home, 'credentials'), {
    isEncryptionAvailable: () => safeStorage.isAsyncEncryptionAvailable(),
    async encryptString(value) { return safeStorage.encryptStringAsync(value); },
    async decryptString(value) { return (await safeStorage.decryptStringAsync(value)).result; },
  });
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: { get: () => profile } });
  const deviceDER = device.privateKey.export({ format: 'der', type: 'pkcs8' });
  try {
    // Install only fixture keys in this disposable DPAPI-protected profile.
    await credentials.save('pawtalk:friends:device:v1:' + profile.profileId,
      JSON.stringify({ version: 1, profileId: profile.profileId, privateKey: deviceDER.toString('base64url') }));
  } finally { deviceDER.fill(0); }
  const observed = await rosters.observe({ localProfileId: profile.profileId, pinnedRoot: profile.profileKey, proof, nowMs: clock() });
  assert.equal(observed.decision, 'accepted');
  const rosterHead = observed.head.digest;
  const db = path.join(home, 'own-device.db');
  const key = randomBytes(32);
  const open = mode => new DMTransactionalState(native.open(db, key, mode), profile.profileId);
  const storage = open('initialize');
  const local = { profileId: profile.profileId, deviceId: device.deviceId };
  try {
    const signal = await ensureFriendsSignalIdentity({ api, storage, ...local, allowCreate: true, requireCurrent: () => true });
    assert.equal(signal.status, 'ready');
    local.registrationId = signal.registrationId;
    return { local, storage, rosterHead, rosters, devices, open, key, db, proof: signFriendsSignalIdentityProof({
      ...local, rosterHead, signalPublicKey: signal.signalPublicKey, devicePrivateKey: device.privateKey,
    }) };
  } catch (error) {
    try { await storage.close(); } finally { key.fill(0); }
    throw error;
  }
}

async function httpsMailbox(input, context, connect) {
  const endpoint = new URL(input.dialOrigin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  assert(endpoint.port);
  const sessions = new Map();
  const submits = [];
  const settled = new Set();
  let reads = 0;
  const openTLS = fixtureTLS({ origin: input.dialOrigin, certPem: input.certPem }, context.route.origin,
    context.route.tlsFingerprint, { pinOnly: true });

  async function session(role) {
    const current = sessions.get(role);
    if (current?.requireCurrent()) return current;
    current?.close();
    const next = await connect(role, openTLS);
    sessions.set(role, next);
    return next;
  }

  // The fixture reconnects before entering the engine fence. An in-fence
  // connection handshake would try to acquire the same protected authority.
  async function transport(role) {
    const scoped = await session(role);
    if (role === 'sender') return Object.freeze({ ...scoped, async submit(packet, guard) {
      submits.push(Buffer.from(packet.ciphertext));
      return scoped.submit(packet, guard);
    } });
    return Object.freeze({ ...scoped, async fetch(reference, guard) {
      reads++;
      return scoped.fetch(reference, guard);
    }, async acknowledge(reference, guard) {
      const result = await scoped.acknowledge(reference, guard);
      settled.add(reference.address.envelopeId);
      return result;
    } });
  }

  try {
    const forSender = await transport('sender');
    const forRecipient = await transport('recipient');
    assert.equal(forSender.pending, undefined);
    assert.equal(forRecipient.submit, undefined);
    assert.deepEqual(await forRecipient.pending(), { items: [], nextCursor: null });
    const invalid = { address: { senderProfileId: context.profileId, senderDeviceId: context.senderDeviceId,
      recipientProfileId: context.profileId, recipientDeviceId: context.recipientDeviceId, envelopeId: id() },
    ciphertext: Buffer.from('invalid fixture ciphertext'), expiresAtMs: context.expiresAtMs, routeRevision: context.routeRevision };
    const sender = sessions.get('sender');
    await assert.rejects(sender.submit(invalid), { code: 'DM_RELAY_MAILBOX_INVALID' });
    await assert.rejects(sender.submit({ ...invalid, address: { ...invalid.address, recipientDeviceId: id() } },
      { withSend() { assert.fail('an unselected sibling must never reach the wire handoff'); } }), { code: 'DM_RELAY_MAILBOX_INVALID' });
    return { forSender, forRecipient, transport, submits, counts: () => [reads, settled.size], acceptAck() {},
      async reference() {
        const { items, nextCursor } = await (await session('recipient')).pending();
        assert.equal(items.length, 1);
        assert.equal(nextCursor, null);
        return items[0];
      },
      close() { for (const item of sessions.values()) item.close(); },
    };
  } catch (error) {
    for (const item of sessions.values()) item.close();
    throw error;
  }
}

async function establish({ api, writer, replica, clock }) {
  const local = await replica.storage.transaction(tx => readFriendsSignalIdentity(api, tx, replica.local));
  assert.ok(local?.privateKey);
  const oneTime = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const signedPublic = signed.getPublicKey();
  const pqPublic = pq.getPublicKey();
  const signedSignature = local.privateKey.sign(signedPublic.serialize());
  const pqSignature = local.privateKey.sign(pqPublic.serialize());
  const bundle = api.PreKeyBundle.new(local.registrationId, 1, 21, oneTime.getPublicKey(), 22, signedPublic,
    signedSignature, local.privateKey.getPublicKey(), 23, pqPublic, pqSignature);
  await replica.storage.transaction(tx => provisionDMSignalPreKeys(tx, replica.local, {
    ec: api.PreKeyRecord.new(21, oneTime.getPublicKey(), oneTime),
    signed: api.SignedPreKeyRecord.new(22, clock(), signedPublic, signed, signedSignature),
    kyber: api.KyberPreKeyRecord.new(23, clock(), pq, pqSignature),
  }));
  const bind = (party, peer) => createDMSignalBinding({ api, local: party.local,
    peer: { ...peer.local, publicKey: api.PublicKey.deserialize(Buffer.from(peer.proof.signalPublicKey, 'base64url')) } });
  const forward = address(writer.local, replica.local);
  const reverse = address(replica.local, writer.local);
  const outbound = bind(writer, replica);
  const inbound = bind(replica, writer);
  const initial = Buffer.from('confirmed own devices native fixture');
  const first = await writer.storage.transaction(async tx => {
    await outbound(tx).prepareSession(bundle);
    return outbound(tx).encryptMessage(forward, initial);
  });
  assert.equal(first[0], api.CiphertextMessageType.PreKey);
  assert.deepEqual(await replica.storage.transaction(tx => inbound(tx).decryptMessage(forward, first)), initial);
  const reply = await replica.storage.transaction(tx => inbound(tx).encryptMessage(reverse, initial, { requireWhisper: true }));
  assert.deepEqual(await writer.storage.transaction(tx => outbound(tx).decryptMessage(reverse, reply)), initial);
}

function localMailbox(context) {
  const packets = new Map();
  const settled = new Map();
  const submits = [];
  let reads = 0, acknowledgements = 0, keepAck = false;
  const { profileId, senderDeviceId, recipientDeviceId, routeRevision } = context;
  function validate({ address, routeRevision: revision, expiresAtMs }) {
    assert.equal(revision, routeRevision);
    assert.equal(address.senderProfileId, profileId);
    assert.equal(address.recipientProfileId, profileId);
    assert.equal(address.senderDeviceId, senderDeviceId);
    assert.equal(address.recipientDeviceId, recipientDeviceId);
    assert(expiresAtMs <= context.expiresAtMs);
    return address.envelopeId;
  }
  return {
    submits,
    counts: () => [reads, acknowledgements],
    acceptAck: () => { keepAck = true; },
    forSender: Object.freeze({ role: 'sender', deviceId: senderDeviceId, context, requireCurrent: () => true,
      async submit(input, { withSend }) {
        const envelopeId = validate(input);
        await withSend(() => {
          submits.push(Buffer.from(input.ciphertext));
          const existing = packets.get(envelopeId);
          if (existing) assert.deepEqual(existing, input);
          else packets.set(envelopeId, input);
        });
        if (submits.length === 1) throw new Error('fixture lost submit reply');
        return { status: 'accepted' };
      },
    }),
    forRecipient: Object.freeze({ role: 'recipient', deviceId: recipientDeviceId, context, requireCurrent: () => true,
      async fetch(reference, { withSend }) {
        const envelopeId = validate(reference);
        let saved;
        await withSend(() => { reads++; saved = packets.get(envelopeId); });
        assert(saved);
        return { ciphertext: Buffer.from(saved.ciphertext), expiresAtMs: saved.expiresAtMs };
      },
      async acknowledge(reference, { withSend }) {
        const envelopeId = validate(reference);
        if (!keepAck) throw new Error('fixture deferred ACK before handoff');
        await withSend(() => {
          const saved = packets.get(envelopeId);
          if (!saved) {
            assert.equal(settled.get(envelopeId), reference.digest);
            return;
          }
          assert.equal(sha(saved.ciphertext), reference.digest);
          settled.set(envelopeId, reference.digest);
          packets.delete(envelopeId);
          acknowledgements++;
        });
        return { status: 'acknowledged' };
      },
    }),
    reference() {
      assert.equal(packets.size, 1);
      const { address, expiresAtMs, routeRevision } = packets.values().next().value;
      return { address, expiresAtMs, routeRevision };
    },
  };
}

async function exercise() {
  const signalPackage = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  assert.equal(JSON.parse(readFileSync(path.join(signalPackage, 'package.json'), 'utf8')).version, '0.108.7');
  const api = require(signalPackage);
  const native = require(path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE));
  const input = process.argv.includes('--relay-https') ? JSON.parse(readFileSync(0, 'utf8')) : null;
  const root = input ? { deviceKey: input.roster.root } : identity();
  const mainDevice = identity(input?.writerSeed);
  const ownDevice = identity(input?.replicaSeed);
  const stranger = identity();
  const profile = { profileId: friendsProfileIdForRoot(root.deviceKey), profileKey: root.deviceKey };
  const clock = Date.now;
  const proof = input?.roster ?? roster(root, mainDevice, [mainDevice, ownDevice], clock() + 120_000);
  const parties = [];
  let mailbox;
  try {
    const writer = await initializeParty({ name: 'writer', native, api, device: mainDevice, profile, proof, clock });
    parties.push(writer);
    const replica = await initializeParty({ name: 'replica', native, api, device: ownDevice, profile, proof, clock });
    parties.push(replica);
    assert.equal(writer.rosterHead, replica.rosterHead);
    if (input) {
      assert.equal(profile.profileId, input.profileId);
      assert.equal(writer.rosterHead, input.rosterHead);
    }
    await establish({ api, writer, replica, clock });
    const context = { profileId: profile.profileId, senderDeviceId: mainDevice.deviceId, recipientDeviceId: ownDevice.deviceId,
      rosterHead: writer.rosterHead,
      route: input ? { origin: input.origin, relayId: input.relayId, generationId: input.generationId, tlsFingerprint: input.tlsFingerprint }
        : { origin: 'https://relay.pawtalk.net', relayId: id(), generationId: id(), tlsFingerprint: id() },
      routeRevision: input?.routeRevision ?? 11, expiresAtMs: input?.expiresAtMs ?? clock() + 60_000 };
    const signal = new AbortController().signal;
    let active = true;
    function resolver(party, device, peer) {
      return createFriendsOwnDeviceSyncAuthority({ api, clock, rosters: party.rosters,
        identity: { get: () => profile },
        devices: device.deviceId === party.local.deviceId ? party.devices
          : { get: () => ({ profileId: profile.profileId, deviceId: device.deviceId, deviceKey: device.deviceKey }) },
        readPermission: () => ({ context, peerSignalProof: peer.proof,
          requireCurrent: () => active, withCurrent: work => active ? work() : null }),
      });
    }
    const acquire = (resolver, role) => resolver.acquire({ profileId: profile.profileId, role, signal, requireCurrent: () => true });
    const mainAuthority = resolver(writer, mainDevice, replica);
    const replicaAuthority = resolver(replica, ownDevice, writer);
    assert.equal(await acquire(mainAuthority, 'recipient'), null, 'source is not its own receiver');
    assert.equal(await acquire(resolver(replica, stranger, writer), 'recipient'), null, 'unconfirmed third device has no grant');
    assert.throws(() => createDMOwnDeviceSync({ api, storage: writer.storage,
      capability: { context, role: 'sender', deviceId: mainDevice.deviceId } }), /Invalid protected own-device sync record/);
    const sync = async (party, authority, role) => createDMOwnDeviceSync({ api, storage: party.storage,
      capability: await acquire(authority, role), clock });
    let sender = await sync(writer, mainAuthority, 'sender');
    let receiver = await sync(replica, replicaAuthority, 'recipient');
    mailbox = input ? await httpsMailbox(input, context, async (role, openTLS) => {
      const authority = role === 'sender' ? mainAuthority : replicaAuthority;
      const devices = role === 'sender' ? writer.devices : replica.devices;
      return openOwnDeviceRelayMailbox({ capability: await acquire(authority, role), devices, openTLS, signal });
    }) : localMailbox(context);
    const transport = role => mailbox.transport?.(role) ?? (role === 'sender' ? mailbox.forSender : mailbox.forRecipient);
    const publication = { operationId: randomBytes(16).toString('hex'), expectedRevision: 0, nickname: 'Paw fixture profile',
      expiresAtMs: clock() + (input ? 15_000 : 30_000) };
    assert.deepEqual(await sender.stageNickname(publication), { status: 'staged', revision: 1 });
    assert.deepEqual(await sender.sendPending({ transport: mailbox.forRecipient, signal }), { status: 'unavailable' });
    assert.deepEqual(await sender.sendPending({ transport: { ...mailbox.forSender, context: { ...context, routeRevision: context.routeRevision + 1 } }, signal }),
      { status: 'unavailable' });
    assert.deepEqual(await sender.sendPending({ transport: mailbox.forSender, signal }), { status: 'retry' });
    assert.equal(mailbox.submits.length, 1);
    await writer.storage.close();
    writer.storage = writer.open('open');
    sender = await sync(writer, mainAuthority, 'sender');
    assert.deepEqual(await sender.stageNickname(publication), { status: 'already-staged', revision: 1 });
    assert.deepEqual(await sender.stageNickname({ ...publication, nickname: 'Altered replay' }), { status: 'unavailable' });
    assert.deepEqual(await sender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: 1 });
    assert.equal(mailbox.submits.length, 2);
    assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
    const reference = await mailbox.reference();
    assert.deepEqual(await receiver.receive({ reference, transport: mailbox.forRecipient, signal }), { status: 'retry' });
    const expected = { status: 'ready', revision: 1, nickname: publication.nickname };
    assert.deepEqual(await receiver.readNickname(), expected);
    assert.deepEqual(mailbox.counts(), [1, 0]);
    await replica.storage.close();
    replica.storage = replica.open('open');
    receiver = await sync(replica, replicaAuthority, 'recipient');
    mailbox.acceptAck();
    assert.deepEqual(await receiver.receive({ reference, transport: await transport('recipient'), signal }), { status: 'duplicate', acknowledged: true });
    assert.deepEqual(mailbox.counts(), [1, 1]);
    if (input) assert.deepEqual(await (await transport('recipient')).pending(), { items: [], nextCursor: null });
    assert.deepEqual(await receiver.readNickname(), expected);
    const second = { ...publication, operationId: randomBytes(16).toString('hex'), nickname: 'Updated fixture profile' };
    assert.deepEqual(await sender.stageNickname(second), { status: 'unavailable' });
    assert.deepEqual(await sender.stageNickname({ ...second, expectedRevision: 1 }), { status: 'staged', revision: 2 });
    assert.deepEqual(await sender.sendPending({ transport: await transport('sender'), signal }), { status: 'relay-accepted', revision: 2 });
    assert.deepEqual(await receiver.receive({ reference: await mailbox.reference(), transport: await transport('recipient'), signal }),
      { status: 'applied', acknowledged: true });
    assert.deepEqual(await receiver.receive({ reference, transport: await transport('recipient'), signal }),
      { status: 'duplicate', acknowledged: true });
    assert.deepEqual(mailbox.counts(), [2, 2], 'the older acknowledged version cannot fetch or advance the ratchet again');
    assert.deepEqual(await receiver.readNickname(), { status: 'ready', revision: 2, nickname: second.nickname });
    for (const party of parties) assert.notEqual(readFileSync(party.db).subarray(0, 16).toString('ascii'), 'SQLite format 3\0');
    const approvalFrame = friendsRosterWriterFrame(profile.profileKey, proof.approval);
    const authorityId = createHash('sha256').update(approvalFrame).update(Buffer.from(proof.approval.signature, 'base64url')).digest('hex');
    const updated = { revision: 2, predecessor: context.rosterHead, expiresAtMs: proof.record.expiresAtMs,
      devices: [{ deviceId: mainDevice.deviceId, deviceKey: mainDevice.deviceKey }] };
    updated.signature = signFrame(mainDevice.privateKey, friendsRosterRecordFrame(profile.profileKey, authorityId, updated));
    const revoked = { ...proof, record: updated };
    for (const party of parties) {
      assert.equal((await party.rosters.observe({ localProfileId: profile.profileId, pinnedRoot: profile.profileKey,
        proof: revoked, headProof: proof, nowMs: clock() })).decision, 'accepted');
    }
    assert.deepEqual(await receiver.readNickname(), { status: 'unavailable' });
    assert.equal(await acquire(mainAuthority, 'sender'), null, 'the exact old roster authorization is not renewable after peer revocation');
    active = false;
    assert.deepEqual(await receiver.readNickname(), { status: 'unavailable' });
    assert.equal(await acquire(mainAuthority, 'sender'), null);
    console.log('PASS exact same-profile own device nickname sync with native Signal, separate SQLCipher stores and a disposable scoped ' +
      (input ? 'pinned Go HTTPS Relay mailbox' : 'local mailbox'));
  } finally {
    mailbox?.close?.();
    for (const party of parties) {
      try { await party.storage.close(); } finally { party.key.fill(0); }
    }
  }
}

async function cleanup() {
  for (const name of ['writer', 'replica']) {
    const target = path.resolve(directory, name);
    assert.equal(path.dirname(target), path.resolve(directory));
    await rm(target, { recursive: true, force: true });
  }
}

app.whenReady().then(exercise).finally(cleanup).then(() => app.exit(0), error => {
  console.error(error.stack);
  app.exit(1);
});
