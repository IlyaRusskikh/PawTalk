import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, rmdir } from 'node:fs/promises';
import https from 'node:https';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import signalBinding from '../electron/dm-signal-binding.cjs';
import { decodeDMProfileEnvelope } from '../electron/dm-profile-envelope.cjs';
import { outgoingAcceptanceKey } from '../electron/dm-outgoing-history.cjs';
import { openRelayMailbox } from '../electron/dm-relay-mailbox.cjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { createNativeFriendsProfileOutbox } from '../electron/friends-native-profile-outbox.cjs';
import { nativeInteractiveScope } from '../electron/friends-native-interactive-scope.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { fixtureTLS } from './dm-relay-roster-publication-client.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1');
const deviceId = id('2');
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const peerId = friendsProfileIdForRoot(peerRoot);
const first = id('3');
const second = id('4');
const rosterHead = id('5');
const localRosterHead = id('8');
const route = { relayId: id('a'), generationId: id('b'), origin: 'https://relay.pawtalk.net', tlsFingerprint: id('c') };
const details = { nickname: 'Test friend', bio: 'Two lines\nfor a contact', customStatus: '', avatar: null };
const unavailable = { status: 'unavailable' };
const queued = { status: 'staged', revision: 1, delivery: 'queued' };
const namespaces = { publication: 'dm-friends-profile-outbox', packet: 'dm-friends-profile-ciphertext' };

function openStorage(file, hooks = {}) {
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT');
  const get = db.prepare('SELECT value FROM records WHERE key = ?');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  const put = db.prepare('INSERT OR REPLACE INTO records VALUES (?, ?)');
  const remove = db.prepare('DELETE FROM records WHERE key = ?');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); },
    commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, bytes, insertOnly) {
      (insertOnly ? insert : put).run(key, bytes);
      hooks.afterPut?.(key);
    },
    remove(key) { remove.run(key); },
    close() { db.close(); },
  }, profileId);
}

function fixture(storage, selectedRoute = route) {
  let currentStorage = storage;
  const state = { time: 100, allowed: true, calls: [], leaseReads: [], rejection: null, selectionRevision: 1, localRosterHead };
  const signal = new AbortController().signal;
  const leases = new Map([first, second].map((peerDeviceId, index) => {
    const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, index + 10)]).toString('base64url');
    return [peerDeviceId, { pin, routeBinding: { digest: id(index ? 'f' : 'e'), sendRevision: 2, receiveRevision: 3 } }];
  }));
  class PublicKey {
    static deserialize(bytes) { return new PublicKey(bytes); }
    constructor(bytes) { this.bytes = Buffer.from(bytes); }
    serialize() { return Buffer.from(this.bytes); }
  }
  class PrivateKey {
    serialize() { return Buffer.alloc(32, 21); }
  }
  class SignalStore {}
  const api = { PublicKey, PrivateKey,
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
    CiphertextMessageType: { Whisper: 2, PreKey: 3 }, SessionStore: SignalStore, IdentityKeyStore: SignalStore,
    PreKeyStore: SignalStore, SignedPreKeyStore: SignalStore, KyberPreKeyStore: SignalStore,
    async signalEncrypt(plaintext, remote, local, sessions, identity) {
      const peerDeviceId = remote.name().slice(peerId.length + 1);
      assert.equal(local.name(), `${profileId}.${deviceId}`);
      assert.ok(leases.has(peerDeviceId));
      assert.equal(await identity.getLocalRegistrationId(), 7);
      const decoded = JSON.parse(plaintext.toString());
      const address = { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId,
        recipientDeviceId: peerDeviceId, envelopeId: decoded.envelopeId };
      const { originAuthorization, recipientAuthorization } = nativeInteractiveScope({ context: {
        localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId, route: selectedRoute },
      routeBinding: leases.get(peerDeviceId).routeBinding }, true);
      const body = decodeDMProfileEnvelope(address, plaintext, { originAuthorization, recipientAuthorization, maxPayloadBytes: 4096 },
        decoded.version === 2);
      state.calls.push({ body, address });
      await sessions.saveSession(remote, { serialize: () => Buffer.of(state.calls.length) });
      if (state.revokeAfterEncrypt === peerDeviceId) state.allowed = false;
      const packet = createHash('sha256').update(plaintext).digest();
      return { type: () => state.rejection === peerDeviceId ? 3 : 2, serialize: () => packet };
    },
  };
  const outboxFactory = contactPresence => createNativeFriendsProfileOutbox({
    api, devices: { get: async () => ({ profileId, deviceId }) }, ttlMs: 200, pageLimit: 1, maxPendingEnvelopes: 2,
    maxPayloadBytes: 4096, clock: () => state.time, contactPresence,
    supportsPeer: permission => permission.peerDeviceId !== state.unsupportedDevice,
    async withRecipients(input, work) {
      assert.equal(input.storage, currentStorage);
      assert.equal(input.expectedPairRevision, 1);
      assert.equal(input.friendSinceMs, 70);
      assert.equal(input.reconcileMissing, false);
      return input.requireCurrent() ? work({ localDeviceId: deviceId, selectionRevision: state.selectionRevision, rosterHead, route: selectedRoute,
        localRosterHead: state.localRosterHead,
        targets: [...leases.entries()].reverse().map(([peerDeviceId, lease]) => ({ peerDeviceId, expiresAtMs: 400, ...lease })),
        requireCurrent: () => state.allowed, verifyTargets: async () => !state.unverified }) : null;
    },
    async acquireRoute(input) {
      state.leaseReads.push(input);
      const picked = leases.get(input.peerDeviceId);
      const mailbox = state.openMailbox ? await state.openMailbox() : {};
      let entries = 0;
      return { ...picked, expiresAtMs: 400, requireCurrent: input.requireCurrent, withCurrent: work => {
        if (++entries === 2) {
          if (state.revokeAtHandoff) state.allowed = false;
          state.onHandoff?.();
        }
        return work();
      },
        context: { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId: input.peerDeviceId,
          route: selectedRoute, selectionRevision: state.selectionRevision, pairRevision: 1, friendSinceMs: 70 },
        localRosterHead: state.localRosterHead, peerDevice: { rosterHead }, mailbox, release: mailbox.close };
    },
  });
  const scope = () => ({ storage: currentStorage, profileId, peerId, pairRevision: 1, friendSinceMs: 70, signal,
    requireCurrent: () => state.allowed });
  const publication = { operationId: '1'.repeat(32), expectedRevision: 0, details };
  async function prepare() {
    await storage.transaction(tx => signalBinding.provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 7 }, new PrivateKey()));
    const friends = new FriendsPairStore({ storage, localProfileId: profileId });
    assert.equal(await friends.compareAndSetPair(profileId, peerId, null, { peerRoot, peerTrust: 'tofu', pair: {
      localProfileId: profileId, peerProfileId: peerId, blocked: false, closedThroughMs: 0, revision: 1,
      changedAtMs: 70, friendSinceMs: 70, requests: [{ requestId: id('6'), requestDigest: id('7'),
        senderProfileId: profileId, recipientProfileId: peerId, issuedAtMs: 50, expiresAtMs: 480, status: 'accepted' }],
    } }), true);
  }
  function packets() {
    return currentStorage.transaction(async tx => {
      const reservation = await tx.getState(namespaces.publication, `${profileId}.${deviceId}.${peerId}`);
      if (!reservation) return [];
      return Promise.all(JSON.parse(reservation).targets.map(async ({ deviceId: recipientDeviceId, envelopeId }) => {
        const address = { senderProfileId: profileId, senderDeviceId: deviceId,
          recipientProfileId: peerId, recipientDeviceId, envelopeId };
        return { address, bytes: await tx.getState(namespaces.packet, outgoingAcceptanceKey(address)) };
      }));
    });
  }
  return { outboxFactory, state, leases, scope, publication, prepare, packets, replaceStorage: next => { currentStorage = next; } };
}

test('a contact presence lane withholds invisible work and rechecks the approved privacy policy before opening transport', async t => {
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-contact-presence-outbox-'));
  const file = path.join(directory, 'test.sqlite');
  const storage = openStorage(file);
  t.after(async () => { await storage.close(); await rm(file, { force: true }); await rmdir(directory); });
  const f = fixture(storage);
  await f.prepare();
  let policy = { revision: 1, mode: 'available', shareLastActivity: true };
  const signedPublisher = { version: 1, profileId, writerDeviceId: deviceId, rosterHead, epoch: 1, previous: null, minimumRevision: 1,
    validFromMs: 90, validUntilMs: 390, signature: Buffer.alloc(64, 1).toString('base64url') };
  const contact = f.outboxFactory({ open: ({ deviceId: actualWriter }) => {
    assert.equal(actualWriter, deviceId);
    return { current: () => true, publisherProofs: [signedPublisher], readPolicy: () => policy,
      readLastActivity(confirmed) { assert.deepEqual(confirmed, policy); return 95; } };
  } });
  const stage = (operationId, expectedRevision) => contact.stage({ ...f.scope(), operationId: operationId.repeat(32), expectedRevision });
  assert.deepEqual(await stage('1', 0), queued);
  assert.equal(f.state.calls.length, 2);
  assert.ok(f.state.calls.every(({ body }) => body.presence.lastActivityAtMs === 95 && !body.details));
  assert.deepEqual(await f.outboxFactory().readProgress(f.scope()), { status: 'ready', revision: 0, delivery: 'none' });

  policy = { revision: 2, mode: 'invisible', shareLastActivity: false };
  assert.deepEqual(await stage('2', 1), unavailable);
  assert.deepEqual(await contact.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.deepEqual(f.state.leaseReads, []);
  assert.equal(f.state.calls.length, 2);

  policy = { revision: 3, mode: 'away', shareLastActivity: false };
  f.state.time++;
  assert.deepEqual(await stage('3', 1), { ...queued, revision: 2 });
  for (const { body } of f.state.calls.slice(2)) {
    assert.equal(body.presence.lastActivityAtMs, null);
    assert.equal(body.presence.shareLastActivity, false);
  }
  f.state.time++;
  assert.deepEqual(await stage('3', 1), { status: 'already-staged', revision: 2, delivery: 'queued' });
  assert.equal(f.state.calls.length, 4, 'exact retries do not encrypt again');
});

test('profile publication stages one revision atomically for all proven targets and reuses exact bytes after reopening', async t => {
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-profile-outbox-'));
  const file = path.join(directory, 'test.sqlite');
  let storage = openStorage(file);
  t.after(async () => { await storage.close(); await rm(file, { force: true }); await rmdir(directory); });
  const f = fixture(storage);
  await f.prepare();
  let outbox = f.outboxFactory();
  const stage = value => outbox.stage({ ...f.scope(), ...f.publication, ...value });
  assert.deepEqual(await outbox.readProgress(f.scope()), { status: 'ready', revision: 0, delivery: 'none' });
  f.state.unsupportedDevice = second;
  assert.deepEqual(await stage(), unavailable);
  f.state.unsupportedDevice = undefined;
  f.state.unverified = true;
  assert.deepEqual(await stage(), unavailable);
  f.state.unverified = false;
  assert.equal(f.state.calls.length, 0);
  f.state.rejection = second;
  await assert.rejects(stage(), /established Signal session/);
  assert.deepEqual(await f.packets(), []);
  await storage.transaction(async tx => {
    assert.equal(await tx.getState('session', `${profileId}.${deviceId}:${peerId}.${first}`), null);
  });
  f.state.rejection = null;
  f.state.revokeAfterEncrypt = second;
  assert.deepEqual(await stage(), unavailable);
  assert.deepEqual(await f.packets(), []);
  f.state.revokeAfterEncrypt = null;
  f.state.allowed = true;
  f.state.calls.length = 0;
  assert.deepEqual(await stage(), queued);
  assert.deepEqual(f.state.calls.map(({ address, body }) => [address.recipientDeviceId, body]), [
    [first, { revision: 1, details }], [second, { revision: 1, details }],
  ]);
  const prepared = await f.packets();
  assert.equal(prepared.length, 2);
  assert.notDeepEqual(prepared[0].bytes, prepared[1].bytes);
  await storage.close();
  storage = openStorage(file);
  f.replaceStorage(storage);
  outbox = f.outboxFactory();
  assert.deepEqual(await stage(), { ...queued, status: 'already-staged' });
  assert.deepEqual(await f.packets(), prepared);
  assert.equal(f.state.calls.length, 2);
  assert.deepEqual(await stage({ details: { ...details, presence: 'available' } }), unavailable);
  assert.deepEqual(await stage({ details: { ...details, nickname: 'Changed' } }), unavailable);
  f.state.selectionRevision++;
  assert.deepEqual(await stage(), unavailable);
  assert.deepEqual(await f.packets(), prepared);
  f.state.selectionRevision--;
  assert.deepEqual(await stage({ operationId: '2'.repeat(32) }), unavailable);
  assert.deepEqual(await stage({ operationId: '2'.repeat(32), expectedRevision: 1 }),
    { status: 'staged', revision: 2, delivery: 'queued' });
  assert.deepEqual(await stage(), unavailable);
  const newest = await f.packets();
  assert.equal(newest.length, 2);
  await storage.transaction(async tx => {
    for (const { address } of prepared) assert.equal(await tx.getState(namespaces.packet, outgoingAcceptanceKey(address)), null);
    for (const { address } of newest) await tx.putState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address), Buffer.of(1));
  });
  assert.deepEqual(await outbox.readProgress(f.scope()), { status: 'ready', revision: 2, delivery: 'relay-accepted' });
  assert.deepEqual(await outbox.processPage({ ...f.scope(), after: null }), { retry: false, nextAfter: null });
  assert.equal(f.state.leaseReads.length, 0, 'already accepted packets must not need another route');
});

test('the sender never touches a transport when the protected route revision or peer capability changes', async t => {
  const storage = openStorage(':memory:');
  t.after(() => storage.close());
  const f = fixture(storage);
  await f.prepare();
  const outbox = f.outboxFactory();
  assert.deepEqual(await outbox.stage({ ...f.scope(), ...f.publication }), queued);
  f.state.selectionRevision++;
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: true, nextAfter: null });
  f.state.selectionRevision--;
  f.leases.get(first).routeBinding.digest = id('8');
  f.state.unsupportedDevice = second;
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: true, nextAfter: null });
  assert.deepEqual(f.state.leaseReads.map(({ peerDeviceId }) => peerDeviceId), [first, second, first, second]);
  assert.deepEqual(await outbox.readProgress(f.scope()), { status: 'ready', revision: 1, delivery: 'queued' });
  f.state.time = 301;
  assert.deepEqual(await outbox.readProgress(f.scope()), { status: 'ready', revision: 1, delivery: 'expired' });
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.equal(f.state.leaseReads.length, 4);
});

// Local pinned TLS with a disposable certificate, using the real mailbox
// handshake, guarded HTTP write, and protected acceptance marker.
async function relay(t) {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const size = body.length;
    const length = size < 128 ? [size] : size < 256 ? [0x81, size] : [0x82, size >> 8, size & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const seq = (...parts) => der(0x30, ...parts);
  const subject = seq(der(0x31, seq(der(6, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from('PawTalk fixture')))));
  const algorithm = seq(der(6, Buffer.from('2a8648ce3d040302', 'hex')));
  const validity = seq(der(0x18, Buffer.from('20200101000000Z')), der(0x18, Buffer.from('20990101000000Z')));
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tbs = seq(der(0xa0, der(2, Buffer.of(2))), der(2, Buffer.of(1)), algorithm, subject, validity, subject,
    publicKey.export({ type: 'spki', format: 'der' }));
  const certificate = seq(tbs, algorithm, der(3, Buffer.of(0), sign('sha256', tbs, privateKey)));
  const cert = '-----BEGIN CERTIFICATE-----\n' + certificate.toString('base64').match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
  const tlsFingerprint = createHash('sha256').update(certificate).digest('hex');
  const selectedRoute = { ...route, tlsFingerprint };
  const expected = { fingerprint: tlsFingerprint, relayId: route.relayId, generationId: route.generationId,
    profileId, deviceId, rosterHead, scopes: 12 };
  const { fingerprint, ...claims } = expected;
  const nonce = id('9');
  const signature = Buffer.alloc(64, 2).toString('base64url');
  const credential = 'ptrel1.' + Buffer.alloc(32, 7).toString('base64url');
  const challenge = { ...claims, runtimeId: '9'.repeat(32), nonce, issuedMs: 100, expiresMs: 390 };
  const seen = [];
  const sockets = new Set();
  let failure;
  const server = https.createServer({ key: privateKey.export({ type: 'pkcs8', format: 'pem' }), cert,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'] }, async (request, response) => {
    function reply(object) {
      const payload = Buffer.from(JSON.stringify(object));
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': payload.length });
      response.end(payload);
    }
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const data = JSON.parse(Buffer.concat(chunks));
      assert.equal(request.url, '/api/dm/v1/mailbox');
      if (data.op === 'begin') reply({ challenge });
      else if (data.op === 'finish') {
        assert.deepEqual(data, { op: 'finish', nonce, signature });
        reply({ credential });
      } else {
        assert.equal(data.op, 'submit');
        assert.equal(request.headers.authorization, 'Bearer ' + credential);
        seen.push(data);
        if (seen.length === 1) response.destroy();
        else reply({ sequence: '1' });
      }
    } catch (error) {
      failure = error;
      response.destroy();
    }
  });
  server.on('secureConnection', socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
    assert.equal(failure, undefined);
  });
  const openTLS = fixtureTLS({ origin: 'https://127.0.0.1:' + server.address().port, certPem: cert },
    route.origin, tlsFingerprint, { pinOnly: true });
  return { selectedRoute, seen, open: () => openRelayMailbox({ origin: route.origin, expected, openTLS,
    async signChallenge(input) { assert.deepEqual(input.challenge, challenge); return { nonce, signature }; } }) };
}

test('authenticated profile upload retries identical ciphertext after a lost reply and settles per-device acceptance', async t => {
  const remote = await relay(t);
  const storage = openStorage(':memory:');
  t.after(() => storage.close());
  const f = fixture(storage, remote.selectedRoute);
  f.state.openMailbox = remote.open;
  await f.prepare();
  let outbox = f.outboxFactory();
  assert.deepEqual(await outbox.stage({ ...f.scope(), ...f.publication }), queued);
  const prepared = await f.packets();
  f.state.revokeAtHandoff = true;
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.equal(remote.seen.length, 0, 'foreground lost at protected handoff must not start an HTTPS submit');
  f.state.allowed = true;
  f.state.revokeAtHandoff = false;
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: true, nextAfter: null });
  assert.equal(remote.seen.length, 2);
  assert.deepEqual(await outbox.readProgress(f.scope()), { status: 'ready', revision: 1, delivery: 'queued' });
  outbox = f.outboxFactory();
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.equal(remote.seen.length, 3);
  assert.deepEqual(remote.seen[0], remote.seen[2]);
  for (const { address, bytes } of prepared) {
    const submitted = remote.seen.find(item => item.recipientDeviceId === address.recipientDeviceId);
    assert.equal(submitted.recipientId, peerId);
    assert.equal(submitted.envelopeId, address.envelopeId);
    assert.equal(submitted.ciphertext, bytes.toString('base64'));
    assert.equal(submitted.routeRevision, 2);
  }
  assert.equal(f.state.calls.length, 2, 'the encrypted retry must not touch Signal state');
  assert.deepEqual(await outbox.readProgress(f.scope()), { status: 'ready', revision: 1, delivery: 'relay-accepted' });
  assert.deepEqual(await outbox.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.equal(remote.seen.length, 3);
});

test('aggregate contact activity needs exact local roster evidence, caps disclosure, and retries exact prepared bytes', async t => {
  const remote = await relay(t);
  const storage = openStorage(':memory:');
  t.after(() => storage.close());
  const f = fixture(storage, remote.selectedRoute);
  f.state.openMailbox = remote.open;
  await f.prepare();
  let activity = { status: 'unavailable' };
  let policy = { revision: 1, mode: 'available', shareLastActivity: true };
  const signedPublisher = { version: 1, profileId, writerDeviceId: deviceId, rosterHead: localRosterHead, epoch: 1,
    previous: null, minimumRevision: 1, validFromMs: 90, validUntilMs: 390, signature: Buffer.alloc(64, 1).toString('base64url') };
  const open = () => ({ current: () => true, publisherProofs: [signedPublisher], readPolicy: () => policy,
    readLastActivity() { assert.fail('opted-in aggregate must never use legacy activity'); },
    async readActivity(_tx, scope) {
      assert.equal(scope.localRosterHead, localRosterHead);
      assert.equal(scope.requireCurrent(), true);
      return activity;
    } });
  let contact = f.outboxFactory({ open });
  const stage = (operationId, expectedRevision) => contact.stage({ ...f.scope(), operationId: operationId.repeat(32), expectedRevision });
  assert.deepEqual(await stage('1', 0), unavailable);
  activity = { status: 'offline', expiresAtMs: 145 };
  assert.deepEqual(await stage('1', 0), unavailable);
  const snapshot = { status: 'away', expiresAtMs: 145, lastActivityAtMs: 95 };
  activity = snapshot;
  f.state.localRosterHead = rosterHead;
  assert.deepEqual(await stage('1', 0), unavailable);
  f.state.localRosterHead = localRosterHead;
  assert.deepEqual(await stage('1', 0), queued);
  assert.deepEqual(await contact.readProgress({ ...f.scope(), includeLiveDeadline: true }),
    { status: 'ready', revision: 1, delivery: 'queued', liveUntilMs: 145 });
  for (const { body } of f.state.calls) {
    assert.equal(body.presence.expiresAtMs, 145);
    assert.equal(body.presence.mode, 'available', 'dynamic evidence must not equivocate about confirmed mode');
    assert.equal(body.presence.lastActivityAtMs, 95);
  }
  f.state.time++;
  assert.deepEqual(await stage('1', 0), { status: 'already-staged', revision: 1, delivery: 'queued' });
  assert.deepEqual(await stage('4', 1), { status: 'already-staged', revision: 1, delivery: 'queued' });

  f.state.onHandoff = () => { activity = { status: 'unavailable' }; };
  await contact.processPage(f.scope());
  assert.equal(remote.seen.length, 0, 'loss of activity before protected handoff must not submit ciphertext');
  f.state.onHandoff = undefined;
  activity = snapshot;
  f.state.localRosterHead = rosterHead;
  await contact.processPage(f.scope());
  assert.equal(remote.seen.length, 0, 'changed local roster cannot authorize a prepared aggregate packet');
  f.state.localRosterHead = localRosterHead;
  assert.deepEqual(await contact.processPage({ ...f.scope(), onlyPeers: [profileId] }), { retry: false, nextAfter: null });
  assert.equal(remote.seen.length, 0, 'the urgent page considers only its protected staged peer');
  assert.deepEqual(await contact.processPage({ ...f.scope(), after: peerId }), { retry: false, nextAfter: null });
  assert.deepEqual(await contact.processPage({ ...f.scope(), onlyPeers: [peerId] }), { retry: true, nextAfter: null });
  assert.equal(remote.seen.length, 2);
  assert.deepEqual(await stage('5', 1), { status: 'already-staged', revision: 1, delivery: 'queued' });
  contact = f.outboxFactory({ open });
  assert.deepEqual(await contact.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.equal(remote.seen.length, 3);
  assert.deepEqual(remote.seen[2], remote.seen[0]);
  assert.ok(remote.seen.every(item => item.expiresAtMs === 145));
  assert.equal(f.state.calls.length, 2, 'prepared aggregate retry must not advance Signal state');
  assert.deepEqual(await stage('6', 1), { status: 'already-staged', revision: 1, delivery: 'relay-accepted' });
  assert.deepEqual(await contact.readProgress({ ...f.scope(), includeLiveDeadline: true }),
    { status: 'ready', revision: 1, delivery: 'relay-accepted', liveUntilMs: 145 });

  policy = { revision: 2, mode: 'dnd', shareLastActivity: false };
  assert.deepEqual(await stage('2', 1), { ...queued, revision: 2 });
  for (const { body } of f.state.calls.slice(2)) {
    assert.equal(body.presence.mode, 'dnd');
    assert.equal(body.presence.lastActivityAtMs, null);
  }
  f.state.time = 145;
  assert.deepEqual(await contact.readProgress({ ...f.scope(), includeLiveDeadline: true }),
    { status: 'ready', revision: 2, delivery: 'expired' });
  assert.deepEqual(await stage('3', 2), unavailable);
  assert.deepEqual(await contact.processPage(f.scope()), { retry: false, nextAfter: null });
  assert.equal(remote.seen.length, 3, 'expiry excludes an old queued publication');
});

test('aggregate contact expiry survives reopen and clock rollback without losing the publication revision', async t => {
  for (const observer of ['progress', 'worker scan', 'stage without evidence', 'rolled-back stage', 'protected handoff']) {
    await t.test(observer, async t => {
      const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-contact-expiry-'));
      const file = path.join(directory, 'test.sqlite');
      const hooks = {};
      let storage = openStorage(file, hooks);
      t.after(async () => { await storage.close(); await rm(directory, { recursive: true, force: true }); });
      const remote = observer === 'protected handoff' ? await relay(t) : null;
      const f = fixture(storage, remote?.selectedRoute);
      if (remote) f.state.openMailbox = remote.open;
      await f.prepare();
      const initialActivity = { status: 'available', expiresAtMs: 145, lastActivityAtMs: 95 };
      let activity = initialActivity;
      const signedPublisher = { version: 1, profileId, writerDeviceId: deviceId, rosterHead: localRosterHead, epoch: 1,
        previous: null, minimumRevision: 1, validFromMs: 90, validUntilMs: 390, signature: Buffer.alloc(64, 1).toString('base64url') };
      const open = () => ({ current: () => true, publisherProofs: [signedPublisher],
        readPolicy: () => ({ revision: 1, mode: 'available', shareLastActivity: true }), readActivity: () => activity });
      let contact = f.outboxFactory({ open });
      const stage = (operationId, expectedRevision) => contact.stage({ ...f.scope(), operationId: operationId.repeat(32), expectedRevision });
      const expired = { status: 'ready', revision: 1, delivery: 'expired' };
      assert.deepEqual(await stage('1', 0), queued);

      f.state.time = remote || observer === 'rolled-back stage' ? 144 : 155;
      if (observer === 'progress') assert.deepEqual(await contact.readProgress(f.scope()), expired);
      else if (observer === 'stage without evidence') {
        activity = { status: 'unavailable' };
        assert.deepEqual(await stage('2', 1), unavailable);
      } else if (observer === 'rolled-back stage') {
        activity = { status: 'available', expiresAtMs: 150, lastActivityAtMs: 140 };
        hooks.afterPut = key => {
          if (key.startsWith('state.dm-contact-presence-pending.')) f.state.time = 155;
        };
        assert.deepEqual(await stage('2', 1), unavailable);
        assert.equal(f.state.calls.length, 4, 'both replacement packets are prepared before the transaction aborts');
      } else {
        if (remote) f.state.onHandoff = () => { f.state.time = 155; };
        await contact.processPage(f.scope());
        if (remote) assert.equal(remote.seen.length, 0, 'expiry at the protected handoff prevents upload');
        f.state.onHandoff = undefined;
      }

      await storage.close();
      storage = openStorage(file);
      f.replaceStorage(storage);
      contact = f.outboxFactory({ open });
      f.state.time = 140;
      activity = initialActivity;
      assert.deepEqual(await contact.readProgress(f.scope()), expired);
      const leaseReads = f.state.leaseReads.length;
      assert.deepEqual(await contact.processPage(f.scope()), { retry: false, nextAfter: null });
      assert.equal(f.state.leaseReads.length, leaseReads);
      assert.deepEqual(await stage('1', 0), unavailable);
      activity = { status: 'available', expiresAtMs: 210, lastActivityAtMs: 130 };
      assert.deepEqual(await stage('2', 1), unavailable);

      f.state.time = 155;
      activity.lastActivityAtMs = 146;
      assert.deepEqual(await stage('2', 1), { ...queued, revision: 2 });
      f.state.time = 154;
      assert.deepEqual(await contact.readProgress(f.scope()), unavailable);
      assert.deepEqual(await contact.processPage(f.scope()), { retry: false, nextAfter: null });
      assert.equal(f.state.leaseReads.length, leaseReads);
      assert.deepEqual(await stage('3', 2), unavailable);
      assert.equal(f.state.calls.length, observer === 'rolled-back stage' ? 6 : 4,
        'clock rollback never triggers an extra preparation');
    });
  }
});
