import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import https from 'node:https';
import test from 'node:test';
import tls from 'node:tls';
import binding from '../electron/dm-signal-binding.cjs';
import admissionsModule from '../electron/friends-relay-admissions.cjs';
import localAdmissionsModule from '../electron/friends-local-relay-admissions.cjs';
import capabilityModule from '../electron/friends-relay-capabilities.cjs';
import localRouteModule from '../electron/friends-local-relay-route.cjs';
import receiverModule from '../electron/friends-native-first-contact-receiver.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import roots from '../electron/friends-root-public.cjs';

const { provisionDMSignalIdentity } = binding;
const { FriendsRelayAdmissions } = admissionsModule;
const { createLocalRelayEnrollmentAdmissions } = localAdmissionsModule;
const { probeTemporaryRoomEnrollment, friendsRelayCapabilityFeatures } = capabilityModule;
const { acquireTemporaryRoomRoute } = localRouteModule;
const { createNativeFriendsFirstContactReceiver } = receiverModule;
const { saveFirstContactReturnFromTransaction } = returnState;
const { friendsProfileIdForRoot } = roots;
const id = char => char.repeat(64);

function testStorage() {
  let rows = new Map();
  return { async transaction(work, beforeCommit) {
    const draft = new Map(rows);
    const key = (namespace, name) => namespace + ':' + name;
    const result = await work({
      getState(namespace, name) {
        const value = draft.get(key(namespace, name));
        return value ? Buffer.from(value) : null;
      },
      putState(namespace, name, value) { draft.set(key(namespace, name), Buffer.from(value)); },
      insertState(namespace, name, value) {
        assert(!draft.has(key(namespace, name)));
        this.putState(namespace, name, value);
      },
    });
    beforeCommit?.();
    rows = draft;
    return result;
  } };
}

test('ordinary first contact without lifecycle signing still serves admitted routes fairly', async () => {
  const profileId = id('a');
  const deviceId = id('b');
  const clock = () => 1_000_000;
  const expiresAtMs = clock() + 1000;
  const requireCurrent = () => true;
  const storage = testStorage();
  await storage.transaction(tx => provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
    { serialize: () => Buffer.of(1) }));
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  for (const relayId of [id('1'), id('2')]) {
    const result = { origin: 'https://relay.pawtalk.net', relayId, generationId: id('3'), fingerprint: id('4'),
      grantId: id('5'), profileId, deviceId, expiresAtMs };
    assert.equal((await admissions.save({ result, expectedRevision: 0, requireCurrent })).status, 'saved');
  }
  const roster = { rosterHead: id('e'), deviceKey: 'fixture-device-key', expiresAtMs };
  const opened = [];
  const closed = [];
  const calls = [];
  const receiver = await createNativeFriendsFirstContactReceiver({ storage, profileId, clock, requireCurrent,
    identity: { get: async () => ({ profileId, profileKey: 'fixture-root' }) },
    devices: { get: async () => ({ profileId, deviceId, deviceKey: roster.deviceKey }) },
    rosters: { readStoredProof: async () => ({}), readCurrentDevice: async () => roster },
    async openMailbox({ expected }) {
      opened.push(expected.relayId);
      assert.equal(expected.scopes, 2);
      return { relayId: expected.relayId, close() { closed.push(expected.relayId); } };
    },
    async processPage({ mailbox, cursor, onCommitted, recordLifecycleOrigin }) {
      assert.equal(recordLifecycleOrigin, undefined);
      calls.push({ relay: mailbox.relayId, cursor });
      if (mailbox.relayId === id('1')) return { nextCursor: id('6'), ackDeferred: 0 };
      onCommitted();
      return { nextCursor: null, ackDeferred: 0 };
    },
  });
  try {
    for (let page = 0; page < 4; page++) assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(await receiver.poll(), { committed: 1, more: false });
    assert.deepEqual(opened, [id('1'), id('2')]);
    assert.deepEqual(closed, opened);
    assert.deepEqual(calls.map(call => call.cursor), [null, id('6'), id('6'), id('6'), null]);
  } finally {
    receiver.close();
  }
});

test('pinned stock receiver stages a generic early opaque event without transport ACK', async () => {
  const profileId = id('a'), deviceId = id('b'), senderId = id('c'), senderDeviceId = id('d');
  const storage = testStorage();
  await storage.transaction(tx => provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
    { serialize: () => Buffer.of(1) }));
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'), fingerprint: id('3'),
    grantId: id('4'), profileId, deviceId, expiresAtMs: 1_100_000 };
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock: () => 1_000_000 });
  assert.equal((await admissions.save({ result: route, expectedRevision: 0,
    requireCurrent: () => true })).status, 'saved');
  const calls = [];
  const stages = [];
  const receiver = await createNativeFriendsFirstContactReceiver({ storage, profileId,
    clock: () => 1_000_000, requireCurrent: () => true,
    diagnose: (...args) => stages.push(args),
    identity: { get: async () => ({ profileId, profileKey: 'fixture-root' }) },
    devices: { get: async () => ({ profileId, deviceId }) },
    rosters: { readStoredProof: async () => null },
    async acquireRoute() { return { rosterHead: id('5'), expiresAtMs: route.expiresAtMs,
      requireCurrent: () => true, withCurrent: work => work(() => true),
      signChallenge: () => Buffer.of(1), release() {} }; },
    async openMailbox() { return {
      supportsPreacceptEvents: true, close() {},
      async pendingOpaqueFriendEvents(cursor) {
        calls.push(['list', cursor]);
        return { items: [{ senderId, senderDeviceId, requestId: id('e'),
          eventId: id('f'), expiresAtMs: 1_050_000 }], nextCursor: null };
      },
      async fetchOpaqueFriendEvent(input) {
        calls.push(['fetch', input.envelopeId]);
        return { ciphertext: Buffer.of(2, 8), expiresAtMs: 1_050_000 };
      },
      async ackOpaqueFriendEvent() { assert.fail('transport ACK before application receipt'); },
    }; },
    async processPage() { return { nextCursor: null, ackDeferred: 0 }; },
  });
  try {
    assert.deepEqual(await receiver.poll(), { committed: 0, more: false });
    assert.deepEqual(calls, [['list', null], ['fetch', id('f')]], JSON.stringify(stages));
    const staged = await storage.transaction(tx => tx.getState('friends-first-contact-v2-stage',
      [profileId, deviceId, senderId].join('.')));
    assert.equal(JSON.parse(staged.toString()).requestId, id('e'));
  } finally { receiver.close(); }
});

test('known preaccept item releases its first-contact connection before exact stock receipt action', async () => {
  const profileId = id('a'), deviceId = id('b');
  const peerRoot = Buffer.alloc(32, 7).toString('base64url');
  const senderId = friendsProfileIdForRoot(peerRoot), senderDeviceId = id('c'), requestId = id('d');
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'),
    tlsFingerprint: id('3') };
  const storage = testStorage();
  await storage.transaction(async tx => {
    await provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
      { serialize: () => Buffer.of(1) });
    await saveFirstContactReturnFromTransaction(tx, { direction: 'incoming', localProfileId: profileId,
      localDeviceId: deviceId, peerProfileId: senderId, peerDeviceId: senderDeviceId,
      requestId, requestDigest: id('e'), expiresAtMs: 1_050_000, peerRoot,
      peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 8)]).toString('base64url'), route });
  });
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock: () => 1_000_000 });
  assert.equal((await admissions.save({ result: { origin: route.origin, relayId: route.relayId,
    generationId: route.generationId, fingerprint: route.tlsFingerprint,
    grantId: id('4'), profileId, deviceId, expiresAtMs: 1_050_000 }, expectedRevision: 0,
    requireCurrent: () => true })).status, 'saved');
  const events = [];
  const controller = new AbortController();
  const receiver = await createNativeFriendsFirstContactReceiver({ storage, profileId,
    signal: controller.signal, clock: () => 1_000_000, requireCurrent: () => true,
    identity: { get: async () => ({ profileId, profileKey: 'fixture-root' }) },
    devices: { get: async () => ({ profileId, deviceId }) },
    rosters: { readStoredProof: async () => null },
    async acquireRoute() { return { rosterHead: id('5'), expiresAtMs: 1_050_000,
      requireCurrent: () => true, withCurrent: work => work(() => true),
      signChallenge: () => Buffer.of(1), release() {} }; },
    async openMailbox() { return { supportsPreacceptEvents: true,
      close() { events.push('closed'); },
      async pendingOpaqueFriendEvents() { return { items: [{ senderId, senderDeviceId,
        requestId, eventId: id('f'), expiresAtMs: 1_040_000 }], nextCursor: null }; },
      async fetchOpaqueFriendEvent() { assert.fail('known request must use protected exact action'); },
    }; },
    async processPage() { return { nextCursor: null, ackDeferred: 0 }; },
    async receivePreacceptEvent(input) {
      assert.equal(input.pending.requestId, requestId);
      assert.equal(input.pending.eventId, id('f'));
      events.push('exact-action');
      return { status: 'unavailable' };
    },
  });
  try {
    assert.deepEqual(await receiver.poll(), { committed: 0, more: false });
    assert.deepEqual(events, ['closed', 'exact-action']);
    assert.equal(await storage.transaction(tx => tx.getState('friends-first-contact-v2-stage',
      [profileId, deviceId, senderId].join('.'))), null);
  } finally { receiver.close(); }
});

test('a failed ordinary prekey publication retries on the same open cursor without a busy loop', async () => {
  const profileId = id('a'), deviceId = id('b');
  let now = 1_000_000;
  const clock = () => now;
  const storage = testStorage();
  await storage.transaction(tx => provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
    { serialize: () => Buffer.of(1) }));
  const route = { origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('3'), fingerprint: id('4'),
    grantId: id('5'), profileId, deviceId, expiresAtMs: now + 120_000 };
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  assert.equal((await admissions.save({ result: route, expectedRevision: 0, requireCurrent: () => true })).status, 'saved');
  const roster = { rosterHead: id('e'), deviceKey: 'fixture-device-key', expiresAtMs: route.expiresAtMs };
  const published = [];
  const receiver = await createNativeFriendsFirstContactReceiver({ storage, profileId, clock, requireCurrent: () => true,
    identity: { get: async () => ({ profileId, profileKey: 'fixture-root' }) },
    devices: { get: async () => ({ profileId, deviceId, deviceKey: roster.deviceKey }) },
    rosters: { readStoredProof: async () => ({}), readCurrentDevice: async () => roster },
    ordinaryPreKeys: { lifetimeMs: 90_000, pairsPerRelay: 1 },
    async publishPreKey({ route: selected }) {
      assert.equal(selected.relayId, route.relayId);
      published.push(now);
      return published.length !== 1;
    },
    async openMailbox() { return { close() {} }; },
    async processPage({ cursor }) {
      assert.equal(cursor === null || cursor === id('6'), true);
      return { nextCursor: id('6'), ackDeferred: 0 };
    },
  });
  try {
    assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(published, [1_000_000]);
    now += 5_000;
    assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(published, [1_000_000, 1_005_000]);
    now += 10_000;
    assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(published, [1_000_000, 1_005_000, 1_015_000]);
    now += 90_000;
    assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
    assert.deepEqual(published, [1_000_000, 1_005_000, 1_015_000, 1_105_000]);
  } finally { receiver.close(); }
});

async function temporaryCapability(t, relayId, generationId) {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const seq = (...parts) => der(0x30, ...parts);
  const cn = seq(der(0x31, seq(der(6, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from('loopback fixture')))));
  const alg = seq(der(6, Buffer.from('2a8648ce3d040302', 'hex')));
  const validity = seq(der(0x18, Buffer.from('20200101000000Z')), der(0x18, Buffer.from('20990101000000Z')));
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tbs = seq(der(0xa0, der(2, Buffer.of(2))), der(2, Buffer.of(1)), alg, cn, validity, cn,
    publicKey.export({ type: 'spki', format: 'der' }));
  const certificate = seq(tbs, alg, der(3, Buffer.of(0), sign('sha256', tbs, privateKey)));
  const cert = '-----BEGIN CERTIFICATE-----\n' + certificate.toString('base64').match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n';
  const tlsFingerprint = createHash('sha256').update(certificate).digest('hex');
  const origin = 'https://10.12.13.14:7443';
  const body = JSON.stringify({ version: 1, relayId, generationId, features: friendsRelayCapabilityFeatures });
  let probes = 0;
  const server = https.createServer({ key: privateKey.export({ type: 'pkcs8', format: 'pem' }), cert, minVersion: 'TLSv1.3' }, (request, response) => {
    assert.equal(request.url, '/api/dm/v1/capabilities');
    assert.equal(request.headers.authorization, undefined);
    probes++;
    response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'PawTalk-Temporary-Room-Enrollment': '1' });
    response.end(body);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  async function openTLS(requestedOrigin, pin, { signal }) {
    assert.equal(requestedOrigin, origin);
    assert.equal(pin, tlsFingerprint);
    const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false, minVersion: 'TLSv1.3', signal });
    try { await once(socket, 'secureConnect'); return { socket, origin }; }
    catch (error) { socket.destroy(); throw error; }
  }
  return { origin, tlsFingerprint, openTLS, probes: () => probes };
}

test('one explicitly bound temporary room cannot starve public admissions or continue after leaving', async t => {
  const profileId = id('a'), deviceId = id('b'), relayId = id('1'), generationId = id('3');
  const serverId = 'c'.repeat(32);
  const publicRelayId = id('2');
  const clock = () => 1_000_000;
  const expiresAtMs = clock() + 1000;
  const signal = AbortSignal.timeout(6000);
  const requireCurrent = () => true;
  const storage = testStorage();
  await storage.transaction(tx => provisionDMSignalIdentity(tx, { profileId, deviceId, registrationId: 42 },
    { serialize: () => Buffer.of(1) }));
  const { origin, tlsFingerprint, openTLS, probes } = await temporaryCapability(t, relayId, generationId);
  const community = { serverId, origin, tlsFingerprint, cutoverDigest: id('d'), anchorDigest: id('e') };
  let joined = true;
  const membership = {
    async findJoinedFriendsLocalRelayCommunity(selected) { return joined && selected === serverId ? community : null; },
    withCurrentFriendsLocalRelayCommunity(selected, work) { return joined && selected === community ? work() : null; },
  };
  const roster = { rosterHead: id('f'), deviceKey: 'fixture-device-key', expiresAtMs };
  const identity = { get: async () => ({ profileId, profileKey: 'fixture-root' }) };
  const devices = { get: async () => ({ profileId, deviceId, deviceKey: roster.deviceKey }) };
  const rosters = { readStoredProof: async () => ({}), readCurrentDevice: async () => roster,
    useCurrentDevice: async (_input, work) => work(roster) };
  const route = await probeTemporaryRoomEnrollment({ origin, tlsFingerprint, signal, requireCurrent, openTLS });
  assert.ok(route);
  const localAdmissions = createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId, community, route, clock,
    withCurrentCommunity: work => membership.withCurrentFriendsLocalRelayCommunity(community, work) });
  assert.deepEqual(await localAdmissions.save({ expectedRevision: 0, requireCurrent, signal,
    result: { origin, relayId, generationId, fingerprint: tlsFingerprint, profileId, deviceId, grantId: id('4'), expiresAtMs } }),
  { status: 'saved' });
  const publicAdmissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  assert.equal((await publicAdmissions.save({ expectedRevision: 0, requireCurrent, result: { origin: 'https://relay.pawtalk.net',
    relayId: publicRelayId, generationId, fingerprint: id('7'), profileId, deviceId, grantId: id('8'), expiresAtMs } })).status, 'saved');
  const first = await acquireTemporaryRoomRoute({ serverId, profileId, deviceId, identity, devices, rosters, membership, storage,
    clock, requireCurrent, signal, openTLS });
  const { endpointId, authorityId } = first;
  first.release();
  const choice = { serverId, expected: { endpointId, authorityId, relayId, generationId } };
  let choices = [choice];
  let publicEnd = true;
  const opened = [];
  const retired = [];
  const receiver = await createNativeFriendsFirstContactReceiver({ storage, profileId, clock, requireCurrent,
    identity, devices, rosters, membership, signal, openTLS, listTemporaryRoutes: async () => [...choices],
    async openMailbox(input) {
      assert.equal(input.expected.scopes, 2);
      if (input.expected.relayId === relayId) {
        assert.equal(input.origin, origin);
        assert.notEqual(input.signal, signal);
        assert.notEqual(input.openTLS, openTLS);
        assert.equal(await input.withHandshakeSend(() => true), true);
      }
      opened.push(input.expected.relayId);
      return { relayId: input.expected.relayId, close() { retired.push(input.expected.relayId); } };
    },
    async processPage({ mailbox, temporaryRoom, withLocal, onCommitted }) {
      if (mailbox.relayId === relayId) {
        assert.deepEqual(temporaryRoom, { serverId, authorityId, relayId, generationId });
        assert.equal(await withLocal(guard => storage.transaction(async () => guard())), true);
        return { nextCursor: id('5'), ackDeferred: 0 };
      }
      assert.equal(temporaryRoom, undefined);
      onCommitted();
      return { nextCursor: publicEnd ? null : id('6'), ackDeferred: 0 };
    },
  });
  t.after(() => receiver.close());
  for (let page = 0; page < 4; page++) assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
  assert.deepEqual(await receiver.poll(), { committed: 1, more: false });
  assert.deepEqual(opened, [relayId, publicRelayId]);
  assert.deepEqual(retired, opened);
  assert.equal(probes(), 3);
  joined = false;
  assert.deepEqual(await receiver.poll(), { committed: 1, more: false });
  assert.deepEqual(opened, [relayId, publicRelayId, publicRelayId]);
  assert.equal(probes(), 3, 'a room the user left must never be dialed on the next sweep');
  joined = true;
  choices = [{ ...choice, validUntilMs: clock() }];
  assert.deepEqual(await receiver.poll(), { committed: 1, more: false });
  assert.equal(probes(), 3, 'a room whose reception expired must never be probed');
  choices = [];
  publicEnd = false;
  assert.deepEqual(await receiver.poll(), { committed: 1, more: true });
  choices = [choice];
  for (let page = 0; page < 3; page++) assert.deepEqual(await receiver.poll(), { committed: 1, more: true });
  assert.deepEqual(await receiver.poll(), { committed: 0, more: true });
  assert.deepEqual(opened.slice(-2), [publicRelayId, relayId]);
});
