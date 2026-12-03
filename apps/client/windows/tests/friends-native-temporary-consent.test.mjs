import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import https from 'node:https';
import test from 'node:test';
import tls from 'node:tls';
import { DatabaseSync } from 'node:sqlite';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { friendsRelayCapabilityFeatures } from '../electron/friends-relay-capabilities.cjs';
import { temporaryRelayAuthorityId } from '../electron/friends-local-relay-admissions.cjs';
import nativeConsent from '../electron/friends-native-temporary-consent.cjs';
import { createNativeTemporaryDirectRoute } from '../electron/friends-native-temporary-direct-route.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { stageTemporaryAcceptedConsentFromTransaction, listTemporaryConsentsFromTransaction, saveTemporaryConsentFromTransaction }
  from '../electron/friends-temporary-consent.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import roots from '../electron/friends-root-public.cjs';

const { createNativeTemporaryFriendsConsent } = nativeConsent;
const { firstContactReturnBinding, saveFirstContactReturnFromTransaction, readFirstContactReturnFromTransaction } = returnState;
const { friendsProfileIdForRoot } = roots;
const id = char => char.repeat(64);
const now = 1_800_000_000_000;
const binding = { serverId: '4'.repeat(32), authorityId: id('a'), relayId: id('b'), generationId: id('c') };
const local = { profileId: id('3'), deviceId: id('1') };
const peerRoot = Buffer.alloc(32, 7).toString('base64url');
const peerProfileId = friendsProfileIdForRoot(peerRoot);
const peerDeviceId = id('2');
const locator = Object.freeze({ direction: 'incoming', localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId,
  peerDeviceId, requestId: id('7'), requestDigest: id('8'), expiresAtMs: now + 8000, peerRoot, temporaryRoom: binding });
const entry = { binding, job: { ...locator, returnBinding: firstContactReturnBinding(locator), pairRevision: 4, friendSinceMs: now - 1 },
  offer: { digest: id('9'), challengeExpiresAtMs: now + 7500, routeExpiresAtMs: now + 20_000 } };

async function relayFixture(t, { activeReply, storageClass = 'volatile' } = {}) {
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
  const route = { origin: 'https://10.12.13.14:7443', tlsFingerprint: createHash('sha256').update(certificate).digest('hex'),
    relayId: binding.relayId, generationId: binding.generationId };
  const rosterHead = id('4');
  const nonce = id('5');
  const signature = Buffer.alloc(64, 6).toString('base64url');
  const credential = 'ptrel1.' + Buffer.alloc(32, 7).toString('base64url');
  const calls = [];
  const server = https.createServer({ key: privateKey.export({ type: 'pkcs8', format: 'pem' }), cert, minVersion: 'TLSv1.3' }, async (request, response) => {
    if (request.method === 'GET') {
      assert.equal(request.url, '/api/dm/v1/capabilities');
      assert.equal(request.headers.authorization, undefined);
      calls.push('capabilities');
      const body = JSON.stringify({ version: 1, relayId: route.relayId, generationId: route.generationId, features: friendsRelayCapabilityFeatures });
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'PawTalk-Temporary-Room-Enrollment': '1' });
      response.end(body);
      return;
    }
    const buffers = [];
    for await (const data of request) buffers.push(data);
    const input = JSON.parse(Buffer.concat(buffers));
    calls.push(input.op);
    assert.equal(request.url, '/api/dm/v1/mailbox');
    let output;
    if (input.op === 'begin') {
      assert.deepEqual(input, { op: 'begin', ...local, rosterHead, scopes: 12 });
      output = { challenge: { relayId: route.relayId, generationId: route.generationId, ...local, rosterHead, scopes: 12,
        runtimeId: 'b'.repeat(32), nonce, issuedMs: now, expiresMs: now + 1000 } };
    } else if (input.op === 'finish') {
      assert.deepEqual(input, { op: 'finish', nonce, signature });
      output = { credential };
      response.setHeader('PawTalk-Direct-Consent', '1');
      response.setHeader('PawTalk-Direct-Consent-Issue', '1');
      response.setHeader('PawTalk-Relay-Storage', storageClass);
    } else if (input.op === 'lookupDirectConsent' && activeReply) {
      assert.equal(request.headers.authorization, 'Bearer ' + credential);
      assert.equal(input.digest, entry.offer.digest);
      output = activeReply();
    } else {
      assert.fail('an unguarded consent operation reached the fixture');
    }
    const body = JSON.stringify(output);
    response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
    response.end(body);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  async function openTLS(origin, pin, { signal }) {
    assert.equal(origin, route.origin);
    assert.equal(pin, route.tlsFingerprint);
    const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false, minVersion: 'TLSv1.3', signal });
    try { await once(socket, 'secureConnect'); return { socket, origin }; }
    catch (error) { socket.destroy(); throw error; }
  }
  return { route, calls, rosterHead, openTLS,
    signChallenge: async input => { assert.equal(input.expected.fingerprint, route.tlsFingerprint); return { nonce, signature }; } };
}

async function fixture(t) {
  const relay = await relayFixture(t);
  const signal = AbortSignal.timeout(6000);
  const lockOrder = [];
  const ownLease = new AbortController();
  const peer = { deviceKey: 'fixture-key', rosterHead: id('0'), expiresAtMs: now + 6000 };
  let peerCurrent = true;
  let entryCurrent = true;
  let entered = false;
  const storage = { async transaction(work) {
    assert.equal(entered, false, 'entry checks and worker writes use separate transactions');
    entered = true;
    try { return await work({ exact: () => entryCurrent }); }
    finally { entered = false; }
  } };
  const rosters = {
    readStoredProof: t.mock.fn(async scope => {
      assert.deepEqual(scope, { pinnedRoot: peerRoot, deviceId: peerDeviceId, localProfileId: local.profileId, nowMs: now });
      return peerCurrent ? {} : null;
    }),
    async readCurrentDevice() { return peerCurrent ? peer : null; },
    async useCurrentDevice(scope, work) {
      assert.equal(scope.deviceId, peerDeviceId);
      if (!peerCurrent) return null;
      lockOrder.push('peer');
      try { return await work(peer); } finally { lockOrder.pop(); }
    },
  };
  const acquireRoom = t.mock.fn(async options => {
    assert.equal(options.serverId, binding.serverId);
    assert.deepEqual(options.expected, { authorityId: binding.authorityId, relayId: binding.relayId, generationId: binding.generationId });
    assert.equal(options.profileId, local.profileId);
    assert.equal(options.deviceId, local.deviceId);
    assert.equal(options.requireCurrent(), true);
    const current = () => !ownLease.signal.aborted && options.requireCurrent();
    return { ...relay, scope: { ...local, origin: relay.route.origin, fingerprint: relay.route.tlsFingerprint },
      authorityId: binding.authorityId, expiresAtMs: now + 10_000, signal: AbortSignal.any([signal, ownLease.signal]),
      requireCurrent: current, async withAuthority(work) {
        if (!current()) return null;
        lockOrder.push('local', 'registry');
        try { return await work(current); } finally { lockOrder.splice(-2); }
      }, release() { ownLease.abort(); } };
  });
  const native = createNativeTemporaryFriendsConsent({ rosters, membership: {}, clock: () => now, acquireRoom });
  const input = { storage, entry, locator, signal, requireCurrent: () => true, verifyEntry: tx => tx.exact() };
  return { native, input, relay, rosters, lockOrder, acquireRoom, ownLease, retirePeer: () => { peerCurrent = false; },
    retireEntry: () => { entryCurrent = false; } };
}

test('temporary consent authenticates both direct scopes and holds both rosters while the worker rereads its exact protected entry', async t => {
  const f = await fixture(t);
  const lease = await f.native.acquire({ ...f.input, operation: 'issue', entry: { ...entry, offer: undefined } });
  assert.ok(lease);
  assert.deepEqual(f.relay.calls, ['begin', 'finish']);
  assert.equal(lease.expiresAtMs, now + 6000);
  assert.equal(lease.route, f.relay.route);
  let escaped;
  assert.equal(await lease.withCurrent(async current => {
    escaped = current;
    assert.deepEqual(f.lockOrder, ['local', 'registry', 'peer']);
    return f.input.storage.transaction(async tx => current() && f.input.verifyEntry(tx));
  }), true);
  assert.equal(escaped(), false);
  f.retireEntry();
  assert.equal(await lease.withCurrent(() => assert.fail('replaced entry used')), null);
  lease.release();
  assert.equal(lease.signal.aborted, true);
  assert.equal(lease.requireCurrent(), false);
});

test('a replaced locator or revoked peer cannot open a consent route', async t => {
  const f = await fixture(t);
  const changed = { ...locator, temporaryRoom: { ...binding, generationId: id('e') } };
  assert.equal(await f.native.acquire({ ...f.input, locator: changed, operation: 'confirm' }), null);
  f.retirePeer();
  assert.equal(await f.native.acquire({ ...f.input, operation: 'lookup' }), null);
  assert.equal(f.acquireRoom.mock.callCount(), 0);
  assert.deepEqual(f.relay.calls, []);
});

test('revocation still uses the own room authority after the relationship and peer roster are unavailable', async t => {
  const f = await fixture(t);
  f.retirePeer();
  const expiredJob = { ...entry, job: { ...entry.job, expiresAtMs: now - 1 } };
  assert.equal(await f.native.acquire({ ...f.input, entry: expiredJob, operation: 'confirm' }), null);
  assert.equal(await f.native.acquire({ ...f.input, entry: { ...expiredJob, revoked: true }, operation: 'revoke' }), null);
  const lease = await f.native.acquire({ ...f.input, locator: null, entry: expiredJob, operation: 'revoke' });
  assert.ok(lease);
  assert.equal(f.rosters.readStoredProof.mock.callCount(), 0);
  assert.deepEqual(f.relay.calls, ['begin', 'finish']);
  assert.equal(lease.expiresAtMs, now + 10_000);
  assert.equal(await lease.withCurrent(current => {
    assert.deepEqual(f.lockOrder, ['local', 'registry']);
    return current();
  }), true);
  f.retireEntry();
  assert.equal(await lease.withCurrent(() => assert.fail('terminal retired entry reused for revocation')), null);
  lease.release();
});

async function directFixture(t, options) {
  const { activeReply, storageClass, sibling = false, secondConsent = false, legacyConsent = false,
    staleLocalHead = false, stalePeerHead = false } = options ?? {};
  const relay = await relayFixture(t, { activeReply, storageClass });
  const { profileId, deviceId } = local;
  const sql = new DatabaseSync(':memory:');
  sql.exec('CREATE TABLE state (key TEXT PRIMARY KEY, bytes BLOB NOT NULL) STRICT');
  const read = sql.prepare('SELECT bytes FROM state WHERE key = ?');
  const insert = sql.prepare('INSERT INTO state VALUES (?, ?)');
  const put = sql.prepare('INSERT INTO state VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET bytes=excluded.bytes');
  const remove = sql.prepare('DELETE FROM state WHERE key = ?');
  const storage = new DMTransactionalState({ begin() { sql.exec('BEGIN IMMEDIATE'); }, commit() { sql.exec('COMMIT'); },
    rollback() { sql.exec('ROLLBACK'); }, get(key) { const row = read.get(key); return row ? Buffer.from(row.bytes) : null; },
    put(key, bytes, insertOnly) { (insertOnly ? insert : put).run(key, bytes); }, remove(key) { remove.run(key); }, close() { sql.close(); } }, profileId);
  t.after(() => storage.close());

  const { origin, tlsFingerprint, relayId, generationId } = relay.route;
  const { serverId } = binding;
  const community = { serverId, origin, tlsFingerprint, cutoverDigest: id('d'), anchorDigest: id('e') };
  const grant = { origin, relayId, generationId, fingerprint: tlsFingerprint, profileId, deviceId, grantId: id('6') };
  const { cutoverDigest, anchorDigest } = community;
  const digest = value => createHash('sha256').update(value).digest('hex');
  const endpointId = digest('pawtalk-private-temporary-relay-endpoint-v1\0' + JSON.stringify([serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest]));
  const authorityId = temporaryRelayAuthorityId(endpointId, grant, 1);
  const temporaryRoom = { serverId, authorityId, relayId, generationId };
  const currentLocator = { ...locator, temporaryRoom, peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 24)]).toString('base64url') };
  const secondLocator = { ...currentLocator, direction: 'outgoing', peerDeviceId: id('e'), requestId: id('5'), requestDigest: id('6'),
    peerSignalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 25)]).toString('base64url') };
  const admissionKey = `${profileId}.${deviceId}.${serverId}`;
  const record = { version: 2, revision: 1, relayId, generationId, grantId: grant.grantId, expiresAtMs: now + 60_000,
    binding: digest('pawtalk-private-temporary-relay-admission-v1\0' + JSON.stringify([serverId, origin, tlsFingerprint,
      cutoverDigest, anchorDigest, relayId, generationId])) };
  const request = { requestId: locator.requestId, requestDigest: locator.requestDigest, senderProfileId: peerProfileId,
    recipientProfileId: profileId, issuedAtMs: now - 20, expiresAtMs: locator.expiresAtMs };
  const policy = { localProfileId: profileId, peerProfileId, policy: 'community-members', maximumRequests: 8 };
  const pending = applyFriendshipEvent({ ...policy, previous: null, nowMs: now - 10,
    event: { kind: 'request', actorProfileId: peerProfileId, proofKind: 'targeted-friend-code', request } });
  const proof = { kind: 'accept', actorProfileId: profileId, requestId: request.requestId, requestDigest: request.requestDigest };
  const secondProof = { kind: 'accept', actorProfileId: peerProfileId, requestId: secondLocator.requestId, requestDigest: secondLocator.requestDigest };
  // Seed both accepted provenance records for testing the cohort verifier. The temporary first-contact flow itself doesn't auto-accept crossed invitations.
  const acceptedEvent = secondConsent ? { kind: 'request', actorProfileId: profileId, proofKind: 'targeted-friend-code', request: {
    ...request, requestId: secondLocator.requestId, requestDigest: secondLocator.requestDigest, senderProfileId: profileId, recipientProfileId: peerProfileId,
  } } : proof;
  const accepted = applyFriendshipEvent({ ...policy, previous: pending.nextState, nowMs: now, event: acceptedEvent });
  assert.equal(accepted.decision, 'friends');
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const prior = { peerRoot, peerTrust: 'tofu', pair: pending.nextState };
  const snapshot = { peerRoot, peerTrust: 'tofu', pair: accepted.nextState };
  const active = { sendRevision: 7, receiveRevision: 8, expiresAtMs: entry.offer.routeExpiresAtMs };
  const localRoster = { rosterHead: relay.rosterHead, deviceKey: 'fixture-local', expiresAtMs: now + 50_000 };
  const peerRoster = { rosterHead: id('a'), deviceKey: 'fixture-peer', expiresAtMs: now + 50_000 };
  async function saveConsent(tx, input, acceptProof, offer) {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, input), true);
    const storedLocator = await readFirstContactReturnFromTransaction(tx, input, now);
    assert.equal(await stageTemporaryAcceptedConsentFromTransaction(tx, { locator: storedLocator, proof: acceptProof,
      pair: accepted.nextState, nowMs: now, expiresAtMs: locator.expiresAtMs }), true);
    const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs: now });
    const staged = entries.find(item => item.job.requestId === input.requestId);
    const offered = await saveTemporaryConsentFromTransaction(tx, { localProfileId: profileId, entry: staged, offer, nowMs: now });
    const rosterHeads = legacyConsent ? undefined : {
      localRosterHead: staleLocalHead ? id('0') : localRoster.rosterHead,
      peerRosterHead: stalePeerHead && input.peerDeviceId === secondLocator.peerDeviceId ? id('0') : peerRoster.rosterHead,
    };
    assert.ok(await saveTemporaryConsentFromTransaction(tx, { localProfileId: profileId, entry: offered, active, rosterHeads, nowMs: now }));
  }
  await storage.transaction(async tx => {
    await tx.putState('friends-temp-relay-admission', admissionKey, Buffer.from(JSON.stringify(record)));
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerProfileId, null, prior), true);
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, profileId, peerProfileId, prior, snapshot), true);
    await saveConsent(tx, currentLocator, proof, entry.offer);
    if (secondConsent) await saveConsent(tx, secondLocator, secondProof, { ...entry.offer, digest: id('a') });
  });
  let joined = community;
  let at = now;
  const clock = () => at;
  const membership = { findJoinedFriendsLocalRelayCommunity: async selected => selected === serverId ? joined : null,
    withCurrentFriendsLocalRelayCommunity: (approved, work) => approved === joined ? work() : null };
  const rosters = { readStoredProof: async ({ pinnedRoot, deviceId }) => ({ record: { devices: pinnedRoot === peerRoot ?
    [{ deviceId: peerDeviceId }, ...((sibling || secondConsent) ? [{ deviceId: id('e') }] : [])] : [{ deviceId }] } }),
    async readCurrentDevice({ deviceId }) {
      if (deviceId === local.deviceId) return localRoster;
      return deviceId === peerDeviceId || ((sibling || secondConsent) && deviceId === id('e')) ? peerRoster : null;
    },
    async useCurrentDevice(input, work) { const current = await this.readCurrentDevice(input); return current && work(current); } };
  const service = createNativeTemporaryDirectRoute({ identity: { get: async () => ({ profileId, profileKey: 'fixture-root' }) },
    devices: { get: async () => ({ profileId, deviceId, deviceKey: localRoster.deviceKey }), signRelayChallenge: relay.signChallenge },
    rosters, membership, clock, openTLS: relay.openTLS });
  const expectedRouteBinding = { digest: entry.offer.digest, sendRevision: active.sendRevision, receiveRevision: active.receiveRevision };
  const signal = AbortSignal.timeout(6000);
  return { service, relay, active, storage, input: { profileId, peerId: peerProfileId, peerDeviceId, temporaryRoom,
    expectedPairRevision: accepted.nextState.revision, friendSinceMs: accepted.nextState.friendSinceMs,
    expectedRouteBinding, storage, signal, requireCurrent: () => true }, afterOriginalRequest() { at = locator.expiresAtMs + 1; },
  async retireSibling(tx) {
    const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs: at });
    const siblingEntry = entries.find(item => item.job.peerDeviceId === secondLocator.peerDeviceId);
    assert.ok(await saveTemporaryConsentFromTransaction(tx, { localProfileId: profileId, entry: siblingEntry, revoked: true, nowMs: at }));
  },
  async replaceGrant() {
    await storage.transaction(tx => tx.putState('friends-temp-relay-admission', admissionKey,
      Buffer.from(JSON.stringify({ ...record, revision: 2 }))));
  }, changeEndpoint() { joined = { ...community, origin: 'https://10.12.13.15:7443' }; } };
}

test('active temporary direct authority stages offline after the original request expires and stops at grant replacement', async t => {
  const f = await directFixture(t);
  f.afterOriginalRequest();
  const result = await f.service.acquireRoute({ ...f.input, localOnly: true });
  assert.ok(result);
  assert.equal(result.mailbox, undefined);
  assert.deepEqual(result.temporaryRoom, f.input.temporaryRoom);
  assert.deepEqual(result.context.temporaryRoom, f.input.temporaryRoom);
  assert.deepEqual(result.routeBinding, f.input.expectedRouteBinding);
  assert.equal(result.peerDeviceCount, 1);
  assert.equal(result.expiresAtMs, f.active.expiresAtMs);
  assert.equal(await result.withCurrent(current => f.storage.transaction(async () => current())), true);
  assert.deepEqual(f.relay.calls, []);
  await f.replaceGrant();
  assert.equal(await result.withCurrent(() => assert.fail('superseded grant authorized a new packet')), null);
  assert.equal(await f.service.acquireRoute({ ...f.input, localOnly: true }), null);
  assert.equal(await f.service.acquireRoute(f.input), null);
  assert.deepEqual(f.relay.calls, []);
  result.release();
});

test('online temporary direct authority verifies the exact live Relay decision and never changes lanes', async t => {
  let wrongRevision = false;
  const f = await directFixture(t, { activeReply: () => ({ active: true, ...f.active, ...(wrongRevision && { sendRevision: 9 }) }) });
  f.afterOriginalRequest();
  assert.equal(await f.service.acquireRoute({ ...f.input, expectedRouteBinding: { ...f.input.expectedRouteBinding, receiveRevision: 9 } }), null);
  assert.deepEqual(f.relay.calls, []);
  const result = await f.service.acquireRoute(f.input);
  assert.ok(result?.mailbox);
  assert.deepEqual(f.relay.calls, ['capabilities', 'begin', 'finish', 'lookupDirectConsent']);
  result.release();
  wrongRevision = true;
  assert.equal(await f.service.acquireRoute(f.input), null);
  assert.equal(f.relay.calls.at(-1), 'lookupDirectConsent');
  const attempts = f.relay.calls.length;
  f.changeEndpoint();
  assert.equal(await f.service.acquireRoute(f.input), null);
  assert.equal(f.relay.calls.length, attempts, 'do not probe a replacement endpoint for the old packet');
});

test('a consented device does not hide signed siblings or accept persistent Relay classification', async t => {
  const f = await directFixture(t, { storageClass: 'persistent', sibling: true });
  const offline = await f.service.acquireRoute({ ...f.input, localOnly: true });
  assert.equal(offline.peerDeviceCount, 2);
  assert.equal(offline.context.peerDeviceId, f.input.peerDeviceId);
  assert.deepEqual(f.relay.calls, []);
  offline.release();
  assert.equal(await f.service.acquireRoute(f.input), null);
  assert.deepEqual(f.relay.calls, ['capabilities', 'begin', 'finish']);
});

test('temporary text stages only a complete exact signed cohort and rechecks every consent in its writer', async t => {
  const f = await directFixture(t, { secondConsent: true });
  f.afterOriginalRequest();
  let retainedScope;
  const status = await f.service.withTextRecipients(f.input, async scope => {
    retainedScope = scope;
    assert.deepEqual(scope.peerDeviceIds, [peerDeviceId, id('e')]);
    assert.deepEqual(scope.targets.map(({ peerDeviceId, temporaryRoom, routeBinding }) => [peerDeviceId, temporaryRoom, routeBinding.digest]),
      [[peerDeviceId, f.input.temporaryRoom, entry.offer.digest], [id('e'), f.input.temporaryRoom, id('a')]]);
    assert.notEqual(scope.targets[0].pin, scope.targets[1].pin);
    return f.storage.transaction(async tx => {
      assert.equal(await scope.verifyTargets(tx), true);
      await f.retireSibling(tx);
      assert.equal(await scope.verifyTargets(tx), false);
      return 'verified';
    });
  });
  assert.equal(status, 'verified');
  assert.equal(retainedScope.requireCurrent(), false);
  assert.deepEqual(await f.service.withTextRecipients(f.input, () => assert.fail('sent to a subset')),
    { status: 'temporary-devices-unavailable' });
  assert.equal(await f.service.withTextRecipients({ ...f.input, temporaryRoom: { ...f.input.temporaryRoom, authorityId: id('8') } },
    () => assert.fail('reselected a different room')), null);
  assert.deepEqual(f.relay.calls, []);
});

test('temporary text rechecks the exact stored local grant before exposing a complete cohort', async t => {
  const f = await directFixture(t);
  assert.equal(await f.service.withTextRecipients(f.input, scope => f.storage.transaction(tx => scope.verifyTargets(tx))), true);
  await f.replaceGrant();
  assert.equal(await f.service.withTextRecipients(f.input, () => assert.fail('used a replaced grant')), null);
  assert.deepEqual(f.relay.calls, []);
});

test('temporary text waits for roster-head evidence on every consent before handing off any packet', async t => {
  for (const [name, options] of [['legacy consent', { legacyConsent: true }], ['previous local head', { staleLocalHead: true }],
    ['one sibling has a previous peer head', { secondConsent: true, stalePeerHead: true }]]) {
    await t.test(name, async subtest => {
      const f = await directFixture(subtest, options);
      assert.deepEqual(await f.service.withTextRecipients(f.input, () => assert.fail('handed off an unverified cohort')),
        { status: 'temporary-devices-unavailable' });
      const staleAddress = options.stalePeerHead ? { ...f.input, peerDeviceId: id('e'),
        expectedRouteBinding: { ...f.input.expectedRouteBinding, digest: id('a') } } : f.input;
      assert.equal(await f.service.acquireRoute({ ...staleAddress, localOnly: true }), null);
      assert.equal(await f.service.acquireRoute(staleAddress), null);
      assert.deepEqual(f.relay.calls, []);
    });
  }
});
