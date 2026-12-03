import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import https from 'node:https';
import test from 'node:test';
import tls from 'node:tls';
import nativeConsent from '../electron/friends-native-temporary-consent.cjs';
import returnState from '../electron/friends-first-contact-return.cjs';
import roots from '../electron/friends-root-public.cjs';

const { createNativeTemporaryFriendsConsent } = nativeConsent;
const { firstContactReturnBinding } = returnState;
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

async function relayFixture(t) {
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
