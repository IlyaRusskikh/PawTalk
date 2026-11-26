import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { createFriendsRelayPeerResolver } = require('../electron/friends-relay-peer.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const id = character => character.repeat(64);

class SignalPublicKey {
  constructor(bytes) { this.bytes = Buffer.from(bytes); }
  static deserialize(bytes) {
    if (bytes.length !== 33 || bytes[0] !== 5) throw new Error('Invalid fixture key');
    return new SignalPublicKey(bytes);
  }
  serialize() { return Uint8Array.from(this.bytes); }
  equals(other) { return this.bytes.equals(Buffer.from(other.serialize())); }
}

function fixture() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const local = { profileId: id('1'), deviceId: id('2'), registrationId: 7 };
  const pair = { senderProfileId: id('3'), senderDeviceId, recipientProfileId: local.profileId,
    recipientDeviceId: local.deviceId };
  const signalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 0x43)]).toString('base64url');
  const pinnedRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const device = { deviceId: senderDeviceId, deviceKey, rosterHead: id('4'), expiresAtMs: 5000 };
  const rosterProof = Object.freeze({ fixture: 'already validated roster proof' });
  const proof = signFriendsSignalIdentityProof({
    profileId: pair.senderProfileId, deviceId: senderDeviceId, rosterHead: device.rosterHead,
    signalPublicKey, devicePrivateKey: privateKey,
  });
  const state = { now: 200, head: device, pin: null,
    pair: { peerRoot: pinnedRoot, pair: { revision: 3, changedAtMs: 100, friendSinceMs: 50, blocked: false } } };
  const events = [];
  let activeTx;
  let rosterHeld = false;

  function assertOutsideGate() {
    assert.equal(activeTx, undefined, 'network provider invoked inside protected storage transaction');
    assert.equal(rosterHeld, false, 'network provider invoked under the roster lease');
  }

  function assertPairIDs(localProfileId, peerProfileId) {
    assert.equal(localProfileId, local.profileId);
    assert.equal(peerProfileId, pair.senderProfileId);
  }

  function currentDevice(input) {
    assert.equal(input.localProfileId, local.profileId);
    assert.equal(input.pinnedRoot, pinnedRoot);
    assert.equal(input.deviceId, senderDeviceId);
    assert.equal(input.proof, rosterProof);
    return state.head?.expiresAtMs > state.now ? { ...state.head } : null;
  }

  const rosters = {
    async readCurrentDevice(input) { events.push('roster read'); return currentDevice(input); },
    async useCurrentDevice(input, callback) {
      assert.equal(rosterHeld, false, 'nested roster lease');
      events.push('roster lease');
      rosterHeld = true;
      try {
        const value = currentDevice(input);
        return value ? await callback(value) : null;
      } finally {
        rosterHeld = false;
      }
    },
  };
  const pairs = {
    async readPair(localProfileId, peerProfileId) {
      assert.equal(activeTx, undefined, 'regular pair read started inside a delivery transaction');
      assertPairIDs(localProfileId, peerProfileId);
      events.push('pair read');
      return state.pair;
    },
    async readPairFromTransaction(tx, localProfileId, peerProfileId) {
      assert.ok(activeTx, 'guard must read the pair from the exact existing transaction');
      assert.equal(tx, activeTx);
      assertPairIDs(localProfileId, peerProfileId);
      events.push('pair read in transaction');
      return state.pair;
    },
  };
  const storage = {
    async transaction(callback) {
      assert.equal(activeTx, undefined, 'nested protected storage transaction');
      activeTx = { async getState(namespace, key) {
        assert.equal(namespace, 'identity-peer');
        assert.equal(key, local.profileId + '.' + local.deviceId + ':' + pair.senderProfileId + '.' + senderDeviceId);
        events.push('pin read');
        return state.pin === null ? null : Buffer.from(state.pin);
      } };
      events.push('transaction start');
      try {
        return await callback(activeTx);
      } finally {
        activeTx = undefined;
        events.push('transaction end');
      }
    },
    delivery(bind) {
      assert.equal(typeof bind, 'function');
      return { transaction: callback => storage.transaction(callback) };
    },
  };
  const api = { PublicKey: SignalPublicKey,
    ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) } };
  const signal = new AbortController().signal;
  const receiptRoute = Object.freeze({ fixture: 'selected receipt route' });
  const resolve = createFriendsRelayPeerResolver({ api, local, storage, pairs, rosters, nowMs: () => state.now,
    async readRosterProof(input) {
      assertOutsideGate();
      assert.equal(input.localProfileId, local.profileId);
      assert.equal(input.peerProfileId, pair.senderProfileId);
      assert.equal(input.pinnedRoot, pinnedRoot);
      events.push('roster proof');
      return rosterProof;
    },
    async selectReceiptRoute(input, suppliedSignal) {
      assertOutsideGate();
      assert.deepEqual(input, pair);
      assert.equal(suppliedSignal, signal);
      events.push('receipt route');
      return receiptRoute;
    },
  });
  const read = (input = pair, provideProof = () => proof) => resolve(input, signal, (...args) => {
    assertOutsideGate();
    events.push('Signal proof');
    return provideProof(...args);
  });
  return { read, pair, device, proof, state, events, receiptRoute, assertHeld(tx) {
    assert.ok(activeTx);
    assert.equal(tx, activeTx);
    assert.equal(rosterHeld, true);
  } };
}

test('nonfriends, unknown or expired roster entries and incorrect local addresses never fetch a Signal proof', async () => {
  for (const reason of ['wrong recipient', 'blocked', 'no friendship', 'no roster head', 'expired']) {
    const { read, pair, state, device, events } = fixture();
    if (reason === 'wrong recipient') pair.recipientDeviceId = id('8');
    if (reason === 'blocked') state.pair.pair.blocked = true;
    if (reason === 'no friendship') state.pair.pair.friendSinceMs = null;
    if (reason === 'no roster head') state.head = null;
    if (reason === 'expired') state.now = device.expiresAtMs;
    assert.equal(await read(pair), null, reason);
    assert.equal(events.includes('Signal proof'), false, reason);
    assert.equal(events.includes('transaction start'), false, reason);
  }
});

test('revocation during a valid pending Signal proof prevents binding', { timeout: 3000 }, async () => {
  for (const change of ['pair revision', 'roster head', 'expiry']) {
    const { read, state, device, proof, events } = fixture();
    const entered = Promise.withResolvers();
    const finish = Promise.withResolvers();
    const pending = read(undefined, () => { entered.resolve(); return finish.promise; });
    const rejection = assert.rejects(pending, { code: 'FRIENDS_DEVICE_STALE' });
    await entered.promise;
    if (change === 'pair revision') state.pair = { ...state.pair, pair: { ...state.pair.pair, revision: 4 } };
    if (change === 'roster head') state.head = { ...state.head, rosterHead: id('9') };
    if (change === 'expiry') state.now = device.expiresAtMs;
    finish.resolve(proof);
    await rejection;
    assert.equal(events.includes('pin read'), false, change);
    assert.equal(events.includes('receipt route'), false, change);
  }
});

test('verified delivery holds the roster lease and uses the same transaction for the protected pair and work', async () => {
  const f = fixture();
  const binding = await f.read();
  assert.ok(binding);
  assert.equal(binding.receiptRoute, f.receiptRoute);
  assert.ok(Object.isFrozen(binding));
  assert.equal(await binding.requireCurrent(), undefined);
  assert.equal(f.events.filter(event => event === 'roster proof').length, 1);
  assert.equal(f.events.filter(event => event === 'Signal proof').length, 1);
  assert.equal(f.events.filter(event => event === 'pin read').length, 1);
  assert.equal(f.events.filter(event => event === 'receipt route').length, 1);

  const before = f.events.length;
  assert.equal(await binding.storage.transaction(async tx => {
    f.assertHeld(tx);
    f.events.push('delivery callback');
    return 'saved';
  }), 'saved');
  assert.deepEqual(f.events.slice(before), [
    'roster lease', 'transaction start', 'pair read in transaction', 'delivery callback', 'transaction end',
  ]);
});

test('bad Signal signatures and conflicting Signal pins never produce a delivery binding', async () => {
  const invalid = fixture();
  const mutated = Buffer.from(invalid.proof.signature, 'base64url');
  mutated[0] ^= 1;
  assert.equal(await invalid.read(undefined, () => ({ ...invalid.proof, signature: mutated.toString('base64url') })), null);
  assert.equal(invalid.events.includes('pin read'), false);
  assert.equal(invalid.events.includes('receipt route'), false);

  const conflicting = fixture();
  conflicting.state.pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 0x44)]);
  assert.equal(await conflicting.read(), null);
  assert.equal(conflicting.events.filter(event => event === 'pin read').length, 1);
  assert.equal(conflicting.events.includes('receipt route'), false);
});

test('stale pair, head or deadline prevents protected delivery work even after resolution', async () => {
  for (const change of ['blocked', 'pair revision', 'roster head', 'missing head', 'expiry', 'clock rollback']) {
    const { read, state, device, events } = fixture();
    const binding = await read();
    assert.ok(binding);
    if (change === 'blocked') state.pair = { ...state.pair, pair: { ...state.pair.pair, blocked: true } };
    if (change === 'pair revision') state.pair = { ...state.pair, pair: { ...state.pair.pair, revision: 4 } };
    if (change === 'roster head') state.head = { ...state.head, rosterHead: id('9') };
    if (change === 'missing head') state.head = null;
    if (change === 'expiry') state.now = device.expiresAtMs;
    if (change === 'clock rollback') state.now--;
    const before = events.length;
    const stale = { code: 'FRIENDS_DEVICE_STALE' };
    await assert.rejects(binding.storage.transaction(() => assert.fail('stale binding entered delivery work')), stale, change);
    await assert.rejects(binding.requireCurrent(), stale, change);
    assert.equal(events.slice(before).includes('Signal proof'), false, change);
    assert.equal(events.slice(before).includes('receipt route'), false, change);
    if (change === 'blocked' || change === 'pair revision') {
      assert.ok(events.slice(before).includes('pair read in transaction'), change);
    }
  }
});
