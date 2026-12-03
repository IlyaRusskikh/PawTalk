import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import test from 'node:test';
import deviceIdentity from '../electron/friends-device-identity.cjs';
import rootIdentity from '../electron/friends-root-public.cjs';
import signalIdentity from '../electron/friends-signal-identity.cjs';
import readCapability from '../electron/friends-read-receipt-capability.cjs';
import signalBinding from '../electron/dm-signal-binding.cjs';
import { signatureFrame } from '../../../../shared/framing.mjs';

const { FriendsDeviceIdentity } = deviceIdentity;
const { friendsProfileIdForRoot } = rootIdentity;
const { verifyFriendsSignalIdentityProof } = signalIdentity;
const { createVerifiedFriendsSignalDelivery } = signalBinding;
const id = digit => digit.repeat(64);
const profileId = id('1');
const otherProfileId = id('2');
const rosterHead = id('3');
const nowMs = 1_800_000_000_000;
const expiresAtMs = nowMs + 5000;
const signalPublicBytes = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 0x41)]);
const signalPrivateBytes = Buffer.alloc(32, 0x83);
const signalPublicKey = signalPublicBytes.toString('base64url');

class SignalPublicKey {
  #bytes;

  constructor(bytes) { this.#bytes = Buffer.from(bytes); }

  static deserialize(raw) {
    const bytes = Buffer.from(raw);
    if (bytes.length !== 33 || bytes[0] !== 5) throw new Error('synthetic invalid Signal public key');
    return new SignalPublicKey(bytes);
  }

  serialize() { return Uint8Array.from(this.#bytes); }
  equals(other) { return this.#bytes.equals(Buffer.from(other.serialize())); }
}

const api = {
  PublicKey: SignalPublicKey,
  ProtocolAddress: { new: (name, deviceId) => ({ name: () => name, deviceId: () => deviceId }) },
  PrivateKey: {
    deserialize(bytes) {
      assert.deepEqual(Buffer.from(bytes), signalPrivateBytes);
      return { getPublicKey: () => new SignalPublicKey(signalPublicBytes) };
    },
  },
};

function frame(proof) {
  return signatureFrame('pawtalk-friends-signal-identity-proof-v1', '1',
    proof.profileId, proof.deviceId, proof.rosterHead, proof.signalPublicKey);
}

function deviceFixture() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const device = { peerProfileId: profileId, deviceId, deviceKey, rosterHead, expiresAtMs };
  function signedProof(changes = {}, signer = privateKey) {
    const proof = { version: 1, profileId, deviceId, rosterHead, signalPublicKey, ...changes };
    return { ...proof, signature: sign(null, frame(proof), signer).toString('base64url') };
  }
  return { privateKey, publicKey, device, signedProof };
}

test('verifies an Ed25519-signed canonical Signal public key under the exact active device roster head', () => {
  const { device, signedProof } = deviceFixture();
  const proof = signedProof();
  const result = verifyFriendsSignalIdentityProof({ api, proof, device, peerProfileId: profileId, nowMs });
  assert.ok(Object.isFrozen(result));
  assert.deepEqual(Object.keys(result).sort(), ['deviceId', 'profileId', 'publicKey']);
  assert.equal(result.profileId, profileId);
  assert.equal(result.deviceId, device.deviceId);
  assert.ok(result.publicKey instanceof SignalPublicKey);
  assert.deepEqual(Buffer.from(result.publicKey.serialize()), signalPublicBytes);
});

test('rejects substituted keys, an untrusted signer, stale roster facts, and noncanonical proof encoding', () => {
  const { device, signedProof } = deviceFixture();
  const other = deviceFixture();
  const proof = signedProof();
  const input = { api, proof, device, peerProfileId: profileId, nowMs };
  const substituted = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 0x21)]).toString('base64url');
  const noncanonicalAPI = {
    PublicKey: { deserialize: () => new SignalPublicKey(Buffer.alloc(33, 5)) },
  };
  for (const [name, changes] of [
    ['missing proof', { proof: null }],
    ['missing device trust', { device: null }],
    ['expired roster', { nowMs: expiresAtMs }],
    ['wrong peer', { peerProfileId: otherProfileId }],
    ['trusted device belongs to another profile', { device: { ...device, peerProfileId: otherProfileId } }],
    ['different roster head', { device: { ...device, rosterHead: id('4') } }],
    ['different device', { device: other.device }],
    ['signed for different device', { proof: signedProof({ deviceId: other.device.deviceId }) }],
    ['replaced Signal key', { proof: { ...proof, signalPublicKey: substituted } }],
    ['wrong signing key', { proof: signedProof({}, other.privateKey) }],
    ['wrong byte length', { proof: signedProof({ signalPublicKey: Buffer.alloc(32, 5).toString('base64url') }) }],
    ['invalid curve encoding', { proof: signedProof({ signalPublicKey: Buffer.alloc(33, 6).toString('base64url') }) }],
    ['noncanonical Signal serialization', { api: noncanonicalAPI }],
    ['overlong signature', { proof: { ...proof, signature: proof.signature + '=' } }],
    ['unexpected private field', { proof: { ...proof, privateKey: 'fixture' } }],
  ]) {
    assert.equal(verifyFriendsSignalIdentityProof({ ...input, ...changes }), null, name);
  }
});

function issuerFixture() {
  const { privateKey, publicKey, device } = deviceFixture();
  const encoded = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url');
  const pinnedRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const issuerProfileId = friendsProfileIdForRoot(pinnedRoot);
  const rosterProof = Object.freeze({ fixture: 'protected roster' });
  const options = {};
  const loads = [], reads = [], rosterReads = [], borrowedKeys = [];
  let active = issuerProfileId;
  const protectedRecord = JSON.stringify({ version: 1, profileId: issuerProfileId, privateKey: encoded });
  const storage = {
    async transaction(callback) {
      return callback({
        async getState(namespace, key) {
          reads.push({ namespace, key });
          assert.equal(namespace, 'identity-local');
          assert.equal(key, issuerProfileId + '.' + device.deviceId);
          const bytes = options.missing ? null : Buffer.from(signalPrivateBytes);
          if (bytes) borrowedKeys.push(bytes);
          options.afterRead?.();
          return bytes;
        },
      });
    },
  };
  const rosters = {
    async readCurrentDevice(args) {
      rosterReads.push(args);
      assert.equal(args.localProfileId, issuerProfileId);
      assert.equal(args.pinnedRoot, pinnedRoot);
      assert.deepEqual(args.proof, rosterProof);
      assert.equal(args.deviceId, device.deviceId);
      return options.readDevice ? options.readDevice(rosterReads.length) : { ...device };
    },
  };
  const issuer = new FriendsDeviceIdentity({
    credentials: {
      async load(slot, { required }) {
        assert.equal(required, true);
        assert.equal(slot, 'pawtalk:friends:device:v1:' + issuerProfileId);
        loads.push(slot);
        return protectedRecord;
      },
      save() { assert.fail('proof issuance must never write credentials'); },
    },
    friendsIdentity: { async get() { return { profileId: active, profileKey: pinnedRoot }; } },
  });
  return {
    device, publicKey, options, loads, reads, rosterReads, borrowedKeys, profileId: issuerProfileId,
    changeProfile() { active = otherProfileId; },
    issue: changes => issuer.issueSignalIdentityProof({
      profileId: issuerProfileId, deviceId: device.deviceId, rosterProof, rosters, storage, api, clock: () => nowMs, ...changes,
    }),
    issueCapability: (authority, changes, kind = 'issueReadReceiptCapability') => issuer[kind]({
      profileId: issuerProfileId, deviceId: device.deviceId, rosterProof, rosters, storage, api, clock: () => nowMs, ...changes,
    }, authority),
  };
}

test('native device capability issuer derives its Signal key and stops on route or roster changes', async () => {
  const fixture = issuerFixture();
  let current = true;
  const authority = { relayId: '1'.repeat(64), generationId: '2'.repeat(64), rosterHead,
    authorityExpiresAtMs: nowMs + 100, requireCurrent: () => current };
  const proof = await fixture.issueCapability(authority, { signalPublicKey: 'ignored caller key' });
  assert.equal(proof.expiresAtMs, authority.authorityExpiresAtMs);
  assert.equal(proof.signalPublicKey, signalPublicKey);
  assert.ok(readCapability.verifyFriendsReadReceiptCapability({ proof, device: { ...fixture.device, peerProfileId: fixture.profileId },
    peerProfileId: fixture.profileId, signalPublicKey, relayId: authority.relayId, generationId: authority.generationId, nowMs }));
  assert.equal(await fixture.issueCapability({ ...authority, rosterHead: 'f'.repeat(64) }), null);
  fixture.options.afterRead = () => { current = false; };
  assert.equal(await fixture.issueCapability(authority), null);
});

test('native gallery proof uses the protected device key and has its own capability scope', async () => {
  const fixture = issuerFixture();
  let current = true;
  const authority = { relayId: id('1'), generationId: id('2'), rosterHead,
    authorityExpiresAtMs: nowMs + 100, requireCurrent: () => current };
  const issue = selected => fixture.issueCapability(selected, { signalPublicKey: 'ignored caller key' }, 'issueFileGalleryCapability');
  const proof = await issue(authority);
  const verification = { proof, device: { ...fixture.device, peerProfileId: fixture.profileId },
    peerProfileId: fixture.profileId, signalPublicKey, relayId: authority.relayId, generationId: authority.generationId, nowMs };
  assert.equal(proof.expiresAtMs, authority.authorityExpiresAtMs);
  assert.ok(readCapability.verifyFriendsFileGalleryCapability(verification));
  assert.equal(readCapability.verifyFriendsReadReceiptCapability(verification), null);
  assert.equal(readCapability.verifyFriendsFileGalleryCapability({ ...verification, generationId: id('3') }), null);
  assert.equal(await issue({ ...authority, rosterHead: id('f') }), null);
  fixture.options.afterRead = () => { current = false; };
  assert.equal(await issue(authority), null);
});

test('device issuance reads protected Signal state and signs only its derived public key', async () => {
  const fixture = issuerFixture();
  const proof = await fixture.issue();
  assert.deepEqual(Object.keys(proof).sort(), ['deviceId', 'profileId', 'rosterHead', 'signalPublicKey', 'signature', 'version']);
  assert.equal(proof.version, 1);
  assert.equal(proof.profileId, fixture.profileId);
  assert.equal(proof.deviceId, fixture.device.deviceId);
  assert.equal(proof.rosterHead, rosterHead);
  assert.equal(proof.signalPublicKey, signalPublicKey);
  assert.ok(verify(null, frame(proof), fixture.publicKey, Buffer.from(proof.signature, 'base64url')));
  assert.equal(fixture.loads.length, 1);
  assert.equal(fixture.reads.length, 1);
  assert.equal(fixture.rosterReads.length, 2);
  assert.deepEqual(fixture.borrowedKeys, [Buffer.alloc(32)]);
});

test('device issuance refuses the wrong profile or device and missing protected Signal state', async () => {
  const fixture = issuerFixture();
  await assert.rejects(fixture.issue({ profileId: otherProfileId }), { code: 'FRIENDS_DEVICE_PROFILE_MISMATCH' });
  await assert.rejects(fixture.issue({ deviceId: id('0') }), { code: 'FRIENDS_DEVICE_REQUIRED' });
  assert.deepEqual(fixture.reads, []);
  fixture.options.missing = true;
  await assert.rejects(fixture.issue());
  assert.equal(fixture.reads.length, 1);
});

test('device issuance rechecks the current roster head and profile after reading protected Signal state', async () => {
  const changedRoster = issuerFixture();
  changedRoster.options.readDevice = count => ({
    ...changedRoster.device, rosterHead: count === 1 ? rosterHead : id('4'),
  });
  await assert.rejects(changedRoster.issue(), { code: 'FRIENDS_DEVICE_ROSTER_REQUIRED' });
  assert.equal(changedRoster.reads.length, 1);

  const changedProfile = issuerFixture();
  changedProfile.options.afterRead = () => changedProfile.changeProfile();
  await assert.rejects(changedProfile.issue(), { code: 'FRIENDS_DEVICE_PROFILE_MISMATCH' });
  assert.equal(changedProfile.reads.length, 1);
});

test('device issuance is cancelled or refused if the roster lease expires after protected state is read', async () => {
  const expired = issuerFixture();
  let clock = nowMs;
  expired.options.afterRead = () => { clock = expiresAtMs; };
  await assert.rejects(expired.issue({ clock: () => clock }), { code: 'FRIENDS_DEVICE_ROSTER_REQUIRED' });
  assert.deepEqual(expired.borrowedKeys, [Buffer.alloc(32)]);

  const cancelled = issuerFixture();
  const controller = new AbortController();
  cancelled.options.afterRead = () => controller.abort();
  await assert.rejects(cancelled.issue({ signal: controller.signal }), { name: 'AbortError' });
});

test('verified Signal delivery rejects a different stored pin before binding a delivery', async () => {
  const { device, signedProof } = deviceFixture();
  const local = { profileId: otherProfileId, deviceId: id('4'), registrationId: 7 };
  const expectedKey = local.profileId + '.' + local.deviceId + ':' + profileId + '.' + device.deviceId;
  const verifiedDelivery = Object.freeze({ transaction() {} });
  const reads = [];
  let bound = 0;
  let existing = Buffer.from(signalPublicBytes);
  const storage = {
    async transaction(callback) {
      return callback({ async getState(namespace, key) {
        reads.push({ namespace, key });
        return existing ? Buffer.from(existing) : null;
      } });
    },
    delivery(bind) {
      assert.equal(typeof bind, 'function');
      bound++;
      return verifiedDelivery;
    },
  };
  const proof = signedProof();
  const input = { api, local, storage, device, proof, nowMs };
  assert.equal(await createVerifiedFriendsSignalDelivery(input), verifiedDelivery);

  const replacement = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 0x6a)]).toString('base64url');
  assert.equal(await createVerifiedFriendsSignalDelivery({ ...input, proof: signedProof({ signalPublicKey: replacement }) }), null);
  assert.equal(bound, 1);
  assert.deepEqual(reads, Array.from({ length: 2 }, () => ({ namespace: 'identity-peer', key: expectedKey })));

  assert.equal(await createVerifiedFriendsSignalDelivery({ ...input, proof: null }), null);
  assert.equal(reads.length, 2);
  existing = null;
  assert.equal(await createVerifiedFriendsSignalDelivery(input), verifiedDelivery);
  assert.equal(bound, 2);
});
