import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import prekeys from '../electron/friends-signal-prekey.cjs';

const { parseFriendsSignalPreKeyProof, signFriendsSignalPreKeyProof, verifyFriendsSignalPreKeyProof } = prekeys;
const nowMs = 1_800_000_000_000;
const identifier = digit => digit.repeat(64);
const publicKey = (size, prefix, fill) => Buffer.concat([Buffer.of(prefix), Buffer.alloc(size - 1, fill)]).toString('base64url');
const signature = fill => Buffer.alloc(64, fill).toString('base64url');

function fixture() {
  const { privateKey, publicKey: signingKey } = generateKeyPairSync('ed25519');
  const deviceKey = signingKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const route = { relayId: identifier('1'), generationId: identifier('2') };
  const input = {
    ...route,
    profileId: identifier('3'), deviceId, rosterHead: identifier('4'), expiresAtMs: nowMs + 5000,
    registrationId: 0x3fff, signalPublicKey: publicKey(33, 5, 1),
    signedPreKeyId: 0, signedPreKeyPublic: publicKey(33, 5, 2), signedPreKeySignature: signature(1),
    ecPreKeyId: 0xffffffff, ecPreKeyPublic: publicKey(33, 5, 3),
    pqPreKeyId: 12, pqPreKeyPublic: publicKey(1569, 8, 4), pqPreKeySignature: signature(2),
    classification: 'ordinary',
  };
  const device = { peerProfileId: input.profileId, deviceId, rosterHead: input.rosterHead,
    deviceKey, expiresAtMs: nowMs + 6000 };
  const proof = signFriendsSignalPreKeyProof({ ...input, devicePrivateKey: privateKey });
  return { input, privateKey, route, device, proof };
}

test('round trips a canonical ordinary prekey proof with uint32 endpoints', () => {
  const { proof, route, device } = fixture();
  const serialized = JSON.stringify(proof);
  const result = verifyFriendsSignalPreKeyProof({ proof: JSON.parse(serialized), route, device, nowMs });
  assert.equal(proof.version, 1);
  assert.ok(Object.isFrozen(result));
  assert.deepEqual(result, proof);
  assert.notEqual(result, proof);
});

test('prekey signature authenticates route, roster, registration, deadline and all published key fields', () => {
  const { proof, route, device } = fixture();
  const input = { proof, route, device, nowMs };
  for (const [name, replacement, context] of [
    ['relayId', identifier('5'), { route: { ...route, relayId: identifier('5') } }],
    ['generationId', identifier('6'), { route: { ...route, generationId: identifier('6') } }],
    ['profileId', identifier('7'), { device: { ...device, peerProfileId: identifier('7') } }],
    ['rosterHead', identifier('8'), { device: { ...device, rosterHead: identifier('8') } }],
    ['expiresAtMs', proof.expiresAtMs + 1],
    ['registrationId', 0],
    ['signalPublicKey', publicKey(33, 5, 9)],
    ['signedPreKeyId', 1],
    ['signedPreKeyPublic', publicKey(33, 5, 9)],
    ['signedPreKeySignature', signature(3)],
    ['ecPreKeyId', 1],
    ['ecPreKeyPublic', publicKey(33, 5, 9)],
    ['pqPreKeyId', 13],
    ['pqPreKeyPublic', publicKey(1569, 8, 9)],
    ['pqPreKeySignature', signature(4)],
  ]) {
    const changed = { ...proof, [name]: replacement };
    assert.ok(parseFriendsSignalPreKeyProof(changed), name);
    assert.equal(verifyFriendsSignalPreKeyProof({ ...input, ...context, proof: changed }), null, name);
  }
});

test('requires an exact canonical proof, ordinary classification and the authorized fresh device context', () => {
  const { proof, route, device } = fixture();
  const input = { proof, route, device, nowMs };
  const { classification: _missing, ...withoutClass } = proof;
  for (const badProof of [
    withoutClass, { ...proof, privateKey: 'fixture' }, { ...proof, version: 2 },
    { ...proof, classification: 'last-resort' }, { ...proof, ecPreKeyId: 0x1_0000_0000 },
    { ...proof, registrationId: -1 }, { ...proof, signedPreKeyId: '0' },
    { ...proof, expiresAtMs: Number.MAX_SAFE_INTEGER + 1 }, { ...proof, rosterHead: identifier('F') },
    { ...proof, pqPreKeyPublic: publicKey(1569, 7, 4) }, { ...proof, pqPreKeyPublic: publicKey(1568, 8, 4) },
    { ...proof, ecPreKeyPublic: publicKey(33, 4, 3) }, { ...proof, signature: proof.signature + '=' },
  ]) {
    assert.equal(parseFriendsSignalPreKeyProof(badProof), null);
    assert.equal(verifyFriendsSignalPreKeyProof({ ...input, proof: badProof }), null);
  }
  for (const context of [
    { route: null }, { route: { ...route, relayId: identifier('5') } },
    { device: { ...device, rosterHead: identifier('8') } }, { device: { ...device, deviceKey: signature(6) } },
    { device: { ...device, expiresAtMs: proof.expiresAtMs - 1 } }, { nowMs: proof.expiresAtMs }, { nowMs: 0 },
  ]) assert.equal(verifyFriendsSignalPreKeyProof({ ...input, ...context }), null);
});

test('signer refuses other-device publications and unexpected fields', () => {
  const { input, privateKey } = fixture();
  assert.throws(() => signFriendsSignalPreKeyProof({ ...input, devicePrivateKey: privateKey,
    deviceId: identifier('0') }), /Invalid local Signal prekey proof/);
  assert.throws(() => signFriendsSignalPreKeyProof({ ...input, devicePrivateKey: privateKey,
    privateKey: 'fixture' }), /Invalid local Signal prekey proof/);
});
