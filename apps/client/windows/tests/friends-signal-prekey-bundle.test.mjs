import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import bundleApi from '../electron/friends-signal-prekey-bundle.cjs';
import identityApi from '../electron/friends-signal-identity.cjs';
import prekeyApi from '../electron/friends-signal-prekey.cjs';

const { createFriendsSignalPreKeyBundle } = bundleApi;
const { signFriendsSignalIdentityProof } = identityApi;
const { signFriendsSignalPreKeyProof } = prekeyApi;
const nowMs = 1_800_000_000_000;
const id = digit => digit.repeat(64);
const publicKey = (size, prefix, fill) => Buffer.concat([Buffer.of(prefix), Buffer.alloc(size - 1, fill)]);

function fixture() {
  const { privateKey: devicePrivateKey, publicKey: signingKey } = generateKeyPairSync('ed25519');
  const deviceKey = signingKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const route = { relayId: id('1'), generationId: id('2') };
  const binding = { profileId: id('3'), deviceId, rosterHead: id('4'), devicePrivateKey };
  const device = { peerProfileId: binding.profileId, deviceId, rosterHead: binding.rosterHead,
    deviceKey, expiresAtMs: nowMs + 6000 };
  const signal = publicKey(33, 5, 1);
  const signed = publicKey(33, 5, 2);
  const ec = publicKey(33, 5, 3);
  const pq = publicKey(1569, 8, 4);
  const signedSignature = Buffer.alloc(64, 5);
  const pqSignature = Buffer.alloc(64, 6);
  const signIdentity = fields => signFriendsSignalIdentityProof({
    ...binding, signalPublicKey: signal.toString('base64url'), ...fields,
  });
  const preKeyProof = signFriendsSignalPreKeyProof({
    ...route, ...binding, signalPublicKey: signal.toString('base64url'), expiresAtMs: nowMs + 5000,
    registrationId: 123, signedPreKeyId: 1, signedPreKeyPublic: signed.toString('base64url'),
    signedPreKeySignature: signedSignature.toString('base64url'), ecPreKeyId: 2, ecPreKeyPublic: ec.toString('base64url'),
    pqPreKeyId: 3, pqPreKeyPublic: pq.toString('base64url'), pqPreKeySignature: pqSignature.toString('base64url'),
    classification: 'ordinary',
  });
  const calls = [];
  const type = { deserialize: bytes => ({ serialize: () => bytes }) };
  const bundle = {};
  const api = { PublicKey: type, KEMPublicKey: type, PreKeyBundle: { new: (...args) => {
    calls.push(args);
    return bundle;
  } } };
  return { input: { api, route, device, identityProof: signIdentity(), preKeyProof, nowMs }, calls, bundle,
    signIdentity, keys: { signal, signed, ec, pq, signedSignature, pqSignature } };
}

test('constructs a bundle only from matching signed identity and ordinary prekeys', () => {
  const { input, calls, bundle, keys } = fixture();
  const verified = createFriendsSignalPreKeyBundle(input);
  assert.ok(Object.isFrozen(verified));
  assert.equal(verified.bundle, bundle);
  assert.equal(verified.expiresAtMs, input.preKeyProof.expiresAtMs);
  assert.deepEqual(verified.publicKey.serialize(), keys.signal);
  assert.equal(calls.length, 1);
  const [registration, device, ecId, ec, signedId, signed, signedSig, identity, pqId, pq, pqSig] = calls[0];
  assert.deepEqual([registration, device, ecId, signedId, pqId], [123, 1, 2, 1, 3]);
  assert.deepEqual([ec.serialize(), signed.serialize(), identity.serialize(), pq.serialize(), signedSig, pqSig],
    [keys.ec, keys.signed, keys.signal, keys.pq, keys.signedSignature, keys.pqSignature]);
  assert.equal(identity, verified.publicKey);
});

test('rejects independently signed identity drift and stale or inexact authorization before bundle construction', () => {
  const { input, calls, signIdentity } = fixture();
  const invalidSignature = Buffer.alloc(64, 1).toString('base64url');
  for (const [description, fields] of [
    ['different Signal identity', { identityProof: signIdentity({ signalPublicKey: publicKey(33, 5, 9).toString('base64url') }) }],
    ['different signed roster', { identityProof: signIdentity({ rosterHead: id('5') }) }],
    ['different signed profile', { identityProof: signIdentity({ profileId: id('5') }) }],
    ['invalid identity signature', { identityProof: { ...input.identityProof, signature: invalidSignature } }],
    ['invalid prekey signature', { preKeyProof: { ...input.preKeyProof, signature: invalidSignature } }],
    ['incorrect route generation', { route: { ...input.route, generationId: id('5') } }],
    ['expired prekey', { nowMs: input.preKeyProof.expiresAtMs }],
    ['prekey outlives roster', { device: { ...input.device, expiresAtMs: input.preKeyProof.expiresAtMs - 1 } }],
    ['last resort', { preKeyProof: { ...input.preKeyProof, classification: 'last-resort' } }],
    ['missing proof', { identityProof: null }],
  ]) assert.equal(createFriendsSignalPreKeyBundle({ ...input, ...fields }), null, description);
  assert.deepEqual(calls, []);
});

test('rejects protocol keys that do not round trip through the native adapter', () => {
  const { input, calls } = fixture();
  const api = { ...input.api, KEMPublicKey: { deserialize: () => ({ serialize: () => Buffer.alloc(1569) }) } };
  assert.equal(createFriendsSignalPreKeyBundle({ ...input, api }), null);
  assert.deepEqual(calls, []);
});
