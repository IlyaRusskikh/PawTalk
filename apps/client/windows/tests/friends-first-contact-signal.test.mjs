import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import firstContact from '../electron/friends-first-contact-signal.cjs';
import contactCard from '../electron/friends-contact-card.cjs';
import requestProof from '../electron/friends-request-proof.cjs';
import rootPublic from '../electron/friends-root-public.cjs';
import signalPreKey from '../electron/friends-signal-prekey.cjs';

const { createFirstContactSignalSealer } = firstContact;
const { preparePrivateContactCard } = contactCard;
const { preparePrivateFriendRequest } = requestProof;
const { friendsProfileIdForRoot } = rootPublic;
const { signFriendsSignalPreKeyProof } = signalPreKey;

const nowMs = 1_800_000_000_000;
const id = value => value.repeat(64);
const bytes = (size, tag, value) => Buffer.concat([Buffer.of(tag), Buffer.alloc(size - 1, value)]).toString('base64url');

class PublicKey {
  constructor(raw) { this.bytes = Buffer.from(raw); }
  static deserialize(raw) { return new this(raw); }
  serialize() { return Buffer.from(this.bytes); }
  equals(other) { return this.bytes.equals(other.bytes); }
}

class Bundle {
  static new(registration, nativeDevice, ecId, ec, signedId, signed, signedSignature, identity, pqId, pq, pqSignature) {
    return Object.assign(new this(), {
      registration, nativeDevice, ecId, ec, signedId, signed, signedSignature, identity, pqId, pq, pqSignature,
    });
  }
  deviceId() { return this.nativeDevice; }
  identityKey() { return this.identity; }
  preKeyId() { return this.ecId; }
  preKeyPublic() { return this.ec; }
  kyberPreKeyPublic() { return this.pq; }
}

function fixture({ purpose = 'identity-only', routes = [] } = {}) {
  const { publicKey: senderPub, privateKey: senderKey } = generateKeyPairSync('ed25519');
  const localRoot = senderPub.export({ format: 'jwk' }).x;
  const local = { profileId: friendsProfileIdForRoot(localRoot), deviceId: id('1'), registrationId: 22 };
  const { publicKey: devicePub, privateKey: devicePrivateKey } = generateKeyPairSync('ed25519');
  const deviceKey = devicePub.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const device = { peerProfileId: id('2'), deviceId, deviceKey, rosterHead: id('3'), expiresAtMs: nowMs + 60_000 };
  const route = { relayId: id('4'), generationId: id('5') };
  const preKeyProof = signFriendsSignalPreKeyProof({
    ...route, profileId: device.peerProfileId, deviceId, rosterHead: device.rosterHead, expiresAtMs: nowMs + 5000,
    registrationId: 23, signalPublicKey: bytes(33, 5, 2),
    signedPreKeyId: 4, signedPreKeyPublic: bytes(33, 5, 3), signedPreKeySignature: bytes(64, 1, 1),
    ecPreKeyId: 5, ecPreKeyPublic: bytes(33, 5, 4),
    pqPreKeyId: 6, pqPreKeyPublic: bytes(1569, 8, 5), pqPreKeySignature: bytes(64, 2, 2),
    classification: 'ordinary', devicePrivateKey,
  });
  const card = preparePrivateContactCard({
    profileId: local.profileId, profileRoot: localRoot, purpose, routes,
    expiresAtMs: nowMs + 20_000, maxLifetimeMs: 60_000, clock: () => nowMs,
    readRouteDisclosure: () => ({ profileId: local.profileId, observedAtMs: nowMs,
      routes: routes.map(route => ({ route, use: true, disclose: true, validUntilMs: nowMs + 30_000 })) }),
  });
  assert.equal(card.status, 'prepared-card');
  const senderCard = { ...card.card, signature: sign(null, card.frame, senderKey).toString('base64url') };
  const request = preparePrivateFriendRequest({
    requestId: id('6'), senderProfileId: local.profileId, senderRoot: localRoot, recipientProfileId: device.peerProfileId,
    issuedAtMs: nowMs, expiresAtMs: nowMs + 10_000,
  });
  const proof = { ...request.proof, signature: sign(null, request.frame, senderKey).toString('base64url') };
  const calls = [];
  let plaintext;
  let type = 3;
  const api = {
    ProtocolAddress: { new: (name, device) => ({ name: () => name, deviceId: () => device }) },
    PublicKey, KEMPublicKey: PublicKey, PreKeyBundle: Bundle,
    SessionStore: class {}, IdentityKeyStore: class {},
    PreKeyStore: class {}, SignedPreKeyStore: class {}, KyberPreKeyStore: class {},
    CiphertextMessageType: { Whisper: 2, PreKey: 3 },
    async processPreKeyBundle(bundle, remote, localAddress) {
      assert.equal(bundle.registration, 23);
      assert.equal(bundle.preKeyId(), 5);
      assert.equal(bundle.pqId, 6);
      assert.equal(bundle.identityKey().serialize().toString('base64url'), preKeyProof.signalPublicKey);
      assert.equal(remote.name(), device.peerProfileId + '.' + deviceId);
      assert.equal(localAddress.name(), local.profileId + '.' + local.deviceId);
      calls.push('prepare');
    },
    async signalEncrypt(value) {
      calls.push('encrypt');
      plaintext = value;
      assert.deepEqual(JSON.parse(value.toString('utf8')), { version: 1, kind: 'friend-request', proof, senderCard });
      return { type: () => type, serialize: () => Buffer.of(19) };
    },
  };
  const args = { api, local, device, route, preKeyProof, senderCard, nowMs };
  const tx = { async getState() { return null; } };
  const packet = { tx, localProfileId: local.profileId, peerProfileId: device.peerProfileId, envelopeId: proof.requestId,
    proof, expiresAtMs: nowMs + 9000 };
  return { args, packet, calls, plaintext: () => plaintext, type: value => { type = value; } };
}

test('binds and encrypts only the initial request after preparing the verified EC/PQ bundle', async () => {
  const f = fixture();
  const seal = createFirstContactSignalSealer(f.args);
  assert.equal(typeof seal, 'function');
  assert.deepEqual(f.calls, []);
  assert.deepEqual(await seal(f.packet), Buffer.from([3, 19]));
  assert.deepEqual(f.calls, ['prepare', 'encrypt']);
  assert.ok(f.plaintext().every(value => value === 0));
});

test('rejects mismatched signed authority and native keys before touching Signal state', () => {
  const f = fixture();
  for (const variation of [
    { route: { ...f.args.route, generationId: id('7') } },
    { device: { ...f.args.device, rosterHead: id('7') } },
    { preKeyProof: { ...f.args.preKeyProof, classification: 'last-resort' } },
    { senderCard: { ...f.args.senderCard, signature: bytes(64, 22, 22) } },
    { senderCard: fixture({ purpose: 'friend-request' }).args.senderCard },
    { local: { ...f.args.local, deviceId: id('1') + '\n' } },
    { api: { ...f.args.api, KEMPublicKey: { deserialize: () => new PublicKey(Buffer.of(33)) } } },
    { nowMs: f.args.preKeyProof.expiresAtMs },
  ]) assert.equal(createFirstContactSignalSealer({ ...f.args, ...variation }), null);
  assert.deepEqual(f.calls, []);
});

test('rejects the wrong request context and refuses a noninitial Signal result', async () => {
  const f = fixture();
  const seal = createFirstContactSignalSealer(f.args);
  for (const variation of [
    { envelopeId: id('7') }, { peerProfileId: id('8') },
    { proof: { ...f.packet.proof, signature: bytes(64, 22, 22) } },
    { proof: { ...f.packet.proof, issuedAtMs: f.packet.proof.issuedAtMs + 1 } },
    { proof: { ...f.packet.proof, friendCode: 'must not be present' } },
    { expiresAtMs: f.packet.proof.expiresAtMs + 1 },
  ]) await assert.rejects(seal({ ...f.packet, ...variation }), /Invalid first-contact/);
  assert.deepEqual(f.calls, []);
  f.type(2);
  await assert.rejects(seal(f.packet), /must establish a Signal session/);
  assert.ok(f.plaintext().every(value => value === 0));
});
