import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } from '../electron/dm-signal-binding.cjs';
import { createNativeTemporarySiblingSignalBootstrap, temporarySiblingSignalState } from '../electron/friends-temporary-sibling-signal.cjs';
import { readSiblingBootstrap } from '../electron/friends-sibling-bootstrap-state.cjs';
import { signFriendsSignalIdentityProof } from '../electron/friends-signal-identity.cjs';
import { signFriendsSignalPreKeyProof } from '../electron/friends-signal-prekey.cjs';

const require = createRequire(import.meta.url);
const id = char => char.repeat(64);
const encode = value => Buffer.from(value).toString('base64url');

function storage() {
  const rows = new Map();
  const keyOf = (namespace, key) => `${namespace}:${key}`;
  const tx = {
    getState(namespace, key) { const saved = rows.get(keyOf(namespace, key)); return saved ? Buffer.from(saved) : null; },
    putState(namespace, key, value) { rows.set(keyOf(namespace, key), Buffer.from(value)); },
    insertState(namespace, key, value) {
      assert.equal(rows.has(keyOf(namespace, key)), false);
      rows.set(keyOf(namespace, key), Buffer.from(value));
    },
    removeState(namespace, key) { rows.delete(keyOf(namespace, key)); },
  };
  return { transaction: (work, beforeCommit) => Promise.resolve(work(tx)).then(value => { beforeCommit?.(); return value; }) };
}

test('real Signal accepts one authorized temporary sibling bundle, opens an isolated session, and returns a Whisper receipt',
  { skip: !process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE }, async () => {
    const api = require(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
    const now = 1_800_000_000_000;
    const temporaryRoom = { serverId: '4'.repeat(32), authorityId: id('a'), relayId: id('b'), generationId: id('c') };
    const routeBinding = { digest: id('d'), sendRevision: 7, receiveRevision: 8 };
    const local = { profileId: id('1'), deviceId: id('2'), registrationId: 31 };
    const device = generateKeyPairSync('ed25519');
    const deviceKey = device.publicKey.export({ format: 'jwk' }).x;
    const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
    const remote = { profileId: id('3'), deviceId, registrationId: 17 };
    const peerDevice = { deviceKey, deviceId, peerProfileId: remote.profileId, rosterHead: id('4'), expiresAtMs: now + 30_000 };
    const localSignal = api.PrivateKey.generate();
    const remoteSignal = api.PrivateKey.generate();
    const signed = api.PrivateKey.generate();
    const ec = api.PrivateKey.generate();
    const pq = api.KEMKeyPair.generate();
    const pin = encode(remoteSignal.getPublicKey().serialize());
    const identityProof = signFriendsSignalIdentityProof({ ...remote, rosterHead: peerDevice.rosterHead, signalPublicKey: pin,
      devicePrivateKey: device.privateKey });
    const signedSignature = remoteSignal.sign(signed.getPublicKey().serialize());
    const pqSignature = remoteSignal.sign(pq.getPublicKey().serialize());
    const preKeyProof = signFriendsSignalPreKeyProof({ ...remote, relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId,
      rosterHead: peerDevice.rosterHead, expiresAtMs: now + 20_000, signalPublicKey: pin, signedPreKeyId: 1,
      signedPreKeyPublic: encode(signed.getPublicKey().serialize()), signedPreKeySignature: encode(signedSignature),
      ecPreKeyId: 2, ecPreKeyPublic: encode(ec.getPublicKey().serialize()), pqPreKeyId: 3, pqPreKeyPublic: encode(pq.getPublicKey().serialize()),
      pqPreKeySignature: encode(pqSignature), classification: 'ordinary', devicePrivateKey: device.privateKey });
    const senderDB = storage();
    const receiverDB = storage();
    await senderDB.transaction(tx => provisionDMSignalIdentity(tx, local, localSignal));
    await receiverDB.transaction(async tx => {
      await provisionDMSignalIdentity(tx, remote, remoteSignal);
      await provisionDMSignalPreKeys(tx, remote, { ec: api.PreKeyRecord.new(2, ec.getPublicKey(), ec),
        signed: api.SignedPreKeyRecord.new(1, now, signed.getPublicKey(), signed, signedSignature),
        kyber: api.KyberPreKeyRecord.new(3, now, pq, pqSignature) });
    });
    const signal = new AbortController().signal;
    let remoteProof = { ...identityProof, signalPublicKey: encode(localSignal.getPublicKey().serialize()) };
    let available;
    const claims = [];
    const prepare = createNativeTemporarySiblingSignalBootstrap({ api, clock: () => now, async acquireRoute(input) {
      assert.deepEqual(input.temporaryRoom, temporaryRoom);
      assert.deepEqual(input.expectedRouteBinding, routeBinding);
      return { context: { kind: 'temporary-sibling', siblingRole: 'initiator', localDeviceId: local.deviceId },
        temporaryRoom, routeBinding, pin, peerDevice, rosterHeads: { peerRosterHead: peerDevice.rosterHead }, signal,
        expiresAtMs: now + 25_000, withCurrent: work => work(() => true), release() {}, mailbox: { supportsConsentPreKey: true,
          fetchConsentSignalIdentity: async () => remoteProof,
          claimConsentSignalPreKey: async request => { claims.push(request.attemptId); return available ? preKeyProof : null; } } };
    } });
    const args = { storage: senderDB, signal, requireCurrent: () => true, profileId: local.profileId, peerId: remote.profileId,
      target: { peerDeviceId: remote.deviceId, pin, temporaryRoom, routeBinding, expiresAtMs: now + 25_000 } };
    assert.equal(await prepare(args), false);
    assert.equal(claims.length, 0, 'unverified identity never consumes a prekey');
    remoteProof = identityProof;
    assert.equal(await prepare(args), false);
    available = true;
    assert.equal(await prepare(args), true);
    assert.equal(await prepare(args), true);
    assert.equal(claims.length, 2);
    assert.equal(claims[0], claims[1], 'prekey wait retries the exact same opaque claim');
    const outgoing = createDMSignalBinding({ api, local, peer: { ...remote, publicKey: remoteSignal.getPublicKey() } });
    const incoming = createDMSignalBinding({ api, local: remote, peer: { ...local, publicKey: localSignal.getPublicKey() } });
    const address = { senderProfileId: local.profileId, senderDeviceId: local.deviceId, recipientProfileId: remote.profileId,
      recipientDeviceId: remote.deviceId, envelopeId: id('5') };
    const plaintext = Buffer.from('Temporary sibling text');
    const packet = await senderDB.transaction(async tx => {
      const { bundle } = await readSiblingBootstrap(tx, { api, profileId: local.profileId, digest: routeBinding.digest, route: temporaryRoom,
        peerProfileId: remote.profileId, peerDeviceId: remote.deviceId, peerRosterHead: peerDevice.rosterHead, pin, nowMs: now });
      const scoped = outgoing(temporarySiblingSignalState(tx, temporaryRoom, routeBinding.digest));
      await scoped.prepareSession(bundle);
      return scoped.encryptMessage(address, plaintext);
    });
    assert.equal(packet[0], api.CiphertextMessageType.PreKey);
    const receipt = await receiverDB.transaction(async tx => {
      const scoped = incoming(temporarySiblingSignalState(tx, temporaryRoom, routeBinding.digest));
      assert.deepEqual(await scoped.decryptMessage(address, packet, { requireFreshSession: true }), plaintext);
      return scoped.encryptReceipt(address, plaintext);
    });
    assert.equal(receipt[0], api.CiphertextMessageType.Whisper);
    await senderDB.transaction(async tx => {
      assert.equal(await outgoing(tx).hasCurrentSession(), false);
      const replaced = { ...temporaryRoom, generationId: id('6') };
      assert.equal(await outgoing(temporarySiblingSignalState(tx, replaced, routeBinding.digest)).hasCurrentSession(), false);
      const scoped = outgoing(temporarySiblingSignalState(tx, temporaryRoom, routeBinding.digest));
      assert.deepEqual(await scoped.decryptReceipt(address, receipt), plaintext);
    });
  });
