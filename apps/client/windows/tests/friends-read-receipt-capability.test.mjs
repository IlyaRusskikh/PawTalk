import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { signatureFrame } from '../../../../shared/framing.mjs';
import capability from '../electron/friends-read-receipt-capability.cjs';
import rosterReader from '../electron/dm-roster-reader.cjs';
import rootIdentity from '../electron/friends-root-public.cjs';
import trustedDevice from '../electron/friends-trusted-device.cjs';

const {
  friendsReadReceiptCapability: feature,
  maxFriendsReadReceiptCapabilityLifetimeMs: lifetime,
  signFriendsReadReceiptCapability: signProof,
  verifyFriendsReadReceiptCapability: verifyProof,
} = capability;
const { DMRosterReader } = rosterReader;
const { friendsProfileIdForRoot } = rootIdentity;
const { readTrustedFriendsDevice } = trustedDevice;
const id = digit => digit.repeat(64);
const signalKey = byte => Buffer.concat([Buffer.of(0x05), Buffer.alloc(32, byte)]).toString('base64url');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const signedDigest = (frame, signature) => hash(Buffer.concat([Buffer.from(frame), Buffer.from(signature, 'base64url')]));
const nowMs = 1_800_000_000_000;
const expiresAtMs = nowMs + lifetime;

function keys() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, encodedKey: publicKey.export({ format: 'jwk' }).x };
}

async function fixture() {
  const root = keys();
  const { privateKey: devicePrivateKey, encodedKey: deviceKey } = keys();
  const sibling = keys();
  const entry = { deviceId: hash(Buffer.from(deviceKey, 'base64url')), deviceKey };
  const other = { deviceId: hash(Buffer.from(sibling.encodedKey, 'base64url')), deviceKey: sibling.encodedKey };
  const devices = [entry, other].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const profileId = friendsProfileIdForRoot(root.encodedKey);
  const approval = { writerDevice: entry.deviceId, writerKey: deviceKey, afterRevision: 0,
    afterDigest: null, formerAuthority: null, validUntilMs: expiresAtMs + 1_000 };
  const approvalFrame = friendsRosterWriterFrame(root.encodedKey, approval);
  approval.signature = sign(null, approvalFrame, root.privateKey).toString('base64url');
  const authorityId = signedDigest(approvalFrame, approval.signature);

  function signedRoster(previous = null) {
    const record = { revision: (previous?.record.revision ?? 0) + 1,
      predecessor: previous?.digest ?? null, expiresAtMs: expiresAtMs + 500, devices };
    const frame = friendsRosterRecordFrame(root.encodedKey, authorityId, record);
    record.signature = sign(null, frame, devicePrivateKey).toString('base64url');
    return { version: 2, root: root.encodedKey, approval, authorityId, record, digest: signedDigest(frame, record.signature) };
  }

  let current = signedRoster();
  const rosters = new DMRosterReader({ async load() {
    return { quarantined: false, head: { root: root.encodedKey, revision: current.record.revision, digest: current.digest } };
  } });
  function currentDevice(deviceId = entry.deviceId) {
    return readTrustedFriendsDevice({ rosters, localProfileId: id('1'), peerProfileId: profileId, deviceId,
      nowMs: () => nowMs, readRosterProof: async () => current,
      pairs: { readPair: async () => ({ peerRoot: root.encodedKey,
        pair: { blocked: false, friendSinceMs: nowMs - 1, changedAtMs: nowMs - 1, revision: 1 } }) },
    });
  }
  const fields = { profileId, deviceId: entry.deviceId, rosterHead: current.digest, signalPublicKey: signalKey(0x34),
    relayId: id('2'), generationId: id('3'), issuedAtMs: nowMs, expiresAtMs };
  const proof = signProof({ ...fields, devicePrivateKey });
  const device = await currentDevice();
  assert.ok(device, 'test fixture resolves a trust-bound device under a real signed roster');
  return { fields, proof, devicePrivateKey, sibling, other, currentDevice,
    advanceRoster() { current = signedRoster(current); },
    verify(changes = {}) {
      return verifyProof({ proof, device, peerProfileId: profileId, signalPublicKey: fields.signalPublicKey,
        relayId: fields.relayId, generationId: fields.generationId, nowMs, ...changes });
    },
  };
}

test('verifies only the exact signed scope with a pinned roster, without changing the identity proof contract', async () => {
  const { fields, proof, verify } = await fixture();
  assert.equal(feature, 'friends-read-receipt-v1');
  const expected = { version: 1, feature, ...fields };
  assert.deepEqual(verify(), expected);
  assert.deepEqual(verify({ nowMs: fields.expiresAtMs - 1 }), expected);
  assert.equal(Object.isFrozen(proof), true);
  assert.equal(Object.isFrozen(verify()), true);
  assert.equal(Object.hasOwn(verify(), 'signature'), false);
});

test('a signed file gallery feature is independent from receipt and standby support', async () => {
  const { friendsFileGalleryCapability, signFriendsFileGalleryCapability, verifyFriendsFileGalleryCapability } = capability;
  const { fields, proof: receipt, devicePrivateKey, currentDevice, verify } = await fixture();
  const proof = signFriendsFileGalleryCapability({ ...fields, devicePrivateKey });
  const scope = { device: await currentDevice(), peerProfileId: fields.profileId, signalPublicKey: fields.signalPublicKey,
    relayId: fields.relayId, generationId: fields.generationId, nowMs };
  assert.deepEqual(verifyFriendsFileGalleryCapability({ proof, ...scope }), { version: 1, feature: 'friends-file-gallery-v4', ...fields });
  assert.equal(verifyFriendsFileGalleryCapability({ proof: receipt, ...scope }), null);
  assert.equal(verify({ proof }), null);
  const forged = { ...receipt, feature: friendsFileGalleryCapability };
  assert.equal(verifyFriendsFileGalleryCapability({ proof: forged, ...scope }), null);
  assert.equal(capability.isFriendsStandbyCapability(friendsFileGalleryCapability), false);
});

test('a preview capability requires the exact consent, receiving device and revision', async () => {
  const { signFriendsFilePreviewCapability, verifyFriendsFilePreviewCapability } = capability;
  const { fields, proof: receipt, devicePrivateKey, other, currentDevice } = await fixture();
  const claim = { ...fields, consentDigest: id('a'), routeRevision: 7, supported: true };
  const proof = signFriendsFilePreviewCapability({ ...claim, devicePrivateKey });
  const scope = { proof, device: await currentDevice(), peerProfileId: fields.profileId,
    signalPublicKey: fields.signalPublicKey, relayId: fields.relayId, generationId: fields.generationId,
    consentDigest: claim.consentDigest, routeRevision: claim.routeRevision, nowMs };
  assert.deepEqual(verifyFriendsFilePreviewCapability(scope), { version: 1, feature: 'friends-file-preview-v5', ...claim });
  const withdrawal = signFriendsFilePreviewCapability({ ...claim, supported: false, devicePrivateKey });
  for (const changes of [
    { proof: receipt }, { proof: withdrawal }, { proof: { ...withdrawal, supported: true } },
    { proof: { ...proof, routeRevision: 8 }, routeRevision: 8 },
    { consentDigest: id('b') }, { routeRevision: 8 }, { device: await currentDevice(other.deviceId) },
    { generationId: id('b') }, { signalPublicKey: signalKey(0x35) },
  ]) assert.equal(verifyFriendsFilePreviewCapability({ ...scope, ...changes }), null);
});

test('rejects wrong peer, sibling, Signal pin, Relay generation and renewed roster', async () => {
  const f = await fixture();
  const device = await f.currentDevice();
  for (const changes of [
    { peerProfileId: id('4') }, { device: { ...device, peerProfileId: id('4') } },
    { device: await f.currentDevice(f.other.deviceId) }, { signalPublicKey: signalKey(0x42) },
    { relayId: id('4') }, { generationId: id('4') }, { device: { ...device, deviceKey: f.other.deviceKey } },
  ]) assert.equal(f.verify(changes), null);
  f.advanceRoster();
  const renewedDevice = await f.currentDevice();
  assert.notEqual(renewedDevice.rosterHead, device.rosterHead);
  assert.equal(f.verify({ device: renewedDevice }), null);
});

test('enforces the signed lifetime and the currently authorized roster expiry', async () => {
  const { fields, proof, devicePrivateKey, verify, currentDevice } = await fixture();
  assert.equal(verify({ nowMs: fields.issuedAtMs - 1 }), null);
  assert.equal(verify({ nowMs: fields.expiresAtMs }), null);
  const future = signProof({ ...fields, issuedAtMs: nowMs + 1, devicePrivateKey });
  assert.equal(verify({ proof: future }), null);
  const device = await currentDevice();
  assert.equal(verify({ proof, device: { ...device, expiresAtMs: fields.expiresAtMs - 1 } }), null);
  for (const changes of [{ expiresAtMs: fields.expiresAtMs + 1 }, { expiresAtMs: fields.issuedAtMs },
    { issuedAtMs: String(nowMs) }, { issuedAtMs: 0 }]) {
    assert.throws(() => signProof({ ...fields, ...changes, devicePrivateKey }), /Invalid local/);
  }
});

test('requires the matching Ed25519 device signer and rejects caller-supplied flags or signatures', async () => {
  const { fields, proof, devicePrivateKey, sibling, verify } = await fixture();
  assert.throws(() => signProof({ ...fields, devicePrivateKey: sibling.privateKey }), /Invalid local/);
  assert.throws(() => signProof({ ...fields, devicePrivateKey: generateKeyPairSync('x25519').privateKey }), /Invalid local/);
  assert.throws(() => signProof({ ...fields, devicePrivateKey: undefined }), /Invalid local/);
  assert.throws(() => signProof({ ...fields, feature, devicePrivateKey }), /Invalid local/);
  assert.throws(() => signProof({ ...fields, signature: proof.signature, devicePrivateKey }), /Invalid local/);
  assert.throws(() => signProof({ ...fields, signalPublicKey: Buffer.alloc(33).toString('base64url'), devicePrivateKey }), /Invalid local/);
  assert.equal(verify({ proof: { ...proof, signature: Buffer.alloc(64).toString('base64url') } }), null);
});

test('rejects unsigned, version-confused, noncanonical and tampered wire proofs', async () => {
  const { proof, fields, devicePrivateKey, verify } = await fixture();
  const { signature, ...unsigned } = proof;
  const wrongDomain = signatureFrame('pawtalk-friends-signal-identity-proof-v1', '1', fields.profileId,
    fields.deviceId, fields.rosterHead, fields.signalPublicKey);
  const wrongSignature = sign(null, wrongDomain, devicePrivateKey).toString('base64url');
  for (const bad of [null, true, unsigned, { ...proof, version: 2 }, { ...proof, feature: 'friends-reply-v2' },
    { ...proof, signature: signature + '==' }, { ...proof, signature: wrongSignature }, { ...proof, readReceipts: true },
    { ...proof, issuedAtMs: fields.issuedAtMs + 1 }, { ...proof, expiresAtMs: fields.expiresAtMs - 1 }]) {
    assert.equal(verify({ proof: bad, nowMs: nowMs + 1 }), null);
  }
  const signalPublicKey = signalKey(0x77);
  assert.equal(verify({ proof: { ...proof, signalPublicKey }, signalPublicKey }), null);
});
