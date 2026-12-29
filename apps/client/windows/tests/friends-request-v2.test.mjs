import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import v1 from '../electron/friends-request-proof.cjs';
import v2 from '../electron/friends-request-v2.cjs';

function root() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, key, id: createHash('sha256').update(
    signatureFrame('pawtalk-friends-profile-id-v1', key)).digest('hex') };
}
test('versioned pending request requires exact recipient device and rejects old verifier', async () => {
  const sender = root(), recipient = root();
  const senderDevice = generateKeyPairSync('ed25519');
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex');
  const senderRosterHead = 'c'.repeat(64);
  const device = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(device, 'base64url')).digest('hex');
  const now = 1_800_000_000_000;
  const fields = { requestId: 'a'.repeat(64),
    senderProfileId: sender.id, senderRoot: sender.key, recipientProfileId: recipient.id,
    senderDeviceId, senderDeviceKey, senderRosterHead,
    recipientDeviceId: deviceId, recipientDeviceKey: device,
    issuedAtMs: now - 1, expiresAtMs: now + 100_000 };
  const senderFrame = v2.preparePrivateFriendRequestDeviceV2(fields);
  const deviceSignature = sign(null, senderFrame, senderDevice.privateKey).toString('base64url');
  const prepared = v2.preparePrivateFriendRequestV2({ ...fields, deviceSignature });
  assert.ok(prepared);
  const proof = { ...prepared.proof,
    signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const context = { proof, expectedSenderProfileId: sender.id,
    expectedRecipientProfileId: recipient.id, pinnedSenderRoot: null, nowMs: now };
  assert.equal((await v1.verifyPrivateFriendRequest(context)).status, 'invalid-signature');
  assert.equal((await v2.verifyPrivateFriendRequestV2(context)).status, 'malformed');
  const verifyRecipientDevice = () => ({ authoritative: true, deviceId, deviceKey: device });
  const verifySenderDevice = () => ({ authoritative: true, deviceId: senderDeviceId,
    deviceKey: senderDeviceKey, rosterHead: senderRosterHead });
  const result = await v2.verifyPrivateFriendRequestV2({ ...context, verifyRecipientDevice, verifySenderDevice });
  assert.equal(result.status, 'verified');
  assert.equal(result.request.decisionFloor, 'decision-epoch-v2');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context,
    verifySenderDevice, verifyRecipientDevice: () => ({ authoritative: false, deviceId, deviceKey: device }) })).status,
    'recipient-unverified');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context, verifyRecipientDevice,
    verifySenderDevice: () => ({ authoritative: false, deviceId: senderDeviceId,
      deviceKey: senderDeviceKey, rosterHead: senderRosterHead }) })).status, 'sender-unverified');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context, verifyRecipientDevice,
    verifySenderDevice: () => ({ authoritative: true, deviceId: senderDeviceId,
      deviceKey: senderDeviceKey, rosterHead: 'd'.repeat(64) }) })).status, 'sender-unverified');
  const otherDevice = generateKeyPairSync('ed25519');
  const wrongDeviceProof = { ...proof,
    deviceSignature: sign(null, senderFrame, otherDevice.privateKey).toString('base64url') };
  wrongDeviceProof.signature = sign(null, v2.preparePrivateFriendRequestV2(wrongDeviceProof).frame,
    sender.privateKey).toString('base64url');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context, proof: wrongDeviceProof,
    verifyRecipientDevice, verifySenderDevice })).status, 'invalid-device-signature');
  const { senderDeviceId: _deviceId, senderDeviceKey: _deviceKey,
    senderRosterHead: _rosterHead, deviceSignature: _deviceSignature,
    ...legacyShapedV2 } = proof;
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context, proof: legacyShapedV2,
    verifyRecipientDevice, verifySenderDevice })).status, 'malformed');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context, verifyRecipientDevice,
    verifySenderDevice, proof: { ...proof, deviceSignature: 'A'.repeat(86) } })).status,
    'invalid-signature');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context,
    proof: { ...proof, recipientDeviceId: 'b'.repeat(64) }, verifyRecipientDevice, verifySenderDevice })).status,
    'malformed');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context,
    proof: { ...proof, expiresAtMs: now + 200_000 }, verifyRecipientDevice, verifySenderDevice })).status,
    'invalid-signature');
});
