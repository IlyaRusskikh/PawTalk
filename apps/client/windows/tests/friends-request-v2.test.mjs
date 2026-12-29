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
  const device = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(device, 'base64url')).digest('hex');
  const now = 1_800_000_000_000;
  const prepared = v2.preparePrivateFriendRequestV2({ requestId: 'a'.repeat(64),
    senderProfileId: sender.id, senderRoot: sender.key, recipientProfileId: recipient.id,
    recipientDeviceId: deviceId, recipientDeviceKey: device,
    issuedAtMs: now - 1, expiresAtMs: now + 100_000 });
  assert.ok(prepared);
  const proof = { ...prepared.proof,
    signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const context = { proof, expectedSenderProfileId: sender.id,
    expectedRecipientProfileId: recipient.id, pinnedSenderRoot: null, nowMs: now };
  assert.equal((await v1.verifyPrivateFriendRequest(context)).status, 'invalid-signature');
  assert.equal((await v2.verifyPrivateFriendRequestV2(context)).status, 'malformed');
  const verifyRecipientDevice = () => ({ authoritative: true, deviceId, deviceKey: device });
  const result = await v2.verifyPrivateFriendRequestV2({ ...context, verifyRecipientDevice });
  assert.equal(result.status, 'verified');
  assert.equal(result.request.decisionFloor, 'decision-epoch-v2');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context,
    verifyRecipientDevice: () => ({ authoritative: false, deviceId, deviceKey: device }) })).status,
    'recipient-unverified');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context,
    proof: { ...proof, recipientDeviceId: 'b'.repeat(64) }, verifyRecipientDevice })).status,
    'malformed');
  assert.equal((await v2.verifyPrivateFriendRequestV2({ ...context,
    proof: { ...proof, expiresAtMs: now + 200_000 }, verifyRecipientDevice })).status,
    'invalid-signature');
});
