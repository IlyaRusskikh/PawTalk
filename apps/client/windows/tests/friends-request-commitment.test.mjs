import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { preparePrivateFriendRequestDeviceV2, preparePrivateFriendRequestV2 } =
  require('../electron/friends-request-v2.cjs');
const { prepareFriendRequestCommitment, verifyFriendRequestCommitment, digestVersionedRequest } =
  require('../electron/friends-request-commitment.cjs');

const key = () => {
  const pair = generateKeyPairSync('ed25519');
  const publicKey = pair.publicKey.export({ format: 'jwk' }).x;
  return { privateKey: pair.privateKey, publicKey,
    deviceId: createHash('sha256').update(Buffer.from(publicKey, 'base64url')).digest('hex') };
};

test('signed commitment binds one genuine v2 request to one Relay and recipient device', () => {
  const root = key(), sender = key(), recipient = key();
  const request = { requestId: '1'.repeat(64), senderProfileId: friendsProfileIdForRoot(root.publicKey),
    senderRoot: root.publicKey, recipientProfileId: '2'.repeat(64),
    senderDeviceId: sender.deviceId, senderDeviceKey: sender.publicKey,
    senderRosterHead: '3'.repeat(64), recipientDeviceId: recipient.deviceId,
    recipientDeviceKey: recipient.publicKey, issuedAtMs: 1000, expiresAtMs: 5000 };
  const deviceFrame = preparePrivateFriendRequestDeviceV2(request);
  assert.ok(deviceFrame);
  request.deviceSignature = sign(null, deviceFrame, sender.privateKey).toString('base64url');
  const preparedRequest = preparePrivateFriendRequestV2(request);
  assert.ok(preparedRequest);
  const signedRequest = { ...preparedRequest.proof,
    signature: sign(null, preparedRequest.frame, root.privateKey).toString('base64url') };
  const commitment = prepareFriendRequestCommitment({ request: signedRequest,
    relayId: '4'.repeat(64), generationId: '5'.repeat(64),
    recipientDeviceId: recipient.deviceId, expiresAtMs: signedRequest.expiresAtMs });
  assert.ok(commitment);
  const signed = { ...commitment.proof,
    signature: sign(null, commitment.frame, root.privateKey).toString('base64url') };
  assert.equal(signed.requestDigest, digestVersionedRequest(signedRequest));
  assert.equal(verifyFriendRequestCommitment(signed, signedRequest), true);
  const shortened = prepareFriendRequestCommitment({ request: signedRequest,
    relayId: '4'.repeat(64), generationId: '5'.repeat(64),
    recipientDeviceId: recipient.deviceId, expiresAtMs: 4500 });
  assert.ok(shortened);
  assert.equal(verifyFriendRequestCommitment({ ...shortened.proof,
    signature: sign(null, shortened.frame, root.privateKey).toString('base64url') }, signedRequest), true);
  for (const changed of [{ relayId: '6'.repeat(64) }, { generationId: '6'.repeat(64) },
    { recipientDeviceId: sender.deviceId }, { requestDigest: '6'.repeat(64) },
    { expiresAtMs: 5001 }, { signature: Buffer.alloc(64).toString('base64url') }]) {
    assert.equal(verifyFriendRequestCommitment({ ...signed, ...changed }, signedRequest), false);
  }
  assert.equal(verifyFriendRequestCommitment(signed, { ...signedRequest, requestId: '7'.repeat(64) }), false);
});
