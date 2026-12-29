import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import v1 from '../electron/friends-request-proof.cjs';
import v2 from '../electron/friends-request-decision-v2.cjs';

function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const id = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  return { root, id, privateKey };
}

test('v2 acceptance requires independently verified exact device epoch and rejects v1 downgrade', async () => {
  const sender = identity(), recipient = identity();
  const now = 1_800_000_000_000;
  const request = { version: 2, decisionFloor: 'decision-epoch-v2', requestId: 'a'.repeat(64), requestDigest: 'b'.repeat(64),
    senderProfileId: sender.id, recipientProfileId: recipient.id,
    issuedAtMs: now - 1_000, expiresAtMs: now + 60_000 };
  const prepared = v2.preparePrivateFriendAcceptanceV2({ request,
    actorProfileId: recipient.id, actorRoot: recipient.root, decisionEpoch: 2,
    decisionDeviceId: 'c'.repeat(64), decisionHead: 'd'.repeat(64), issuedAtMs: now });
  assert.ok(prepared);
  assert.equal(v2.preparePrivateFriendAcceptanceV2({ request: { ...request, version: 1 },
    actorProfileId: recipient.id, actorRoot: recipient.root, decisionEpoch: 2,
    decisionDeviceId: 'c'.repeat(64), decisionHead: 'd'.repeat(64), issuedAtMs: now }), null);
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, recipient.privateKey).toString('base64url') };
  const input = { request, proof, pinnedActorRoot: recipient.root, nowMs: now };
  assert.equal((await v1.verifyPrivateFriendResolution(input)).status, 'invalid-signature');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2(input)).status, 'malformed');
  const observed = [];
  const verifyDecisionAuthority = binding => { observed.push(binding); return { bound: true, authoritative: false,
    epoch: 2, deviceId: proof.decisionDeviceId }; };
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input, verifyDecisionAuthority })).status,
    'decision-authority-unverified');
  assert.equal(observed.length, 1);
  assert.equal(observed[0].resolutionDigest.length, 64);
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, epoch: 1,
      deviceId: proof.decisionDeviceId }) })).status, 'decision-authority-unverified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, epoch: 2,
      deviceId: proof.decisionDeviceId }) })).status, 'verified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    proof: { ...proof, decisionHead: 'e'.repeat(64) }, verifyDecisionAuthority })).status, 'invalid-signature');
});
