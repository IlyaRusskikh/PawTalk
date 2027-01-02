import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import prototype from '../electron/friends-preaccept-deadline-prototype.cjs';
import withdrawal from '../electron/friends-preaccept-withdraw-v2.cjs';
import eventFrame from '../electron/friends-preaccept-event-frame.cjs';

const { prepareDeadlineRevision, prepareDeadlineDeviceFrame,
  verifyDeadlineRevision, applyDeadlineEvent } = prototype;
function fixture() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const senderRoot = publicKey.export({ format: 'jwk' }).x;
  const senderProfileId = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', senderRoot)).digest('hex');
  const request = { requestId: 'a'.repeat(64), requestDigest: 'b'.repeat(64), senderProfileId,
    senderRoot, recipientProfileId: 'c'.repeat(64), issuedAtMs: 100, expiresAtMs: 1000 };
  const signed = (revision, expiresAtMs, issuedAtMs = 200) => {
    const prepared = prepareDeadlineRevision({ request, senderRoot, revision, expiresAtMs, issuedAtMs });
    assert.ok(prepared);
    return { ...prepared.event, signature: sign(null, prepared.frame, privateKey).toString('base64url') };
  };
  return { request, senderRoot, signed };
}

test('signed revision shortens the recipient-visible deadline, never Relay TTL', () => {
  const { request, senderRoot, signed } = fixture();
  const proof = signed(1, 700);
  const verified = verifyDeadlineRevision({ request, proof, pinnedSenderRoot: senderRoot, nowMs: 300 });
  assert.deepEqual(verified, { revision: 1, expiresAtMs: 700 });
  const applied = applyDeadlineEvent({ request, verified, nowMs: 300 });
  assert.equal(applied.expiresAtMs, 700);
  assert.equal(request.expiresAtMs, 1000);
  assert.equal(applyDeadlineEvent({ request, state: applied, verified, nowMs: 300 }).expiresAtMs, 700);
  assert.equal(applyDeadlineEvent({ request, state: applied, verified: { revision: 2, expiresAtMs: 800 }, nowMs: 300 }), null);
});

test('signatures bind sender, request, recipient, revision and earlier expiry', () => {
  const { request, senderRoot, signed } = fixture();
  const proof = signed(1, 700);
  for (const change of [{ requestDigest: 'd'.repeat(64) }, { recipientProfileId: 'd'.repeat(64) },
    { revision: 2 }, { expiresAtMs: 701 }, { senderRoot: 'e'.repeat(43) }]) {
    assert.equal(verifyDeadlineRevision({ request, proof: { ...proof, ...change }, pinnedSenderRoot: senderRoot, nowMs: 300 }), null);
  }
  assert.equal(prepareDeadlineRevision({ request, senderRoot, revision: 1, issuedAtMs: 200, expiresAtMs: 1000 }), null);
  assert.equal(prepareDeadlineRevision({ request, senderRoot, revision: 1, issuedAtMs: 200, expiresAtMs: 200 }), null);
  assert.equal(prepareDeadlineRevision({ request: { ...request, issuedAtMs: undefined }, senderRoot,
    revision: 1, issuedAtMs: 200, expiresAtMs: 700 }), null);
  assert.equal(prepareDeadlineRevision({ request: { ...request, expiresAtMs: 100 }, senderRoot,
    revision: 1, issuedAtMs: 200, expiresAtMs: 700 }), null);
});

test('late delivery, expiry edge, replay, block and acceptance fail closed', () => {
  const { request, senderRoot, signed } = fixture();
  const proof = signed(1, 700);
  const verified = verifyDeadlineRevision({ request, proof, pinnedSenderRoot: senderRoot, nowMs: 800 });
  assert.equal(applyDeadlineEvent({ request, verified, nowMs: 800 }).expired, true);
  assert.equal(verifyDeadlineRevision({ request, proof, pinnedSenderRoot: senderRoot, nowMs: 1000 }), null);
  assert.equal(verifyDeadlineRevision({ request, proof, pinnedSenderRoot: senderRoot, nowMs: 199 }), null);
  for (const state of [{ accepted: true }, { blocked: true }, { withdrawn: true }]) {
    assert.equal(applyDeadlineEvent({ request, state, verified, nowMs: 300 }), null);
  }
  assert.equal(applyDeadlineEvent({ request, state: { revision: 2, expiresAtMs: 600 }, verified, nowMs: 300 }), null);
});

test('v2 deadline requires original device proof even when the profile root signs', () => {
  const root = generateKeyPairSync('ed25519');
  const device = generateKeyPairSync('ed25519');
  const foreign = generateKeyPairSync('ed25519');
  const senderRoot = root.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceKey = device.publicKey.export({ format: 'jwk' }).x;
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: 'a'.repeat(64), requestDigest: 'b'.repeat(64),
    senderProfileId: createHash('sha256').update(signatureFrame(
      'pawtalk-friends-profile-id-v1', senderRoot)).digest('hex'), senderRoot,
    recipientProfileId: 'c'.repeat(64),
    senderDeviceId: createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex'),
    senderDeviceKey, senderRosterHead: 'd'.repeat(64),
    issuedAtMs: 100, expiresAtMs: 1000 };
  const args = { request, senderRoot, issuedAtMs: 200, revision: 1, expiresAtMs: 700 };
  assert.equal(prepareDeadlineRevision(args), null, 'root-only v2 issuance is forbidden');
  const deviceFrame = prepareDeadlineDeviceFrame(args);
  const deviceSignature = sign(null, deviceFrame, device.privateKey).toString('base64url');
  const prepared = prepareDeadlineRevision({ ...args, deviceSignature });
  assert.ok(prepared);
  const proof = { ...prepared.event,
    signature: sign(null, prepared.frame, root.privateKey).toString('base64url') };
  const input = { request, proof, pinnedSenderRoot: senderRoot, nowMs: 300 };
  assert.deepEqual(verifyDeadlineRevision(input), { revision: 1, expiresAtMs: 700 });
  assert.equal(verifyDeadlineRevision({ ...input, proof: { ...proof,
    senderRosterHead: 'e'.repeat(64) } }), null);
  assert.equal(verifyDeadlineRevision({ ...input, proof: { ...proof,
    deviceSignature: 'A'.repeat(86) } }), null);
  const foreignProof = prepareDeadlineRevision({ ...args,
    deviceSignature: sign(null, deviceFrame, foreign.privateKey).toString('base64url') });
  assert.equal(verifyDeadlineRevision({ ...input, proof: { ...foreignProof.event,
    signature: sign(null, foreignProof.frame, root.privateKey).toString('base64url') } }), null,
  'profile signature cannot authorize a different device');
  const rootOnly = prepareDeadlineRevision({ ...args, request: { ...request, version: 1 } });
  assert.equal(verifyDeadlineRevision({ ...input, proof: { ...rootOnly.event,
    signature: sign(null, rootOnly.frame, root.privateKey).toString('base64url') } }), null);
  const withdrawalFrame = withdrawal.preparePreacceptWithdrawalDeviceV2({ request, issuedAtMs: 200 });
  const preparedWithdrawal = withdrawal.preparePreacceptWithdrawalV2({ request, issuedAtMs: 200,
    deviceSignature: sign(null, withdrawalFrame, device.privateKey).toString('base64url') });
  const withdrawalProof = { ...preparedWithdrawal.proof,
    signature: sign(null, preparedWithdrawal.frame, root.privateKey).toString('base64url') };
  const scope = { localProfileId: request.senderProfileId, localDeviceId: request.senderDeviceId,
    peerProfileId: request.recipientProfileId, requestId: request.requestId,
    relayId: 'e'.repeat(64), generationId: 'f'.repeat(64) };
  const targetDeviceId = '1'.repeat(64), eventId = '2'.repeat(64);
  const shortened = eventFrame.encodeEvent({ scope, targetDeviceId, eventId, proof });
  const withdrawn = eventFrame.encodeEvent({ scope, targetDeviceId, eventId, proof: withdrawalProof });
  assert.equal(shortened.length, eventFrame.eventPlaintextBytes);
  assert.equal(withdrawn.length, shortened.length, 'both events use one fixed E2EE plaintext lane');
});
