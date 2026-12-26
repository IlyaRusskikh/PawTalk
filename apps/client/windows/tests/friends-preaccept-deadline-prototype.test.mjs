import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import prototype from '../electron/friends-preaccept-deadline-prototype.cjs';

const { prepareDeadlineRevision, verifyDeadlineRevision, applyDeadlineEvent } = prototype;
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
