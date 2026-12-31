import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { opaqueAudienceDigest, opaqueFenceScopeDigest, prepareOpaqueFenceReceipt } =
  require('../electron/friends-preaccept-event-fence.cjs');
const { prepareRequesterCommitment, verifyRequesterCommitment, inspectOpaqueFenceEvidence,
  opaqueFenceTransitionAllowed } =
  require('../electron/friends-preaccept-event-fence-evidence.cjs');
const id = value => String(value).padStart(64, '0');
const key = byte => {
  const privateKey = createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, byte)]) });
  const publicKey = createPublicKey(privateKey).export({ format: 'jwk' }).x;
  return { privateKey, publicKey, deviceId: createHash('sha256')
    .update(Buffer.from(publicKey, 'base64url')).digest('hex') };
};
const signed = (prepared, privateKey) => ({ ...prepared.proof,
  signature: sign(null, prepared.frame, privateKey).toString('base64url') });

test('F7 requester frame is deterministic and bound to the protected request key, not a self-declared key', () => {
  const requester = key(0x11);
  const holder = key(0x22);
  const audienceDigest = opaqueAudienceDigest([holder.deviceId]);
  const scope = { relayId: id(1), generationId: id(2), requesterProfileId: id(3),
    requesterDeviceId: requester.deviceId, recipientProfileId: id(4), requestId: id(5),
    requestDigest: id(6), decisionEpoch: 1, decisionHeadDigest: id(7),
    eventDigest: id(8), audienceDigest };
  const prepared = prepareRequesterCommitment({ version: 1,
    scopeDigest: opaqueFenceScopeDigest(scope), eventDigest: scope.eventDigest,
    audienceDigest, decisionHeadDigest: scope.decisionHeadDigest,
    requesterDeviceId: requester.deviceId, issuedAtMs: 1800000000000,
    expiresAtMs: 1800000010000 });
  const commitment = signed(prepared, requester.privateKey);
  assert.equal(createHash('sha256').update(prepared.frame).digest('hex'),
    '01ca1f10d374c2a391c411e1a58745b54042673f9d82059938205dc16b0ac86a');
  assert.equal(commitment.signature,
    'ROu5DaWq4S24VUDw8KItSoYQ6PoNyXn5KXD7YiIjXKL8nkXRPJm8UrnicDhXQGoYcBLLDbULefmEhDIv-v2PCA');
  const valid = nowMs => verifyRequesterCommitment(commitment, scope, requester.publicKey, nowMs);
  assert.equal(valid(1800000000001), true);
  assert.equal(verifyRequesterCommitment(commitment, scope, holder.publicKey, 1800000000001), false);
  assert.equal(verifyRequesterCommitment(commitment, { ...scope, eventDigest: id(9) },
    requester.publicKey, 1800000000001), false);
  assert.equal(valid(1800000010000), false);
  assert.equal(opaqueFenceScopeDigest({ ...scope, decisionEpoch: 18 }), null);
  const receipt = signed(prepareOpaqueFenceReceipt({ version: 1,
    scopeDigest: commitment.scopeDigest, recipientDeviceId: holder.deviceId,
    eventId: id(10), receiptId: id(11), issuedAtMs: 1800000000000,
    expiresAtMs: 1800000010000 }), holder.privateKey);
  const evidence = { version: 1, requesterCommitment: commitment,
    decisionChain: { genesis: 'signed-chain-placeholder' },
    holders: [{ deviceId: holder.deviceId, deviceKey: holder.publicKey, receipt: null }] };
  const inspect = (value, phase, check = () => true) => inspectOpaqueFenceEvidence(
    Buffer.from(JSON.stringify(value)), { scope, trustedRequesterKey: requester.publicKey,
      verifyDecisionChain: check, verifyHistoricalAudience: () => true,
      phase, nowMs: 1800000000001 });
  const pending = inspect(evidence, 'PENDING');
  assert.equal(pending?.receiptCount, 0);
  assert.equal(pending?.receiptsRoot,
    '829ec6561a66699a9de963798973e143f8431afb42df5c98f631bf941f4c5a3b');
  assert.equal(inspect(evidence, 'COMPLETE'), null);
  const complete = inspect({ ...evidence, holders: [{ ...evidence.holders[0], receipt }] }, 'COMPLETE');
  assert.equal(complete?.receiptCount, 1);
  assert.equal(complete?.receiptsRoot,
    '15f4ba7eb734a5ba0cb5c21ec292b8620427a93db218604aee804885e969a65c');
  assert.notEqual(complete?.receiptsRoot, pending?.receiptsRoot);
  const expired = inspectOpaqueFenceEvidence(Buffer.from(JSON.stringify({ ...evidence,
    holders: [{ ...evidence.holders[0], receipt }] })), { scope,
    trustedRequesterKey: requester.publicKey, verifyDecisionChain: () => true,
    verifyHistoricalAudience: () => true, phase: 'CLOSED', nowMs: 1800000020000 });
  assert.equal(expired?.receiptCount, 1);
  assert.equal(expired?.mayAdmitReceipt, false);
  assert.equal(inspectOpaqueFenceEvidence(Buffer.from(JSON.stringify({ ...evidence,
    holders: [{ ...evidence.holders[0], receipt: { ...receipt, signature: commitment.signature } }] })),
  { scope, trustedRequesterKey: requester.publicKey, verifyDecisionChain: () => true,
    verifyHistoricalAudience: () => true, phase: 'CLOSED', nowMs: 1800000020000 }), null);
  assert.equal(inspectOpaqueFenceEvidence(Buffer.from(JSON.stringify({ ...evidence,
    holders: [{ ...evidence.holders[0], receipt }] })), { scope,
    trustedRequesterKey: requester.publicKey, verifyDecisionChain: () => true,
    verifyHistoricalAudience: () => true, phase: 'COMPLETE', nowMs: 1800000020000 }), null);
  const tombstone = { phase: 'CLOSED', receiptsRoot: expired.receiptsRoot,
    evidenceDigest: id(50) };
  assert.equal(opaqueFenceTransitionAllowed(tombstone, { ...tombstone, phase: 'PENDING' }), false);
  assert.equal(opaqueFenceTransitionAllowed(tombstone, { ...tombstone, phase: 'COMPLETE' }), false);
  assert.equal(opaqueFenceTransitionAllowed(tombstone, { ...tombstone,
    evidenceDigest: id(51) }), false);
  assert.equal(opaqueFenceTransitionAllowed(tombstone, tombstone), true);
  assert.equal(inspect(evidence, 'PENDING', () => false), null);
  assert.equal(inspect({ requesterCommitment: commitment, version: 1,
    decisionChain: evidence.decisionChain, holders: evidence.holders }, 'PENDING'), null);
  assert.equal(inspect({ ...evidence, holders: [{ ...evidence.holders[0], deviceKey: requester.publicKey }] },
    'PENDING'), null);
  assert.equal(inspect({ ...evidence, holders: [{ ...evidence.holders[0], receipt: { ...receipt,
    eventId: id(12) } }] }, 'COMPLETE'), null);
  assert.equal(inspectOpaqueFenceEvidence(Buffer.alloc(32769), { scope,
    trustedRequesterKey: requester.publicKey, verifyDecisionChain: () => true,
    verifyHistoricalAudience: () => true,
    phase: 'PENDING', nowMs: 1800000000001 }), null);
  assert.equal(inspectOpaqueFenceEvidence(Buffer.from(JSON.stringify(evidence)), { scope,
    trustedRequesterKey: requester.publicKey, verifyDecisionChain: () => true,
    phase: 'PENDING', nowMs: 1800000000001 }), null);
  assert.equal(JSON.stringify({ commitment, evidence }).includes('withdraw'), false);
  assert.equal(JSON.stringify({ commitment, evidence }).includes('shorten'), false);
});
