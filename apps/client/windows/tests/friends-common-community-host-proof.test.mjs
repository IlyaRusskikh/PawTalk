import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import hostProof from '../electron/friends-common-community-host-proof.cjs';

const { verifyCommonCommunityHostProof } = hostProof;
const seed = Buffer.alloc(32, 0x71);
const privateKey = createPrivateKey({ key: Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
const scope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), relayId: '3'.repeat(64), generationId: '4'.repeat(64) };
const head = { sequence: 4, operationId: '5'.repeat(64), authorityDigest: '6'.repeat(64) };
const requestDigest = '7'.repeat(64), proofNonce = '8'.repeat(64);
const keyId = createHash('sha256').update(publicKey).digest('hex');
function artifact(expiresAtMs) {
  const item = { schema: 1, scope, head, requestDigest, proofNonce,
    expiresAtMs, issuerKeyId: keyId };
  const frame = signatureFrame('pawtalk-community-disclosure-client-attestation-v1',
    ...Object.values(scope), String(head.sequence), head.operationId, head.authorityDigest,
    requestDigest, proofNonce, String(expiresAtMs), keyId);
  return { item: { ...item, signature: sign(null, frame, privateKey).toString('base64url') }, frame };
}

test('Client frame and signature match the fixed Go and Linux Manager Host vector', () => {
  const vector = artifact(1_700_000_030_000);
  assert.equal(createHash('sha256').update(vector.frame).digest('hex'),
    'd99c4a9af3ea992029ef6833783d5c50f95fe9cfd48170e7c59acba5555a45b8');
  assert.equal(vector.item.signature,
    'PdjtAVjBTRtCp_gwDtgsDLZL77gYJPZlinXNjxH0zFr0v3rQIbJE_rDZK__SQoU0dvlLYFXGaUrNSM_jm4WAAA');
});

test('Host proof requires an independently pinned key and exact short-lived binding', () => {
  const nowMs = 1_700_000_000_000;
  const item = artifact(nowMs + 4000).item;
  const input = { artifact: item, pinnedPublicKey: publicKey, expectedScope: scope,
    expectedRequestDigest: requestDigest, expectedProofNonce: proofNonce,
    proofExpiresAtMs: nowMs + 30_000, nowMs };
  assert.equal(verifyCommonCommunityHostProof(input), true);
  for (const change of [
    { pinnedPublicKey: Buffer.alloc(32) }, { expectedScope: { ...scope, generationId: 'a'.repeat(64) } },
    { expectedRequestDigest: 'a'.repeat(64) }, { expectedProofNonce: 'a'.repeat(64) },
    { nowMs: nowMs + 4000 }, { artifact: { ...item, expiresAtMs: nowMs + 6000 } },
    { artifact: { ...item, head: { ...head, operationId: 'a'.repeat(64) } } },
    { artifact: { ...item, signature: item.signature.slice(1) + 'A' } },
    { artifact: { ...item, extra: true } },
  ]) assert.equal(verifyCommonCommunityHostProof({ ...input, ...change }), false);
});
