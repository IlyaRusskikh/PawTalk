import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import stored from '../electron/friends-common-community-stored-proof.cjs';

const { storedRequestDigest, verifyCommonCommunityStoredReply } = stored;
const signer = createPrivateKey({ key: Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 0x52)]),
format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(signer).export({ format: 'der', type: 'spki' }).subarray(-32);
const scope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), relayId: '3'.repeat(64), generationId: '4'.repeat(64) };
const head = { sequence: 4, operationId: '5'.repeat(64), authorityDigest: '6'.repeat(64) };
const nowMs = 1_700_000_000_000;
const party = digit => ({ friendsProfileId: digit.repeat(64), friendsDeviceId: digit.repeat(64),
  friendsRosterHead: digit.repeat(64), grantId: `grant-${digit}`,
  communityProfileId: (digit === 'a' ? 'c' : 'd').repeat(64),
  communityDeviceId: (digit === 'a' ? 'e' : 'f').repeat(64), signature: '' });
function fixture() {
  const request = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    relayId: scope.relayId, generationId: scope.generationId, policyRevision: 3,
    policyDigest: '7'.repeat(64), nonce: '8'.repeat(64), expiresAtMs: nowMs + 30_000,
    first: party('a'), second: party('b') };
  const storedRequest = { version: 3, request, firstRevision: 1, secondRevision: 2 };
  const digest = storedRequestDigest(storedRequest);
  const proof = { version: 3, requestDigest: digest, nonce: request.nonce,
    first: request.first, second: request.second, firstRevision: 1, secondRevision: 2,
    expiresAtMs: nowMs + 20_000, authorityHead: head };
  const issuerKeyId = createHash('sha256').update(publicKey).digest('hex');
  const artifact = { schema: 1, scope, head, requestDigest: digest, proofNonce: request.nonce,
    expiresAtMs: nowMs + 4_000, issuerKeyId };
  const frame = signatureFrame('pawtalk-community-disclosure-client-attestation-v1',
    ...Object.values(scope), String(head.sequence), head.operationId, head.authorityDigest,
    digest, request.nonce, String(artifact.expiresAtMs), issuerKeyId);
  const hostAttestation = { ...artifact, signature: sign(null, frame, signer).toString('base64url') };
  return { storedRequest, proof, hostAttestation, pinnedHostKey: publicKey,
    expectedScope: scope, nowMs };
}

test('stored proof binds two revisions and Host head without live peer signatures', () => {
  const input = fixture();
  assert.match(storedRequestDigest(input.storedRequest), /^[a-f0-9]{64}$/);
  assert.equal(verifyCommonCommunityStoredReply(input), true);
  const change = (path, value) => ({ ...input, [path]: value });
  assert.equal(verifyCommonCommunityStoredReply(change('storedRequest',
    { ...input.storedRequest, secondRevision: 3 })), false);
  assert.equal(verifyCommonCommunityStoredReply(change('proof',
    { ...input.proof, firstRevision: 2 })), false);
  assert.equal(verifyCommonCommunityStoredReply(change('proof',
    { ...input.proof, authorityHead: { ...head, sequence: 5 } })), false);
  assert.equal(verifyCommonCommunityStoredReply(change('proof',
    { ...input.proof, second: { ...input.proof.second, grantId: 'other' } })), false);
  assert.equal(verifyCommonCommunityStoredReply(change('expectedScope',
    { ...scope, generationId: '9'.repeat(64) })), false);
  assert.equal(verifyCommonCommunityStoredReply(change('pinnedHostKey', Buffer.alloc(32))), false);
  assert.equal(verifyCommonCommunityStoredReply(change('nowMs', nowMs + 4_000)), false);
  assert.equal(verifyCommonCommunityStoredReply(change('hostAttestation',
    { ...input.hostAttestation, signature: 'A'.repeat(86) })), false);
  assert.equal(verifyCommonCommunityStoredReply(change('storedRequest',
    { ...input.storedRequest, request: { ...input.storedRequest.request,
      second: { ...input.storedRequest.request.second, signature: 'A'.repeat(86) } } })), false);
});
