import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { verifyFriendDecisionHostProof } = require('../electron/friends-decision-host-proof.cjs');
const repeat = (char, length = 64) => char.repeat(length);

test('decision Host proof binds the pinned issuer, exact request, nonce and full decision', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const rawKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const scope = { project: 'pawtalk-012345abcdef', serverId: repeat('a', 32), cutoverDigest: repeat('b'),
    relayId: repeat('c'), generationId: repeat('d') };
  const decision = { requesterId: repeat('1'), requestId: repeat('2'), friendRequestDigest: repeat('3'),
    recipientId: repeat('4'), currentDeviceId: repeat('5'), epoch: 2, headDigest: repeat('6'),
    phase: 'TRANSFERRING', pendingDigest: repeat('7'), ackDigest: repeat('8'), closedAtMs: 0 };
  const artifact = { schema: 1, scope, head: { revision: 12, operation: repeat('9'), digest: repeat('e') },
    decision, clientNonce: repeat('f'), expiresAtMs: 2000,
    issuerKeyId: createHash('sha256').update(rawKey).digest('hex'), signature: '' };
  const frame = signatureFrame('pawtalk-friend-decision-host-attestation-v1',
    scope.project, scope.serverId, scope.cutoverDigest, scope.relayId, scope.generationId,
    '12', artifact.head.operation, artifact.head.digest, decision.requesterId, decision.requestId,
    decision.friendRequestDigest, decision.recipientId, decision.currentDeviceId, '2',
    decision.headDigest, decision.phase, decision.pendingDigest, decision.ackDigest, '0',
    artifact.clientNonce, '2000', artifact.issuerKeyId);
  artifact.signature = sign(null, frame, privateKey).toString('base64url');
  const input = { artifact, pinnedPublicKey: rawKey, expectedScope: scope,
    expectedRequesterId: decision.requesterId, expectedRequestId: decision.requestId,
    expectedRequestDigest: decision.friendRequestDigest, expectedClientNonce: artifact.clientNonce, nowMs: 1000 };
  assert.equal(verifyFriendDecisionHostProof(input), true);
  assert.equal(verifyFriendDecisionHostProof({ ...input, nowMs: 2000 }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, expectedClientNonce: repeat('0') }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, pinnedPublicKey: Buffer.alloc(32) }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: { ...artifact,
    decision: { ...decision, currentDeviceId: repeat('0') } } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: { ...artifact,
    decision: { ...decision, epoch: 1 } } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: { ...artifact,
    decision: { ...decision, phase: 'CLOSED' } } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: { ...artifact,
    extra: 'forged' } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, expectedScope: { ...scope,
    generationId: repeat('0') } }), false);
});
