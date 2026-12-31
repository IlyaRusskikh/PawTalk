import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { verifyFriendDecisionHostProof } = require('../electron/friends-decision-host-proof.cjs');
const h = character => character.repeat(64);

test('F7 Host proof signs exact F6 predecessor, F7 transition and current CLEAN head', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pinnedPublicKey = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const scope = { project: 'pawtalk-012345abcdef', serverId: 'd'.repeat(32),
    cutoverDigest: h('e'), relayId: h('a'), generationId: h('b') };
  const head = { revision: 10, operation: h('f'), digest: h('1') };
  const lineage = { predecessorHead: { revision: 8, operation: h('2'), digest: h('3') },
    transitionHead: { revision: 9, operation: h('4'), digest: h('5') }, approvalDigest: h('6') };
  const decision = { requesterId: h('7'), requestId: h('8'), friendRequestDigest: h('9'),
    recipientId: h('0'), currentDeviceId: h('a'), epoch: 2, headDigest: h('b'),
    phase: 'ACTIVE', pendingDigest: '', ackDigest: '', closedAtMs: 0 };
  const artifact = { schema: 3, scope, head, lineage, decision, clientNonce: h('c'),
    expiresAtMs: 1_800_000_005_000,
    issuerKeyId: createHash('sha256').update(pinnedPublicKey).digest('hex'), signature: '' };
  const frame = signatureFrame('pawtalk-friend-decision-host-attestation-v3',
    scope.project, scope.serverId, scope.cutoverDigest, scope.relayId, scope.generationId,
    '10', head.operation, head.digest,
    '8', lineage.predecessorHead.operation, lineage.predecessorHead.digest,
    '9', lineage.transitionHead.operation, lineage.transitionHead.digest, lineage.approvalDigest,
    decision.requesterId, decision.requestId, decision.friendRequestDigest,
    decision.recipientId, decision.currentDeviceId, '2', decision.headDigest, 'ACTIVE', '', '', '0',
    artifact.clientNonce, String(artifact.expiresAtMs), artifact.issuerKeyId);
  artifact.signature = sign(null, frame, privateKey).toString('base64url');
  const input = { artifact, pinnedPublicKey, expectedScope: scope,
    expectedRequesterId: decision.requesterId, expectedRequestId: decision.requestId,
    expectedRequestDigest: decision.friendRequestDigest, expectedClientNonce: artifact.clientNonce,
    expectedSchema: 3, expectedLineage: lineage, nowMs: 1_800_000_001_000 };
  assert.equal(verifyFriendDecisionHostProof(input), true);
  assert.equal(verifyFriendDecisionHostProof({ ...input, expectedLineage: undefined }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, expectedSchema: 2 }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input,
    expectedLineage: { ...lineage, approvalDigest: h('d') } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input,
    artifact: { ...artifact, lineage: { ...lineage, transitionHead:
      { ...lineage.transitionHead, digest: h('d') } } } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input,
    artifact: { ...artifact, head: lineage.transitionHead } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input,
    artifact: { ...artifact, lineage: undefined } }), false);
});
