import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { verifyFriendDecisionHostProof } = require('../electron/friends-decision-host-proof.cjs');
const { observeFriendDecisionHostChain, matchFriendDecisionHostChain } = require('../electron/friends-decision-host-chain.cjs');
const { prepareShadowDecisionFrame } = require('../electron/friends-preaccept-decision-authority-prototype.cjs');
const { FriendsPreacceptDecisionCheckpoint } = require('../electron/friends-preaccept-decision-checkpoint.cjs');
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
  const v6 = { ...artifact, schema: 2, signature: sign(null,
    signatureFrame('pawtalk-friend-decision-host-attestation-v2',
      scope.project, scope.serverId, scope.cutoverDigest, scope.relayId, scope.generationId,
      '12', artifact.head.operation, artifact.head.digest, decision.requesterId, decision.requestId,
      decision.friendRequestDigest, decision.recipientId, decision.currentDeviceId, '2',
      decision.headDigest, decision.phase, decision.pendingDigest, decision.ackDigest, '0',
      artifact.clientNonce, '2000', artifact.issuerKeyId), privateKey).toString('base64url') };
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v6, expectedSchema: 2 }), true);
  const lineage = { predecessorHead: { revision: 9, operation: repeat('1'), digest: repeat('2') },
    transitionHead: { revision: 10, operation: repeat('3'), digest: repeat('4') },
    approvalDigest: repeat('5') };
  const v7 = { ...artifact, schema: 3, lineage, signature: sign(null,
    signatureFrame('pawtalk-friend-decision-host-attestation-v3',
      scope.project, scope.serverId, scope.cutoverDigest, scope.relayId, scope.generationId,
      '12', artifact.head.operation, artifact.head.digest,
      '9', lineage.predecessorHead.operation, lineage.predecessorHead.digest,
      '10', lineage.transitionHead.operation, lineage.transitionHead.digest,
      lineage.approvalDigest, decision.requesterId, decision.requestId,
      decision.friendRequestDigest, decision.recipientId, decision.currentDeviceId, '2',
      decision.headDigest, decision.phase, decision.pendingDigest, decision.ackDigest, '0',
      artifact.clientNonce, '2000', artifact.issuerKeyId), privateKey).toString('base64url') };
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v7,
    expectedSchema: 3, expectedLineage: lineage }), true);
  const v8 = { ...v7, schema: 4, signature: sign(null,
    signatureFrame('pawtalk-friend-decision-host-attestation-v4',
      scope.project, scope.serverId, scope.cutoverDigest, scope.relayId, scope.generationId,
      '12', artifact.head.operation, artifact.head.digest,
      '9', lineage.predecessorHead.operation, lineage.predecessorHead.digest,
      '10', lineage.transitionHead.operation, lineage.transitionHead.digest,
      lineage.approvalDigest, decision.requesterId, decision.requestId,
      decision.friendRequestDigest, decision.recipientId, decision.currentDeviceId, '2',
      decision.headDigest, decision.phase, decision.pendingDigest, decision.ackDigest, '0',
      artifact.clientNonce, '2000', artifact.issuerKeyId), privateKey).toString('base64url') };
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v8,
    expectedSchema: 4, expectedLineage: lineage }), true);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v8,
    expectedSchema: 3, expectedLineage: lineage }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v7, expectedSchema: 3 }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v7,
    expectedSchema: 3, expectedLineage: { ...lineage, approvalDigest: repeat('0') } }), false);
  assert.equal(verifyFriendDecisionHostProof({ ...input, artifact: v6 }), false, 'F5 cannot accept F6 artifact');
  assert.equal(verifyFriendDecisionHostProof({ ...input, expectedSchema: 2 }), false, 'F6 cannot accept F5 artifact');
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

test('fresh Host head must match signed holder chain and protected checkpoint', async () => {
  const host = generateKeyPairSync('ed25519');
  const pinnedPublicKey = host.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const holder = generateKeyPairSync('ed25519');
  const holderKey = holder.publicKey.export({ format: 'jwk' }).x;
  const holderID = createHash('sha256').update(Buffer.from(holderKey, 'base64url')).digest('hex');
  const sender = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const senderID = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1',
    senderRoot)).digest('hex');
  const request = { version: 2, decisionFloor: 'decision-epoch-v2', requestId: repeat('1'),
    requestDigest: repeat('2'), senderProfileId: senderID, recipientProfileId: repeat('3'),
    senderRoot, recipientDeviceId: holderID, recipientDeviceKey: holderKey,
    issuedAtMs: 1000, expiresAtMs: 10000 };
  const scope = { localProfileId: request.recipientProfileId, peerProfileId: senderID,
    requestId: request.requestId, requestDigest: request.requestDigest };
  const unsigned = { version: 1, scope, holderDeviceId: holderID, holderDeviceKey: holderKey,
    rosterHead: repeat('4'), issuedAtMs: 1000, expiresAtMs: 9000 };
  const genesis = { ...unsigned, signature: sign(null,
    prepareShadowDecisionFrame('genesis', unsigned), holder.privateKey).toString('base64url') };
  const record = { version: 1, scope, genesis, transfers: [], pending: null, closure: null };
  const headDigest = createHash('sha256').update(JSON.stringify(genesis)).digest('hex');
  const hostScope = { project: 'pawtalk-012345abcdef', serverId: repeat('a', 32),
    cutoverDigest: repeat('b'), relayId: repeat('c'), generationId: repeat('d') };
  const decision = { requesterId: senderID, requestId: request.requestId,
    friendRequestDigest: request.requestDigest, recipientId: request.recipientProfileId,
    currentDeviceId: holderID, epoch: 1, headDigest, phase: 'ACTIVE',
    pendingDigest: '', ackDigest: '', closedAtMs: 0 };
  const artifact = { schema: 1, scope: hostScope,
    head: { revision: 3, operation: repeat('5'), digest: repeat('6') }, decision,
    clientNonce: repeat('7'), expiresAtMs: 3000,
    issuerKeyId: createHash('sha256').update(pinnedPublicKey).digest('hex'), signature: '' };
  const frame = signatureFrame('pawtalk-friend-decision-host-attestation-v1',
    hostScope.project, hostScope.serverId, hostScope.cutoverDigest, hostScope.relayId,
    hostScope.generationId, '3', artifact.head.operation, artifact.head.digest,
    decision.requesterId, decision.requestId, decision.friendRequestDigest,
    decision.recipientId, decision.currentDeviceId, '1', decision.headDigest, 'ACTIVE', '', '',
    '0', artifact.clientNonce, '3000', artifact.issuerKeyId);
  artifact.signature = sign(null, frame, host.privateKey).toString('base64url');
  const data = new Map();
  const checkpoint = new FriendsPreacceptDecisionCheckpoint({
    load: async key => data.get(key) ?? null,
    save: async (key, value) => { data.set(key, value); },
  });
  const input = { artifact, request, record, checkpoint, pinnedPublicKey,
    expectedScope: hostScope, expectedClientNonce: artifact.clientNonce, nowMs: 2000 };
  assert.deepEqual(await observeFriendDecisionHostChain(input), { matched: true, epoch: 1,
    phase: 'active', holderDeviceId: holderID, historicalHolderDeviceIds: [holderID],
    head: headDigest, authoritative: false });
  const lineage = { predecessorHead: { revision: 1, operation: repeat('1'), digest: repeat('2') },
    transitionHead: { revision: 2, operation: repeat('3'), digest: repeat('4') },
    approvalDigest: repeat('5') };
  const f7 = { ...artifact, schema: 3, lineage, signature: sign(null,
    signatureFrame('pawtalk-friend-decision-host-attestation-v3',
      hostScope.project, hostScope.serverId, hostScope.cutoverDigest, hostScope.relayId,
      hostScope.generationId, '3', artifact.head.operation, artifact.head.digest,
      '1', lineage.predecessorHead.operation, lineage.predecessorHead.digest,
      '2', lineage.transitionHead.operation, lineage.transitionHead.digest,
      lineage.approvalDigest, decision.requesterId, decision.requestId,
      decision.friendRequestDigest, decision.recipientId, decision.currentDeviceId, '1',
      decision.headDigest, 'ACTIVE', '', '', '0', artifact.clientNonce,
      '3000', artifact.issuerKeyId), host.privateKey).toString('base64url') };
  const f7Input = { ...input, artifact: f7, expectedHostSchema: 3, expectedLineage: lineage };
  assert.deepEqual(matchFriendDecisionHostChain(f7Input), matchFriendDecisionHostChain(input));
  assert.equal(matchFriendDecisionHostChain({ ...f7Input, expectedLineage: undefined }), null);
  assert.equal(matchFriendDecisionHostChain(input)?.authoritative, false);
  // A crash after the independent pin and before a SQLCipher transaction
  // commits must not promote the request or make exact retry ambiguous.
  const reopened = new FriendsPreacceptDecisionCheckpoint({
    load: async key => data.get(key) ?? null,
    save: async (key, value) => { data.set(key, value); },
  });
  assert.deepEqual(await observeFriendDecisionHostChain({ ...input, checkpoint: reopened }),
    await observeFriendDecisionHostChain(input));
  assert.equal(await observeFriendDecisionHostChain({ ...input, request: { ...request,
    version: 1 } }), null);
  assert.equal(await observeFriendDecisionHostChain({ ...input, record: { ...record,
    genesis: { ...genesis, rosterHead: repeat('8') } } }), null);
  assert.equal(await observeFriendDecisionHostChain({ ...input, artifact: { ...artifact,
    decision: { ...decision, currentDeviceId: repeat('9') } } }), null);
  const successor = repeat('9');
  const successorFrame = signatureFrame('pawtalk-friend-decision-host-attestation-v1',
    hostScope.project, hostScope.serverId, hostScope.cutoverDigest, hostScope.relayId,
    hostScope.generationId, '3', artifact.head.operation, artifact.head.digest,
    decision.requesterId, decision.requestId, decision.friendRequestDigest,
    decision.recipientId, successor, '1', decision.headDigest, 'ACTIVE', '', '',
    '0', artifact.clientNonce, '3000', artifact.issuerKeyId);
  const moved = { ...artifact, decision: { ...decision, currentDeviceId: successor },
    signature: sign(null, successorFrame, host.privateKey).toString('base64url') };
  assert.equal(verifyFriendDecisionHostProof({ artifact: moved, pinnedPublicKey,
    expectedScope: hostScope, expectedRequesterId: senderID,
    expectedRequestId: request.requestId, expectedRequestDigest: request.requestDigest,
    expectedClientNonce: artifact.clientNonce, nowMs: 2000 }), true);
  assert.equal(await observeFriendDecisionHostChain({ ...input, artifact: moved }), null);
});
