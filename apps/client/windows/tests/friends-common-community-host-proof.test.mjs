import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import hostProof from '../electron/friends-common-community-host-proof.cjs';

const { verifyCommonCommunityHostProof, verifyCommonCommunityReplyBinding,
  verifyCommonCommunityClientDisclosure } = hostProof;
const seed = Buffer.alloc(32, 0x71);
const privateKey = createPrivateKey({ key: Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
const scope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), relayId: '3'.repeat(64), generationId: '4'.repeat(64) };
const head = { sequence: 4, operationId: '5'.repeat(64), authorityDigest: '6'.repeat(64) };
const requestDigest = '7'.repeat(64), proofNonce = '8'.repeat(64);
const keyId = createHash('sha256').update(publicKey).digest('hex');
function artifact(expiresAtMs, digest = requestDigest, nonce = proofNonce) {
  const item = { schema: 1, scope, head, requestDigest: digest, proofNonce: nonce,
    expiresAtMs, issuerKeyId: keyId };
  const frame = signatureFrame('pawtalk-community-disclosure-client-attestation-v1',
    ...Object.values(scope), String(head.sequence), head.operationId, head.authorityDigest,
    digest, nonce, String(expiresAtMs), keyId);
  return { item: { ...item, signature: sign(null, frame, privateKey).toString('base64url') }, frame };
}

test('Client frame and signature match the fixed Go and Linux Manager Host vector', () => {
  const vector = artifact(1_700_000_030_000);
  assert.equal(createHash('sha256').update(vector.frame).digest('hex'),
    'd99c4a9af3ea992029ef6833783d5c50f95fe9cfd48170e7c59acba5555a45b8');
  assert.equal(vector.item.signature,
    'PdjtAVjBTRtCp_gwDtgsDLZL77gYJPZlinXNjxH0zFr0v3rQIbJE_rDZK__SQoU0dvlLYFXGaUrNSM_jm4WAAA');
});

test('Client binds the full two-consent request to the Relay proof and Host signature', () => {
  const nowMs = 1_700_000_000_000;
  const party = digit => ({ friendsProfileId: digit.repeat(64), friendsDeviceId: digit.repeat(64),
    friendsRosterHead: digit.repeat(64), grantId: `grant-${digit}`,
    communityProfileId: digit.repeat(64), communityDeviceId: digit.repeat(64),
    signature: 'A'.repeat(86) });
  const request = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    relayId: scope.relayId, generationId: scope.generationId, policyRevision: 3,
    policyDigest: 'a'.repeat(64), nonce: 'b'.repeat(64), expiresAtMs: nowMs + 30_000,
    first: party('c'), second: party('d') };
  const consent = signatureFrame('pawtalk-common-community-disclosure-v2',
    request.serverId, request.cutoverDigest, request.relayId, request.generationId,
    '3', request.policyDigest, request.nonce, String(request.expiresAtMs),
    ...[request.first, request.second].flatMap(value => [value.friendsProfileId,
      value.friendsDeviceId, value.friendsRosterHead, value.grantId,
      value.communityProfileId, value.communityDeviceId]));
  const digest = createHash('sha256').update(signatureFrame('pawtalk-common-community-proof-request-v2',
    Buffer.from(consent).toString('utf8'), request.first.signature, request.second.signature)).digest('hex');
  const strip = value => ({ ...value, signature: '' });
  const proof = { serverId: request.serverId, cutoverDigest: request.cutoverDigest,
    policyRevision: request.policyRevision, policyDigest: request.policyDigest,
    requestDigest: digest, nonce: request.nonce, first: strip(request.first),
    second: strip(request.second), expiresAtMs: nowMs + 20_000 };
  const input = { request, proof, hostAttestation: artifact(nowMs + 4000, digest, proof.nonce).item,
    pinnedHostKey: publicKey, expectedScope: scope, nowMs };
  assert.equal(verifyCommonCommunityReplyBinding(input), true);
  for (const change of [
    { proof: { ...proof, first: { ...proof.first, communityProfileId: 'e'.repeat(64) } } },
    { request: { ...request, first: { ...request.first, signature: 'B'.repeat(86) } } },
    { request: { ...request, expiresAtMs: request.expiresAtMs + 1 } },
    { proof: { ...proof, expiresAtMs: request.expiresAtMs + 1 } },
    { hostAttestation: artifact(nowMs + 4000, 'f'.repeat(64), proof.nonce).item },
    { pinnedHostKey: Buffer.alloc(32) },
  ]) assert.equal(verifyCommonCommunityReplyBinding({ ...input, ...change }), false);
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

test('Client disclosure needs both current Community signatures and live friendship', async () => {
  const nowMs = 1_700_000_000_000;
  const members = [0x72, 0x73].map((byte, index) => {
    const privateKey = createPrivateKey({ key: Buffer.concat([
      Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, byte)]),
    format: 'der', type: 'pkcs8' });
    const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32);
    const digit = index === 0 ? 'c' : 'd';
    return { privateKey, publicKey, party: { friendsProfileId: digit.repeat(64),
      friendsDeviceId: digit.repeat(64), friendsRosterHead: digit.repeat(64), grantId: `grant-${digit}`,
      communityProfileId: (index === 0 ? 'e' : 'f').repeat(64),
      communityDeviceId: createHash('sha256').update(publicKey).digest('hex'), signature: '' } };
  });
  const request = { serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
    relayId: scope.relayId, generationId: scope.generationId, policyRevision: 3,
    policyDigest: 'a'.repeat(64), nonce: 'b'.repeat(64), expiresAtMs: nowMs + 30_000,
    first: members[0].party, second: members[1].party };
  const frame = signatureFrame('pawtalk-common-community-disclosure-v2',
    request.serverId, request.cutoverDigest, request.relayId, request.generationId,
    '3', request.policyDigest, request.nonce, String(request.expiresAtMs),
    ...[request.first, request.second].flatMap(value => [value.friendsProfileId,
      value.friendsDeviceId, value.friendsRosterHead, value.grantId,
      value.communityProfileId, value.communityDeviceId]));
  for (const member of members) member.party.signature = sign(null, frame, member.privateKey).toString('base64url');
  const digest = createHash('sha256').update(signatureFrame('pawtalk-common-community-proof-request-v2',
    Buffer.from(frame).toString('utf8'), request.first.signature, request.second.signature)).digest('hex');
  const strip = value => ({ ...value, signature: '' });
  const proof = { serverId: request.serverId, cutoverDigest: request.cutoverDigest,
    policyRevision: request.policyRevision, policyDigest: request.policyDigest,
    requestDigest: digest, nonce: request.nonce, first: strip(request.first),
    second: strip(request.second), expiresAtMs: nowMs + 20_000 };
  const input = { request, proof, hostAttestation: artifact(nowMs + 4000, digest, proof.nonce).item,
    pinnedHostKey: publicKey, expectedScope: scope, clock: () => nowMs, requireCurrent: () => true,
    resolveCurrentCommunityDevice: async expected => {
      const member = members.find(item => item.party.communityDeviceId === expected.communityDeviceId);
      return member && { communityProfileId: member.party.communityProfileId,
        communityDeviceId: member.party.communityDeviceId, publicKey: member.publicKey, current: true };
    },
    verifyAcceptedFriendship: async ({ first, second }) => first.friendsProfileId === request.first.friendsProfileId &&
      second.friendsProfileId === request.second.friendsProfileId };
  assert.equal(await verifyCommonCommunityClientDisclosure(input), true);
  assert.equal(await verifyCommonCommunityClientDisclosure({ ...input,
    request: { ...request, second: { ...request.second, signature: request.first.signature } } }), false);
  assert.equal(await verifyCommonCommunityClientDisclosure({ ...input,
    resolveCurrentCommunityDevice: async expected => ({ communityProfileId: expected.communityProfileId,
      communityDeviceId: expected.communityDeviceId, publicKey: Buffer.alloc(32), current: true }) }), false);
  assert.equal(await verifyCommonCommunityClientDisclosure({ ...input,
    verifyAcceptedFriendship: async () => false }), false);
  let observed = 0;
  assert.equal(await verifyCommonCommunityClientDisclosure({ ...input,
    clock: () => ++observed === 1 ? nowMs : nowMs + 4000 }), false);
});
