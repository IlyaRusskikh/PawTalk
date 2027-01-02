import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { verifyF7HolderLease, verifyF7HolderAudience, verifyF8CommittedHolderBatch } =
  require('../electron/friends-preaccept-f7-holder-lease.cjs');
const hex = digit => digit.repeat(64);
const hash = value => createHash('sha256').update(value).digest('hex');
const rawPublic = key => key.export({ type: 'spki', format: 'der' }).subarray(-32);

function fixture({ issuer = generateKeyPairSync('ed25519'), nonceDigit = '3',
  bearerDigit = 7, headDigit = '6', audienceCount = 2 } = {}) {
  const holder = generateKeyPairSync('ed25519');
  const pinnedPublicKey = rawPublic(issuer.publicKey);
  const deviceKey = rawPublic(holder.publicKey);
  const opaqueBearer = Buffer.alloc(32, bearerDigit).toString('base64url');
  const scope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32),
    cutoverDigest: hex('2'), relayId: hex('3'), generationId: hex('4') };
  const head = { revision: 7, operation: hex('5'), digest: hex(headDigit) };
  const lineage = { predecessorHead: { revision: 6, operation: hex('7'), digest: hex('8') },
    transitionHead: head, approvalDigest: hex('9') };
  const decision = { requesterId: hex('a'), requestId: hex('b'), friendRequestDigest: hex('c'),
    recipientId: hex('d'), currentDeviceId: hex('e'), epoch: 2, headDigest: hex('f'),
    phase: 'ACTIVE', pendingDigest: '', ackDigest: '', closedAtMs: 0 };
  const holderRecord = { deviceId: hash(deviceKey), deviceKey: deviceKey.toString('base64url'),
    rosterHead: hex('0'), signalPublicKey: Buffer.concat([Buffer.from([5]), Buffer.alloc(32, 2)]).toString('base64url'),
    grantCommitment: hex('1') };
  const budget = { audienceCount, maxCapabilitiesPerRequest: 3 + 2 * audienceCount,
    maxEventsPerCapability: 16, maxEnvelopeBytes: 3072,
    maxReservedBytes: 1_048_576, maxCapabilityLifetimeMs: 900_000 };
  const lease = { schema: 1, scope, head, lineage, decision, holder: holderRecord, budget,
    capabilityDigest: hash(Buffer.from(opaqueBearer, 'base64url')), clientNonce: hex(nonceDigit),
    issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_029_999,
    issuerKeyId: hash(pinnedPublicKey), signature: '' };
  const fields = ['pawtalk-friend-decision-holder-lease-v1', ...Object.values(scope),
    ...Object.values(head).map(String), ...Object.values(lineage.predecessorHead).map(String),
    ...Object.values(lineage.transitionHead).map(String), lineage.approvalDigest,
    ...Object.values(decision).map(String), ...Object.values(holderRecord),
    ...Object.values(budget).map(String), lease.capabilityDigest, lease.clientNonce,
    String(lease.issuedAtMs), String(lease.expiresAtMs), lease.issuerKeyId];
  lease.signature = sign(null, signatureFrame(...fields), issuer.privateKey).toString('base64url');
  return { issuer, lease, pinnedPublicKey, expectedScope: scope, expectedHead: head,
    expectedLineage: lineage, expectedDecision: decision, expectedHolder: holderRecord,
    opaqueBearer, clientNonce: lease.clientNonce, nowMs: lease.issuedAtMs + 1 };
}

test('F7 Host holder lease needs exact pinned signature, live head, holder and bearer', () => {
  const valid = fixture();
  assert.equal(verifyF7HolderLease(valid), true);
  for (const changed of [
    { lease: { ...valid.lease, signature: Buffer.alloc(64).toString('base64url') } },
    { lease: { ...valid.lease, decision: { ...valid.lease.decision, headDigest: hex('1') } } },
    { lease: { ...valid.lease, holder: { ...valid.lease.holder, rosterHead: hex('1') } } },
    { lease: { ...valid.lease, budget: { ...valid.lease.budget, audienceCount: 3 } } },
    { expectedHead: { ...valid.expectedHead, revision: 8 } },
    { expectedHolder: { ...valid.expectedHolder, grantCommitment: hex('2') } },
    { opaqueBearer: Buffer.alloc(32, 8).toString('base64url') },
    { nowMs: valid.lease.expiresAtMs },
    { pinnedPublicKey: Buffer.alloc(32, 9) },
  ]) assert.equal(verifyF7HolderLease({ ...valid, ...changed }), false);
});

test('F7 audience requires every distinct current Host lease from one signed snapshot', () => {
  const first = fixture();
  const second = fixture({ issuer: first.issuer, nonceDigit: '4', bearerDigit: 8 });
  const base = { pinnedPublicKey: first.pinnedPublicKey, expectedScope: first.expectedScope,
    expectedHead: first.expectedHead, expectedLineage: first.expectedLineage,
    expectedDecision: first.expectedDecision, nowMs: first.nowMs };
  const toEntry = item => ({ lease: item.lease, expectedHolder: item.expectedHolder,
    opaqueBearer: item.opaqueBearer, clientNonce: item.clientNonce });
  const entries = [toEntry(first), toEntry(second)].sort((a, b) =>
    a.lease.holder.deviceId.localeCompare(b.lease.holder.deviceId));
  const expectedDeviceIds = entries.map(entry => entry.lease.holder.deviceId);
  assert.deepEqual(verifyF7HolderAudience({ ...base, entries, expectedDeviceIds }),
    { status: 'verified', epoch: first.expectedDecision.epoch,
      head: first.expectedDecision.headDigest, historicalHolderDeviceIds: expectedDeviceIds,
      expiresAtMs: first.lease.expiresAtMs });
  assert.equal(verifyF7HolderAudience({ ...base, entries: [entries[0]],
    expectedDeviceIds: expectedDeviceIds.slice(0, 1) }), null);
  assert.equal(verifyF7HolderAudience({ ...base, entries: [entries[0], entries[0]],
    expectedDeviceIds }), null);
  assert.equal(verifyF7HolderAudience({ ...base, entries,
    expectedDeviceIds: expectedDeviceIds.slice().reverse() }), null);
  const differentHead = fixture({ issuer: first.issuer, nonceDigit: '5', bearerDigit: 9,
    headDigit: '8' });
  const mixed = [toEntry(first), toEntry(differentHead)].sort((a, b) =>
    a.lease.holder.deviceId.localeCompare(b.lease.holder.deviceId));
  assert.equal(verifyF7HolderAudience({ ...base, entries: mixed,
    expectedDeviceIds: mixed.map(entry => entry.lease.holder.deviceId) }), null);
  assert.equal(verifyF7HolderAudience({ ...base, entries, expectedDeviceIds,
    nowMs: first.lease.expiresAtMs }), null);
});

test('F8 proof binds the complete signed marker set to a fresh successor', () => {
  const first = fixture();
  const second = fixture({ issuer: first.issuer, nonceDigit: '4', bearerDigit: 8 });
  const entries = [first, second].sort((a, b) => a.lease.holder.deviceId.localeCompare(b.lease.holder.deviceId));
  const leases = entries.map(item => item.lease);
  const { expectedScope, expectedHead: originalHead, expectedDecision, pinnedPublicKey, nowMs } = first;
  const request = { senderProfileId: expectedDecision.requesterId, recipientProfileId: expectedDecision.recipientId,
    requestId: expectedDecision.requestId, requestDigest: expectedDecision.friendRequestDigest };
  const committedHead = { revision: originalHead.revision + 1, operation: hex('a'), digest: hex('b') };
  const clientNonce = hex('9');
  const intent = { originalHead, expiresAtMs: nowMs + 10000, holders: entries.map(entry => ({
    recipientDeviceId: entry.lease.holder.deviceId, clientNonce: entry.clientNonce, opaqueBearer: entry.opaqueBearer,
  })) };
  const artifact = { schema: 1, scope: expectedScope, head: committedHead,
    requesterId: request.senderProfileId, requestId: request.requestId, requestDigest: request.requestDigest,
    clientNonce, markerDigest: hash(JSON.stringify(leases.map(lease => JSON.stringify(lease)))),
    audienceCount: leases.length, expiresAtMs: nowMs + 5000, issuerKeyId: hash(pinnedPublicKey) };
  const frame = signatureFrame('pawtalk-friend-decision-holder-batch-committed-v1',
    ...Object.values(expectedScope), ...Object.values(committedHead).map(String),
    artifact.requesterId, artifact.requestId, artifact.requestDigest, clientNonce, artifact.markerDigest,
    String(artifact.audienceCount), String(artifact.expiresAtMs), artifact.issuerKeyId);
  artifact.signature = sign(null, frame, first.issuer.privateKey).toString('base64url');
  const input = { artifact, pinnedPublicKey, expectedScope, originalHead, committedHead,
    request, clientNonce, leases, intent, nowMs };
  assert.equal(verifyF8CommittedHolderBatch(input), true);
  assert.equal(verifyF8CommittedHolderBatch({ ...input, leases: leases.map(({ signature, ...rest }) =>
    ({ signature, ...rest })) }), true);
  for (const change of [{ clientNonce: hex('1') }, { nowMs: artifact.expiresAtMs },
    { leases: leases.slice(0, 1) }, { leases: leases.slice().reverse() },
    { committedHead: { ...committedHead, operation: hex('c') } },
    { artifact: { ...artifact, markerDigest: hex('1') } },
    { artifact: { ...artifact, signature: Buffer.alloc(64).toString('base64url') } }]) {
    assert.equal(verifyF8CommittedHolderBatch({ ...input, ...change }), false);
  }
});
