import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import v1 from '../electron/friends-request-proof.cjs';
import v2 from '../electron/friends-request-decision-v2.cjs';
import chain from '../electron/friends-preaccept-decision-authority-prototype.cjs';
import service from '../electron/friends-proof-service.cjs';
import stockInbox from '../electron/friends-first-contact-resolution-inbox.cjs';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';

function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const id = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', root)).digest('hex');
  return { root, id, privateKey };
}

test('v2 acceptance requires independently verified exact device epoch and rejects v1 downgrade', async () => {
  const sender = identity(), recipient = identity();
  const holder = generateKeyPairSync('ed25519');
  const holderKey = holder.publicKey.export({ format: 'jwk' }).x;
  const holderId = createHash('sha256').update(Buffer.from(holderKey, 'base64url')).digest('hex');
  const senderDevice = generateKeyPairSync('ed25519');
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex');
  const now = 1_800_000_000_000;
  const request = { version: 2, decisionFloor: 'decision-epoch-v2', requestId: 'a'.repeat(64), requestDigest: 'b'.repeat(64),
    senderProfileId: sender.id, senderRoot: sender.root, recipientProfileId: recipient.id,
    senderDeviceId, senderDeviceKey, senderRosterHead: 'd'.repeat(64),
    recipientDeviceId: holderId, recipientDeviceKey: holderKey,
    issuedAtMs: now - 1_000, expiresAtMs: now + 60_000 };
  const scope = { localProfileId: recipient.id, peerProfileId: sender.id,
    requestId: request.requestId, requestDigest: request.requestDigest };
  const unsignedGenesis = { version: 1, scope, holderDeviceId: holderId,
    holderDeviceKey: holderKey, rosterHead: 'c'.repeat(64),
    issuedAtMs: request.issuedAtMs, expiresAtMs: request.expiresAtMs };
  const genesis = { ...unsignedGenesis, signature: sign(null,
    chain.prepareShadowDecisionFrame('genesis', unsignedGenesis), holder.privateKey).toString('base64url') };
  const record = { version: 1, scope, genesis, transfers: [], pending: null, closure: null };
  const decisionHead = createHash('sha256').update(JSON.stringify(genesis)).digest('hex');
  const acceptance = { request,
    actorProfileId: recipient.id, actorRoot: recipient.root, decisionEpoch: 1,
    decisionDeviceId: holderId, decisionHead, issuedAtMs: now };
  const deviceFrame = v2.preparePrivateFriendAcceptanceDeviceV2(acceptance);
  assert.ok(deviceFrame);
  const deviceSignature = sign(null, deviceFrame, holder.privateKey).toString('base64url');
  const prepared = v2.preparePrivateFriendAcceptanceV2({ ...acceptance, deviceSignature });
  assert.ok(prepared);
  assert.equal(v2.preparePrivateFriendAcceptanceV2({ request: { ...request, version: 1 },
    actorProfileId: recipient.id, actorRoot: recipient.root, decisionEpoch: 1,
    decisionDeviceId: holderId, decisionHead, issuedAtMs: now, deviceSignature }), null);
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, recipient.privateKey).toString('base64url') };
  assert.equal(stockInbox.encodeFirstContactResolutionPacket(proof), null);
  const input = { request, proof, pinnedActorRoot: recipient.root, nowMs: now };
  assert.equal((await v1.verifyPrivateFriendResolution(input)).status, 'malformed');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2(input)).status, 'malformed');
  const observed = [];
  const verifyDecisionAuthority = binding => { observed.push(binding); return { bound: true, authoritative: false,
    current: true, epoch: 1, head: proof.decisionHead, deviceId: holderId, deviceKey: holderKey, record }; };
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input, verifyDecisionAuthority })).status,
    'decision-authority-unverified');
  assert.equal(observed.length, 1);
  assert.equal(observed[0].resolutionDigest.length, 64);
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 2,
      head: proof.decisionHead, deviceId: holderId, deviceKey: holderKey, record }) })).status, 'decision-authority-unverified');
  const currentAuthority = () => ({ bound: true, authoritative: true, current: true, epoch: 1,
    head: proof.decisionHead, deviceId: holderId, deviceKey: holderKey, record });
  const accepted = await v2.verifyPrivateFriendAcceptanceV2({ ...input, verifyDecisionAuthority: currentAuthority });
  assert.equal(accepted.status, 'verified');
  const row = { requestId: request.requestId, requestDigest: request.requestDigest,
    senderProfileId: sender.id, recipientProfileId: recipient.id,
    issuedAtMs: request.issuedAtMs, expiresAtMs: request.expiresAtMs, status: 'pending',
    version: 2, decisionFloor: 'decision-epoch-v2', recipientDeviceId: holderId,
    senderDeviceId, senderRosterHead: request.senderRosterHead };
  const previous = { localProfileId: sender.id, peerProfileId: recipient.id,
    blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: request.issuedAtMs,
    friendSinceMs: null, requests: [row] };
  const context = { localProfileId: sender.id, peerProfileId: recipient.id, previous,
    nowMs: now, policy: 'community-members', maximumRequests: 8 };
  assert.equal(applyFriendshipEvent({ ...context, event: { ...accepted.event } }).decision,
    'decision-authority-unverified');
  assert.equal(applyFriendshipEvent({ ...context, event: accepted.event }).decision, 'friends');
  const serviceInput = { store: { readPair: async () => ({ peerRoot: recipient.root,
    peerTrust: 'tofu', pair: previous }) }, localProfileId: sender.id, localRoot: sender.root,
  peerProfileId: recipient.id, actorProfileId: recipient.id, nowMs: now,
  policy: 'community-members', maximumRequests: 8, type: 'resolution', proof,
  authorizePending: async () => true };
  assert.equal((await service.planPrivateFriendProof(serviceInput)).status,
    'decision-authority-unverified');
  assert.equal((await service.planPrivateFriendProof({ ...serviceInput,
    readVerifiedV2Request: async () => ({ authoritative: true, bound: true, request }),
    verifyDecisionAuthority: currentAuthority })).status, 'friends');
  const legacy = { kind: 'accept', actorProfileId: recipient.id, actorRoot: recipient.root,
    requestId: request.requestId, requestDigest: request.requestDigest, issuedAtMs: now };
  const legacyFrame = signatureFrame('pawtalk-friends-private-resolution-proof-prototype-v1',
    legacy.kind, legacy.requestId, legacy.requestDigest, request.senderProfileId,
    request.recipientProfileId, legacy.actorProfileId, legacy.actorRoot, String(legacy.issuedAtMs));
  const rootOnly = { ...legacy, signature: sign(null, legacyFrame, recipient.privateKey).toString('base64url') };
  assert.notEqual((await service.planPrivateFriendProof({ ...serviceInput, proof: rootOnly,
    readVerifiedV2Request: async () => ({ authoritative: true, bound: true, request }),
    verifyDecisionAuthority: currentAuthority })).status, 'friends');
  const successor = generateKeyPairSync('ed25519');
  const successorKey = successor.publicKey.export({ format: 'jwk' }).x;
  const successorId = createHash('sha256').update(Buffer.from(successorKey, 'base64url')).digest('hex');
  const intentFields = { version: 1, scope, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: holderId, toDeviceId: successorId, toDeviceKey: successorKey,
    rosterHead: 'f'.repeat(64), predecessor: decisionHead,
    issuedAtMs: now, expiresAtMs: now + 30_000 };
  const intent = { ...intentFields, signature: sign(null,
    chain.prepareShadowDecisionFrame('transfer', intentFields), holder.privateKey).toString('base64url') };
  const transferringRecord = { ...record, pending: intent };
  assert.equal((await service.planPrivateFriendProof({ ...serviceInput,
    readVerifiedV2Request: async () => ({ authoritative: true, bound: true, request }),
    verifyDecisionAuthority: () => ({ ...currentAuthority(), record: transferringRecord }) })).status,
    'decision-authority-unverified');
  assert.equal((await service.planPrivateFriendProof({ ...serviceInput,
    readVerifiedV2Request: async () => ({ authoritative: false, bound: true, request }),
    verifyDecisionAuthority: currentAuthority })).status, 'decision-authority-unverified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 1,
      head: 'e'.repeat(64), deviceId: holderId, deviceKey: holderKey, record }) })).status,
    'decision-authority-unverified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: false, epoch: 1,
      head: decisionHead, deviceId: holderId, deviceKey: holderKey, record }) })).status,
    'decision-authority-unverified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 1,
      head: decisionHead, deviceId: holderId, deviceKey: sender.root, record }) })).status,
    'decision-authority-unverified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 1,
      head: decisionHead, deviceId: holderId, deviceKey: holderKey,
      record: { ...record, genesis: { ...genesis, rosterHead: 'e'.repeat(64) } } }) })).status,
    'decision-authority-unverified');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 1,
      head: decisionHead, deviceId: holderId, deviceKey: holderKey,
      record: { ...record, pending: { version: 1 } } }) })).status,
    'decision-authority-unverified');
  const wrongDevice = generateKeyPairSync('ed25519');
  const wrongDeviceSignature = sign(null, deviceFrame, wrongDevice.privateKey).toString('base64url');
  const wrongPrepared = v2.preparePrivateFriendAcceptanceV2({ ...acceptance,
    deviceSignature: wrongDeviceSignature });
  const wrongProof = { ...wrongPrepared.proof,
    signature: sign(null, wrongPrepared.frame, recipient.privateKey).toString('base64url') };
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input, proof: wrongProof,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 1,
      head: proof.decisionHead, deviceId: holderId, deviceKey: holderKey, record }) })).status,
    'invalid-device-signature');
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    proof: { ...proof, decisionHead: 'e'.repeat(64) }, verifyDecisionAuthority })).status, 'invalid-signature');
});
