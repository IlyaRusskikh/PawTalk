import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import v1 from '../electron/friends-request-proof.cjs';
import v2 from '../electron/friends-request-decision-v2.cjs';
import chain from '../electron/friends-preaccept-decision-authority-prototype.cjs';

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
  const now = 1_800_000_000_000;
  const request = { version: 2, decisionFloor: 'decision-epoch-v2', requestId: 'a'.repeat(64), requestDigest: 'b'.repeat(64),
    senderProfileId: sender.id, senderRoot: sender.root, recipientProfileId: recipient.id,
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
  assert.equal((await v2.verifyPrivateFriendAcceptanceV2({ ...input,
    verifyDecisionAuthority: () => ({ bound: true, authoritative: true, current: true, epoch: 1,
      head: proof.decisionHead, deviceId: holderId, deviceKey: holderKey, record }) })).status, 'verified');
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
