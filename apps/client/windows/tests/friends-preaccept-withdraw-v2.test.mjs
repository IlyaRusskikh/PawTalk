import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import withdrawal from '../electron/friends-preaccept-withdraw-v2.cjs';

const profile = key => createHash('sha256').update(signatureFrame(
  'pawtalk-friends-profile-id-v1', key)).digest('hex');
test('v2 withdrawal requires current exact sender device and both signatures', async () => {
  const root = generateKeyPairSync('ed25519');
  const device = generateKeyPairSync('ed25519');
  const rootKey = root.publicKey.export({ format: 'jwk' }).x;
  const deviceKey = device.publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: 'a'.repeat(64), requestDigest: 'b'.repeat(64),
    senderProfileId: profile(rootKey), senderRoot: rootKey,
    recipientProfileId: 'c'.repeat(64), senderDeviceId: deviceId,
    senderDeviceKey: deviceKey, senderRosterHead: 'd'.repeat(64),
    issuedAtMs: 100, expiresAtMs: 1000 };
  const frame = withdrawal.preparePreacceptWithdrawalDeviceV2({ request, issuedAtMs: 200 });
  const deviceSignature = sign(null, frame, device.privateKey).toString('base64url');
  const prepared = withdrawal.preparePreacceptWithdrawalV2({ request, issuedAtMs: 200,
    deviceSignature });
  const proof = { ...prepared.proof,
    signature: sign(null, prepared.frame, root.privateKey).toString('base64url') };
  const verifySenderDevice = () => ({ authoritative: true, deviceId,
    deviceKey, rosterHead: request.senderRosterHead });
  const input = { request, proof, pinnedSenderRoot: rootKey, nowMs: 201, verifySenderDevice };
  assert.equal((await withdrawal.verifyPreacceptWithdrawalV2(input)).status, 'verified');
  assert.equal((await withdrawal.verifyPreacceptWithdrawalV2({ ...input,
    verifySenderDevice: () => ({ authoritative: false }) })).status, 'sender-unverified');
  assert.equal((await withdrawal.verifyPreacceptWithdrawalV2({ ...input,
    verifySenderDevice: () => ({ ...verifySenderDevice(), rosterHead: 'e'.repeat(64) }) })).status,
  'sender-unverified');
  const foreign = generateKeyPairSync('ed25519');
  const wrongDeviceProof = { ...proof, deviceSignature: sign(null, frame,
    foreign.privateKey).toString('base64url') };
  wrongDeviceProof.signature = sign(null, withdrawal.preparePreacceptWithdrawalV2({ request,
    issuedAtMs: 200, deviceSignature: wrongDeviceProof.deviceSignature }).frame,
    root.privateKey).toString('base64url');
  assert.equal((await withdrawal.verifyPreacceptWithdrawalV2({ ...input,
    proof: wrongDeviceProof })).status, 'invalid-device-signature');
  assert.equal((await withdrawal.verifyPreacceptWithdrawalV2({ ...input,
    proof: { ...proof, requestDigest: 'f'.repeat(64) } })).status, 'invalid');
  assert.equal((await withdrawal.verifyPreacceptWithdrawalV2({ ...input,
    nowMs: 1000 })).status, 'invalid');
});
