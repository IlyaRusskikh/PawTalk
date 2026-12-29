import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import ack from '../electron/friends-preaccept-decision-ack.cjs';

const id = c => c.repeat(64);
test('requester ACK binds exact signed handoff and rejects stale head or substituted successor', async () => {
  const keys = generateKeyPairSync('ed25519');
  const senderRoot = keys.publicKey.export({ format: 'jwk' }).x;
  const senderProfileId = createHash('sha256').update(signatureFrame(
    'pawtalk-friends-profile-id-v1', senderRoot)).digest('hex');
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: id('a'), requestDigest: id('b'), senderRoot,
    senderProfileId, recipientProfileId: id('c'), issuedAtMs: 100, expiresAtMs: 1000 };
  const toDeviceKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const toDeviceId = createHash('sha256').update(Buffer.from(toDeviceKey, 'base64url')).digest('hex');
  const intent = { version: 1, scope: { localProfileId: request.recipientProfileId,
    peerProfileId: senderProfileId, requestId: request.requestId,
    requestDigest: request.requestDigest }, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: id('d'), toDeviceId, toDeviceKey,
    rosterHead: id('f'), predecessor: id('1'), issuedAtMs: 200,
    expiresAtMs: 900, signature: 'signed-intent-placeholder' };
  const prepared = ack.preparePreacceptDecisionAck({ request, intent, issuedAtMs: 300 });
  assert.ok(prepared);
  const proof = { ...prepared.proof,
    signature: sign(null, prepared.frame, keys.privateKey).toString('base64url') };
  const common = { request, intent, proof, nowMs: 301 };
  assert.equal((await ack.verifyPreacceptDecisionAck(common)).status, 'malformed');
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common,
    verifyIntent: () => ({ authoritative: false, head: id('1'), epoch: 1 }) })).status,
    'decision-head-unverified');
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common,
    verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }) })).status, 'verified');
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common,
    intent: { ...intent, toDeviceId: id('2') },
    verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }) })).status, 'malformed');
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common,
    proof: { ...proof, predecessor: id('2') },
    verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }) })).status, 'malformed');
});
