import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { opaqueEventDigest, opaqueAudienceDigest, opaqueFenceScopeDigest,
  prepareOpaqueFenceReceipt, verifyOpaqueFenceReceipt, opaqueFenceReceiptsRoot } =
  require('../electron/friends-preaccept-event-fence.cjs');
const id = value => String(value).padStart(64, '0');
const device = () => {
  const keys = generateKeyPairSync('ed25519');
  const publicKey = keys.publicKey.export({ format: 'jwk' }).x;
  return { privateKey: keys.privateKey, publicKey,
    deviceId: createHash('sha256').update(Buffer.from(publicKey, 'base64url')).digest('hex') };
};

test('opaque fence digest vector stays stable for the Go verifier', () => {
  const signedProof = { requestId: id(1), kind: 'withdraw', signature: 's'.repeat(86) };
  const eventDigest = opaqueEventDigest('withdraw', signedProof);
  const audienceDigest = opaqueAudienceDigest([id(11), id(12)]);
  const scopeDigest = opaqueFenceScopeDigest({ relayId: id(2), generationId: id(3),
    requesterProfileId: id(4), requesterDeviceId: id(5), recipientProfileId: id(6),
    requestId: id(1), requestDigest: id(7), decisionEpoch: 2,
    decisionHeadDigest: id(8), eventDigest, audienceDigest });
  assert.equal(eventDigest, 'a7a3f197a6f46cf8be4d66cab42f6b174642273abf7065ce99e5aec661b4ee14');
  assert.equal(audienceDigest, '29e24bacb8731e567588c36c0a317964795d19dd825d83477e8b303d6c861353');
  assert.equal(scopeDigest, '2b7a3f9e13395420007fe6bc5431bfde75a41774bf3233f8f9beeaf284eff9a5');
  const privateKey = createPrivateKey({ format: 'der', type: 'pkcs8',
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'),
      Buffer.alloc(32, 0x11)]) });
  const deviceKey = createPublicKey(privateKey).export({ format: 'jwk' }).x;
  const recipientDeviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  assert.equal(recipientDeviceId, '10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d');
  const prepared = prepareOpaqueFenceReceipt({ version: 1, scopeDigest, recipientDeviceId,
    eventId: id(20), receiptId: id(30), issuedAtMs: 1800000000000, expiresAtMs: 1800000010000 });
  assert.equal(createHash('sha256').update(prepared.frame).digest('hex'),
    'a42bf99c68a9005ffec0fd1f193fbba5eb54911b6d82aa9d0f78cf2e954db294');
  assert.equal(sign(null, prepared.frame, privateKey).toString('base64url'),
    'vCvjnp9WdPMW79YeLaHJRrbUI0m8iNxz9st7KeRwh2K-scyH9UBs0q_VaHLNLXeFghcJk-4frDvIRyzKlwaGAg');
});

test('opaque F7 fence binds exact historical audience and signed application receipts without type in public wire', () => {
  const holders = [device(), device()];
  const proof = { requestId: id(1), kind: 'withdraw', signature: 's'.repeat(86) };
  const eventDigest = opaqueEventDigest('withdraw', proof);
  assert.notEqual(eventDigest, opaqueEventDigest('shorten', proof));
  const audience = holders.map(holder => holder.deviceId);
  const audienceDigest = opaqueAudienceDigest(audience);
  assert.equal(opaqueAudienceDigest([...audience].reverse()), audienceDigest);
  assert.equal(opaqueAudienceDigest([audience[0], audience[0]]), null);
  const scope = { relayId: id(2), generationId: id(3), requesterProfileId: id(4),
    requesterDeviceId: id(5), recipientProfileId: id(6), requestId: id(1),
    requestDigest: id(7), decisionEpoch: 2, decisionHeadDigest: id(8),
    eventDigest, audienceDigest };
  const scopeDigest = opaqueFenceScopeDigest(scope);
  assert.equal(scopeDigest?.length, 64);
  const nowMs = 1800000000000;
  const receipts = holders.map((holder, index) => {
    const prepared = prepareOpaqueFenceReceipt({ version: 1, scopeDigest,
      recipientDeviceId: holder.deviceId, eventId: id(20 + index),
      receiptId: id(30 + index), issuedAtMs: nowMs, expiresAtMs: nowMs + 10000 });
    return { ...prepared.proof,
      signature: sign(null, prepared.frame, holder.privateKey).toString('base64url') };
  });
  const check = receipt => {
    const holder = holders.find(item => item.deviceId === receipt.recipientDeviceId);
    return Boolean(holder && verifyOpaqueFenceReceipt({ receipt, scopeDigest,
      recipientDeviceId: holder.deviceId, deviceKey: holder.publicKey,
      eventId: receipt.eventId, receiptId: receipt.receiptId, nowMs }));
  };
  const { signature: _signature, ...unsigned } = receipts[0];
  assert.equal(prepareOpaqueFenceReceipt({ ...unsigned, receiptId: unsigned.eventId }), null);
  const root = opaqueFenceReceiptsRoot(receipts, audience, check);
  assert.equal(root?.length, 64);
  assert.equal(root, opaqueFenceReceiptsRoot([...receipts].reverse(), audience, check));
  assert.equal(opaqueFenceReceiptsRoot(receipts.slice(0, 1), audience, check), null);
  assert.equal(opaqueFenceReceiptsRoot([receipts[0], receipts[0]], audience, check), null);
  assert.equal(opaqueFenceReceiptsRoot([receipts[0],
    { ...receipts[1], eventId: receipts[0].eventId }], audience, () => true), null);
  assert.equal(opaqueFenceReceiptsRoot(receipts.map((receipt, index) => index ?
    { ...receipt, scopeDigest: id(9) } : receipt), audience, check), null);
  assert.equal(opaqueFenceReceiptsRoot(receipts, audience,
    receipt => check(receipt) && receipt.recipientDeviceId !== audience[0]), null);
  assert.equal(opaqueFenceScopeDigest({ ...scope, decisionHeadDigest: id(9) }) === scopeDigest, false);
  assert.equal(opaqueFenceScopeDigest({ ...scope, decisionEpoch: 3 }) === scopeDigest, false);
  assert.equal(JSON.stringify({ eventDigest, audienceDigest, receiptsRoot: root, receipts })
    .includes('withdraw'), false);
});
