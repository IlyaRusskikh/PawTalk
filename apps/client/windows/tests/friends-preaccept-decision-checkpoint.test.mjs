import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import chain from '../electron/friends-preaccept-decision-authority-prototype.cjs';
import checkpoint from '../electron/friends-preaccept-decision-checkpoint.cjs';
import decisionAck from '../electron/friends-preaccept-decision-ack.cjs';
import { signatureFrame } from '../../../../shared/framing.mjs';

const id = c => c.repeat(64);
function device() {
  const keys = generateKeyPairSync('ed25519');
  const key = keys.publicKey.export({ format: 'jwk' }).x;
  return { privateKey: keys.privateKey, key,
    id: createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex') };
}
function signed(kind, value, signer) {
  return { ...value, signature: sign(null, chain.prepareShadowDecisionFrame(kind, value),
    signer.privateKey).toString('base64url') };
}
test('independent pinned decision head rejects rollback, fork and lost handoff after restart', async () => {
  const a = device(), b = device();
  const sender = generateKeyPairSync('ed25519');
  const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
  const senderProfileId = createHash('sha256').update(signatureFrame(
    'pawtalk-friends-profile-id-v1', senderRoot)).digest('hex');
  const scope = { localProfileId: id('a'), peerProfileId: senderProfileId,
    requestId: id('c'), requestDigest: id('d') };
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: scope.requestId, requestDigest: scope.requestDigest,
    senderProfileId: scope.peerProfileId, recipientProfileId: scope.localProfileId,
    senderRoot,
    recipientDeviceId: a.id, recipientDeviceKey: a.key,
    issuedAtMs: 100, expiresAtMs: 100_000 };
  const genesis = signed('genesis', { version: 1, scope, holderDeviceId: a.id,
    holderDeviceKey: a.key, rosterHead: id('e'), issuedAtMs: 100,
    expiresAtMs: 100_000 }, a);
  const original = { version: 1, scope, genesis, transfers: [], pending: null, closure: null };
  const saved = new Map();
  const credentials = { async load(key) { return saved.get(key) ?? null; },
    async save(key, value) { saved.set(key, value); } };
  const first = new checkpoint.FriendsPreacceptDecisionCheckpoint(credentials);
  assert.equal((await first.observe({ request, record: original })).decision, 'observed');
  const [checkpointKey, checkpointValue] = saved.entries().next().value;
  const legacy = JSON.parse(checkpointValue);
  legacy.version = 1;
  delete legacy.ackDigest;
  saved.set(checkpointKey, JSON.stringify(legacy));
  assert.equal((await first.observe({ request, record: original })).decision, 'observed');
  assert.equal(JSON.parse(saved.get(checkpointKey)).version, 2);
  const intent = signed('transfer', { version: 1, scope, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: a.id, toDeviceId: b.id, toDeviceKey: b.key,
    rosterHead: id('f'), predecessor: createHash('sha256').update(JSON.stringify(genesis)).digest('hex'),
    issuedAtMs: 101, expiresAtMs: 99_000 }, a);
  const pending = { ...original, pending: intent };
  assert.equal((await first.observe({ request, record: pending })).phase, 'transferring');
  const reopened = new checkpoint.FriendsPreacceptDecisionCheckpoint(credentials);
  assert.equal((await reopened.observe({ request, record: original })).decision, 'rollback-or-fork');
  assert.equal((await reopened.observe({ request, record: { ...pending,
    pending: { ...intent, rosterHead: id('9') } } })).decision, 'invalid-chain');
  assert.equal((await reopened.observe({ request, record: pending })).authoritative, false);
  const prepared = decisionAck.preparePreacceptDecisionAck({ request, intent, issuedAtMs: 102 });
  const requesterAck = { ...prepared.proof,
    signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const confirmation = signed('confirm', { version: 1, scope,
    transferDigest: createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
    requesterAckDigest: createHash('sha256').update(JSON.stringify(requesterAck)).digest('hex'),
    deviceId: b.id, issuedAtMs: 102 }, b);
  const acknowledged = { ...original, pending: { intent, requesterAck } };
  const operationDigest = id('7');
  assert.equal((await reopened.prepareHandoffAck({ request, record: pending,
    operationDigest })).decision, 'prepared');
  assert.equal((await reopened.observe({ request, record: pending })).decision, 'commit-ambiguous');
  assert.equal((await reopened.finalizeHandoffAck({ request, record: pending,
    operationDigest, receiptVerified: true })).decision, 'commit-ambiguous');
  const crashed = new checkpoint.FriendsPreacceptDecisionCheckpoint(credentials);
  assert.equal((await crashed.observe({ request, record: acknowledged })).decision, 'commit-ambiguous');
  assert.equal((await crashed.finalizeHandoffAck({ request, record: acknowledged,
    operationDigest, receiptVerified: false })).decision, 'commit-ambiguous');
  assert.equal((await crashed.finalizeHandoffAck({ request, record: acknowledged,
    operationDigest: id('8'), receiptVerified: true })).decision, 'commit-ambiguous');
  assert.equal((await crashed.finalizeHandoffAck({ request, record: acknowledged,
    operationDigest, receiptVerified: true })).decision, 'finalized');
  assert.equal((await reopened.observe({ request, record: acknowledged })).phase, 'transferring');
  assert.equal((await reopened.observe({ request, record: pending })).decision, 'rollback-or-fork');
  const completed = { ...original, transfers: [{ intent, requesterAck, confirmation }] };
  assert.equal((await reopened.observe({ request, record: { ...original,
    transfers: [{ intent, requesterAck: { ...requesterAck, signature: 'invalid' }, confirmation }] } })).decision,
  'invalid-chain');
  assert.equal((await reopened.observe({ request, record: { ...original,
    transfers: [{ intent, requesterAck, confirmation: { ...confirmation,
      requesterAckDigest: id('9') } }] } })).decision, 'invalid-chain');
  assert.equal((await reopened.observe({ request, record: { ...original,
    transfers: [{ intent, confirmation }] } })).decision, 'invalid-chain');
  assert.equal((await reopened.observe({ request, record: completed })).epoch, 2);
  assert.equal((await reopened.observe({ request, record: pending })).decision, 'rollback-or-fork');
});
