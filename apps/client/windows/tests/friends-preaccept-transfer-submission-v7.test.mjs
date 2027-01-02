import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { prepareF7DecisionFrame } = require('../electron/friends-preaccept-decision-frame-v7.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { inspectF7DecisionChainForRequest, prepareF7TransferSubmission } =
  require('../electron/friends-preaccept-transfer-submission-v7.cjs');
const id = value => String(value).padStart(64, '0');
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, key, deviceId: createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex') };
}
function signed(kind, proof, signer) {
  const frame = prepareF7DecisionFrame(kind, { ...proof, signature: '' });
  assert.ok(frame, `valid ${kind} frame`);
  return { ...proof, signature: sign(null, frame, signer.privateKey).toString('base64url') };
}
function fixture() {
  const requester = identity();
  const first = identity();
  const second = identity();
  const third = identity();
  const scope = { localProfileId: id(1), peerProfileId: friendsProfileIdForRoot(requester.key),
    requestId: id(3), requestDigest: id(4) };
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    senderProfileId: scope.peerProfileId, recipientProfileId: scope.localProfileId,
    senderRoot: requester.key, requestId: scope.requestId, requestDigest: scope.requestDigest,
    recipientDeviceId: first.deviceId, recipientDeviceKey: first.key,
    issuedAtMs: 1800000000000, expiresAtMs: 1800000100000 };
  const genesis = signed('genesis', { version: 2, originProtocol: 7, scope,
    holderDeviceId: first.deviceId, holderDeviceKey: first.key, rosterHead: id(5),
    issuedAtMs: 1800000000001, expiresAtMs: 1800000100000 }, first);
  const intent = signed('transfer', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, scope, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: first.deviceId, toDeviceId: second.deviceId, toDeviceKey: second.key,
    rosterHead: id(6), predecessor: digest(genesis), issuedAtMs: 1800000000100,
    expiresAtMs: 1800000010000 }, first);
  const requesterAck = signed('ack', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, kind: 'handoff-ack', requestId: scope.requestId,
    requestDigest: scope.requestDigest, intentDigest: digest(intent), fromEpoch: 1,
    toEpoch: 2, fromDeviceId: first.deviceId, toDeviceId: second.deviceId,
    predecessor: digest(genesis), issuedAtMs: 1800000000101 }, requester);
  const confirmation = signed('confirm', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, scope, transferDigest: digest(intent),
    requesterAckDigest: digest(requesterAck), deviceId: second.deviceId,
    issuedAtMs: 1800000000102 }, second);
  const record = { version: 2, scope, genesis: { originProtocol: 7, proof: genesis },
    transfers: [{ originProtocol: 7, intent, requesterAck, confirmation }],
    pending: null, closure: null };
  const decisionTransfer = signed('transfer', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, scope, fromEpoch: 2, toEpoch: 3,
    fromDeviceId: second.deviceId, toDeviceId: third.deviceId, toDeviceKey: third.key,
    rosterHead: id(7), predecessor: digest(confirmation), issuedAtMs: 1800000000200,
    expiresAtMs: 1800000010000 }, second);
  return { request, record, decisionTransfer, requester, first, second, third };
}

test('F7 transfer body uses exact signed genesis and current holder proof only', () => {
  const { request, record, decisionTransfer, first, second } = fixture();
  const chain = inspectF7DecisionChainForRequest({ request, record });
  assert.equal(chain?.epoch, 2);
  assert.equal(chain?.holderDeviceId, second.deviceId);
  assert.deepEqual(chain?.historicalHolderDeviceIds, [first.deviceId, second.deviceId].sort());
  assert.equal(chain?.authoritative, false);
  assert.deepEqual(prepareF7TransferSubmission({ request, record, decisionTransfer }), {
    requesterId: request.senderProfileId, requestId: request.requestId,
    decisionGenesis: record.genesis.proof, decisionTransfer });
});

test('F7 chain rejects forged predecessor, ACK, confirmation and genesis', () => {
  const { request, record, decisionTransfer } = fixture();
  for (const changed of [
    { ...record, genesis: { ...record.genesis, proof: { ...record.genesis.proof,
      rosterHead: id(8) } } },
    { ...record, transfers: [{ ...record.transfers[0], intent: {
      ...record.transfers[0].intent, predecessor: id(8) } }] },
    { ...record, transfers: [{ ...record.transfers[0], requesterAck: {
      ...record.transfers[0].requesterAck, intentDigest: id(8) } }] },
    { ...record, transfers: [{ ...record.transfers[0], confirmation: {
      ...record.transfers[0].confirmation, transferDigest: id(8) } }] },
    { ...record, transfers: [{ ...record.transfers[0], originProtocol: 6 }] },
    { ...record, pending: { originProtocol: 7, intent: decisionTransfer, requesterAck: null } },
  ]) assert.equal(inspectF7DecisionChainForRequest({ request, record: changed }), null);
  assert.equal(inspectF7DecisionChainForRequest({ request: { ...request,
    recipientDeviceId: id(99) }, record }), null);
});

test('F7 transfer body rejects wrong signer, epoch and stale target identity', () => {
  const { request, record, decisionTransfer } = fixture();
  for (const changed of [
    { ...decisionTransfer, signature: record.transfers[0].intent.signature },
    { ...decisionTransfer, fromEpoch: 1 },
    { ...decisionTransfer, predecessor: id(9) },
    { ...decisionTransfer, toDeviceId: id(9) },
    { ...decisionTransfer, predecessorProtocol: 6 },
  ]) assert.equal(prepareF7TransferSubmission({ request, record,
    decisionTransfer: changed }), null);
});
