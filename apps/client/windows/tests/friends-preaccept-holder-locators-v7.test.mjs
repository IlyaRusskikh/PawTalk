import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { prepareF7DecisionFrame } = require('../electron/friends-preaccept-decision-frame-v7.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { saveVerifiedF7HolderLocatorFromTransaction, readCompleteF7HolderLocatorsFromTransaction } =
  require('../electron/friends-preaccept-holder-locators-v7.cjs');
const id = value => String(value).padStart(64, '0');
const at = 1_800_000_000_000;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function identity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, key,
    deviceId: createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex') };
}
function signed(kind, proof, signer) {
  const frame = prepareF7DecisionFrame(kind, { ...proof, signature: '' });
  assert.ok(frame);
  return { ...proof, signature: sign(null, frame, signer.privateKey).toString('base64url') };
}
function preKey(device, peerProfileId, rosterHead, route, signalByte) {
  const key = (length, prefix) => Buffer.concat([Buffer.of(prefix), Buffer.alloc(length - 1, signalByte)])
    .toString('base64url');
  return signFriendsSignalPreKeyProof({ relayId: route.relayId, generationId: route.generationId,
    profileId: peerProfileId, deviceId: device.deviceId, rosterHead, expiresAtMs: at + 5000,
    registrationId: 17, signalPublicKey: key(33, 5), signedPreKeyId: 1,
    signedPreKeyPublic: key(33, 5), signedPreKeySignature: key(64, 1),
    ecPreKeyId: 2, ecPreKeyPublic: key(33, 5), pqPreKeyId: 3,
    pqPreKeyPublic: key(1569, 8), pqPreKeySignature: key(64, 2),
    classification: 'ordinary', devicePrivateKey: device.privateKey });
}
function fixture() {
  const requester = identity(), first = identity(), second = identity();
  const scope = { localProfileId: id(1), peerProfileId: friendsProfileIdForRoot(requester.key),
    requestId: id(3), requestDigest: id(4) };
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    senderProfileId: scope.peerProfileId, recipientProfileId: scope.localProfileId,
    senderRoot: requester.key, requestId: scope.requestId, requestDigest: scope.requestDigest,
    recipientDeviceId: first.deviceId, recipientDeviceKey: first.key,
    issuedAtMs: at, expiresAtMs: at + 100_000 };
  const route = { relayId: id(10), generationId: id(11),
    origin: 'https://relay.pawtalk.net', tlsFingerprint: id(12) };
  const genesis = signed('genesis', { version: 2, originProtocol: 7, scope,
    holderDeviceId: first.deviceId, holderDeviceKey: first.key, rosterHead: id(13),
    issuedAtMs: at + 1, expiresAtMs: request.expiresAtMs }, first);
  const record = { version: 2, scope, genesis: { originProtocol: 7, proof: genesis },
    transfers: [], pending: null, closure: null };
  const transfer = signed('transfer', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, scope, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: first.deviceId, toDeviceId: second.deviceId, toDeviceKey: second.key,
    rosterHead: id(14), predecessor: digest(genesis), issuedAtMs: at + 100,
    expiresAtMs: at + 10_000 }, first);
  const ack = signed('ack', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, kind: 'handoff-ack', requestId: scope.requestId,
    requestDigest: scope.requestDigest, intentDigest: digest(transfer),
    fromEpoch: 1, toEpoch: 2, fromDeviceId: first.deviceId,
    toDeviceId: second.deviceId, predecessor: digest(genesis),
    issuedAtMs: at + 101 }, requester);
  const confirmation = signed('confirm', { version: 2, originProtocol: 7,
    predecessorProtocol: 7, scope, transferDigest: digest(transfer),
    requesterAckDigest: digest(ack), deviceId: second.deviceId,
    issuedAtMs: at + 102 }, second);
  const transferred = { ...record, transfers: [{ originProtocol: 7,
    intent: transfer, requesterAck: ack, confirmation }] };
  const device = (who, rosterHead) => ({ peerProfileId: request.recipientProfileId,
    deviceId: who.deviceId, deviceKey: who.key, rosterHead,
    expiresAtMs: at + 60_000 });
  return { request, record, transferred, route, first, second, device };
}
function tx() {
  const rows = new Map();
  return { rows,
    async getState(namespace, key) { const data = rows.get(namespace + ':' + key); return data ? Buffer.from(data) : null; },
    async insertState(namespace, key, data) {
      const location = namespace + ':' + key;
      if (rows.has(location)) throw new Error('duplicate');
      rows.set(location, Buffer.from(data));
    } };
}

test('F7 protected locator ledger requires each exact historical holder and preserves only identity metadata', async () => {
  const { request, record, transferred, route, first, second, device } = fixture();
  const storage = tx();
  const firstDevice = device(first, record.genesis.proof.rosterHead);
  const firstProof = preKey(first, request.recipientProfileId, firstDevice.rosterHead, route, 1);
  assert.deepEqual(await saveVerifiedF7HolderLocatorFromTransaction(storage, { request, record,
    route, device: firstDevice, preKeyProof: firstProof, nowMs: at + 200 }), { status: 'recorded' });
  assert.equal((await readCompleteF7HolderLocatorsFromTransaction(storage, {
    request, record, nowMs: at + 201 })).length, 1);
  assert.equal(await readCompleteF7HolderLocatorsFromTransaction(storage, {
    request, record: transferred, nowMs: at + 201 }), null);
  const secondDevice = device(second, transferred.transfers[0].intent.rosterHead);
  const secondProof = preKey(second, request.recipientProfileId, secondDevice.rosterHead, route, 2);
  assert.deepEqual(await saveVerifiedF7HolderLocatorFromTransaction(storage, { request,
    record: transferred, route, device: secondDevice, preKeyProof: secondProof,
    nowMs: at + 202 }), { status: 'recorded' });
  const complete = await readCompleteF7HolderLocatorsFromTransaction(storage, {
    request, record: transferred, nowMs: at + 203 });
  assert.deepEqual(complete.map(item => item.deviceId), [first.deviceId, second.deviceId].sort());
  assert.ok(complete.every(item => item.authoritative === false &&
    !Object.hasOwn(item, 'signedPreKeyPublic') && !Object.hasOwn(item, 'ecPreKeyPublic')));
  assert.deepEqual(await saveVerifiedF7HolderLocatorFromTransaction(storage, { request,
    record: transferred, route, device: secondDevice, preKeyProof: secondProof,
    nowMs: at + 204 }), { status: 'already-recorded' });
  assert.deepEqual(await saveVerifiedF7HolderLocatorFromTransaction(storage, { request,
    record: transferred, route, device: secondDevice,
    preKeyProof: preKey(second, request.recipientProfileId, secondDevice.rosterHead, route, 3),
    nowMs: at + 205 }), { status: 'conflict' });
});

test('F7 locator rejects wrong signed device, route and expiry', async () => {
  const { request, record, route, first, second, device } = fixture();
  const storage = tx();
  const firstDevice = device(first, record.genesis.proof.rosterHead);
  const proof = preKey(first, request.recipientProfileId, firstDevice.rosterHead, route, 1);
  for (const input of [
    { device: device(second, firstDevice.rosterHead), preKeyProof: proof, route },
    { device: firstDevice, preKeyProof: proof, route: { ...route, relayId: id(99) } },
    { device: firstDevice, preKeyProof: { ...proof, signalPublicKey: 'bad' }, route },
  ]) assert.deepEqual(await saveVerifiedF7HolderLocatorFromTransaction(storage, {
    request, record, ...input, nowMs: at + 200 }), { status: 'unavailable' });
  assert.equal(await readCompleteF7HolderLocatorsFromTransaction(storage, {
    request, record, nowMs: at + 201 }), null);
  assert.deepEqual(await saveVerifiedF7HolderLocatorFromTransaction(storage, { request,
    record, route, device: firstDevice, preKeyProof: proof,
    nowMs: request.expiresAtMs }), { status: 'unavailable' });
});
