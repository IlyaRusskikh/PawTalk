import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { prepareF7DecisionFrame } = require('../electron/friends-preaccept-decision-frame-v7.cjs');
const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { saveVerifiedF7HolderLocatorFromTransaction, readCompleteF7HolderLocatorsFromTransaction } =
  require('../electron/friends-preaccept-holder-locators-v7.cjs');
const { stageF7PreacceptFanout, readStagedF7Fanout, listStagedF7Fanout,
  markF7RelayAcknowledged } = require('../electron/friends-preaccept-f7-fanout-planner.cjs');
const { stageQualifiedF7PreacceptFanout, protectedLeaseIntent } =
  require('../electron/friends-preaccept-f7-qualified-stage.cjs');
const { observeF8SubmitBasis } = require('../electron/friends-decision-host-f8-submit.cjs');
const { FriendsPreacceptDecisionCheckpoint } =
  require('../electron/friends-preaccept-decision-checkpoint.cjs');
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
  const methods = source => ({
    async getState(namespace, key) { const data = source.get(namespace + ':' + key); return data ? Buffer.from(data) : null; },
    async putState(namespace, key, data) { source.set(namespace + ':' + key, Buffer.from(data)); },
    async insertState(namespace, key, data) {
      const location = namespace + ':' + key;
      if (source.has(location)) throw new Error('duplicate');
      source.set(location, Buffer.from(data));
    } });
  return { rows, ...methods(rows),
    async transaction(work, beforeCommit) {
      const staged = new Map(rows);
      const result = await work(methods(staged));
      beforeCommit?.();
      rows.clear();
      for (const [key, value] of staged) rows.set(key, value);
      return result;
    } };
}

test('F8 submit observation binds signed F7 chain to an independent checkpoint', async () => {
  const { request, record, transferred, second, route } = fixture();
  const host = generateKeyPairSync('ed25519');
  const pinnedPublicKey = host.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const scope = { project: 'pawtalk-012345abcdef', serverId: id(1).slice(0, 32),
    cutoverDigest: id(2), relayId: route.relayId, generationId: route.generationId };
  const head = { revision: 7, operation: id(3), digest: id(4) };
  const lineage = { predecessorHead: { revision: 5, operation: id(5), digest: id(6) },
    transitionHead: { revision: 6, operation: id(7), digest: id(8) }, approvalDigest: id(9) };
  const decision = { requesterId: request.senderProfileId, requestId: request.requestId,
    friendRequestDigest: request.requestDigest, recipientId: request.recipientProfileId,
    currentDeviceId: second.deviceId, epoch: 2,
    headDigest: digest(transferred.transfers[0].confirmation), phase: 'ACTIVE',
    pendingDigest: '', ackDigest: '', closedAtMs: 0 };
  const mailbox = { supportsDecisionV8SubmitObservation: true,
    async observeFriendDecisionHostSubmitV8(input) {
      const artifact = { schema: 4, scope, head, lineage, decision,
        clientNonce: input.clientNonce, expiresAtMs: at + 4000,
        issuerKeyId: createHash('sha256').update(pinnedPublicKey).digest('hex'), signature: '' };
      const values = ['pawtalk-friend-decision-host-attestation-v4',
        ...Object.values(scope), String(head.revision), head.operation, head.digest,
        ...[lineage.predecessorHead, lineage.transitionHead].flatMap(item =>
          [String(item.revision), item.operation, item.digest]), lineage.approvalDigest,
        ...Object.values(decision).map(String), artifact.clientNonce,
        String(artifact.expiresAtMs), artifact.issuerKeyId];
      artifact.signature = sign(null, signatureFrame(...values), host.privateKey).toString('base64url');
      return artifact;
    } };
  const pinned = new Map();
  const checkpoint = new FriendsPreacceptDecisionCheckpoint({
    async load(key) { return pinned.get(key) ?? null; },
    async save(key, value) { pinned.set(key, value); } });
  const args = { mailbox, request, record: transferred, pinnedPublicKey,
    expectedScope: scope, expectedLineage: lineage, checkpoint,
    requireCurrent: () => true, now: () => at + 300 };
  assert.equal((await observeF8SubmitBasis(args)).status, 'verified');
  assert.equal((await checkpoint.observe({ request, record: transferred })).decision,
    'invalid-chain');
  assert.equal((await checkpoint.observeF7({ request, record })).decision,
    'rollback-or-fork');
  const pinnedKey = [...pinned.keys()][0];
  const f7Pinned = pinned.get(pinnedKey);
  pinned.set(pinnedKey, JSON.stringify({ version: 2, epoch: 2,
    head: decision.headDigest, phase: 'active', pendingDigest: null, ackDigest: null }));
  assert.equal((await checkpoint.observeF7({ request, record: transferred })).decision,
    'version-downgrade');
  pinned.set(pinnedKey, f7Pinned);
  assert.equal(await observeF8SubmitBasis({ ...args,
    checkpoint: { observeF7: async () => ({ decision: 'stale' }) } }), null);
  assert.equal(await observeF8SubmitBasis({ ...args,
    expectedLineage: { ...lineage, approvalDigest: id(99) } }), null);
  assert.equal(await observeF8SubmitBasis({ ...args,
    pinnedPublicKey: Buffer.alloc(32) }), null);
});

test('F7 protected intent holds 17 exact holders and original Host head within bound', async () => {
  const storage = tx();
  const scope = { localProfileId: id(1), localDeviceId: id(2), peerProfileId: id(3),
    requestId: id(4), relayId: id(5), generationId: id(6) };
  const holders = Array.from({ length: 17 }, (_, index) => ({ deviceId: id(index + 10) }));
  const head = { revision: 7, operation: id(80), digest: id(81) };
  const first = await protectedLeaseIntent(storage, scope, id(82), holders,
    at + 10000, at + 20000, at, head);
  assert.equal(first.holders.length, 17);
  assert.deepEqual(first.originalHead, head);
  const raw = [...storage.rows.values()][0];
  assert.ok(raw.length > 4096 && raw.length <= 8192);
  assert.deepEqual(await protectedLeaseIntent(storage, scope, id(82), holders,
    at + 11000, at + 20000, at + 500,
    { revision: 8, operation: id(83), digest: id(84) }), first);
});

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

test('F7 fanout stages exact bytes atomically only with every current holder lease', async () => {
  const { request, record, transferred, route, first, second, device } = fixture();
  const storage = tx();
  for (const [who, head, chain, byte] of [
    [first, record.genesis.proof.rosterHead, record, 1],
    [second, transferred.transfers[0].intent.rosterHead, transferred, 2],
  ]) {
    assert.equal((await saveVerifiedF7HolderLocatorFromTransaction(storage, { request,
      record: chain, route, device: device(who, head),
      preKeyProof: preKey(who, request.recipientProfileId, head, route, byte),
      nowMs: at + 200 })).status, 'recorded');
  }
  const scope = { localProfileId: request.senderProfileId, localDeviceId: id(20),
    peerProfileId: request.recipientProfileId, requestId: request.requestId,
    relayId: route.relayId, generationId: route.generationId };
  const logicalId = id(21);
  const expectedHead = digest(transferred.transfers[0].confirmation);
  const callback = () => ({ status: 'verified', epoch: 2, head: expectedHead,
    historicalHolderDeviceIds: [first.deviceId, second.deviceId].sort() });
  const leases = new Map();
  const leaseFor = async ({ locator }) => leases.get(locator.deviceId) ?? null;
  const lease = locator => ({ status: 'verified', deviceId: locator.deviceId,
    deviceKey: locator.deviceKey, signalPublicKey: locator.signalPublicKey,
    route: locator.route, decisionEpoch: 2, decisionHead: expectedHead,
    opaqueBearer: Buffer.alloc(32, locator.deviceId === first.deviceId ? 1 : 2).toString('base64url'),
    expiresAtMs: at + 5000, requireCurrent: () => true });
  const args = { storage, scope, request, record: transferred, logicalId, kind: 'shorten',
    proof: { version: 2, kind: 'shorten', revision: 1 },
    requireProtectedRequest: async () => true, commitLocalEvent: async () => true,
    requireHostAudience: callback,
    acquireHolderLease: leaseFor, sealPacket: async ({ target, plaintext }) => {
      assert.equal(plaintext.length, 1200);
      return Buffer.from([3, target.deviceId === first.deviceId ? 1 : 2, 9]);
    }, requireCurrent: () => true, now: () => at + 300,
    newId: (() => { let n = 30; return () => id(n++); })() };
  assert.deepEqual(await stageF7PreacceptFanout(args), { status: 'unavailable' });
  assert.equal((await listStagedF7Fanout({ storage, scope, requireCurrent: () => true,
    now: () => at + 300 })).length, 0);
  const locators = await storage.transaction(txn => readCompleteF7HolderLocatorsFromTransaction(txn,
    { request, record: transferred, nowMs: at + 300 }));
  let legacyReleases = 0, batchReleases = 0;
  const invalidLegacy = { release() { legacyReleases++; } };
  assert.deepEqual(await stageF7PreacceptFanout({ ...args, logicalId: id(90),
    acquireHolderLease: async () => invalidLegacy }), { status: 'unavailable' });
  assert.equal(legacyReleases, 1);
  const invalidBatch = { release() { batchReleases++; } };
  assert.deepEqual(await stageF7PreacceptFanout({ ...args, logicalId: id(91),
    acquireHolderLease: undefined, acquireHolderLeases: async () =>
      locators.map(() => invalidBatch), requirePostCommitHost: async () => false }),
  { status: 'unavailable' });
  assert.equal(batchReleases, 1);
  leases.set(locators[0].deviceId, lease(locators[0]));
  assert.deepEqual(await stageF7PreacceptFanout(args), { status: 'unavailable' });
  leases.set(locators[1].deviceId, lease(locators[1]));
  await assert.rejects(stageF7PreacceptFanout({ ...args,
    commitLocalEvent: async () => false }), /local event transition failed/);
  assert.equal((await listStagedF7Fanout({ storage, scope, requireCurrent: () => true,
    now: () => at + 300 })).length, 0);
  assert.deepEqual(await stageF7PreacceptFanout({ ...args, requireCurrent: () => Promise.resolve(false) }),
    { status: 'unavailable' });
  leases.set(locators[1].deviceId, { ...lease(locators[1]),
    requireCurrent: () => Promise.resolve(false) });
  assert.deepEqual(await stageF7PreacceptFanout(args), { status: 'unavailable' });
  leases.set(locators[1].deviceId, lease(locators[1]));
  assert.deepEqual(await stageF7PreacceptFanout(args), { status: 'staged', count: 2, terminal: false });
  const firstRead = await readStagedF7Fanout({ storage, scope, logicalId,
    requireCurrent: () => true, now: () => at + 301 });
  assert.deepEqual(firstRead.packets.map(packet => packet.submission), ['pending', 'pending']);
  assert.deepEqual(await stageF7PreacceptFanout({ ...args, newId: () => id(99) }),
    { status: 'already-staged', count: 2, terminal: false });
  const repeated = await readStagedF7Fanout({ storage, scope, logicalId,
    requireCurrent: () => true, now: () => at + 301 });
  assert.deepEqual(repeated.packets.map(packet => packet.ciphertext.toString('hex')),
    firstRead.packets.map(packet => packet.ciphertext.toString('hex')));
  const packet = firstRead.packets[0];
  assert.deepEqual(await markF7RelayAcknowledged({ storage, scope, logicalId,
    deviceId: packet.recipientDeviceId, envelopeId: packet.envelopeId,
    ciphertextDigest: createHash('sha256').update(packet.ciphertext).digest('hex') }),
  { status: 'recorded', terminal: false });
  assert.deepEqual((await listStagedF7Fanout({ storage, scope, requireCurrent: () => true,
    now: () => at + 301 }))[0].devices.map(item => item.submission),
  ['relay-acknowledged', 'pending']);
  leases.clear();
  const secondPacket = firstRead.packets[1];
  assert.deepEqual(await markF7RelayAcknowledged({ storage, scope, logicalId,
    deviceId: secondPacket.recipientDeviceId, envelopeId: secondPacket.envelopeId,
    ciphertextDigest: createHash('sha256').update(secondPacket.ciphertext).digest('hex') }),
  { status: 'recorded', terminal: false });
  assert.deepEqual(await stageF7PreacceptFanout({ ...args, logicalId: id(45) }),
    { status: 'unavailable' });
  const protectedBatch = { ...args, logicalId: id(46), acquireHolderLease: undefined,
    acquireHolderLeases: async () => locators.map(lease),
    requirePostCommitHost: async () => false };
  assert.deepEqual(await stageF7PreacceptFanout(protectedBatch),
    { status: 'staged-unconfirmed', count: 2, terminal: false });
  assert.deepEqual(await stageF7PreacceptFanout({ ...protectedBatch,
    requireProtectedRequest: async () => false }),
    { status: 'staged-unconfirmed', count: 2, terminal: false });
  const committedDespiteLostHostReply = await readStagedF7Fanout({ storage, scope,
    logicalId: id(46), requireCurrent: () => true, now: () => at + 301 });
  assert.equal(committedDespiteLostHostReply, null);
  assert.equal((await listStagedF7Fanout({ storage, scope, requireCurrent: () => true,
    now: () => at + 301 })).find(row => row.logicalId === id(46)).hostStatus, 'unconfirmed');
  let slowNow = at + 300;
  assert.deepEqual(await stageF7PreacceptFanout({ ...protectedBatch, logicalId: id(47),
    now: () => slowNow, acquireHolderLeases: async () => {
      slowNow += 5001;
      return locators.map(lease);
    } }), { status: 'unavailable' });
  assert.equal(await readStagedF7Fanout({ storage, scope, logicalId: id(47),
    requireCurrent: () => true, now: () => at + 301 }), null);
  let delayedNow = at + 300;
  assert.deepEqual(await stageF7PreacceptFanout({ ...protectedBatch, logicalId: id(48),
    now: () => delayedNow, requirePostCommitHost: async () => {
      delayedNow += 5001;
      return true;
    } }), { status: 'staged-unconfirmed', count: 2, terminal: false });
  const afterAck = await listStagedF7Fanout({ storage, scope, requireCurrent: () => true,
    now: () => at + 301 });
  assert.equal(afterAck.length, 3);
  assert.equal(afterAck[0].terminal, false);
  assert.deepEqual(afterAck[0].devices.map(item => item.submission),
    ['relay-acknowledged', 'relay-acknowledged']);
  for (const item of firstRead.packets) item.ciphertext.fill(0);
  for (const item of repeated.packets) item.ciphertext.fill(0);
});

test('F7 fanout rolls back all ciphertext when one holder encryption fails', async () => {
  const { request, record, transferred, route, first, second, device } = fixture();
  const storage = tx();
  for (const [who, head, chain, byte] of [
    [first, record.genesis.proof.rosterHead, record, 1],
    [second, transferred.transfers[0].intent.rosterHead, transferred, 2],
  ]) await saveVerifiedF7HolderLocatorFromTransaction(storage, { request, record: chain,
    route, device: device(who, head),
    preKeyProof: preKey(who, request.recipientProfileId, head, route, byte), nowMs: at + 200 });
  const scope = { localProfileId: request.senderProfileId, localDeviceId: id(20),
    peerProfileId: request.recipientProfileId, requestId: request.requestId,
    relayId: route.relayId, generationId: route.generationId };
  const head = digest(transferred.transfers[0].confirmation);
  let sealed = 0;
  const result = stageF7PreacceptFanout({ storage, scope, request, record: transferred,
    logicalId: id(44), kind: 'withdraw', proof: { version: 2, kind: 'withdraw' },
    requireProtectedRequest: async () => true,
    commitLocalEvent: async () => true,
    requireHostAudience: () => ({ status: 'verified', epoch: 2, head,
      historicalHolderDeviceIds: [first.deviceId, second.deviceId].sort() }),
    async acquireHolderLease({ locator }) { return { status: 'verified', deviceId: locator.deviceId,
      deviceKey: locator.deviceKey, signalPublicKey: locator.signalPublicKey, route: locator.route,
      decisionEpoch: 2, decisionHead: head, opaqueBearer: Buffer.alloc(32,
        locator.deviceId === first.deviceId ? 1 : 2).toString('base64url'),
      expiresAtMs: at + 5000, requireCurrent: () => true }; },
    async sealPacket() { if (++sealed === 2) throw new Error('second holder failed');
      return Buffer.from([3, 1]); }, requireCurrent: () => true,
    now: () => at + 300, newId: (() => { let n = 50; return () => id(n++); })() });
  await assert.rejects(result, /second holder failed/);
  assert.equal((await listStagedF7Fanout({ storage, scope, requireCurrent: () => true,
    now: () => at + 301 })).length, 0);
});

test('F7 qualified caller retains exact protected lease intent after lost issue response', async () => {
  const { request, record, transferred, route, first, second, device } = fixture();
  const storage = tx();
  for (const [who, head, chain, byte] of [
    [first, record.genesis.proof.rosterHead, record, 1],
    [second, transferred.transfers[0].intent.rosterHead, transferred, 2],
  ]) assert.equal((await saveVerifiedF7HolderLocatorFromTransaction(storage, { request,
    record: chain, route, device: device(who, head),
    preKeyProof: preKey(who, request.recipientProfileId, head, route, byte),
    nowMs: at + 200 })).status, 'recorded');
  const scope = { localProfileId: request.senderProfileId, localDeviceId: id(20),
    peerProfileId: request.recipientProfileId, requestId: request.requestId,
    relayId: route.relayId, generationId: route.generationId };
  const attempts = [];
  const mailbox = { supportsDecisionV7HolderLease: true,
    async issueFriendDecisionV7HolderCapabilities(input) {
      attempts.push(input);
      throw new Error('lost Host response');
    } };
  let retryNow = at + 300;
  let observedHead = { revision: 7, operation: id(87), digest: id(88) };
  const args = { storage, mailbox, scope, request, record: transferred,
    logicalId: id(73), kind: 'shorten', proof: {}, pinnedPublicKey: Buffer.alloc(32, 1),
    readVerifiedHostBasis: async () => ({ status: 'verified', head: observedHead,
      decision: { requesterId: scope.localProfileId, requestId: scope.requestId,
        friendRequestDigest: request.requestDigest, recipientId: scope.peerProfileId } }),
    verifyPostCommit: async () => false, requireProtectedRequest: async () => true,
    commitLocalEvent: async () => true, sealPacket: async () => Buffer.from([3, 1]),
    requireCurrent: () => true, now: () => retryNow };
  await assert.rejects(stageQualifiedF7PreacceptFanout(args), /lost Host response/);
  retryNow += 200;
  observedHead = { revision: 8, operation: id(89), digest: id(90) };
  await assert.rejects(stageQualifiedF7PreacceptFanout(args), /lost Host response/);
  assert.equal(attempts.length, 2);
  assert.deepEqual(attempts[0], attempts[1]);
  assert.equal(attempts[0].holderCapabilities.length, 2);
  assert.equal(await readStagedF7Fanout({ storage, scope, logicalId: args.logicalId,
    requireCurrent: () => true, now: () => at + 301 }), null);
});

test('F7 signed two-holder replay confirms saved ciphertext without resealing', async () => {
  const { request, record, transferred, route, first, second, device } = fixture();
  const storage = tx();
  for (const [who, head, chain, byte] of [
    [first, record.genesis.proof.rosterHead, record, 1],
    [second, transferred.transfers[0].intent.rosterHead, transferred, 2],
  ]) await saveVerifiedF7HolderLocatorFromTransaction(storage, { request, record: chain,
    route, device: device(who, head),
    preKeyProof: preKey(who, request.recipientProfileId, head, route, byte), nowMs: at + 200 });
  const scope = { localProfileId: request.senderProfileId, localDeviceId: id(20),
    peerProfileId: request.recipientProfileId, requestId: request.requestId,
    relayId: route.relayId, generationId: route.generationId };
  const issuer = generateKeyPairSync('ed25519');
  const pinnedPublicKey = issuer.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const hostScope = { project: 'pawtalk-012345abcdef', serverId: id(60).slice(0, 32),
    cutoverDigest: id(61), relayId: route.relayId, generationId: route.generationId };
  const originalHead = { revision: 7, operation: id(62), digest: id(63) };
  const successor = { revision: 8, operation: id(64), digest: id(65) };
  const lineage = { predecessorHead: { revision: 6, operation: id(66), digest: id(67) },
    transitionHead: originalHead, approvalDigest: id(68) };
  const decision = { requesterId: scope.localProfileId, requestId: scope.requestId,
    friendRequestDigest: request.requestDigest, recipientId: scope.peerProfileId,
    currentDeviceId: second.deviceId, epoch: 2,
    headDigest: digest(transferred.transfers[0].confirmation), phase: 'ACTIVE',
    pendingDigest: '', ackDigest: '', closedAtMs: 0 };
  const names = ['project', 'serverId', 'cutoverDigest', 'relayId', 'generationId'];
  const headNames = ['revision', 'operation', 'digest'];
  const decisionNames = ['requesterId', 'requestId', 'friendRequestDigest', 'recipientId',
    'currentDeviceId', 'epoch', 'headDigest', 'phase', 'pendingDigest', 'ackDigest', 'closedAtMs'];
  const holderNames = ['deviceId', 'deviceKey', 'rosterHead', 'signalPublicKey', 'grantCommitment'];
  const budget = { audienceCount: 2, maxCapabilitiesPerRequest: 7,
    maxEventsPerCapability: 16, maxEnvelopeBytes: 3072,
    maxReservedBytes: 1_048_576, maxCapabilityLifetimeMs: 900_000 };
  const budgetNames = Object.keys(budget);
  let observed = originalHead, attempts = 0, seals = 0, localCommits = 0, postOk = false,
    postCalls = 0, responseHead = successor, mutateHolder = false, nowMs = at + 301,
    savedLeases, savedInput, signatures = 0;
  const mailbox = { supportsDecisionV7HolderLease: true,
    async issueFriendDecisionV7HolderCapabilities(input) {
      attempts++;
      if (savedInput) assert.deepEqual(input, savedInput);
      else savedInput = input;
      const locators = await storage.transaction(txn => readCompleteF7HolderLocatorsFromTransaction(txn,
        { request, record: transferred, nowMs: at + 300 }));
      const leases = savedLeases ?? input.holderCapabilities.map((capability, index) => {
        const locator = locators[index];
        const holder = { deviceId: locator.deviceId, deviceKey: locator.deviceKey,
          rosterHead: locator.rosterHead, signalPublicKey: locator.signalPublicKey,
          grantCommitment: id(index + 70) };
        const lease = { schema: 1, scope: hostScope, head: originalHead, lineage,
          decision, holder, budget, capabilityDigest: createHash('sha256')
            .update(Buffer.from(capability.opaqueBearer, 'base64url')).digest('hex'),
          clientNonce: capability.clientNonce, issuedAtMs: at + 300,
          expiresAtMs: at + 10000,
          issuerKeyId: createHash('sha256').update(pinnedPublicKey).digest('hex'), signature: '' };
        const frame = ['pawtalk-friend-decision-holder-lease-v1',
          ...names.map(name => lease.scope[name]), ...headNames.map(name => String(lease.head[name])),
          ...[lineage.predecessorHead, lineage.transitionHead].flatMap(head =>
            headNames.map(name => String(head[name]))), lineage.approvalDigest,
          ...decisionNames.map(name => String(decision[name])),
          ...holderNames.map(name => holder[name]), ...budgetNames.map(name => String(budget[name])),
          lease.capabilityDigest, lease.clientNonce, String(lease.issuedAtMs),
          String(lease.expiresAtMs), lease.issuerKeyId];
        lease.signature = sign(null, signatureFrame(...frame), issuer.privateKey).toString('base64url');
        signatures++;
        return lease;
      });
      savedLeases ??= leases;
      observed = successor;
      if (attempts === 1) throw new Error('lost first response');
      return { status: 'unverified', leases: mutateHolder ? [
        { ...leases[0], holder: { ...leases[0].holder, rosterHead: id(99) } },
        ...leases.slice(1)] : leases, committedHead: responseHead };
    } };
  const args = { storage, mailbox, scope, request, record: transferred, logicalId: id(85),
    kind: 'shorten', proof: { version: 2, kind: 'shorten' }, pinnedPublicKey,
    readVerifiedHostBasis: async () => ({ status: 'verified', scope: hostScope,
      head: observed, lineage, decision }),
    verifyPostCommit: async input => (++postCalls === 1 || postOk) &&
      JSON.stringify(input.committedHead) === JSON.stringify(successor) &&
      JSON.stringify(observed) === JSON.stringify(successor),
    requireProtectedRequest: async () => localCommits === 0,
    commitLocalEvent: async () => { localCommits++; return true; },
    sealPacket: async () => { seals++; return Buffer.from([3, 1]); },
    requireCurrent: () => true, now: () => nowMs };
  await assert.rejects(stageQualifiedF7PreacceptFanout(args), /lost first response/);
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args),
    { status: 'staged-unconfirmed', count: 2, terminal: false });
  assert.equal(seals, 2);
  assert.equal(localCommits, 1);
  assert.equal(signatures, 2);
  postOk = true;
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args),
    { status: 'already-staged', count: 2, terminal: false });
  assert.equal(seals, 2);
  assert.equal(localCommits, 1);
  assert.equal((await readStagedF7Fanout({ storage, scope, logicalId: args.logicalId,
    requireCurrent: () => true, now: () => at + 302 })).packets.length, 2);
  observed = { ...successor, digest: id(98) };
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args), { status: 'unavailable' });
  observed = { ...successor, operation: id(97) };
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args), { status: 'unavailable' });
  observed = successor;
  responseHead = { ...successor, digest: id(96) };
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args), { status: 'unavailable' });
  responseHead = successor;
  mutateHolder = true;
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args), { status: 'unavailable' });
  mutateHolder = false;
  nowMs = at + 10001;
  assert.deepEqual(await stageQualifiedF7PreacceptFanout(args), { status: 'unavailable' });
  assert.equal(seals, 2);
});
