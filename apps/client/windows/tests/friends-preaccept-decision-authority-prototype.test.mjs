import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import prototype from '../electron/friends-preaccept-decision-authority-prototype.cjs';
import decisionAck from '../electron/friends-preaccept-decision-ack.cjs';
import state from '../electron/dm-transactional-state.cjs';
import { signatureFrame } from '../../../../shared/framing.mjs';

const { DMTransactionalState } = state;
const { prepareShadowDecisionFrame, readShadowDecisionEpoch,
  recordShadowDecisionGenesis, stageShadowDecisionTransfer,
  applyShadowRequesterDecisionAck, applyShadowRequesterDecisionAckFromTransaction,
  confirmShadowDecisionTransfer,
  closeShadowDecisionEpoch, verifyShadowDecisionAccept } = prototype;
const id = character => character.repeat(64);
const at = 1_800_000_000_000;
const sender = generateKeyPairSync('ed25519');
const senderRoot = sender.publicKey.export({ format: 'jwk' }).x;
const senderProfileId = createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1',
  senderRoot)).digest('hex');
const scope = { localProfileId: id('a'), peerProfileId: senderProfileId,
  requestId: id('c'), requestDigest: id('d') };

function device() {
  const keys = generateKeyPairSync('ed25519');
  const deviceKey = keys.publicKey.export({ format: 'jwk' }).x;
  return { privateKey: keys.privateKey, deviceKey,
    deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}
function signed(kind, value, signer) {
  return { ...value, signature: sign(null, prepareShadowDecisionFrame(kind, value), signer.privateKey).toString('base64url') };
}
function openStore(file) {
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const get = db.prepare('SELECT value FROM records WHERE key=?');
  const put = db.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
  const insert = db.prepare('INSERT INTO records VALUES (?, ?)');
  return new DMTransactionalState({
    begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); }, rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = get.get(key); return row ? Buffer.from(row.value) : null; },
    put(key, value, only) { (only ? insert : put).run(key, value); },
    remove(key) { db.prepare('DELETE FROM records WHERE key=?').run(key); }, close() { db.close(); },
  }, scope.localProfileId);
}

test('shadow decision epochs persist handoff intent, fence the former holder and survive restart', async t => {
  const home = mkdtempSync(join(tmpdir(), 'pawtalk-preaccept-authority-'));
  const file = join(home, 'protected-state.sqlite');
  let storage = openStore(file);
  t.after(async () => { await storage.close(); rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });
  const first = device();
  const next = device();
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: scope.requestId, requestDigest: scope.requestDigest,
    senderProfileId: scope.peerProfileId, recipientProfileId: scope.localProfileId,
    senderRoot,
    recipientDeviceId: first.deviceId, recipientDeviceKey: first.deviceKey,
    issuedAtMs: at, expiresAtMs: at + 60_000 };
  const common = { storage, scope, requireCurrent: () => true, now: () => at + 3 };
  const genesis = signed('genesis', { version: 1, scope, holderDeviceId: first.deviceId,
    holderDeviceKey: first.deviceKey, rosterHead: id('e'), issuedAtMs: at,
    expiresAtMs: at + 60_000 }, first);
  assert.equal((await recordShadowDecisionGenesis({ ...common, input: genesis })).phase, 'active');
  assert.equal((await recordShadowDecisionGenesis({ ...common, input: genesis })).status, 'already-recorded');
  const initial = await readShadowDecisionEpoch({ storage, scope });
  assert.deepEqual(initial, { phase: 'active', epoch: 1,
    holderDeviceId: first.deviceId, head: createHash('sha256').update(JSON.stringify(genesis)).digest('hex'),
    authoritative: false });
  const firstAccept = signed('accept', { version: 1, scope, epoch: 1,
    deviceId: first.deviceId, decisionHead: initial.head, resolutionDigest: id('9'),
    issuedAtMs: at + 1 }, first);
  assert.deepEqual(await verifyShadowDecisionAccept({ storage, scope, input: firstAccept,
    resolutionDigest: id('9'), now: () => at + 3 }),
  { bound: true, epoch: 1, deviceId: first.deviceId, authoritative: false });
  const intent = signed('transfer', { version: 1, scope, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: first.deviceId, toDeviceId: next.deviceId, toDeviceKey: next.deviceKey,
    rosterHead: id('f'), predecessor: initial.head, issuedAtMs: at + 1,
    expiresAtMs: at + 50_000 }, first);
  assert.equal((await stageShadowDecisionTransfer({ ...common, input: intent })).phase, 'transferring');
  assert.equal((await stageShadowDecisionTransfer({ ...common, input: intent })).status, 'already-recorded');
  const pending = await readShadowDecisionEpoch({ storage, scope });
  assert.equal(pending.phase, 'transferring');
  assert.equal(pending.authoritative, false);
  assert.equal(await verifyShadowDecisionAccept({ storage, scope, input: firstAccept,
    resolutionDigest: id('9'), now: () => at + 3 }), null);
  const formerClose = signed('close', { version: 1, scope, epoch: 1,
    deviceId: first.deviceId, predecessor: initial.head, issuedAtMs: at + 2 }, first);
  assert.equal((await closeShadowDecisionEpoch({ ...common, input: formerClose })).status, 'invalid');
  await storage.close();
  storage = openStore(file);
  common.storage = storage;
  assert.equal((await readShadowDecisionEpoch({ storage, scope })).phase, 'transferring');
  const prepared = decisionAck.preparePreacceptDecisionAck({ request, intent, issuedAtMs: at + 2 });
  const requesterAck = { ...prepared.proof,
    signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  const confirmation = signed('confirm', { version: 1, scope,
    transferDigest: createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
    requesterAckDigest: createHash('sha256').update(JSON.stringify(requesterAck)).digest('hex'),
    deviceId: next.deviceId, issuedAtMs: at + 2 }, next);
  assert.equal((await confirmShadowDecisionTransfer({ ...common, request, input: confirmation })).status, 'invalid');
  assert.equal((await applyShadowRequesterDecisionAck({ ...common, request,
    input: { ...requesterAck, toDeviceId: first.deviceId } })).status, 'invalid');
  assert.equal((await applyShadowRequesterDecisionAck({ ...common,
    request: { ...request, requestId: id('1') }, input: requesterAck })).status, 'invalid');
  await assert.rejects(storage.transaction(async tx => {
    assert.equal((await applyShadowRequesterDecisionAckFromTransaction(tx, {
      scope, request, proof: requesterAck, nowMs: at + 3 })).status, 'recorded');
    throw new Error('Signal receive rollback');
  }), /Signal receive rollback/);
  assert.equal((await confirmShadowDecisionTransfer({ ...common, request, input: confirmation })).status, 'invalid');
  assert.equal((await applyShadowRequesterDecisionAck({ ...common, request, input: requesterAck })).status, 'recorded');
  assert.equal((await applyShadowRequesterDecisionAck({ ...common, request, input: requesterAck })).status, 'already-recorded');
  await storage.close();
  storage = openStore(file);
  common.storage = storage;
  assert.equal((await confirmShadowDecisionTransfer({ ...common, request, input: confirmation })).phase, 'active');
  assert.equal((await confirmShadowDecisionTransfer({ ...common, request, input: confirmation })).status, 'already-recorded');
  const successor = await readShadowDecisionEpoch({ storage, scope });
  assert.equal(successor.holderDeviceId, next.deviceId);
  assert.equal(successor.epoch, 2);
  const nextAccept = signed('accept', { version: 1, scope, epoch: 2,
    deviceId: next.deviceId, decisionHead: successor.head, resolutionDigest: id('9'),
    issuedAtMs: at + 3 }, next);
  assert.deepEqual(await verifyShadowDecisionAccept({ storage, scope, request, input: nextAccept,
    resolutionDigest: id('9'), now: () => at + 3 }),
  { bound: true, epoch: 2, deviceId: next.deviceId, authoritative: false });
  assert.equal(await verifyShadowDecisionAccept({ storage, scope,
    request: { ...request, requestDigest: id('1') }, input: nextAccept,
    resolutionDigest: id('9'), now: () => at + 3 }), null);
  assert.equal(await verifyShadowDecisionAccept({ storage, scope, request, input: firstAccept,
    resolutionDigest: id('9'), now: () => at + 3 }), null);
  assert.equal((await stageShadowDecisionTransfer({ ...common, input: intent })).status, 'invalid');
  const closure = signed('close', { version: 1, scope, epoch: 2,
    deviceId: next.deviceId, predecessor: successor.head, issuedAtMs: at + 3 }, next);
  assert.equal((await closeShadowDecisionEpoch({ ...common, input: closure })).phase, 'closed');
  assert.equal((await closeShadowDecisionEpoch({ ...common, input: closure })).status, 'already-recorded');
  assert.equal((await readShadowDecisionEpoch({ storage, scope })).authoritative, false);
  assert.equal(await verifyShadowDecisionAccept({ storage, scope, input: nextAccept,
    resolutionDigest: id('9'), now: () => at + 3 }), null);
});

test('shadow transfer rejects tampered signatures and fails closed at protected commit boundary', async () => {
  const storage = openStore(':memory:');
  try {
    const first = device(), next = device();
    const common = { storage, scope, requireCurrent: () => true, now: () => at + 3 };
    const genesis = signed('genesis', { version: 1, scope, holderDeviceId: first.deviceId,
      holderDeviceKey: first.deviceKey, rosterHead: id('e'), issuedAtMs: at,
      expiresAtMs: at + 60_000 }, first);
    await recordShadowDecisionGenesis({ ...common, input: genesis });
    const initial = await readShadowDecisionEpoch({ storage, scope });
    const intent = signed('transfer', { version: 1, scope, fromEpoch: 1, toEpoch: 2,
      fromDeviceId: first.deviceId, toDeviceId: next.deviceId, toDeviceKey: next.deviceKey,
      rosterHead: id('f'), predecessor: initial.head, issuedAtMs: at + 1,
      expiresAtMs: at + 50_000 }, first);
    assert.equal((await stageShadowDecisionTransfer({ ...common,
      input: { ...intent, toDeviceId: id('1') } })).status, 'invalid');
    let current = true;
    const interrupted = { transaction(work, beforeCommit) {
      return storage.transaction(work, () => { current = false; beforeCommit(); });
    } };
    await assert.rejects(stageShadowDecisionTransfer({ ...common, storage: interrupted,
      requireCurrent: () => current, input: intent }), /authority lost before commit/);
    assert.equal((await readShadowDecisionEpoch({ storage, scope })).phase, 'active');
  } finally { await storage.close(); }
});

test('portable decision chain binds v2 request and never claims complete audience', () => {
  const first = device();
  const request = { version: 2, decisionFloor: 'decision-epoch-v2',
    requestId: scope.requestId, requestDigest: scope.requestDigest,
    senderProfileId: scope.peerProfileId, recipientProfileId: scope.localProfileId,
    senderRoot,
    recipientDeviceId: first.deviceId, recipientDeviceKey: first.deviceKey,
    issuedAtMs: at, expiresAtMs: at + 60_000 };
  const genesis = signed('genesis', { version: 1, scope,
    holderDeviceId: first.deviceId, holderDeviceKey: first.deviceKey,
    rosterHead: id('e'), issuedAtMs: at, expiresAtMs: at + 60_000 }, first);
  const record = { version: 1, scope, genesis, transfers: [], pending: null, closure: null };
  const checked = prototype.inspectShadowDecisionChainForRequest({ request, record });
  assert.equal(checked?.phase, 'active');
  assert.equal(checked?.authoritative, false);
  assert.equal(prototype.inspectShadowDecisionChainForRequest({ request: { ...request,
    recipientDeviceId: id('f') }, record }), null);
  assert.equal(prototype.inspectShadowDecisionChainForRequest({ request: { ...request,
    version: 1 }, record }), null);
  assert.equal(prototype.inspectShadowDecisionChainForRequest({ request,
    record: { ...record, genesis: { ...genesis, rosterHead: id('f') } } }), null);
});
