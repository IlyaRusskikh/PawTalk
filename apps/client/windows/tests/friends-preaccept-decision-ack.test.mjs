import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import ack from '../electron/friends-preaccept-decision-ack.cjs';
import state from '../electron/dm-transactional-state.cjs';
import choice from '../electron/friends-preaccept-requester-choice.cjs';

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
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common, nowMs: 900,
    verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }) })).status, 'malformed');
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common,
    intent: { ...intent, toDeviceId: id('2') },
    verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }) })).status, 'malformed');
  assert.equal((await ack.verifyPreacceptDecisionAck({ ...common,
    proof: { ...proof, predecessor: id('2') },
    verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }) })).status, 'malformed');

  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE records (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT');
  const connection = { begin() { db.exec('BEGIN IMMEDIATE'); }, commit() { db.exec('COMMIT'); },
    rollback() { db.exec('ROLLBACK'); },
    get(key) { const row = db.prepare('SELECT value FROM records WHERE key=?').get(key);
      return row ? Buffer.from(row.value) : null; },
    put(key, value, only) { db.prepare(only ? 'INSERT INTO records VALUES (?, ?)' :
      'INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, value); },
    remove(key) { db.prepare('DELETE FROM records WHERE key=?').run(key); }, close() { db.close(); } };
  const storage = new state.DMTransactionalState(connection, senderProfileId);
  try {
    let builds = 0;
    let activeHead = id('1');
    const withAuthorityLease = async (_expected, run) => run({ exclusive: true,
      current: () => ({ authoritative: true, head: activeHead, epoch: 1,
        intentDigest: proof.intentDigest }) });
    const input = { ...common, storage, requireCurrent: () => true,
      verifyIntent: () => ({ authoritative: true, head: id('1'), epoch: 1 }),
      withAuthorityLease,
      buildWire: () => { builds++; return Buffer.from('protected exact ACK wire'); } };
    assert.equal((await ack.commitPreacceptDecisionAck({ ...input,
      withAuthorityLease: undefined })).status, 'unavailable');
    assert.equal((await ack.commitPreacceptDecisionAck({ ...input,
      verifyIntent: () => { activeHead = id('2');
        return { authoritative: true, head: id('1'), epoch: 1 }; } })).status,
    'decision-head-unverified');
    assert.equal(builds, 0);
    activeHead = id('1');
    const first = await ack.commitPreacceptDecisionAck(input);
    assert.equal(first.status, 'committed');
    assert.deepEqual(first.wireBytes, Buffer.from('protected exact ACK wire'));
    assert.equal((await ack.commitPreacceptDecisionAck(input)).status, 'already-committed');
    assert.equal(builds, 1);
    assert.equal((await choice.commitRequesterChoice({ storage,
      scope: { localProfileId: senderProfileId, peerProfileId: request.recipientProfileId,
        requestId: request.requestId, requestDigest: request.requestDigest },
      kind: 'accept', epoch: 1, head: id('1'), proofDigest: id('a'),
      requireCurrent: () => true, buildWire: () => Buffer.from('late acceptance') })).status, 'conflict');
    assert.equal((await ack.commitPreacceptDecisionAck({ ...input,
      proof: { ...proof, toDeviceId: id('2') } })).status, 'malformed');
    const anotherRequest = { ...request, requestId: id('9') };
    const anotherIntent = { ...intent, scope: { ...intent.scope, requestId: id('9') } };
    const anotherPrepared = ack.preparePreacceptDecisionAck({ request: anotherRequest,
      intent: anotherIntent, issuedAtMs: 300 });
    const anotherProof = { ...anotherPrepared.proof,
      signature: sign(null, anotherPrepared.frame, keys.privateKey).toString('base64url') };
    const originalBuilds = builds;
    await assert.rejects(ack.commitPreacceptDecisionAck({ ...input, request: anotherRequest,
      intent: anotherIntent, proof: anotherProof,
      withAuthorityLease: async (_expected, run) => run({ exclusive: true,
        current: () => ({ authoritative: true, head: activeHead, epoch: 1,
          intentDigest: anotherProof.intentDigest }) }),
      buildWire: () => { activeHead = id('2'); builds++; return Buffer.from('rollback me'); } }),
    /Requester authority lost before commit/);
    assert.equal(builds, originalBuilds + 1);
    activeHead = id('1');
    assert.equal((await ack.commitPreacceptDecisionAck({ ...input, request: anotherRequest,
      intent: anotherIntent, proof: anotherProof,
      withAuthorityLease: async (_expected, run) => run({ exclusive: true,
        current: () => ({ authoritative: true, head: activeHead, epoch: 1,
          intentDigest: anotherProof.intentDigest }) }),
      buildWire: () => Buffer.from('valid after rollback') })).status, 'committed');
  } finally { await storage.close(); }
});
