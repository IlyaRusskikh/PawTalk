import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readdir, rm, rmdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { CredentialStore } = require('../electron/credentials.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');

function keys() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicKey: publicKey.export({ format: 'jwk' }).x };
}

function writer(id) {
  return { id: id.repeat(32), ...keys() };
}

const checksum = (bytes, signature) =>
  createHash('sha256').update(bytes).update(Buffer.from(signature, 'base64url')).digest('hex');

function authorize(root, signer, after = null) {
  const approval = {
    writerDevice: signer.id, writerKey: signer.publicKey, afterRevision: after?.record.revision ?? 0,
    afterDigest: after?.digest ?? null, formerAuthority: after?.authorityId ?? null, validUntilMs: 2000,
  };
  const frame = signatureFrame('pawtalk-friends-roster-writer-prototype-v1', root.publicKey,
    approval.writerDevice, approval.writerKey, String(approval.afterRevision), approval.afterDigest ?? '',
    approval.formerAuthority ?? '', String(approval.validUntilMs));
  approval.signature = sign(null, frame, root.privateKey).toString('base64url');
  return { approval, authorityId: checksum(frame, approval.signature) };
}

function roster(root, signer, authorization, previous = null, options = {}) {
  const { approval, authorityId } = authorization;
  const record = {
    revision: (previous?.record.revision ?? 0) + 1, predecessor: previous?.digest ?? null,
    expiresAtMs: 1000, devices: [signer.id], ...options,
  };
  const frame = signatureFrame('pawtalk-friends-roster-prototype-v1', root.publicKey, authorityId,
    String(record.revision), record.predecessor ?? '', String(record.expiresAtMs), ...record.devices);
  record.signature = sign(null, frame, signer.privateKey).toString('base64url');
  return { approval, authorityId, record, digest: checksum(frame, record.signature) };
}

async function fixture(t) {
  const directory = await mkdtemp(path.join(tmpdir(), 'pawtalk-roster-reader-'));
  t.after(async () => {
    for (const filename of await readdir(directory)) await rm(path.join(directory, filename), { force: true });
    await rmdir(directory);
  });
  const root = keys();
  const first = writer('1');
  const next = writer('2');
  const firstApproval = authorize(root, first);
  const genesis = roster(root, first, firstApproval);
  const nextApproval = authorize(root, next, genesis);
  const transferred = roster(root, next, nextApproval, genesis);
  const direct = roster(root, first, firstApproval, genesis);
  const scope = { localProfileId: 'a'.repeat(64), pinnedRoot: root.publicKey };

  // Actual CredentialStore files with a synthetic encryption adapter. The
  // proof and signature operations use real Node Ed25519 keys.
  const makeStore = () => new DMRosterCheckpointStore(new CredentialStore(directory, {
    isEncryptionAvailable: async () => true,
    encryptString: async value => Buffer.from(value, 'utf8'),
    decryptString: async value => value.toString('utf8'),
  }));
  const store = makeStore();
  const reader = new DMRosterReader(store);
  const observe = (proof, headProof, predecessorProof, nowMs = 100) => reader.observe({
    ...scope, proof, headProof, predecessorProof, nowMs,
  });
  return { root, first, next, firstApproval, nextApproval, genesis, transferred, direct, scope, store, makeStore, observe };
}

test('records a real signed observation and reopens the exact proof without asserting freshness', async t => {
  const f = await fixture(t);
  const initial = await f.observe(f.genesis);
  assert.deepEqual(initial, {
    decision: 'accepted',
    head: { root: f.scope.pinnedRoot, revision: 1, digest: f.genesis.digest },
    deviceIds: [f.first.id],
    signedWindow: 'open',
    freshness: 'unproven',
  });
  const reopened = new DMRosterReader(f.makeStore());
  const reobservation = await reopened.observe({ ...f.scope, proof: f.genesis, headProof: f.genesis, nowMs: 100 });
  assert.deepEqual(reobservation, { ...initial, decision: 'unchanged' });
  assert.equal(Object.isFrozen(reobservation.deviceIds), true);
});

test('rejects unsigned or tampered proofs and any wrong root without anchoring them', async t => {
  const f = await fixture(t);
  const replacementRoot = keys();
  const replacement = roster(replacementRoot, f.first, authorize(replacementRoot, f.first));
  for (const invalid of [
    replacement,
    { ...f.genesis, record: { ...f.genesis.record, devices: [f.first.id, f.next.id] } },
    { ...f.genesis, record: { ...f.genesis.record, signature: Buffer.alloc(64).toString('base64url') } },
    { ...f.genesis, approval: { ...f.genesis.approval, validUntilMs: 3000 } },
    { ...f.genesis, record: { ...f.genesis.record, devices: Array(11).fill(f.first.id) } },
  ]) {
    assert.deepEqual(await f.observe(invalid), { decision: 'invalid-proof' });
    assert.equal(await f.store.load(f.scope), null);
  }
});

test('requires the exact durable proof and keeps an ancestry gap unaccepted', async t => {
  const f = await fixture(t);
  await f.observe(f.genesis);
  assert.deepEqual(await f.observe(f.direct), { decision: 'missing-authority-proof' });
  assert.deepEqual(await f.observe(f.direct, f.transferred), { decision: 'missing-authority-proof' });
  const gap = roster(f.root, f.first, f.firstApproval, f.direct);
  assert.deepEqual(await f.observe(gap, f.genesis), { decision: 'missing-ancestry' });
  assert.equal((await f.store.load(f.scope)).head.digest, f.genesis.digest);
  assert.equal((await f.observe(f.direct, f.genesis)).decision, 'accepted');
  assert.equal((await f.observe(gap, f.direct)).decision, 'accepted');
});

test('accepts a transfer anchored to the current head and denies the outgoing writer afterwards', async t => {
  const f = await fixture(t);
  await f.observe(f.genesis);
  const alternateGenesis = roster(f.root, f.first, f.firstApproval, null, { devices: [f.first.id, f.next.id] });
  const wrongAnchor = roster(f.root, f.next, authorize(f.root, f.next, alternateGenesis), alternateGenesis);
  assert.deepEqual(await f.observe(wrongAnchor, f.genesis), { decision: 'writer-transfer-unproven' });

  assert.equal((await f.observe(f.transferred, f.genesis)).decision, 'accepted');
  const outgoing = roster(f.root, f.first, f.firstApproval, f.transferred);
  assert.deepEqual(await f.observe(outgoing, f.transferred), { decision: 'writer-transfer-unproven' });
  assert.equal((await f.store.load(f.scope)).quarantined, false);
  const current = roster(f.root, f.next, f.nextApproval, f.transferred);
  assert.equal((await f.observe(current, f.transferred)).decision, 'accepted');
});

test('requires an exact signed predecessor before quarantining a transfer fork in either arrival order', async t => {
  for (const reverse of [false, true]) {
    const f = await fixture(t);
    await f.observe(f.genesis);
    const [first, conflicting] = reverse ? [f.transferred, f.direct] : [f.direct, f.transferred];
    assert.equal((await f.observe(first, f.genesis)).decision, 'accepted');
    assert.deepEqual(await f.observe(conflicting, first), { decision: 'missing-authority-proof' });
    assert.deepEqual(await f.observe(conflicting, first, conflicting), { decision: 'missing-authority-proof' });
    assert.equal((await f.store.load(f.scope)).quarantined, false);

    assert.deepEqual(await f.observe(conflicting, first, f.genesis), { decision: 'conflict' });
    const reopened = f.makeStore();
    assert.equal((await reopened.load(f.scope)).head.digest, first.digest);
    assert.equal((await reopened.load(f.scope)).quarantined, true);
    assert.deepEqual(await new DMRosterReader(reopened).observe({
      ...f.scope, proof: first, headProof: first, nowMs: 100,
    }), { decision: 'quarantined' });
  }
});

test('checks signed expiry separately from historical conflict evidence', async t => {
  const f = await fixture(t);
  const expiredGenesis = roster(f.root, f.first, f.firstApproval, null, { expiresAtMs: 100 });
  assert.deepEqual(await f.observe(expiredGenesis, null, null, 100), { decision: 'expired' });
  assert.equal(await f.store.load(f.scope), null);

  await f.observe(f.genesis);
  const expiredSuccessor = roster(f.root, f.first, f.firstApproval, f.genesis, { expiresAtMs: 100 });
  assert.deepEqual(await f.observe(expiredSuccessor, f.genesis, null, 100), { decision: 'expired' });
  assert.equal((await f.store.load(f.scope)).head.digest, f.genesis.digest);
  assert.deepEqual(await f.observe(expiredGenesis, f.genesis, null, 100), { decision: 'conflict' });
  assert.equal((await f.store.load(f.scope)).quarantined, true);
});

test('rejects a stale authority decision when a transfer commits after loading the earlier floor', async t => {
  const f = await fixture(t);
  await f.observe(f.genesis);
  const loaded = Promise.withResolvers();
  const unblock = Promise.withResolvers();
  const delayed = new DMRosterReader({
    async load(scope) {
      const old = await f.store.load(scope);
      loaded.resolve();
      await unblock.promise;
      return old;
    },
    observeVerified(input) { return f.store.observeVerified(input); },
  });
  const inFlight = delayed.observe({ ...f.scope, proof: f.direct, headProof: f.genesis, nowMs: 100 });
  await loaded.promise;
  try {
    assert.equal((await f.observe(f.transferred, f.genesis)).decision, 'accepted');
  } finally {
    unblock.resolve();
  }
  assert.deepEqual(await inFlight, { decision: 'stale-base' });
  assert.deepEqual(await f.store.load(f.scope), {
    head: { root: f.scope.pinnedRoot, revision: 2, digest: f.transferred.digest },
    quarantined: false,
  });
});

test('stale compare-and-set carries the quarantine bit and cannot accept a same-head replay', async t => {
  const f = await fixture(t);
  await f.observe(f.genesis);
  const before = await f.store.load(f.scope);
  const fork = roster(f.root, f.first, f.firstApproval, null, { devices: [f.first.id, f.next.id] });
  assert.deepEqual(await f.observe(fork, f.genesis), { decision: 'conflict' });
  const outcome = await f.store.observeVerified({
    ...f.scope,
    expectedPrevious: before,
    checkpoint: { root: f.scope.pinnedRoot, revision: 1, digest: f.genesis.digest, predecessor: null },
  });
  assert.deepEqual(outcome, { decision: 'stale-base' });
  assert.equal((await f.store.load(f.scope)).quarantined, true);
});
