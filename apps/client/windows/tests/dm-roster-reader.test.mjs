import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readdir, rm, rmdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import { friendsRosterWriterFrame, friendsRosterRecordFrame } from '../../../../shared/friends-device-roster.mjs';
import { maximumRosterChainProofs } from '../../../../shared/dm-roster-checkpoint.mjs';

const require = createRequire(import.meta.url);
const { CredentialStore } = require('../electron/credentials.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader, readSignedRosterDevice } = require('../electron/dm-roster-reader.cjs');
const { readTrustedFriendsDevice } = require('../electron/friends-trusted-device.cjs');

function keys() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { privateKey, publicKey: publicKey.export({ format: 'jwk' }).x };
}

function writer(id) {
  return { id: id.repeat(32), ...keys() };
}

const checksum = (bytes, signature) =>
  createHash('sha256').update(bytes).update(Buffer.from(signature, 'base64url')).digest('hex');

function deviceEntry(signer) {
  return {
    deviceId: createHash('sha256').update(Buffer.from(signer.publicKey, 'base64url')).digest('hex'),
    deviceKey: signer.publicKey,
  };
}

function authorizeV2(root, device, after = null) {
  const approval = {
    writerDevice: device.deviceId, writerKey: device.deviceKey, afterRevision: after?.record.revision ?? 0,
    afterDigest: after?.digest ?? null, formerAuthority: after?.authorityId ?? null, validUntilMs: 2000,
  };
  const frame = friendsRosterWriterFrame(root.publicKey, approval);
  approval.signature = sign(null, frame, root.privateKey).toString('base64url');
  return { approval, authorityId: checksum(frame, approval.signature) };
}

function rosterV2(root, signer, authorization, previous = null, devices = [deviceEntry(signer)], expiresAtMs = 1000) {
  const { approval, authorityId } = authorization;
  const record = {
    revision: (previous?.record.revision ?? 0) + 1, predecessor: previous?.digest ?? null,
    expiresAtMs, devices,
  };
  const frame = friendsRosterRecordFrame(root.publicKey, authorityId, record);
  record.signature = sign(null, frame, signer.privateKey).toString('base64url');
  return { version: 2, root: root.publicKey, approval, authorityId, record, digest: checksum(frame, record.signature) };
}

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
  const makeCredentials = () => new CredentialStore(directory, {
    isEncryptionAvailable: async () => true,
    encryptString: async value => Buffer.from(value, 'utf8'),
    decryptString: async value => value.toString('utf8'),
  });
  const credentials = makeCredentials();
  const makeStore = () => new DMRosterCheckpointStore(makeCredentials());
  const makeSiblingStore = () => new DMRosterCheckpointStore(credentials);
  const store = makeSiblingStore();
  const reader = new DMRosterReader(store);
  const observe = (proof, headProof, predecessorProof, nowMs = 100) => reader.observe({
    ...scope, proof, headProof, predecessorProof, nowMs,
  });
  return { root, first, next, firstApproval, nextApproval, genesis, transferred, direct, scope, store, makeStore, makeSiblingStore, observe };
}

test('a verified observation cannot persist after its caller retires the commit authority', async t => {
  const f = await fixture(t);
  const reader = new DMRosterReader(f.store);
  const input = { ...f.scope, proof: f.genesis, nowMs: 100 };
  const withCommit = t.mock.fn(() => false);
  assert.equal((await reader.observe({ ...input, withCommit })).decision, 'scope-lost');
  assert.equal(withCommit.mock.callCount(), 1);
  assert.equal(await f.store.load(f.scope), null);
  assert.equal((await reader.observe({ ...input, withCommit: commit => commit() })).decision, 'accepted');
  assert.equal((await f.store.load(f.scope)).head.digest, f.genesis.digest);
});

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

test('returns the current signed v2 proof across protected credential reopen and rejects quarantine', async t => {
  const f = await fixture(t);
  const authority = authorizeV2(f.root, deviceEntry(f.first));
  const initial = rosterV2(f.root, f.first, authority);
  const next = rosterV2(f.root, f.first, authority, initial, [deviceEntry(f.first)], 1200);
  const fork = rosterV2(f.root, f.first, authority, initial, [deviceEntry(f.first)], 1199);
  const scope = { ...f.scope, nowMs: 100 };
  assert.equal((await f.observe({ ...initial, unrelated: 'not signed' })).decision, 'accepted');
  const reopened = new DMRosterReader(f.makeStore());
  const saved = await reopened.readStoredProof(scope);
  assert.deepEqual(Object.keys(saved), ['version', 'root', 'approval', 'record']);
  assert.deepEqual(saved.record, initial.record);
  assert.equal(await reopened.readStoredProof({ ...scope, nowMs: initial.record.expiresAtMs }), null);
  assert.equal((await reopened.observe({ ...scope, proof: next, headProof: saved })).decision, 'accepted');
  assert.deepEqual((await new DMRosterReader(f.makeStore()).readStoredProof(scope)).record, next.record);
  assert.equal((await reopened.observe({ ...scope, proof: fork, headProof: next })).decision, 'conflict');
  assert.equal(await new DMRosterReader(f.makeStore()).readStoredProof(scope), null);
});

test('proves the same device on a signed catch-up through writer transfer after protected store reopen', async t => {
  const f = await fixture(t);
  const original = deviceEntry(f.first);
  const successor = deviceEntry(f.next);
  const both = [original, successor].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const authority = authorizeV2(f.root, original);
  const initial = rosterV2(f.root, f.first, authority, null, [original], 150);
  const second = rosterV2(f.root, f.first, authority, initial, both, 200);
  const transferred = rosterV2(f.root, f.next, authorizeV2(f.root, successor, second), second, both);
  assert.equal((await f.observe(initial)).decision, 'accepted');
  const writer = new DMRosterReader(f.makeSiblingStore());
  assert.equal((await writer.observeChain({ ...f.scope, proof: transferred, chain: [initial, second], nowMs: 500 })).decision, 'accepted');

  const reader = new DMRosterReader(f.makeStore());
  const query = { ...f.scope, deviceId: original.deviceId,
    previousHead: initial.digest, currentHead: transferred.digest, nowMs: 500 };
  const expected = { ...original, rosterHead: transferred.digest, expiresAtMs: 1000, revision: 3 };
  assert.deepEqual(await reader.readRetainedDevice(query), expected);
  assert.deepEqual(await reader.readRetainedDevice({ ...query, previousHead: transferred.digest }), expected);
  assert.equal(await reader.readRetainedDevice({ ...query, deviceId: successor.deviceId }), null);
  assert.equal(await reader.readRetainedDevice({ ...query, currentHead: second.digest }), null);
  assert.equal(await reader.readRetainedDevice({ ...query, previousHead: 'b'.repeat(64) }), null);
  assert.equal(await reader.readRetainedDevice({ ...query, nowMs: expected.expiresAtMs }), null);
  assert.equal(await reader.readRetainedDevice({ ...query, localProfileId: 'b'.repeat(64) }), null);
  assert.equal(await reader.readRetainedDevice({ ...query, pinnedRoot: keys().publicKey }), null);
});

test('denies retention when the same key disappeared in an intervening roster or the history signature fails', async t => {
  const f = await fixture(t);
  const signer = deviceEntry(f.first);
  const peer = deviceEntry(f.next);
  const both = [signer, peer].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const authority = authorizeV2(f.root, signer);
  const initial = rosterV2(f.root, f.first, authority, null, both);
  const removed = rosterV2(f.root, f.first, authority, initial, [signer]);
  const readded = rosterV2(f.root, f.first, authority, removed, both);
  assert.equal((await f.observe(initial)).decision, 'accepted');
  assert.equal((await f.observe(removed, initial)).decision, 'accepted');
  assert.equal((await f.observe(readded, removed)).decision, 'accepted');
  const reader = new DMRosterReader(f.makeStore());
  const query = { ...f.scope, deviceId: peer.deviceId,
    previousHead: initial.digest, currentHead: readded.digest, nowMs: 100 };
  assert.equal(await reader.readRetainedDevice(query), null);
  assert.ok(await reader.readRetainedDevice({ ...query, previousHead: readded.digest }));

  const tampered = new DMRosterReader({
    useCurrentProof: (scope, action) => f.store.useCurrentProof(scope, (state, proof, history) => {
      const changed = { ...history[1], record: { ...history[1].record, signature: Buffer.alloc(64).toString('base64url') } };
      return action(state, proof, [history[0], changed]);
    }),
  });
  assert.equal(await tampered.readRetainedDevice({ ...query, deviceId: signer.deviceId }), null);
  assert.ok(await reader.readRetainedDevice({ ...query, deviceId: signer.deviceId }));
  const fork = rosterV2(f.root, f.first, authority, removed, [signer]);
  assert.equal((await f.observe(fork, readded)).decision, 'conflict');
  assert.equal(await reader.readRetainedDevice({ ...query, previousHead: readded.digest }), null);
});

test('retention uses the signed predecessor stored before advance and keeps only the latest bounded history', async t => {
  const f = await fixture(t);
  const signer = deviceEntry(f.first);
  const authority = authorizeV2(f.root, signer);
  const signed = [rosterV2(f.root, f.first, authority)];
  for (let index = 0; index <= maximumRosterChainProofs + 1; index++) {
    signed.push(rosterV2(f.root, f.first, authority, signed.at(-1)));
  }
  const initial = signed[0];
  const reader = new DMRosterReader(f.makeSiblingStore());
  await f.store.observeVerified({ ...f.scope, checkpoint: {
    root: f.scope.pinnedRoot, revision: 1, digest: initial.digest, predecessor: null,
  } });
  const terminal = signed[maximumRosterChainProofs];
  const chain = signed.slice(0, maximumRosterChainProofs);
  assert.equal((await reader.observeChain({ ...f.scope, proof: terminal, chain, nowMs: 100 })).decision, 'accepted');
  const query = { ...f.scope, deviceId: signer.deviceId,
    previousHead: initial.digest, currentHead: terminal.digest, nowMs: 100 };
  assert.equal(await reader.readRetainedDevice(query), null);
  assert.ok(await reader.readRetainedDevice({ ...query, previousHead: signed[1].digest }));
  for (let index = maximumRosterChainProofs; index < signed.length - 1; index++) {
    assert.equal((await f.observe(signed[index + 1], signed[index])).decision, 'accepted');
  }
  const reopened = new DMRosterReader(f.makeStore());
  const latest = { ...query, currentHead: signed.at(-1).digest };
  assert.equal(await reopened.readRetainedDevice({ ...latest, previousHead: signed[1].digest }), null);
  assert.ok(await reopened.readRetainedDevice({ ...latest, previousHead: signed[2].digest }));
  await f.makeStore().useCurrentProof(f.scope, (_state, _proof, history) => {
    assert.equal(history.length, maximumRosterChainProofs);
  });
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

test('v2 frames include the separate domains, canonical count and ordered device ID/key pairs', async t => {
  const f = await fixture(t);
  const devices = [deviceEntry(f.first), deviceEntry(f.next)].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const auth = authorizeV2(f.root, deviceEntry(f.first));
  const proof = rosterV2(f.root, f.first, auth, null, devices);
  assert.deepEqual(friendsRosterWriterFrame(f.root.publicKey, auth.approval), signatureFrame(
    'pawtalk-friends-roster-writer-prototype-v2', f.root.publicKey,
    auth.approval.writerDevice, auth.approval.writerKey, '0', '', '', '2000',
  ));
  assert.deepEqual(friendsRosterRecordFrame(f.root.publicKey, auth.authorityId, proof.record), signatureFrame(
    'pawtalk-friends-roster-prototype-v2', f.root.publicKey, auth.authorityId, '1', '', '1000', '2',
    devices[0].deviceId, devices[0].deviceKey, devices[1].deviceId, devices[1].deviceKey,
  ));

  const result = await f.observe(proof);
  assert.deepEqual(result, {
    decision: 'accepted', version: 2,
    head: { root: f.scope.pinnedRoot, revision: 1, digest: proof.digest },
    deviceIds: devices.map(device => device.deviceId), devices,
    signedWindow: 'open', freshness: 'unproven',
  });
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.deviceIds), true);
  assert.equal(Object.isFrozen(result.devices), true);
  assert.equal(result.devices.every(Object.isFrozen), true);
  devices[0].deviceKey = keys().publicKey;
  assert.notEqual(result.devices[0].deviceKey, devices[0].deviceKey, 'a later mutation cannot replace the verified key');
});

test('v2 rejects mismatched or unsigned device keys and malformed device order without advancing the floor', async t => {
  const f = await fixture(t);
  const first = deviceEntry(f.first);
  const next = deviceEntry(f.next);
  const replacement = deviceEntry(keys());
  const auth = authorizeV2(f.root, first);
  const order = devices => devices.sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const signed = rosterV2(f.root, f.first, auth, null, order([first, next]));
  for (const proof of [
    { ...signed, version: 3 },
    { ...signed, version: 1 },
    { ...signed, record: { ...signed.record, devices: order([first, replacement]) } },
    rosterV2(f.root, f.first, authorizeV2(f.root, { ...first, deviceId: next.deviceId }), null, [next]),
    rosterV2(f.root, f.first, auth, null, [next]),
    rosterV2(f.root, f.first, auth, null, [first, first]),
    rosterV2(f.root, f.first, auth, null, [...signed.record.devices].reverse()),
    rosterV2(f.root, f.first, auth, null, order([first, { ...next, deviceKey: first.deviceKey }])),
    rosterV2(f.root, f.first, auth, null, order([first, { ...next, deviceKey: next.deviceKey + '=' }])),
    rosterV2(f.root, f.first, auth, null, order([first, deviceEntry({ publicKey: 'A'.repeat(43) })])),
  ]) {
    assert.deepEqual(await f.observe(proof), { decision: 'invalid-proof' });
    assert.equal(await f.store.load(f.scope), null);
  }
});

test('v2 requires explicit transfer from a v1 checkpoint and preserves writer authority transitions', async t => {
  const f = await fixture(t);
  const initial = await f.observe({ ...f.genesis, version: 1 });
  assert.deepEqual(initial.deviceIds, [f.first.id]);
  assert.equal('devices' in initial, false, 'v1 has inspection IDs but supplies no device keys');
  const first = deviceEntry(f.first);
  const next = deviceEntry(f.next);
  const unanchored = authorizeV2(f.root, first);
  assert.deepEqual(await f.observe(rosterV2(f.root, f.first, unanchored, f.genesis), f.genesis),
    { decision: 'writer-transfer-unproven' });

  const upgradedAuth = authorizeV2(f.root, first, f.genesis);
  const upgraded = rosterV2(f.root, f.first, upgradedAuth, f.genesis);
  const reopened = new DMRosterReader(f.makeStore());
  const result = await reopened.observe({ ...f.scope, proof: upgraded, headProof: f.genesis, nowMs: 100 });
  assert.equal(result.decision, 'accepted');
  assert.deepEqual(result.devices, [first]);

  const transferred = rosterV2(f.root, f.next, authorizeV2(f.root, next, upgraded), upgraded);
  assert.deepEqual((await f.observe(transferred, upgraded)).devices, [next]);
  assert.deepEqual(await f.observe(rosterV2(f.root, f.first, upgradedAuth, transferred), transferred),
    { decision: 'writer-transfer-unproven' });
});

test('v2 normalizes native genesis markers and an explicit v1 successor cannot downgrade it', async t => {
  const f = await fixture(t);
  const authority = authorizeV2(f.root, deviceEntry(f.first));
  const head = rosterV2(f.root, f.first, authority);
  const nativeProof = { ...head, approval: { ...head.approval, afterDigest: '', formerAuthority: '' },
    record: { ...head.record, predecessor: '' } };
  assert.equal((await f.observe(nativeProof)).decision, 'accepted');
  assert.equal((await f.observe(head, nativeProof)).decision, 'unchanged');

  const oldAuthority = authorize(f.root, f.next, head);
  const downgrade = { ...roster(f.root, f.next, oldAuthority, head), version: 1 };
  assert.deepEqual(await f.observe(downgrade, nativeProof), { decision: 'roster-downgrade' });
  assert.equal((await f.store.load(f.scope)).head.digest, head.digest);
});

test('current device reads the exact signed v2 key after a durable reopen without observing', async t => {
  const f = await fixture(t);
  const first = deviceEntry(f.first);
  const other = deviceEntry(f.next);
  const devices = [first, other].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const proof = rosterV2(f.root, f.first, authorizeV2(f.root, first), null, devices);
  const readStore = f.makeStore();
  const reader = new DMRosterReader({
    load: scope => readStore.load(scope),
    observeVerified() { assert.fail('a current-device read attempted to observe a proof'); },
  });
  const request = { ...f.scope, proof, deviceId: other.deviceId, nowMs: 100 };

  assert.equal(await reader.readCurrentDevice(request), null);
  assert.equal(await readStore.load(f.scope), null);
  assert.equal((await f.observe(proof)).decision, 'accepted');
  const before = await readStore.load(f.scope);
  const found = await reader.readCurrentDevice(request);
  assert.deepEqual(found, { ...other, rosterHead: proof.digest, expiresAtMs: proof.record.expiresAtMs });
  assert.equal(Object.isFrozen(found), true);

  assert.equal(await reader.readCurrentDevice({ ...request, deviceId: deviceEntry(keys()).deviceId }), null);
  assert.equal(await reader.readCurrentDevice({ ...request, localProfileId: 'b'.repeat(64) }), null);
  assert.equal(await reader.readCurrentDevice({ ...request, pinnedRoot: keys().publicKey }), null);
  assert.equal(await reader.readCurrentDevice({ ...request, nowMs: proof.record.expiresAtMs }), null);
  const tampered = { ...proof, record: { ...proof.record, signature: Buffer.alloc(64).toString('base64url') } };
  assert.equal(await reader.readCurrentDevice({ ...request, proof: tampered }), null);
  assert.deepEqual(await readStore.load(f.scope), before);

  const storageError = new Error('synthetic unavailable checkpoint store');
  const unavailable = new DMRosterReader({ async load() { throw storageError; } });
  await assert.rejects(unavailable.readCurrentDevice(request), error => error === storageError);
});

test('current-device reads do not advance on a newer proof or authorize from a stale or quarantined head', async t => {
  const f = await fixture(t);
  const writerDevice = deviceEntry(f.first);
  const removed = deviceEntry(f.next);
  const authority = authorizeV2(f.root, writerDevice);
  const genesisDevices = [writerDevice, removed].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const genesis = rosterV2(f.root, f.first, authority, null, genesisDevices);
  const next = rosterV2(f.root, f.first, authority, genesis);
  const fork = rosterV2(f.root, f.first, authority, genesis, genesisDevices);
  const reader = new DMRosterReader(f.makeStore());
  const read = (proof, deviceId) => reader.readCurrentDevice({ ...f.scope, proof, deviceId, nowMs: 100 });

  assert.equal((await f.observe(genesis)).decision, 'accepted');
  assert.equal(await read(next, writerDevice.deviceId), null);
  assert.equal((await f.store.load(f.scope)).head.digest, genesis.digest);
  assert.equal((await f.observe(next, genesis)).decision, 'accepted');
  assert.equal(await read(genesis, removed.deviceId), null);
  assert.equal(await read(next, removed.deviceId), null);
  assert.equal(await read(fork, writerDevice.deviceId), null);
  assert.equal((await f.store.load(f.scope)).quarantined, false, 'reads cannot mark an unobserved fork');

  assert.equal((await f.observe(fork, next, genesis)).decision, 'conflict');
  assert.equal((await f.store.load(f.scope)).quarantined, true);
  assert.equal(await read(next, writerDevice.deviceId), null);
});

test('signed historical device inspection leaves the current roster and device revocation in force', async t => {
  const f = await fixture(t);
  const writerDevice = deviceEntry(f.first);
  const removed = deviceEntry(f.next);
  const authority = authorizeV2(f.root, writerDevice);
  const devices = [writerDevice, removed].sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const historical = rosterV2(f.root, f.first, authority, null, devices);
  const current = rosterV2(f.root, f.first, authority, historical);
  assert.equal((await f.observe(historical)).decision, 'accepted');
  assert.equal((await f.observe(current, historical)).decision, 'accepted');
  const before = await f.store.load(f.scope);

  const lookup = { pinnedRoot: f.scope.pinnedRoot, proof: historical, deviceId: removed.deviceId, nowMs: 100 };
  const historicalDevice = readSignedRosterDevice(lookup);
  assert.deepEqual(historicalDevice, {
    ...removed, rosterHead: historical.digest, expiresAtMs: historical.record.expiresAtMs, revision: 1,
  });
  assert.equal(Object.isFrozen(historicalDevice), true);
  assert.equal(readSignedRosterDevice({ ...lookup, nowMs: historical.record.expiresAtMs }), null);
  assert.equal(readSignedRosterDevice({ ...lookup, pinnedRoot: keys().publicKey }), null);
  assert.equal(readSignedRosterDevice({ ...lookup, proof: current }), null);
  assert.equal(readSignedRosterDevice({ ...lookup, proof: f.genesis }), null);
  const tampered = { ...historical, record: { ...historical.record, signature: Buffer.alloc(64).toString('base64url') } };
  assert.equal(readSignedRosterDevice({ ...lookup, proof: tampered }), null);

  const reader = new DMRosterReader(f.makeStore());
  assert.equal(await reader.readCurrentDevice({ ...f.scope, ...lookup }), null);
  assert.equal(await reader.readCurrentDevice({ ...f.scope, ...lookup, proof: current }), null);
  assert.deepEqual(await f.store.load(f.scope), before);
});

test('catch-up verifies expired intermediate rosters and applies a transferred writer in one durable advance', async t => {
  const f = await fixture(t);
  const first = deviceEntry(f.first);
  const next = deviceEntry(f.next);
  const firstApproval = authorizeV2(f.root, first);
  const initial = rosterV2(f.root, f.first, firstApproval, null, [first], 150);
  const second = rosterV2(f.root, f.first, firstApproval, initial, [first], 300);
  const handoff = authorizeV2(f.root, next, second);
  const third = rosterV2(f.root, f.next, handoff, second, [next], 400);
  const terminal = rosterV2(f.root, f.next, handoff, third);
  const reader = new DMRosterReader(f.makeSiblingStore());
  assert.equal((await f.observe(initial)).decision, 'accepted');

  const nowMs = 500;
  const result = await reader.observeChain({ ...f.scope, proof: terminal, chain: [initial, second, third], nowMs });
  assert.equal(result.decision, 'accepted');
  assert.deepEqual(result.devices, [next]);
  assert.deepEqual(await new DMRosterReader(f.makeStore()).readCheckpoint(f.scope), {
    head: { root: f.scope.pinnedRoot, digest: terminal.digest, revision: 4 }, quarantined: false,
  });
  assert.equal(await reader.readCurrentDevice({ ...f.scope, proof: initial, deviceId: first.deviceId, nowMs: 100 }), null);
  assert.equal((await reader.observeChain({ ...f.scope, proof: third, chain: [initial, second], nowMs })).decision, 'rollback');
  assert.equal((await reader.observeChain({ ...f.scope, proof: terminal, chain: [initial, second, third], nowMs })).decision, 'unchanged');
  assert.equal(await reader.readCheckpoint({ ...f.scope, localProfileId: 'b'.repeat(64) }), null);

  const published = { ...f.scope, rosterHead: terminal.digest, knownHead: initial.digest, knownRevision: 1, nowMs };
  const ancestors = await new DMRosterReader(f.makeStore()).readPublicationAncestors(published);
  assert.deepEqual(ancestors.map(proof => proof.record.signature), [second.record.signature, third.record.signature]);
  assert.deepEqual((await reader.readPublicationAncestors({ ...published, knownHead: second.digest, knownRevision: 2 }))
    .map(proof => proof.record.signature), [third.record.signature]);
  for (const invalid of [{ knownHead: '0'.repeat(64) }, { knownRevision: 2 }, { rosterHead: third.digest },
    { knownRevision: 3, knownHead: third.digest }, { nowMs: terminal.record.expiresAtMs }]) {
    assert.equal(await reader.readPublicationAncestors({ ...published, ...invalid }), null);
  }
});

test('invalid, oversized, or expired catch-up does not save a partially verified history', async t => {
  const f = await fixture(t);
  const authority = authorizeV2(f.root, deviceEntry(f.first));
  const initial = rosterV2(f.root, f.first, authority);
  const second = rosterV2(f.root, f.first, authority, initial);
  const terminal = rosterV2(f.root, f.first, authority, second);
  const reader = new DMRosterReader(f.makeSiblingStore());
  assert.equal((await f.observe(initial)).decision, 'accepted');
  const before = await reader.readCheckpoint(f.scope);
  const unanchoredTransfer = rosterV2(f.root, f.next, authorizeV2(f.root, deviceEntry(f.next)), second);
  const malformedRoster = { ...second, record: { ...second.record, signature: Buffer.alloc(64).toString('base64url') } };
  for (const [proof, chain, nowMs, decision] of [
    [terminal, [initial], 100, 'missing-ancestry'],
    [terminal, Array(17).fill(initial), 100, 'missing-ancestry'],
    [terminal, [initial, malformedRoster], 100, 'invalid-proof'],
    [terminal, [initial, { ...second, root: keys().publicKey }], 100, 'invalid-proof'],
    [terminal, [second, initial], 100, 'missing-authority-proof'],
    [terminal, [initial, initial], 100, 'missing-ancestry'],
    [terminal, [initial, second], 1000, 'expired'],
    [unanchoredTransfer, [initial, second], 100, 'writer-transfer-unproven'],
  ]) {
    assert.deepEqual(await reader.observeChain({ ...f.scope, proof, chain, nowMs }), { decision });
    assert.deepEqual(await reader.readCheckpoint(f.scope), before);
  }
});

test('a signed fork inside the chain quarantines the pinned base without saving intermediates', async t => {
  const f = await fixture(t);
  const first = deviceEntry(f.first);
  const authority = authorizeV2(f.root, first);
  const initial = rosterV2(f.root, f.first, authority);
  const second = rosterV2(f.root, f.first, authority, initial);
  const competing = rosterV2(f.root, f.first, authority, initial, [first], 600);
  const terminal = rosterV2(f.root, f.first, authority, competing);
  const reader = new DMRosterReader(f.makeSiblingStore());
  assert.equal((await f.observe(initial)).decision, 'accepted');
  assert.deepEqual(await reader.observeChain({ ...f.scope, proof: terminal, chain: [initial, second], nowMs: 1000 }),
    { decision: 'conflict' });
  assert.deepEqual(await new DMRosterReader(f.makeStore()).readCheckpoint(f.scope), {
    head: { root: f.scope.pinnedRoot, digest: initial.digest, revision: 1 }, quarantined: true,
  });
  assert.deepEqual(await reader.observeChain({ ...f.scope, proof: terminal, chain: [initial, competing], nowMs: 200 }),
    { decision: 'quarantined' });
});

test('catch-up loses a race against a changed trusted head without overwriting it', { timeout: 3000 }, async t => {
  const f = await fixture(t);
  const authority = authorizeV2(f.root, deviceEntry(f.first));
  const initial = rosterV2(f.root, f.first, authority);
  const second = rosterV2(f.root, f.first, authority, initial);
  const terminal = rosterV2(f.root, f.first, authority, second);
  assert.equal((await f.observe(initial)).decision, 'accepted');
  const loaded = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const reader = new DMRosterReader({
    async load(scope) {
      const previous = await f.store.load(scope);
      loaded.resolve();
      await resume.promise;
      return previous;
    },
    observeVerifiedChain: input => f.store.observeVerifiedChain(input),
  });
  const pending = reader.observeChain({ ...f.scope, proof: terminal, chain: [initial, second], nowMs: 100 });
  await loaded.promise;
  try {
    assert.equal((await f.observe(second, initial)).decision, 'accepted');
  } finally {
    resume.resolve();
  }
  assert.deepEqual(await pending, { decision: 'stale-base' });
  assert.equal((await f.store.load(f.scope)).head.digest, second.digest);
});

test('an exact durable v1 head stays inspection-only for device key reads', async t => {
  const f = await fixture(t);
  const proof = { ...f.genesis, version: 1 };
  assert.equal((await f.observe(proof)).decision, 'accepted');
  const reader = new DMRosterReader(f.makeStore());
  assert.equal(await reader.readCurrentDevice({ ...f.scope, proof, deviceId: f.first.id, nowMs: 100 }), null);
  assert.equal((await f.store.load(f.scope)).head.digest, proof.digest);
});

test('trusted Friends lookup rechecks the current protected pair and signed device window', async t => {
  const f = await fixture(t);
  const device = deviceEntry(f.first);
  const proof = rosterV2(f.root, f.first, authorizeV2(f.root, device));
  assert.equal((await f.observe(proof)).decision, 'accepted');
  const rosters = new DMRosterReader(f.makeStore());
  const localProfileId = f.scope.localProfileId;
  const peerProfileId = 'b'.repeat(64);
  const trusted = Object.freeze({ peerRoot: f.scope.pinnedRoot, pair: Object.freeze({
    revision: 3, blocked: false, friendSinceMs: 50, changedAtMs: 50,
  }) });
  const signal = new AbortController().signal;

  function lookup({ readPair, readProof, nowMs = () => 100 }) {
    return readTrustedFriendsDevice({
      rosters, localProfileId, peerProfileId, deviceId: device.deviceId, nowMs, signal,
      pairs: { readPair(local, peer) {
        assert.equal(local, localProfileId);
        assert.equal(peer, peerProfileId);
        return readPair();
      } },
      readRosterProof(input) {
        assert.deepEqual(input, { localProfileId, peerProfileId, pinnedRoot: trusted.peerRoot, signal });
        return readProof();
      },
    });
  }

  await t.test('current friend receives the exact signed key and pair revision', async () => {
    const operations = [];
    const result = await lookup({
      async readPair() { operations.push('pair'); return trusted; },
      async readProof() { operations.push('proof'); return proof; },
    });
    assert.deepEqual(operations, ['pair', 'proof', 'pair']);
    assert.deepEqual(result, { ...device, rosterHead: proof.digest, expiresAtMs: proof.record.expiresAtMs,
      peerProfileId, pairRevision: trusted.pair.revision });
    assert.equal(Object.isFrozen(result), true);
  });

  await t.test('blocked and nonfriend pairs do not request a roster proof', async () => {
    for (const change of [{ blocked: true }, { friendSinceMs: null }]) {
      assert.equal(await lookup({
        async readPair() { return { ...trusted, pair: { ...trusted.pair, ...change } }; },
        readProof() { assert.fail('untrusted pair fetched a proof'); },
      }), null);
    }
  });

  await t.test('a backward wall clock does not extend trusted-device acceptance', async () => {
    assert.equal(await lookup({
      nowMs: () => 49,
      async readPair() { return trusted; },
      readProof() { assert.fail('backward clock fetched proof'); },
    }), null);
    let clock = 100;
    assert.equal(await lookup({
      nowMs: () => clock,
      async readPair() { return trusted; },
      async readProof() { clock = 99; return proof; },
    }), null);
  });

  await t.test('a pair revision change during the pending proof invalidates the result', { timeout: 3000 }, async () => {
    const readingProof = Promise.withResolvers();
    const reply = Promise.withResolvers();
    let current = trusted;
    const pending = lookup({
      async readPair() { return current; },
      readProof() { readingProof.resolve(); return reply.promise; },
    });
    await readingProof.promise;
    current = { ...trusted, pair: { ...trusted.pair, revision: trusted.pair.revision + 1 } };
    reply.resolve(proof);
    assert.equal(await pending, null);
  });

  await t.test('expiry during the final asynchronous pair check prevents key release', { timeout: 3000 }, async () => {
    const checkingAgain = Promise.withResolvers();
    const reply = Promise.withResolvers();
    let clock = proof.record.expiresAtMs - 1;
    let checks = 0;
    const pending = lookup({
      nowMs: () => clock,
      readPair() {
        if (++checks === 1) return trusted;
        checkingAgain.resolve();
        return reply.promise;
      },
      async readProof() { return proof; },
    });
    await checkingAgain.promise;
    clock = proof.record.expiresAtMs;
    reply.resolve(trusted);
    assert.equal(await pending, null);
  });
});

test('a roster transition waits until protected device work releases the same scope', { timeout: 3000 }, async t => {
  const f = await fixture(t);
  const writer = deviceEntry(f.first);
  const removed = deviceEntry(f.next);
  const authority = authorizeV2(f.root, writer);
  const initial = rosterV2(f.root, f.first, authority, null,
    [writer, removed].sort((left, right) => left.deviceId.localeCompare(right.deviceId)));
  const changed = rosterV2(f.root, f.first, authority, initial);
  assert.equal((await f.observe(initial)).decision, 'accepted');
  const reader = new DMRosterReader(f.makeSiblingStore());
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const request = { ...f.scope, proof: initial, deviceId: removed.deviceId, nowMs: 100 };
  const work = reader.useCurrentDevice(request, async device => {
    assert.equal(device.deviceId, removed.deviceId);
    entered.resolve();
    await release.promise;
    return 'committed';
  });
  await entered.promise;
  let updated = false;
  const observation = f.observe(changed, initial).then(result => {
    updated = true;
    return result;
  });
  try {
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(updated, false);
  } finally {
    release.resolve();
  }
  assert.equal(await work, 'committed');
  assert.equal((await observation).decision, 'accepted');
  assert.equal(await reader.useCurrentDevice(request, () => assert.fail('revoked device entered protected work')), null);
});
