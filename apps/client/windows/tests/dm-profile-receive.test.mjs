import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import receiverCode from '../electron/dm-profile-receive.cjs';
import codec from '../electron/dm-profile-envelope.cjs';
import storageCode from '../electron/dm-transactional-state.cjs';

const { createDMProfileReceiver, readDMProfileEnvelopeRecord } = receiverCode;
const { encodeDMProfileEnvelope } = codec;
const { DMTransactionalState } = storageCode;
const id = n => n.toString(16).padStart(64, '0');
const scope = { profileId: id(1), deviceId: id(2), peerId: id(3), peerDeviceId: id(4) };
const consent = { originAuthorization: id(5), recipientAuthorization: id(6), friendshipEpoch: 100 };
const address = (serial, target = scope) => ({ envelopeId: id(serial), recipientProfileId: target.profileId,
  recipientDeviceId: target.deviceId, senderProfileId: target.peerId, senderDeviceId: target.peerDeviceId });
const details = nickname => ({ nickname, bio: 'Line one\nLine two', customStatus: 'Local fixture', avatar: null });
const receiveError = { code: 'DM_PROFILE_RECEIVE_INVALID' };
const wireError = { code: 'DM_PROFILE_ENVELOPE_INVALID' };

function memoryConnection(committed) {
  let pending;
  return {
    begin() { pending = new Map(committed); },
    commit() { committed.clear(); for (const [key, value] of pending) committed.set(key, value); },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, value) { pending.set(key, Buffer.from(value)); },
    remove(key) { pending.delete(key); },
    close() {},
  };
}

function fixture(t, openStorage, otherDevice = false) {
  let store = openStorage('initialize');
  t.after(() => store.close());
  let authorization = consent;
  let current = true;
  function receiver() {
    return createDMProfileReceiver({ profileId: scope.profileId, deviceId: scope.deviceId, storage: store,
      requireCurrent: () => current,
      authorizePeer({ scope: input, address: target }) {
        assert.equal(input.profileId, scope.profileId);
        assert.equal(input.deviceId, scope.deviceId);
        if (target) assert.deepEqual(target, address(Number.parseInt(target.envelopeId, 16), input));
        return input.peerId === scope.peerId && (input.peerDeviceId === scope.peerDeviceId || otherDevice) ? authorization : null;
      },
    });
  }
  function packet(target, revision, body, binding = consent) {
    return encodeDMProfileEnvelope(target, { revision, details: body }, { maxPayloadBytes: 16 * 1024,
      originAuthorization: binding.originAuthorization, recipientAuthorization: binding.recipientAuthorization });
  }
  return {
    receiver,
    get store() { return store; },
    authorize(value) { authorization = value; },
    retire() { current = false; },
    async reopen() { await store.close(); store = openStorage('open'); },
    stage: (target, revision, body, binding, beforeCommit) => store.transaction(tx =>
      receiver().stage(tx, target, packet(target, revision, body, binding), target.envelopeId), beforeCommit),
    marker: target => store.transaction(tx => readDMProfileEnvelopeRecord(tx, target)),
    retry: (target, record, digest = target.envelopeId) => store.transaction(tx => receiver().retry(tx, target, record, digest)),
  };
}

async function proveOrdering(f) {
  const first = address(20);
  assert.equal(await f.receiver().read(scope), null);
  assert.equal((await f.stage(first, 2, details('First'))).status, 'applied');
  const saved = await f.marker(first);
  assert.ok(Buffer.isBuffer(saved));
  assert.deepEqual(await f.retry(first, saved), { kind: 'friends-profile', status: 'duplicate', duplicate: true });
  await assert.rejects(f.retry(first, saved, id(900)), receiveError);
  await assert.rejects(f.retry(address(25), saved), receiveError);
  await assert.rejects(f.stage(address(21), 2, details('Conflicting')), receiveError);
  assert.equal(await f.marker(address(21)), null);
  assert.equal((await f.stage(address(22), 1, details('Older'))).status, 'stale');
  assert.equal((await f.stage(address(23), 2, details('First'))).status, 'duplicate');
  assert.deepEqual(await f.receiver().read(scope), { revision: 2, details: details('First') });
  await f.reopen();
  assert.deepEqual(await f.receiver().read(scope), { revision: 2, details: details('First') });
  assert.deepEqual(await f.marker(first), saved);
  await assert.rejects(f.stage(address(24), 3, details('Uncommitted'), consent, () => {
    throw new Error('fixture commit guard rejected');
  }), /fixture commit guard rejected/);
  assert.equal(await f.marker(address(24)), null);
  assert.equal((await f.receiver().read(scope)).revision, 2);
}

test('protected receive commits revision and exact replay evidence together across reopen', async t => {
  const committed = new Map();
  await proveOrdering(fixture(t, () => new DMTransactionalState(memoryConnection(committed), scope.profileId)));
});

test('revocation, exact devices and consent gate reads and retries in the current friendship', async t => {
  const committed = new Map();
  const f = fixture(t, () => new DMTransactionalState(memoryConnection(committed), scope.profileId), true);
  const other = { ...scope, peerDeviceId: id(7) };
  await f.stage(address(30), 8, details('First device'));
  await f.stage(address(31, other), 3, details('Other device'));
  assert.equal((await f.receiver().read(other)).details.nickname, 'Other device');
  await assert.rejects(f.receiver().read({ ...scope, deviceId: id(7) }), receiveError);
  const marker = await f.marker(address(30));
  f.authorize(null);
  assert.equal(await f.receiver().read(scope), null);
  assert.equal(await f.receiver().read(other), null);
  assert.deepEqual(await f.marker(address(30)), marker);
  await assert.rejects(f.retry(address(30), marker), receiveError);
  await assert.rejects(f.stage(address(32), 9, details('Revoked')), receiveError);

  const readded = { ...consent, friendshipEpoch: consent.friendshipEpoch + 1 };
  f.authorize(readded);
  await assert.rejects(f.stage(address(32), 9, details('Reused consent'), readded), receiveError);
  const renewed = { ...readded, recipientAuthorization: id(8) };
  f.authorize(renewed);
  assert.equal(await f.receiver().read(scope), null);
  await assert.rejects(f.stage(address(32), 9, details('Old ciphertext')), wireError);
  await assert.rejects(f.retry(address(30), marker), receiveError);
  assert.equal((await f.stage(address(33), 1, details('Fresh friendship'), renewed)).status, 'applied');
  assert.equal((await f.receiver().read(scope)).details.nickname, 'Fresh friendship');
  assert.equal(await f.receiver().read(other), null);
  f.retire();
  await assert.rejects(f.receiver().read(scope), receiveError);
});

test('physical replay evidence stays bounded without weakening the revision floor', async t => {
  const committed = new Map();
  const f = fixture(t, () => new DMTransactionalState(memoryConnection(committed), scope.profileId));
  for (let revision = 1; revision <= 70; revision++) {
    assert.equal((await f.stage(address(revision + 100), revision, details(`Profile ${revision}`))).status, 'applied');
  }
  assert.equal(committed.size, 2);
  assert.equal(await f.marker(address(106)), null);
  assert.ok(await f.marker(address(107)));
  assert.ok(await f.marker(address(170)));
  await f.reopen();
  assert.equal((await f.stage(address(171), 5, details('Delayed update'))).status, 'stale');
  assert.deepEqual(await f.receiver().read(scope), { revision: 70, details: details('Profile 70') });
  assert.equal(await f.marker(address(107)), null);
  assert.ok(await f.marker(address(171)));
});

test('the dispatcher can probe a same-profile device envelope without consulting a profile reservation', async () => {
  const target = { ...address(401), senderProfileId: scope.profileId };
  assert.equal(await readDMProfileEnvelopeRecord({ getState() { assert.fail('Peer profile storage read'); } }, target), null);
});

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher preserves profile revision and replay evidence after reopen', { skip: !nativePath }, async t => {
  const native = createRequire(import.meta.url)(nativePath);
  const directory = await mkdtemp(join(tmpdir(), 'pawtalk-profile-receiver-'));
  try {
    const f = fixture(t, mode => new DMTransactionalState(native.open(join(directory, 'friends.db'), Buffer.alloc(32, 42), mode), scope.profileId));
    try { await proveOrdering(f); } finally { await f.store.close(); }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
