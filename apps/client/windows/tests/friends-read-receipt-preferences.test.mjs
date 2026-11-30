import assert from 'node:assert/strict';
import test from 'node:test';
import preferences from '../electron/friends-read-receipt-preferences.cjs';
import storage from '../electron/dm-transactional-state.cjs';

const {
  readFriendsReadReceiptPreference: read,
  writeFriendsReadReceiptPreference: write,
  resolveFriendsReadReceiptPreference: resolve,
} = preferences;
const { DMTransactionalState } = storage;
const profileId = 'a'.repeat(64);
const peerId = 'b'.repeat(64);
const otherPeerId = 'c'.repeat(64);
const otherProfileId = 'd'.repeat(64);
const globalScope = { profileId, peerId: null };
const dialog = { profileId, peerId };
const namespace = 'state.friends-read-receipt-preferences.';

function fixture() {
  let records = new Map();
  let pending;
  const connection = {
    begin() { pending = new Map(records); },
    get(key) { return pending.get(key) ?? null; },
    put(key, value) { pending.set(key, Buffer.from(value)); },
    remove(key) { pending.delete(key); },
    commit() { records = pending; pending = undefined; },
    rollback() { pending = undefined; },
    close() {},
  };
  return {
    store: new DMTransactionalState(connection),
    seed: (key, value) => records.set(key, value),
    get: key => records.get(key),
  };
}

test('Friends read receipt defaults preserve global on and per-dialog inheritance', async () => {
  const { store } = fixture();
  await store.transaction(async tx => {
    assert.equal(await read(tx, globalScope), 'on');
    assert.equal(await read(tx, dialog), 'inherit');
    assert.equal(await resolve(tx, dialog), 'on');
    assert.equal(await resolve(tx, globalScope), 'on');
  });
});

test('Friends read receipt overrides are local to the exact profile and dialog', async () => {
  const { store, get } = fixture();
  await store.transaction(async tx => {
    assert.equal(await write(tx, { ...globalScope, mode: 'off' }), 'off');
    assert.equal(await resolve(tx, dialog), 'off');
    assert.equal(await write(tx, { ...dialog, mode: 'on' }), 'on');
    assert.equal(await resolve(tx, dialog), 'on');
    assert.equal(await resolve(tx, { profileId, peerId: otherPeerId }), 'off');
    assert.equal(await resolve(tx, { profileId: otherProfileId, peerId }), 'on');
  });
  assert.deepEqual(get(namespace + profileId + '.global'), Buffer.from([1, 2]));
  assert.deepEqual(get(namespace + profileId + '.' + peerId), Buffer.from([1, 1]));
  await store.transaction(async tx => {
    assert.equal(await write(tx, { ...globalScope, mode: 'on' }), 'on');
    assert.equal(await write(tx, { ...dialog, mode: 'off' }), 'off');
    assert.equal(await resolve(tx, dialog), 'off');
    assert.equal(await write(tx, { ...dialog, mode: 'inherit' }), 'inherit');
    assert.equal(await resolve(tx, dialog), 'on');
  });
});

test('invalid receipt modes and scopes never alter a preference', async () => {
  const { store, get } = fixture();
  const forbidden = [
    { ...globalScope, mode: 'inherit' },
    { ...dialog, mode: 'ON' },
    { ...dialog, mode: true },
    { profileId, mode: 'on' },
    { profileId, peerId: profileId, mode: 'off' },
    { ...dialog, profileId: profileId + '\n', mode: 'off' },
  ];
  for (const request of forbidden) {
    await assert.rejects(store.transaction(tx => write(tx, request)), /Invalid Friends read receipt/);
  }
  await assert.rejects(store.transaction(async tx => {
    await write(tx, { ...globalScope, mode: 'off' });
    throw new Error('cancelled');
  }), /cancelled/);
  assert.equal(get(namespace + profileId + '.global'), undefined);
});

test('corrupt preferences reject resolution and cannot be overwritten implicitly', async () => {
  const { store, seed, get } = fixture();
  const globalKey = namespace + profileId + '.global';
  const dialogKey = namespace + profileId + '.' + peerId;
  await store.transaction(tx => write(tx, { ...dialog, mode: 'on' }));
  for (const record of [Buffer.from([2, 2]), Buffer.from([1, 0]), Buffer.from([1, 255]), Buffer.from([1, 1, 0])]) {
    seed(globalKey, record);
    await assert.rejects(store.transaction(tx => resolve(tx, dialog)), /Invalid Friends read receipt preference/);
    await assert.rejects(store.transaction(tx => write(tx, { ...globalScope, mode: 'off' })), /Invalid Friends read receipt preference/);
    assert.deepEqual(get(globalKey), record);
  }
  seed(globalKey, Buffer.from([1, 2]));
  seed(dialogKey, Buffer.from([1]));
  await assert.rejects(store.transaction(tx => resolve(tx, dialog)), /Invalid Friends read receipt preference/);
});
