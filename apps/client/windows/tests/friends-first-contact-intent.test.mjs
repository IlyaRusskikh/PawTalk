import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import firstContact from '../electron/friends-first-contact-intent.cjs';
import publicIdentity from '../electron/friends-root-public.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { saveFirstContactIntent, loadFirstContactIntent, listFirstContactIntents, clearFirstContactIntent,
  cancelUnstagedFirstContactIntent, readFirstContactIntentFromTransaction } = firstContact;
const { friendsProfileIdForRoot } = publicIdentity;
const { DMTransactionalState } = transactional;
const namespace = 'friends-first-contact-intent';
const now = 1_700_000_000_000;
const id = value => value.toString(16).padStart(64, '0');
const bytes = (length, fill) => Buffer.alloc(length, fill).toString('base64url');

function intentFixture() {
  const localRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const peerRoot = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const localProfileId = friendsProfileIdForRoot(localRoot);
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  const route = {
    relayId: id(3), generationId: id(4), origin: 'https://relay.pawtalk.net', tlsFingerprint: id(5),
  };
  return {
    localProfileId, localDeviceId: id(1), peerProfileId, peerDeviceId: id(2),
    relayId: route.relayId, generationId: route.generationId, friendCode: bytes(32, 42),
    proof: {
      requestId: id(6), senderProfileId: localProfileId, senderRoot: localRoot, recipientProfileId: peerProfileId,
      issuedAtMs: now, expiresAtMs: now + 100_000, signature: bytes(64, 11),
    },
    peerCard: {
      version: 1, profileId: peerProfileId, profileRoot: peerRoot, issuedAtMs: now - 1000, expiresAtMs: now + 30_000,
      purpose: 'friend-request', routes: [route], signature: bytes(64, 12),
    },
    expectedPairRevision: 0, admissionExpiresAtMs: now + 60_000, issuedNotBeforeMs: now - 500,
  };
}

function fixture(t, profileId, path = ':memory:') {
  const sqlite = new DatabaseSync(path);
  sqlite.exec('CREATE TABLE IF NOT EXISTS records (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL) STRICT, WITHOUT ROWID');
  const select = sqlite.prepare('SELECT value FROM records WHERE key = ?');
  const put = sqlite.prepare('INSERT INTO records VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  const remove = sqlite.prepare('DELETE FROM records WHERE key = ?');
  let failedOperation = false;
  const storage = new DMTransactionalState({
    begin() { sqlite.exec('BEGIN IMMEDIATE'); },
    commit() { sqlite.exec('COMMIT'); },
    rollback() { sqlite.exec('ROLLBACK'); },
    get(key) {
      const row = select.get(key);
      return row ? Buffer.from(row.value) : null;
    },
    put(key, value, insertOnly) {
      assert.equal(insertOnly, false);
      put.run(key, value);
      if (failedOperation) throw new Error('Injected protected writer failure');
    },
    remove(key) {
      remove.run(key);
      if (failedOperation) throw new Error('Injected protected writer failure');
    },
    close() { sqlite.close(); },
  }, profileId);
  t.after(() => storage.close());
  return { storage, fail: () => { failedOperation = true; }, recover: () => { failedOperation = false; } };
}

test('a pending intent survives close and reopen with only redacted list entries', async t => {
  const intent = intentFixture();
  const { localProfileId } = intent;
  const requestId = intent.proof.requestId;
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-first-contact-intent-'));
  const path = join(directory, 'test.sqlite');
  const first = fixture(t, localProfileId, path);
  let reopened;
  try {
    assert.deepEqual(await saveFirstContactIntent({ storage: first.storage, intent }), { status: 'saved', requestId });
    await first.storage.close();
    reopened = fixture(t, localProfileId, path);
    const { storage } = reopened;
    const loaded = await loadFirstContactIntent({ storage, localProfileId, requestId });
    assert.deepEqual(loaded, intent);
    assert.ok(Object.isFrozen(loaded));
    assert.ok(Object.isFrozen(loaded.peerCard.routes[0]));
    assert.ok(Object.isFrozen(loaded.proof));
    const listed = await listFirstContactIntents({ storage, localProfileId });
    assert.deepEqual(listed, [{ requestId, peerProfileId: intent.peerProfileId, peerDeviceId: intent.peerDeviceId,
      expiresAtMs: intent.peerCard.expiresAtMs }]);
    assert.deepEqual(await listFirstContactIntents({ storage, localProfileId: intent.peerProfileId }), []);
    assert.equal(await loadFirstContactIntent({ storage, localProfileId: intent.peerProfileId, requestId }), null);
    assert.equal(JSON.stringify(listed).includes(intent.friendCode), false);
    assert.deepEqual(await saveFirstContactIntent({ storage, intent }), { status: 'already-saved', requestId });
  } finally {
    await first.storage.close();
    await reopened?.storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('a new verified request reclaims expired slots but retains a live request', async t => {
  const intent = intentFixture();
  const { localProfileId } = intent;
  const { storage } = fixture(t, localProfileId);
  const deadline = intent.peerCard.expiresAtMs;
  for (let index = 1; index <= 32; index++) {
    const record = structuredClone(intent);
    record.proof.requestId = id(index);
    if (index === 32) record.peerCard.expiresAtMs += 1000;
    assert.equal((await saveFirstContactIntent({ storage, intent: record })).status, 'saved');
  }
  intent.proof.requestId = id(33);
  intent.peerCard.expiresAtMs += 1000;
  assert.equal((await saveFirstContactIntent({ storage, intent, now: () => deadline - 1 })).status, 'intent-capacity');
  assert.equal((await saveFirstContactIntent({ storage, intent, now: () => deadline })).status, 'saved');
  assert.deepEqual((await listFirstContactIntents({ storage, localProfileId })).map(row => row.requestId), [id(32), id(33)]);
});

test('a temporary-room request has isolated storage and cannot replace a public request', async t => {
  const normal = intentFixture();
  const { localProfileId } = normal;
  const { storage } = fixture(t, localProfileId);
  const readPublic = () => storage.transaction(tx => tx.getState(namespace, localProfileId));
  const temporary = structuredClone(normal);
  temporary.peerCard.routes = [];
  temporary.temporaryRoom = { serverId: 'c'.repeat(32), endpointId: id(89), authorityId: id(90) };
  await saveFirstContactIntent({ storage, intent: normal });
  const publicBytes = await readPublic();

  assert.equal((await saveFirstContactIntent({ storage, intent: temporary })).status, 'intent-conflict');
  temporary.proof.requestId = id(7);
  assert.equal((await saveFirstContactIntent({ storage, intent: temporary })).status, 'saved');
  assert.deepEqual(await readPublic(), publicBytes);
  assert.deepEqual(await loadFirstContactIntent({ storage, localProfileId, requestId: id(7) }), temporary);
  const listed = await listFirstContactIntents({ storage, localProfileId });
  assert.deepEqual(listed.map(item => item.requestId), [id(6), id(7)]);
  assert.ok(listed.every(item => !Object.hasOwn(item, 'temporaryRoom')));
  await assert.rejects(saveFirstContactIntent({ storage, intent: { ...temporary, peerCard: normal.peerCard } }));
  assert.equal(await clearFirstContactIntent({ storage, intent: temporary }), true);
  assert.deepEqual(await readPublic(), publicBytes);
});

test('concurrent exact repeats converge and a conflict cannot clear a saved request', async t => {
  const intent = intentFixture();
  const { localProfileId, proof: { requestId } } = intent;
  const { storage } = fixture(t, localProfileId);
  const attempts = await Promise.all([
    saveFirstContactIntent({ storage, intent }),
    saveFirstContactIntent({ storage, intent }),
  ]);
  assert.deepEqual(attempts, [{ status: 'saved', requestId }, { status: 'already-saved', requestId }]);
  const changed = { ...intent, friendCode: bytes(32, 23) };
  assert.deepEqual(await saveFirstContactIntent({ storage, intent: changed }), { status: 'intent-conflict', requestId });
  assert.equal(await clearFirstContactIntent({ storage, intent: changed }), false);
  assert.equal(await clearFirstContactIntent({ storage, intent }), true);
  assert.equal(await clearFirstContactIntent({ storage, intent }), false);
  assert.equal(await loadFirstContactIntent({ storage, localProfileId, requestId }), null);
  assert.deepEqual(await listFirstContactIntents({ storage, localProfileId }), []);
});

test('only an exact unprepared first-contact intent can be cancelled across reopen', async t => {
  const intent = intentFixture();
  const { localProfileId, localDeviceId, peerProfileId, proof: { requestId } } = intent;
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-first-contact-cancel-'));
  const path = join(directory, 'test.sqlite');
  const first = fixture(t, localProfileId, path);
  const cancel = { storage: first.storage, localProfileId, localDeviceId, peerProfileId, requestId };
  let reopened;
  try {
    await saveFirstContactIntent({ storage: first.storage, intent });
    assert.deepEqual(await cancelUnstagedFirstContactIntent({ ...cancel, localDeviceId: id(90) }), { status: 'none' });
    assert.deepEqual(await cancelUnstagedFirstContactIntent({ ...cancel, peerProfileId: id(91) }), { status: 'none' });
    assert.deepEqual(await cancelUnstagedFirstContactIntent(cancel), { status: 'cancelled' });
    assert.deepEqual(await cancelUnstagedFirstContactIntent(cancel), { status: 'none' });
    await first.storage.close();
    reopened = fixture(t, localProfileId, path);
    assert.equal(await loadFirstContactIntent({ storage: reopened.storage, localProfileId, requestId }), null);
    assert.deepEqual(await listFirstContactIntents({ storage: reopened.storage, localProfileId }), []);
  } finally {
    await first.storage.close();
    await reopened?.storage.close();
    unlinkSync(path);
    rmdirSync(directory);
  }
});

test('cancel and packet preparation serialize, and a prepared packet cannot be presented as withdrawn', async t => {
  const intent = intentFixture();
  const { localProfileId, localDeviceId, peerProfileId, proof: { requestId } } = intent;
  const { storage, fail, recover } = fixture(t, localProfileId);
  const cancel = { storage, localProfileId, localDeviceId, peerProfileId, requestId };
  const outboxKey = [localProfileId, peerProfileId, 'request', requestId].join('.');
  await saveFirstContactIntent({ storage, intent });
  const [cancelled, prepared] = await Promise.all([
    cancelUnstagedFirstContactIntent(cancel),
    storage.transaction(async tx => {
      if (!await readFirstContactIntentFromTransaction(tx, { localProfileId, requestId })) return false;
      await tx.putState('friends-proof-outbox', outboxKey, Buffer.from('prepared'));
      return true;
    }),
  ]);
  assert.equal(cancelled.status === 'cancelled', !prepared);
  if (prepared) {
    assert.deepEqual(cancelled, { status: 'already-prepared' });
    assert.deepEqual(await cancelUnstagedFirstContactIntent(cancel), { status: 'already-prepared' });
    assert.ok(await loadFirstContactIntent({ storage, localProfileId, requestId }));
  } else {
    assert.deepEqual(cancelled, { status: 'cancelled' });
    assert.equal(await storage.transaction(tx => tx.getState('friends-proof-outbox', outboxKey)), null);
  }
  const second = structuredClone(intent);
  second.proof.requestId = id(7);
  await saveFirstContactIntent({ storage, intent: second });
  const secondOutboxKey = [localProfileId, peerProfileId, 'request', id(7)].join('.');
  await storage.transaction(tx => tx.putState('friends-proof-outbox', secondOutboxKey, Buffer.from('prepared')));
  assert.deepEqual(await cancelUnstagedFirstContactIntent({ ...cancel, requestId: id(7) }), { status: 'already-prepared' });
  const third = structuredClone(intent);
  third.proof.requestId = id(8);
  await saveFirstContactIntent({ storage, intent: third });
  fail();
  await assert.rejects(cancelUnstagedFirstContactIntent({ ...cancel, requestId: id(8) }), /protected writer failure/);
  recover();
  assert.ok(await loadFirstContactIntent({ storage, localProfileId, requestId: id(8) }));
});

test('failed writes roll back restart discovery and per-profile capacity stays bounded', async t => {
  const intent = intentFixture();
  const { localProfileId } = intent;
  const { storage, fail, recover } = fixture(t, localProfileId);
  fail();
  await assert.rejects(saveFirstContactIntent({ storage, intent }), /protected writer failure/);
  recover();
  assert.deepEqual(await listFirstContactIntents({ storage, localProfileId }), []);
  for (let value = 1; value <= 32; value++) {
    const entry = { ...intent, proof: { ...intent.proof, requestId: id(value) } };
    assert.equal((await saveFirstContactIntent({ storage, intent: entry })).status, 'saved');
  }
  const overflow = { ...intent, proof: { ...intent.proof, requestId: id(33) } };
  assert.deepEqual(await saveFirstContactIntent({ storage, intent: overflow }), { status: 'intent-capacity', requestId: id(33) });
  assert.deepEqual((await listFirstContactIntents({ storage, localProfileId })).map(entry => entry.requestId),
    Array.from({ length: 32 }, (_, index) => id(index + 1)));
  fail();
  await assert.rejects(clearFirstContactIntent({ storage, intent }), /protected writer failure/);
  recover();
  assert.deepEqual(await loadFirstContactIntent({ storage, localProfileId, requestId: intent.proof.requestId }), intent);
});

test('malformed nested input and protected rows are denied without echoing their contents', async t => {
  const intent = intentFixture();
  const { localProfileId } = intent;
  const { storage } = fixture(t, localProfileId);
  for (const bad of [
    { ...intent, extra: true },
    { ...intent, friendCode: intent.friendCode + '=' },
    { ...intent, proof: { ...intent.proof, extra: true } },
    { ...intent, peerCard: { ...intent.peerCard, profileId: localProfileId } },
    { ...intent, proof: { ...intent.proof, recipientProfileId: localProfileId } },
    { ...intent, peerCard: { ...intent.peerCard, routes: [null] } },
  ]) {
    await assert.rejects(saveFirstContactIntent({ storage, intent: bad }), /^Error: Invalid pending Friends request intent$/);
  }
  await storage.transaction(tx => tx.putState(namespace, localProfileId, Buffer.from('{"intents":' + intent.friendCode)));
  await assert.rejects(listFirstContactIntents({ storage, localProfileId }),
    /^Error: Invalid pending Friends request intent$/);
});
