import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import codec, { splitPersistentOwnTextSegments } from '../electron/friends-persistent-own-text-segments.cjs';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const approvalDigest = id('text consent');
const transferId = id('text transfer').slice(0, 32);
const source = Array.from({ length: 800 }, (_, index) => ({ direction: 'incoming',
  messageId: id(`text-${index}`), text: `Original ${index}`, timeMs: 1000 + index }));

function fixture() {
  const states = new Map();
  const imported = [];
  let allowed = true;
  let now = 1000;
  const terms = { category: 'text-history', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds: [id('device-a'), id('device-b')], expiresAtMs: 2000 };
  const storage = { async transaction(work) {
    const tx = { async getState(space, key) { const bytes = states.get(`${space}.${key}`);
      return bytes ? Buffer.from(bytes) : null; },
    async putState(space, key, bytes) { states.set(`${space}.${key}`, Buffer.from(bytes)); },
    async removeState(space, key) { states.delete(`${space}.${key}`); },
    async importFriendsHistoryText({ rows }) { imported.push(...rows); } };
    return work(tx);
  } };
  const sourceCode = readFileSync(new URL('../electron/friends-persistent-own-text-inbox.cjs', import.meta.url), 'utf8');
  const module = { exports: {} };
  const names = {
    './friends-persistent-own-text-segments.cjs': codec,
    './friends-persistent-own-transfer-receipts.cjs': receipts,
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => allowed ?
        [{ role: 'recipient', peerId: terms.peerId, episodeId: terms.episodeId }] : [] },
  };
  runInNewContext(sourceCode, { module, Buffer, Date,
    require: name => names[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const inbox = module.exports.createPersistentOwnTextInbox({ storage, localDeviceId: terms.deviceIds[0],
    terms, approvalDigest, requireCurrent: () => allowed, packetTTL: 100, clock: () => now });
  const apply = (kind, payload) => storage.transaction(tx => inbox.apply(tx, {
    kind, payload, expiresAtMs: now + 100 }));
  return { apply, imported, setAllowed(value) { allowed = value; }, states,
    setNow(value) { now = value; },
    storage, terms, localDeviceId: terms.deviceIds[0] };
}

test('protected receiver imports 800 reviewed rows only after every exact segment is complete', async () => {
  const item = fixture();
  const package_ = splitPersistentOwnTextSegments(source, approvalDigest, transferId);
  assert.equal(await item.apply('text-manifest', package_.manifest), 'applied');
  for (let s = 0; s < package_.segments.length; s++) {
    assert.equal(await item.apply('text-segment', package_.segments[s]), 'applied');
    for (const page of package_.pages[s]) assert.equal(await item.apply('text-page', page), 'applied');
    if (s + 1 < package_.segments.length) assert.equal(item.imported.length, 0);
  }
  assert.deepEqual(item.imported, source);
  assert.equal(await item.apply('text-page', package_.pages[0][0]), 'duplicate');
  assert.equal(item.imported.length, source.length);
  assert.equal(await item.apply('text-manifest', package_.manifest), 'duplicate');
  assert.equal(await item.apply('text-page', package_.pages[0][0]), 'duplicate');
  const scope = { terms: item.terms, localDeviceId: item.localDeviceId,
    approvalDigest, role: 'recipient', nowMs: 1000 };
  assert.equal((await item.storage.transaction(tx =>
    receipts.listDuePersistentOwnTransferReceipts(tx, scope))).length, 1);
  assert.equal(await item.apply('transfer-receipt', { d: approvalDigest,
    t: transferId, s: package_.manifest.h, phase: 'ack' }), 'applied');
  assert.equal((await item.storage.transaction(tx =>
    receipts.listDuePersistentOwnTransferReceipts(tx, scope))).length, 0);
});

test('protected receiver rejects a conflict or revoked category without importing', async () => {
  const item = fixture();
  const package_ = splitPersistentOwnTextSegments(source, approvalDigest, transferId);
  assert.equal(await item.apply('text-page', package_.pages[0][0]), null);
  assert.equal(await item.apply('text-manifest', package_.manifest), 'applied');
  assert.equal(await item.apply('text-segment', package_.segments[0]), 'applied');
  assert.equal(await item.apply('text-page', package_.pages[0][0]), 'applied');
  assert.equal(await item.apply('text-page', { ...package_.pages[0][0], f: package_.pages[0][1].f }), null);
  item.setAllowed(false);
  assert.equal(await item.apply('text-page', package_.pages[0][1]), null);
  assert.equal(item.imported.length, 0);
});

test('one live consent admits a 25th sequential completed text transfer', async () => {
  const item = fixture();
  for (let index = 0; index < 25; index++) {
    const t = id(`sequential-text-${index}`).slice(0, 32);
    const pack = splitPersistentOwnTextSegments([{ direction: 'incoming',
      messageId: id(`sequential-message-${index}`), text: `Original ${index}`, timeMs: 1000 + index }],
    approvalDigest, t);
    assert.equal(await item.apply('text-manifest', pack.manifest), 'applied');
    assert.equal(await item.apply('text-segment', pack.segments[0]), 'applied');
    for (const page of pack.pages[0]) assert.equal(await item.apply('text-page', page), 'applied');
    assert.equal(await item.apply('transfer-receipt', { d: approvalDigest,
      t, s: pack.manifest.h, phase: 'ack' }), 'applied');
  }
  assert.equal(item.imported.length, 25);
  assert.equal([...item.states.keys()].filter(key => key.startsWith('own-device-persistent-text-inbox.')).length, 50);
  item.setNow(1101);
  const next = splitPersistentOwnTextSegments([{ direction: 'incoming',
    messageId: id('after-expiry-message'), text: 'After expiry', timeMs: 1101 }],
  approvalDigest, id('after-expiry-text').slice(0, 32));
  assert.equal(await item.apply('text-manifest', next.manifest), 'applied');
  assert.equal([...item.states.keys()].filter(key => key.startsWith('own-device-persistent-text-inbox.')).length, 1);
});
