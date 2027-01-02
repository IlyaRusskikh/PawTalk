import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-preview-inbox.cjs', import.meta.url), 'utf8');

test('imported JPEG preview records application receipt and stops after authenticated ack', async () => {
  const states = new Map();
  const deviceIds = [id('device-a'), id('device-b')].sort();
  const terms = { category: 'thumbnail', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds, expiresAtMs: 2000 };
  const localDeviceId = deviceIds[0];
  const approvalDigest = id('approval');
  const t = id('transfer').slice(0, 32);
  const offer = { d: approvalDigest, t, s: id('snapshot'), n: 1, m: id('message') };
  const page = { d: approvalDigest, t, i: 0, n: 1, f: 'YQ==' };
  let imported = 0;
  const mocks = {
    './friends-persistent-own-preview-pages.cjs': {
      maxPersistentOwnPreviewPages: 32,
      readPersistentOwnPreviewPage: (d, t, i, n, f) => ({ d, t, i, n, f }),
      assemblePersistentOwnPreviewPages: () => ({ jpeg: 'verified' }),
    },
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => [
        { role: 'recipient', peerId: terms.peerId, episodeId: terms.episodeId,
          messageId: offer.m }],
    },
    './friends-persistent-own-transfer-receipts.cjs': receipts,
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const storage = { async transaction(work) {
    const staged = new Map(states);
    const result = await work({
      async getState(space, key) { const data = staged.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
      async putState(space, key, bytes) { staged.set(`${space}.${key}`, Buffer.from(bytes)); },
      async removeState(space, key) { staged.delete(`${space}.${key}`); },
      async importFriendsHistoryPreview() { imported++; },
    });
    states.clear(); for (const [key, value] of staged) states.set(key, value);
    return result;
  } };
  const inbox = module.exports.createPersistentOwnPreviewInbox({ storage, localDeviceId,
    terms, approvalDigest, requireCurrent: () => true, clock: () => 1000 });
  const apply = (kind, payload) => storage.transaction(tx => inbox.apply(tx,
    { kind, payload, expiresAtMs: 1900 }));
  assert.equal(await apply('transfer-offer', offer), 'applied');
  assert.equal(await apply('transfer-page', page), 'applied');
  assert.equal(imported, 1);
  assert.equal(await apply('transfer-page', page), 'duplicate');
  const scope = { terms, localDeviceId, approvalDigest, role: 'recipient', nowMs: 1000 };
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx, scope))).length, 1);
  assert.equal(await apply('transfer-receipt', { d: approvalDigest, t, s: offer.s, phase: 'ack' }), 'applied');
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx, scope))).length, 0);
});
