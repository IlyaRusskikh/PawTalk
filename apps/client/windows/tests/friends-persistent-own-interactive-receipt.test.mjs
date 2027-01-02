import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import pages from '../electron/friends-persistent-own-interactive-pages.cjs';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const operation = value => createHash('sha256').update(value).digest('hex').slice(0, 32);
const source = readFileSync(new URL('../electron/friends-persistent-own-interactive-receipt.cjs', import.meta.url), 'utf8');

test('only an exact protected device receipt retires the original-author job', async () => {
  const approvalDigest = id('approval');
  const deviceIds = [id('device-a'), id('device-b')].sort();
  const terms = { category: 'poll', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds, expiresAtMs: 2000, category: 'poll' };
  const localDeviceId = deviceIds[0];
  const job = { approval: { category: 'poll', consentDigest: approvalDigest },
    peerId: terms.peerId, episodeId: terms.episodeId,
    scope: { objectId: id('object') }, body: { event: { id: id('event'), type: 'poll.vote' } },
    originAuthorization: id('origin'), definitionDigest: id('definition'),
    pairRevision: 1, friendSinceMs: 1, bodyDigest: id('body'),
    operationId: id('operation').slice(0, 32), createdAtMs: 2, expiresAtMs: 1900 };
  const t = operation(JSON.stringify(['pawtalk-persistent-interactive-transfer-v1',
    approvalDigest, job.operationId]));
  const expected = pages.splitPersistentOwnInteractivePages(job, approvalDigest, t);
  let active = true;
  let completed = 0;
  let now = 1000;
  const mocks = {
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => active ? [
        { role: 'sender', peerId: terms.peerId, episodeId: terms.episodeId }] : [],
    },
    './friends-own-interactive-author-jobs.cjs': {
      listOwnInteractiveAuthorJobsFromTransaction: () => completed ? [] : [job],
      completeOwnInteractiveAuthorJobFromTransaction() { completed++; },
    },
    './friends-persistent-own-interactive-pages.cjs': pages,
    './friends-persistent-own-transfer-receipts.cjs': receipts,
  };
  const module = { exports: {} };
  runInNewContext(source, { module,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const item = module.exports.createPersistentOwnInteractiveReceipt({ storage: {}, localDeviceId,
    terms, approvalDigest, requireCurrent: () => active, clock: () => now });
  const states = new Map();
  const tx = {
    async getState(space, key) { const data = states.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
    async putState(space, key, bytes) { states.set(`${space}.${key}`, Buffer.from(bytes)); },
    async removeState(space, key) { states.delete(`${space}.${key}`); },
  };
  const packet = payload => ({ kind: 'interactive-receipt', payload, expiresAtMs: 1900 });
  const good = { d: approvalDigest, t, s: expected.manifest.s,
    e: job.body.event.id, o: 'applied' };
  assert.equal(await item.apply(tx, packet({ ...good, s: id('wrong') })), null);
  assert.equal(completed, 0);
  assert.equal(await item.apply(tx, packet(good)), 'applied');
  assert.equal(completed, 1);
  const restarted = module.exports.createPersistentOwnInteractiveReceipt({ storage: {}, localDeviceId,
    terms, approvalDigest, requireCurrent: () => active, clock: () => now });
  assert.equal(await restarted.apply(tx, packet(good)), 'duplicate');
  assert.equal(await restarted.apply(tx, packet({ ...good, o: 'deleted' })), null);
  assert.equal(completed, 1);
  const receiptScope = { terms, localDeviceId, approvalDigest, role: 'sender', nowMs: 1000 };
  await receipts.recordPersistentOwnTransferReceiptSent(tx, receiptScope, t, good.s, 1200);
  now = 1200;
  await receipts.recordPersistentOwnTransferReceiptSent(tx,
    { ...receiptScope, nowMs: now }, t, good.s, 1400);
  assert.equal((await receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...receiptScope, nowMs: now })).length, 0);
  assert.equal(await restarted.apply(tx, packet(good)), 'duplicate');
  assert.equal((await receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...receiptScope, nowMs: now })).length, 0);
  now = 1400;
  assert.equal(await restarted.apply(tx, packet(good)), 'duplicate');
  assert.equal((await receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...receiptScope, nowMs: now })).length, 1);
  assert.equal(completed, 1);
  active = false;
  assert.equal(await item.apply(tx, packet(good)), null);
});
