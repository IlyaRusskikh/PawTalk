import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import pages from '../electron/friends-persistent-own-interactive-pages.cjs';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-interactive-inbox.cjs', import.meta.url), 'utf8');

function fixture() {
  const states = new Map();
  const approvalDigest = id('approval');
  const deviceIds = [id('device-a'), id('device-b')].sort();
  const terms = { category: 'poll', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds, expiresAtMs: 2000 };
  const localDeviceId = deviceIds[0];
  const approval = { category: 'poll', consentDigest: approvalDigest };
  const acceptedJob = { role: 'recipient', peerId: terms.peerId, episodeId: terms.episodeId,
    approval };
  const job = { approval: { ...approval, deviceId: deviceIds[1] }, peerId: terms.peerId,
    episodeId: terms.episodeId, scope: { objectId: id('object') },
    body: { event: { id: id('event'), type: 'poll.vote', text: 'a'.repeat(1600) } },
    originAuthorization: id('origin'), definitionDigest: id('definition'),
    pairRevision: 1, friendSinceMs: 1, bodyDigest: id('body'),
    operationId: id('operation').slice(0, 32), createdAtMs: 2, expiresAtMs: 1900 };
  const t = id('transfer').slice(0, 32);
  const transfer = pages.splitPersistentOwnInteractivePages(job, approvalDigest, t);
  let fresh = false;
  let allowed = true;
  let imports = 0;
  let now = 1000;
  const mocks = {
    './friends-persistent-own-interactive-pages.cjs': pages,
    './friends-persistent-own-transfer-receipts.cjs': receipts,
    './friends-persistent-own-device-transfer-gate.cjs': {
      readPersistentOwnTransferApprovalFromTransaction: () => allowed ? approval : null,
      listCurrentPersistentOwnTransferJobsFromTransaction: () => allowed ? [acceptedJob] : [],
    },
    './friends-own-interactive-author-import.cjs': {
      createOwnInteractiveAuthorImporter: () => ({ apply(_tx, raw, selected) {
        assert.deepEqual(raw, job);
        assert.equal(selected.accepted.job, acceptedJob);
        assert.equal(selected.current(), true);
        imports++;
        return 'applied';
      } }),
    },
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
    });
    states.clear(); for (const [key, value] of staged) states.set(key, value);
    return result;
  } };
  const interactiveAuthor = { limits: { maxEventBytes: 4096, maxEvents: 32, maxJournalBytes: 65536 },
    forStorage: () => ({ authorizeEpisode: () => fresh ? () => allowed : null }) };
  const inbox = module.exports.createPersistentOwnInteractiveInbox({ storage, localDeviceId,
    terms, approvalDigest, requireCurrent: () => allowed, interactiveAuthor, clock: () => now });
  const packet = (kind, payload) => ({ kind, payload, expiresAtMs: 1900 });
  return { storage, inbox, transfer, packet, states, job, approvalDigest,
    get imports() { return imports; },
    setFresh(value) { fresh = value; }, setAllowed(value) { allowed = value; },
    setNow(value) { now = value; } };
}

test('original-author event imports only after exact pages, category and lifecycle freshness', async () => {
  const item = fixture();
  const { manifest, pages: fragments } = item.transfer;
  assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
    item.packet('interactive-manifest', manifest))), 'applied');
  assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
    item.packet('interactive-page', fragments[0]))), null);
  assert.equal(item.imports, 0);
  item.setFresh(true);
  for (const fragment of fragments) {
    assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
      item.packet('interactive-page', fragment))), 'applied');
  }
  assert.equal(item.imports, 1);
  const [receipt] = await item.storage.transaction(tx => item.inbox.pendingReceipts(tx));
  assert.equal(JSON.stringify(receipt), JSON.stringify({ d: manifest.d, t: manifest.t, s: manifest.s,
    e: manifest.e, o: 'applied', attempt: 0 }));
  assert.equal(await item.storage.transaction(tx => item.inbox.markReceiptSent(tx, receipt, 1500)), true);
  assert.equal((await item.storage.transaction(tx => item.inbox.pendingReceipts(tx))).length, 0);
  item.setNow(1500);
  assert.equal((await item.storage.transaction(tx => item.inbox.pendingReceipts(tx))).length, 1);
  assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
    item.packet('interactive-page', fragments.at(-1)))), 'duplicate');
  assert.equal(item.imports, 1);
  assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
    item.packet('transfer-receipt', { d: manifest.d, t: manifest.t, s: manifest.s,
      phase: 'ack' }))), 'applied');
  assert.equal((await item.storage.transaction(tx => item.inbox.pendingReceipts(tx))).length, 0);
});

test('revocation and conflicting page block import without producing a receipt', async () => {
  const item = fixture();
  const { manifest, pages: fragments } = item.transfer;
  item.setFresh(true);
  await item.storage.transaction(tx => item.inbox.apply(tx, item.packet('interactive-manifest', manifest)));
  assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
    item.packet('interactive-page', fragments[0]))), 'applied');
  const conflict = { ...fragments[0], f: Buffer.alloc(576, 4).toString('base64') };
  assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
    item.packet('interactive-page', conflict))), null);
  item.setAllowed(false);
  for (const fragment of fragments.slice(1)) assert.equal(await item.storage.transaction(tx =>
    item.inbox.apply(tx, item.packet('interactive-page', fragment))), null);
  assert.equal(item.imports, 0);
  assert.equal((await item.storage.transaction(tx => item.inbox.pendingReceipts(tx))).length, 0);
});

test('one live consent accepts a 129th sequential original-author transfer', async () => {
  const item = fixture();
  item.setFresh(true);
  for (let index = 0; index < 129; index++) {
    const t = id(`interactive-transfer-${index}`).slice(0, 32);
    const transfer = pages.splitPersistentOwnInteractivePages(item.job, item.approvalDigest, t);
    assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
      item.packet('interactive-manifest', transfer.manifest))), 'applied');
    for (const page of transfer.pages) assert.equal(await item.storage.transaction(tx =>
      item.inbox.apply(tx, item.packet('interactive-page', page))), 'applied');
    assert.equal(await item.storage.transaction(tx => item.inbox.apply(tx,
      item.packet('transfer-receipt', { d: transfer.manifest.d, t,
        s: transfer.manifest.s, phase: 'ack' }))), 'applied');
  }
  assert.equal(item.imports, 129);
});
