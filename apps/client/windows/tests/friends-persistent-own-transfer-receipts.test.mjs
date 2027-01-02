import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');

function fixture() {
  const states = new Map();
  const devices = [id('device-a'), id('device-b')].sort();
  const terms = { category: 'text-history', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds: devices, expiresAtMs: 2000 };
  const common = { terms, approvalDigest: id('approval'), nowMs: 1000 };
  const sender = { ...common, localDeviceId: devices[0], role: 'sender' };
  const recipient = { ...common, localDeviceId: devices[1], role: 'recipient' };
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
  return { storage, sender, recipient, states,
    t: id('transfer').slice(0, 32), s: id('snapshot') };
}

test('applied receipt retries after broker TTL, ack stops recipient, duplicate applied restarts sender ack', async () => {
  const { storage, sender, recipient, t, s } = fixture();
  await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, recipient, t, s));
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx, recipient))).length, 1);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferReceiptSent(tx, recipient, t, s, 1200));
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx, recipient))).length, 0);
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...recipient, nowMs: 1200 }))).length, 1);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAppliedReceipt(tx, sender, t, s));
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx, sender))).length, 1);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferReceiptSent(tx, sender, t, s, 1200));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAck(tx, recipient, t, s));
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...recipient, nowMs: 1200 }))).length, 0);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferReceiptSent(tx,
    { ...sender, nowMs: 1200 }, t, s, 1400));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAppliedReceipt(tx, sender, t, s));
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx, sender))).length, 0);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAppliedReceipt(tx,
    { ...sender, nowMs: 1400 }, t, s));
  assert.equal((await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...sender, nowMs: 1400 }))).length, 1);
  assert.equal((await storage.transaction(tx => receipts.readPersistentOwnTransferReceipt(tx, sender, t))).confirmed, true);
});

test('conflicting digest cannot replace an applied transfer', async () => {
  const { storage, recipient, t, s } = fixture();
  await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, recipient, t, s));
  assert.equal(await storage.transaction(tx => receipts.recordPersistentOwnTransferAck(tx,
    recipient, t, id('different'))), null);
  assert.equal((await storage.transaction(tx => receipts.readPersistentOwnTransferReceipt(tx,
    recipient, t))).s, s);
});

test('completed tombstones remain indexed for replay and are physically pruned after expiry', async () => {
  const { storage, sender, recipient, states, t, s } = fixture();
  await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, recipient, t, s));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAck(tx, recipient, t, s));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAppliedReceipt(tx, sender, t, s));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferReceiptSent(tx, sender, t, s, 1200));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferReceiptSent(tx,
    { ...sender, nowMs: 1200 }, t, s, 1500));
  assert.equal([...states.keys()].filter(key => key.startsWith('own-device-persistent-transfer-receipt.')).length, 2);
  await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...sender, nowMs: 2000 }));
  await storage.transaction(tx => receipts.listDuePersistentOwnTransferReceipts(tx,
    { ...recipient, nowMs: 2000 }));
  assert.equal([...states.keys()].filter(key => key.startsWith('own-device-persistent-transfer-receipt.')).length, 0);
});

test('new consent prunes tombstones from many expired scopes without ending live replay', async () => {
  const { storage, recipient, states, s } = fixture();
  const first = { ...recipient, approvalDigest: id('consent-0') };
  const firstTransfer = id('transfer-0').slice(0, 32);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, first, firstTransfer, s));
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAck(tx, first, firstTransfer, s));
  for (let index = 1; index < 40; index++) {
    const scope = { ...recipient, approvalDigest: id(`consent-${index}`) };
    const transfer = id(`transfer-${index}`).slice(0, 32);
    await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, scope, transfer, s));
    await storage.transaction(tx => receipts.recordPersistentOwnTransferAck(tx, scope, transfer, s));
  }
  assert.equal([...states.keys()].filter(key => key.startsWith('own-device-persistent-transfer-receipt.')).length, 40);
  assert.equal((await storage.transaction(tx => receipts.readPersistentOwnTransferReceipt(tx,
    first, firstTransfer))).confirmed, true);
  const next = { ...recipient, approvalDigest: id('new-consent'), nowMs: 2000,
    terms: { ...recipient.terms, expiresAtMs: 4000 } };
  await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, next,
    id('new-transfer').slice(0, 32), s));
  assert.equal([...states.keys()].filter(key => key.startsWith('own-device-persistent-transfer-receipt.')).length, 1);
  assert.equal([...states.keys()].filter(key => key.startsWith('own-device-persistent-transfer-receipt-index.')).length, 1);
});

test('one live consent accepts more than 128 sequential exact thumbnail receipts', async () => {
  const { storage, recipient, s } = fixture();
  const scope = { ...recipient, terms: { ...recipient.terms, category: 'thumbnail' } };
  for (let index = 0; index < 129; index++) {
    const t = id(`thumbnail-${index}`).slice(0, 32);
    await storage.transaction(async tx => {
      await receipts.recordPersistentOwnTransferApplied(tx, scope, t, s);
      await receipts.recordPersistentOwnTransferAck(tx, scope, t, s);
    });
  }
  assert.equal((await storage.transaction(tx => receipts.readPersistentOwnTransferReceipt(tx,
    scope, id('thumbnail-0').slice(0, 32)))).confirmed, true);
});

test('new exact pair and generation removes only expired protected inbox and sender artifacts', async () => {
  const { storage, sender, recipient, states } = fixture();
  const namespaces = ['own-device-persistent-text-inbox',
    'own-device-persistent-preview-inbox', 'own-device-persistent-interactive-inbox',
    'own-device-persistent-text-send-progress',
    'own-device-persistent-preview-send-snapshot',
    'own-device-persistent-preview-send-progress',
    'own-device-persistent-interactive-send-progress'];
  for (const [index, namespace] of namespaces.entries()) {
    const scope = namespace.includes('inbox') ? recipient : sender;
    const key = id(`artifact-${index}`);
    await storage.transaction(async tx => {
      await tx.putState(namespace, key, Buffer.from('protected'));
      await receipts.registerPersistentOwnTransferArtifact(tx, scope, namespace, key);
    });
  }
  assert.equal(namespaces.filter((namespace, index) =>
    states.has(`${namespace}.${id(`artifact-${index}`)}`)).length, namespaces.length);
  const moved = { ...sender, approvalDigest: id('new-approval'), nowMs: 2000,
    terms: { ...sender.terms, relayId: id('new-relay'), generationId: id('new-generation'),
      peerId: id('new-peer'), episodeId: id('new-episode'), expiresAtMs: 4000 } };
  await storage.transaction(tx => receipts.registerPersistentOwnTransferArtifact(tx,
    { ...moved, nowMs: 1500 }, 'own-device-persistent-text-send-progress', id('early-new-artifact')));
  assert.equal(namespaces.filter((namespace, index) =>
    states.has(`${namespace}.${id(`artifact-${index}`)}`)).length, namespaces.length);
  await storage.transaction(tx => receipts.registerPersistentOwnTransferArtifact(tx,
    moved, 'own-device-persistent-text-send-progress', id('new-artifact')));
  assert.equal(namespaces.filter((namespace, index) =>
    states.has(`${namespace}.${id(`artifact-${index}`)}`)).length, 3);
  const movedRecipient = { ...moved, role: 'recipient', localDeviceId: recipient.localDeviceId };
  await storage.transaction(tx => receipts.registerPersistentOwnTransferArtifact(tx,
    movedRecipient, 'own-device-persistent-text-inbox', id('new-recipient-artifact')));
  assert.equal(namespaces.filter((namespace, index) =>
    states.has(`${namespace}.${id(`artifact-${index}`)}`)).length, 0);
});
