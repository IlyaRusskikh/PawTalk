import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');

function fixture(category) {
  const states = new Map();
  const deviceIds = [id('device-a'), id('device-b')].sort();
  const terms = { category, profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds, expiresAtMs: 2000 };
  const localDeviceId = deviceIds[0];
  const approvalDigest = id('approval');
  const job = { role: 'sender', operationId: id('operation'), peerId: terms.peerId,
    episodeId: terms.episodeId, ...(category === 'thumbnail' ? { messageId: id('message') }
      : { reviewedText: { rowCount: 1 } }) };
  const label = category === 'thumbnail' ? 'preview' : 'text';
  const t = id(JSON.stringify([`pawtalk-persistent-${label}-transfer-v1`, approvalDigest,
    job.operationId])).slice(0, 32);
  const s = id('snapshot');
  const filename = category === 'thumbnail' ? 'friends-persistent-own-preview-receipt.cjs'
    : 'friends-persistent-own-text-receipt.cjs';
  const source = readFileSync(new URL(`../electron/${filename}`, import.meta.url), 'utf8');
  let allowed = true;
  const mocks = {
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => allowed ? [job] : [],
    },
    [`./friends-persistent-own-${label}-send.cjs`]: category === 'thumbnail'
      ? { readPersistentOwnPreviewSendSnapshotFromTransaction: () => s }
      : { readPersistentOwnTextSendProgressFromTransaction: () => ({ manifestDigest: s }) },
    './friends-persistent-own-transfer-receipts.cjs': receipts,
  };
  const module = { exports: {} };
  runInNewContext(source, { module,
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
  const item = (category === 'thumbnail' ? module.exports.createPersistentOwnPreviewReceipt :
    module.exports.createPersistentOwnTextReceipt)({ storage, localDeviceId, terms,
    approvalDigest, requireCurrent: () => allowed, clock: () => 1000 });
  const apply = payload => storage.transaction(tx => item.apply(tx,
    { kind: 'transfer-receipt', payload, expiresAtMs: 1900 }));
  return { apply, storage, terms, localDeviceId, approvalDigest, t, s,
    setAllowed(value) { allowed = value; } };
}

for (const category of ['text-history', 'thumbnail']) {
  test(`${category} accepts only exact current recipient application receipt`, async () => {
    const item = fixture(category);
    const packet = { d: item.approvalDigest, t: item.t, s: item.s, phase: 'applied' };
    assert.equal(await item.apply({ ...packet, s: id('wrong') }), null);
    assert.equal(await item.apply({ ...packet, t: id('wrong').slice(0, 32) }), null);
    assert.equal(await item.apply(packet), 'applied');
    const row = await item.storage.transaction(tx => receipts.readPersistentOwnTransferReceipt(tx,
      { terms: item.terms, localDeviceId: item.localDeviceId, approvalDigest: item.approvalDigest,
        role: 'sender', nowMs: 1000 }, item.t));
    assert.equal(row.confirmed, true);
    item.setAllowed(false);
    assert.equal(await item.apply(packet), null);
  });
}
