import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-transfer-receipt-send.cjs', import.meta.url), 'utf8');

test('recipient repeats exact applied packet after lost response and renews only after broker TTL', async () => {
  const states = new Map();
  const outboxes = new Map();
  const sent = [];
  let nowMs = 1000;
  let accept = false;
  let allowed = true;
  const devices = [id('device-a'), id('device-b')].sort();
  const terms = { category: 'thumbnail', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), relayId: id('relay'), generationId: id('generation'),
    deviceIds: devices, expiresAtMs: 2000 };
  const approvalDigest = id('approval');
  const localDeviceId = devices[0];
  const scope = () => ({ terms, localDeviceId, approvalDigest, role: 'recipient', nowMs });
  const t = id('transfer').slice(0, 32);
  const s = id('snapshot');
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
  const mocks = {
    './dm-own-device-sync.cjs': { createDMOwnDeviceSync({ contentOutbox }) {
      const state = outboxes.get(contentOutbox.keyId) ?? { status: 'progress', revision: 0, accepted: true };
      outboxes.set(contentOutbox.keyId, state);
      return { readContentProgress: async () => ({ ...state }),
        async stageContentPacket({ expiresAtMs }) {
          if (!await storage.transaction(tx => contentOutbox.authorizeData(tx)) ||
              !await storage.transaction(tx => contentOutbox.capture(tx))) return { status: 'unavailable' };
          state.revision = 1; state.accepted = false; state.expiresAtMs = expiresAtMs;
          return { status: 'staged' };
        },
        async sendPending() {
          if (!await storage.transaction(tx => contentOutbox.capture(tx))) return { status: 'unavailable' };
          sent.push(contentOutbox.keyId);
          if (!accept) return { status: 'retry' };
          state.accepted = true;
          return { status: 'relay-accepted' };
        },
        async retireAcceptedContentInTransaction() {
          if (!state.accepted) return false;
          outboxes.delete(contentOutbox.keyId);
          return true;
        },
        async discardExpiredContentInTransaction(_tx, _operationId, nowMs) {
          if (state.accepted || state.expiresAtMs > nowMs) return false;
          outboxes.delete(contentOutbox.keyId);
          return true;
        } };
    } },
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => allowed ? [
        { role: 'recipient', peerId: terms.peerId, episodeId: terms.episodeId }] : [] },
    './friends-persistent-own-transfer-receipts.cjs': receipts,
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, AbortSignal, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const sender = { role: 'sender', deviceId: localDeviceId, context: { expiresAtMs: 2000 } };
  const recipient = { role: 'recipient', deviceId: localDeviceId, context: { expiresAtMs: 2000 } };
  const args = { api: {}, storage, sender, recipient, terms, approvalDigest, role: 'recipient',
    openTransport: async () => ({}), transportCurrent: () => allowed,
    requireCurrent: () => allowed, signal: new AbortController().signal,
    packetTTL: 200, clock: () => nowMs };
  const dispatch = () => module.exports.dispatchPersistentOwnTransferReceiptSend(args);
  await storage.transaction(tx => receipts.recordPersistentOwnTransferApplied(tx, scope(), t, s));
  await dispatch();
  await dispatch();
  assert.equal(sent.length, 2);
  assert.equal(sent[0], sent[1], 'lost response repeats saved ciphertext identity');
  nowMs = 1200;
  await dispatch();
  assert.equal(sent.length, 2, 'expired unacknowledged ciphertext is retired before renewal');
  accept = true;
  await dispatch();
  assert.equal(sent.length, 3);
  await dispatch();
  assert.equal(sent.length, 3);
  nowMs = 1400;
  await dispatch();
  assert.equal(sent.length, 4);
  assert.notEqual(sent[3], sent[2], 'expired broker packet starts a new transport attempt');
  await storage.transaction(tx => receipts.recordPersistentOwnTransferAck(tx, scope(), t, s));
  await dispatch();
  assert.equal(sent.length, 4);
  allowed = false;
  await dispatch();
  assert.equal(sent.length, 4);
});
