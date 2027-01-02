import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-preview-send.cjs', import.meta.url), 'utf8');

function fixture(acceptOffer) {
  const states = new Map();
  const protectedStates = new Map();
  const sent = [];
  let nowMs = 1000;
  const job = { role: 'sender', operationId: id('job'), messageId: id('message'),
    peerId: id('peer'), episodeId: id('episode'), expiresAtMs: 1800 };
  const terms = { profileId: id('profile'), deviceIds: [id('first'), id('second')],
    peerId: job.peerId, episodeId: job.episodeId, category: 'thumbnail',
    relayId: id('relay'), generationId: id('generation'),
    rosterHead: id('roster'), transportDigest: id('transport'),
    permissionRevisions: [4, 4], expiresAtMs: 1900 };
  const sender = { role: 'sender', deviceId: terms.deviceIds[0], context: {
    route: { relayId: id('relay') }, expiresAtMs: 1900 } };
  const recipient = { role: 'recipient', deviceId: terms.deviceIds[0], context: { expiresAtMs: 1900 } };
  const pages = Array.from({ length: 6 }, (_, index) => ({ index }));
  const storage = { transaction: work => work({
    async getState(space, key) { const data = protectedStates.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
    async putState(space, key, bytes) { protectedStates.set(`${space}.${key}`, Buffer.from(bytes)); },
  }) };
  const mocks = {
    './dm-own-device-sync.cjs': { createDMOwnDeviceSync({ contentOutbox }) {
      const key = contentOutbox.keyId;
      const state = states.get(key) ?? { status: 'progress', revision: 0, accepted: true };
      states.set(key, state);
      return {
        async readContentProgress() { return { ...state }; },
        async stageContentPacket({ expiresAtMs }) {
          if (!await storage.transaction(tx => contentOutbox.authorizeData(tx)) ||
              !await storage.transaction(tx => contentOutbox.capture(tx)))
            return { status: 'unavailable' };
          state.revision = 1;
          state.accepted = false;
          state.expiresAtMs = expiresAtMs;
          return { status: 'staged' };
        },
        async sendPending() {
          if (!await storage.transaction(tx => contentOutbox.capture(tx))) return { status: 'unavailable' };
          sent.push(contentOutbox.kind);
          if (contentOutbox.kind === 'transfer-offer' && !acceptOffer)
            return { status: 'retry' };
          state.accepted = true;
          return { status: 'relay-accepted' };
        },
        async retireAcceptedContentInTransaction() {
          if (!state.accepted) return false;
          states.delete(key);
          return true;
        },
        async discardExpiredContentInTransaction(_tx, _operationId, nowMs) {
          if (state.accepted || state.expiresAtMs > nowMs) return false;
          states.delete(key);
          return true;
        },
      };
    } },
    './friends-own-device-sync-authority.cjs': { readOwnDeviceSyncAuthority: () =>
      ({ contentTransport: true, current: () => true }) },
    './friends-persistent-own-device-content-transport.cjs': {
      readCurrentPersistentOwnDeviceContentTransportFromTransaction: () =>
        ({ approvalDigest: terms.transportDigest, permissionRevisions: terms.permissionRevisions }) },
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => [job] },
    './friends-own-preview-transfer.cjs': { captureVerifiedOwnPreviewTransfer: () => ({ source: 'verified' }) },
    './friends-persistent-own-preview-pages.cjs': { splitPersistentOwnPreviewPages: () =>
      ({ snapshotDigest: id('snapshot'), pages }) },
    './friends-persistent-own-transfer-receipts.cjs': receipts,
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, AbortSignal, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  return { dispatch: module.exports.dispatchPersistentOwnPreviewSend, sent, states, terms,
    sender, recipient, job, clock: () => nowMs, advance(value) { nowMs = value; },
    storage };
}

test('protected JPEG pages wait for offer acceptance and retry exact staged offer', async () => {
  const item = fixture(false);
  const args = { api: {}, storage: item.storage, sender: item.sender, recipient: item.recipient,
    terms: item.terms, approvalDigest: id('category'), openTransport: async () => ({}),
    signal: new AbortController().signal, requireCurrent: () => true,
    packetTTL: 500, clock: item.clock };
  await item.dispatch(args);
  await item.dispatch(args);
  assert.deepEqual(item.sent, ['transfer-offer', 'transfer-offer']);
  assert.equal(item.states.size, 1);
});

test('accepted offer precedes bounded pages and restart skips accepted pages', async () => {
  const item = fixture(true);
  const args = { api: {}, storage: item.storage, sender: item.sender, recipient: item.recipient,
    terms: item.terms, approvalDigest: id('category'), openTransport: async () => ({}),
    signal: new AbortController().signal, requireCurrent: () => true,
    packetTTL: 500, clock: item.clock };
  await item.dispatch(args);
  assert.deepEqual(item.sent, ['transfer-offer', ...Array(3).fill('transfer-page')]);
  await item.dispatch(args);
  assert.deepEqual(item.sent, ['transfer-offer', ...Array(6).fill('transfer-page')]);
  await item.dispatch(args);
  assert.equal(item.sent.length, 7);
  item.advance(1600);
  await item.dispatch(args);
  assert.equal(item.sent[7], 'transfer-offer', 'offline beyond broker TTL starts a new exact logical attempt');
  const transferId = id(JSON.stringify(['pawtalk-persistent-preview-transfer-v1',
    args.approvalDigest, item.job.operationId])).slice(0, 32);
  await item.storage.transaction(tx => receipts.recordPersistentOwnTransferAppliedReceipt(tx,
    { terms: item.terms, localDeviceId: item.sender.deviceId, approvalDigest: args.approvalDigest,
      role: 'sender', nowMs: 1600 }, transferId, id('snapshot')));
  const count = item.sent.length;
  await item.dispatch(args);
  assert.equal(item.sent.length, count);
});

test('expired unacknowledged preview offer is retried in a new transport attempt', async () => {
  const item = fixture(false);
  const args = { api: {}, storage: item.storage, sender: item.sender, recipient: item.recipient,
    terms: item.terms, approvalDigest: id('category'), openTransport: async () => ({}),
    signal: new AbortController().signal, requireCurrent: () => true,
    packetTTL: 500, clock: item.clock };
  await item.dispatch(args);
  item.advance(1600);
  await item.dispatch(args);
  assert.equal(item.sent.length, 1);
  await item.dispatch(args);
  assert.deepEqual(item.sent, ['transfer-offer', 'transfer-offer']);
});
