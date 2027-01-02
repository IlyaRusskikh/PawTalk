import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import history from '../electron/friends-history-transfer.cjs';
import segments from '../electron/friends-persistent-own-text-segments.cjs';
import receipts from '../electron/friends-persistent-own-transfer-receipts.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const rows = Array.from({ length: 800 }, (_, index) => ({ direction: 'incoming',
  messageId: id(`outbound-${index}`), text: `Original ${index}`, timeMs: 1000 + index }));
const source = readFileSync(new URL('../electron/friends-persistent-own-text-send.cjs', import.meta.url), 'utf8');

function fixture(persisted = { states: new Map(), outboxes: new Map(), sent: [] }) {
  const { states, outboxes, sent } = persisted;
  let accept = false;
  let sourceCurrent = true;
  let failProgressOnce = false;
  let nowMs = 1000;
  const terms = { category: 'text-history', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), rosterHead: id('roster'), relayId: id('relay'), generationId: id('generation'),
    transportDigest: id('transport'), permissionRevisions: [4, 4],
    deviceIds: [id('device-a'), id('device-b')], expiresAtMs: 2000 };
  const job = { role: 'sender', operationId: id('job'), peerId: terms.peerId, episodeId: terms.episodeId,
    reviewedText: { selectedKeys: rows.map(row => `incoming.${row.messageId}`),
      rowCount: rows.length, snapshotDigest: history.friendsHistoryTextSnapshotDigest(rows) }, expiresAtMs: 1900 };
  const sender = { role: 'sender', deviceId: terms.deviceIds[0], context: {
    route: { relayId: terms.relayId }, expiresAtMs: 1900 } };
  const recipient = { role: 'recipient', deviceId: terms.deviceIds[0], context: { expiresAtMs: 1900 } };
  const storage = { async transaction(work) {
    const stagedStates = new Map(states);
    const stagedOutboxes = new Map(outboxes);
    const result = await work({ outboxes: stagedOutboxes,
      async getState(space, key) { const data = stagedStates.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
      async putState(space, key, bytes) {
        if (space === 'own-device-persistent-text-send-progress' && failProgressOnce &&
            JSON.parse(bytes.toString('utf8')).next > 0) {
          failProgressOnce = false;
          throw new Error('injected progress commit failure');
        }
        stagedStates.set(`${space}.${key}`, Buffer.from(bytes));
      },
    });
    states.clear(); for (const [key, value] of stagedStates) states.set(key, value);
    outboxes.clear(); for (const [key, value] of stagedOutboxes) outboxes.set(key, value);
    return result;
  } };
  const mocks = {
    './dm-own-device-sync.cjs': { createDMOwnDeviceSync({ contentOutbox }) {
      const state = outboxes.get(contentOutbox.keyId) ?? { status: 'progress', revision: 0, accepted: true };
      outboxes.set(contentOutbox.keyId, state);
      return { readContentProgress: async () => ({ ...state }),
        async retireAcceptedContentInTransaction(tx) {
          if (!state.accepted || state.revision !== 1) return false;
          tx.outboxes.delete(contentOutbox.keyId);
          return true;
        },
        async discardExpiredContentInTransaction(tx, _operationId, nowMs) {
          if (state.accepted || state.expiresAtMs > nowMs) return false;
          tx.outboxes.delete(contentOutbox.keyId);
          return true;
        },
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
          if (!accept) return { status: 'retry' };
          state.accepted = true;
          return { status: 'relay-accepted' };
        } };
    } },
    './friends-own-device-sync-authority.cjs': { readOwnDeviceSyncAuthority: () =>
      ({ contentTransport: true, current: () => true }) },
    './friends-persistent-own-device-content-transport.cjs': {
      readCurrentPersistentOwnDeviceContentTransportFromTransaction: () => ({
        approvalDigest: terms.transportDigest, permissionRevisions: terms.permissionRevisions }) },
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => [job] },
    './friends-history-transfer.cjs': { friendsHistoryTextSnapshotDigest: history.friendsHistoryTextSnapshotDigest,
      captureFriendsHistoryTransferTextFromTransaction: () => sourceCurrent ? { status: 'captured', rows } : null },
    './friends-persistent-own-text-segments.cjs': segments,
    './friends-persistent-own-transfer-receipts.cjs': receipts,
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, AbortSignal, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const args = { api: {}, storage, sender, recipient, terms, approvalDigest: id('consent'),
    openTransport: async () => ({}), signal: new AbortController().signal,
    requireCurrent: () => true, packetTTL: 500, clock: () => nowMs };
  return { dispatch: () => module.exports.dispatchPersistentOwnTextSend(args), sent, persisted,
    setAccept(value) { accept = value; }, setSource(value) { sourceCurrent = value; },
    advance(value) { nowMs = value; }, storage, terms, job, localDeviceId: sender.deviceId,
    approvalDigest: args.approvalDigest,
    failProgressOnce() { failProgressOnce = true; },
    progress() { return [...states].filter(([key]) => key.startsWith('own-device-persistent-text-send-progress.'))
      .map(([, bytes]) => JSON.parse(bytes.toString('utf8'))); } };
}

test('permanent 800-row worker retries manifest and advances four exact packets per pass', async () => {
  const item = fixture();
  await item.dispatch();
  await item.dispatch();
  assert.deepEqual(item.sent, ['text-manifest', 'text-manifest']);
  item.setAccept(true);
  await item.dispatch();
  assert.deepEqual(item.sent.slice(2), ['text-manifest', 'text-segment', 'text-page', 'text-page']);
  await item.dispatch();
  assert.equal(item.sent.length, 10);
  assert.ok(item.sent.slice(6).every(kind => kind === 'text-page'));
  item.setSource(false);
  await item.dispatch();
  assert.equal(item.sent.length, 10, 'retired original cannot publish another page');
});

test('all 800 rows drain over repeated passes and an accepted packet survives a failed progress commit', async () => {
  const first = fixture();
  first.setAccept(true);
  first.failProgressOnce();
  await assert.rejects(first.dispatch(), /injected progress commit failure/);
  assert.deepEqual(first.sent, ['text-manifest']);
  const restarted = fixture(first.persisted);
  restarted.setAccept(true);
  await restarted.dispatch();
  assert.deepEqual(restarted.sent.slice(0, 2), ['text-manifest', 'text-segment'],
    'accepted manifest resumes without a second network submission');
  for (let pass = 0; pass < 1000 && restarted.progress()[0]?.next < restarted.progress()[0]?.total; pass++) {
    await restarted.dispatch();
  }
  const [progress] = restarted.progress();
  assert.equal(progress.next, progress.total);
  assert.equal(first.persisted.outboxes.size, 0, 'accepted ciphertext is retired after durable progress');
  const sent = restarted.sent.length;
  await restarted.dispatch();
  assert.equal(restarted.sent.length, sent, 'completed transfer does not publish again');
});

test('offline past broker TTL retries the same logical text snapshot until a device receipt arrives', async () => {
  const item = fixture();
  item.setAccept(true);
  for (let pass = 0; pass < 1000; pass++) {
    await item.dispatch();
    if (item.progress()[0]?.next === item.progress()[0]?.total) break;
  }
  const initial = item.sent.length;
  item.advance(1600);
  await item.dispatch();
  assert.equal(item.sent.length, initial + 4);
  const transferId = id(JSON.stringify(['pawtalk-persistent-text-transfer-v1',
    item.approvalDigest, item.job.operationId])).slice(0, 32);
  const snapshot = item.progress()[0].manifestDigest;
  await item.storage.transaction(tx => receipts.recordPersistentOwnTransferAppliedReceipt(tx,
    { terms: item.terms, localDeviceId: item.localDeviceId, approvalDigest: item.approvalDigest,
      role: 'sender', nowMs: 1600 }, transferId, snapshot));
  const stopped = item.sent.length;
  await item.dispatch();
  assert.equal(item.sent.length, stopped, 'application receipt stops further snapshot attempts');
});

test('an unacknowledged packet past TTL restarts from the manifest', async () => {
  const item = fixture();
  await item.dispatch();
  assert.deepEqual(item.sent, ['text-manifest']);
  item.advance(1600);
  await item.dispatch();
  assert.equal(item.sent.length, 1);
  item.setAccept(true);
  await item.dispatch();
  assert.equal(item.sent[1], 'text-manifest');
  assert.equal(item.progress()[0].attempt, 1);
});
