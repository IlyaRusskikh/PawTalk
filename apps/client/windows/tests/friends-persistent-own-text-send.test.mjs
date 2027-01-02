import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import history from '../electron/friends-history-transfer.cjs';
import segments from '../electron/friends-persistent-own-text-segments.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const rows = Array.from({ length: 800 }, (_, index) => ({ direction: 'incoming',
  messageId: id(`outbound-${index}`), text: `Original ${index}`, timeMs: 1000 + index }));
const source = readFileSync(new URL('../electron/friends-persistent-own-text-send.cjs', import.meta.url), 'utf8');

function fixture() {
  const states = new Map();
  const outboxes = new Map();
  const sent = [];
  let accept = false;
  let sourceCurrent = true;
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
  const storage = { transaction: work => work({
    async getState(space, key) { const data = states.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
    async putState(space, key, bytes) { states.set(`${space}.${key}`, Buffer.from(bytes)); },
  }) };
  const mocks = {
    './dm-own-device-sync.cjs': { createDMOwnDeviceSync({ contentOutbox }) {
      const state = outboxes.get(contentOutbox.keyId) ?? { status: 'progress', revision: 0, accepted: true };
      outboxes.set(contentOutbox.keyId, state);
      return { readContentProgress: async () => ({ ...state }),
        async retireAcceptedContentInTransaction() {
          if (!state.accepted || state.revision !== 1) return false;
          outboxes.delete(contentOutbox.keyId);
          return true;
        },
        async stageContentPacket() {
          if (!await contentOutbox.authorizeData({}) || !await contentOutbox.capture({}))
            return { status: 'unavailable' };
          state.revision = 1;
          state.accepted = false;
          return { status: 'staged' };
        },
        async sendPending() {
          if (!await contentOutbox.capture({})) return { status: 'unavailable' };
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
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, AbortSignal, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const args = { api: {}, storage, sender, recipient, terms, approvalDigest: id('consent'),
    openTransport: async () => ({}), signal: new AbortController().signal,
    requireCurrent: () => true, packetTTL: 500, clock: () => 1000 };
  return { dispatch: () => module.exports.dispatchPersistentOwnTextSend(args), sent,
    setAccept(value) { accept = value; }, setSource(value) { sourceCurrent = value; } };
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
