import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-preview-send.cjs', import.meta.url), 'utf8');

function fixture(acceptOffer) {
  const states = new Map();
  const sent = [];
  const job = { role: 'sender', operationId: id('job'), messageId: id('message'),
    peerId: id('peer'), episodeId: id('episode'), expiresAtMs: 1800 };
  const terms = { profileId: id('profile'), deviceIds: [id('first'), id('second')],
    peerId: job.peerId, episodeId: job.episodeId, category: 'thumbnail',
    rosterHead: id('roster'), transportDigest: id('transport'),
    permissionRevisions: [4, 4], expiresAtMs: 1900 };
  const sender = { role: 'sender', deviceId: terms.deviceIds[0], context: {
    route: { relayId: id('relay') }, expiresAtMs: 1900 } };
  const recipient = { role: 'recipient', deviceId: terms.deviceIds[0], context: { expiresAtMs: 1900 } };
  const pages = Array.from({ length: 6 }, (_, index) => ({ index }));
  const mocks = {
    './dm-own-device-sync.cjs': { createDMOwnDeviceSync({ contentOutbox }) {
      const key = contentOutbox.keyId;
      const state = states.get(key) ?? { status: 'progress', revision: 0, accepted: true };
      states.set(key, state);
      return {
        async readContentProgress() { return { ...state }; },
        async stageContentPacket() {
          if (!await contentOutbox.authorizeData({}) || !await contentOutbox.capture({}))
            return { status: 'unavailable' };
          state.revision = 1;
          state.accepted = false;
          return { status: 'staged' };
        },
        async sendPending() {
          sent.push(contentOutbox.kind);
          if (contentOutbox.kind === 'transfer-offer' && !acceptOffer)
            return { status: 'retry' };
          state.accepted = true;
          return { status: 'relay-accepted' };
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
  };
  const module = { exports: {} };
  runInNewContext(source, { module, AbortSignal, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  return { dispatch: module.exports.dispatchPersistentOwnPreviewSend, sent, states, terms,
    sender, recipient, storage: { transaction: work => work({}) } };
}

test('protected JPEG pages wait for offer acceptance and retry exact staged offer', async () => {
  const item = fixture(false);
  const args = { api: {}, storage: item.storage, sender: item.sender, recipient: item.recipient,
    terms: item.terms, approvalDigest: id('category'), openTransport: async () => ({}),
    signal: new AbortController().signal, requireCurrent: () => true,
    packetTTL: 500, clock: () => 1000 };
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
    packetTTL: 500, clock: () => 1000 };
  await item.dispatch(args);
  assert.deepEqual(item.sent, ['transfer-offer', ...Array(4).fill('transfer-page')]);
  await item.dispatch(args);
  assert.deepEqual(item.sent, ['transfer-offer', ...Array(6).fill('transfer-page')]);
  await item.dispatch(args);
  assert.equal(item.sent.length, 7);
});
