import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import pages from '../electron/friends-persistent-own-interactive-pages.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-interactive-send.cjs', import.meta.url), 'utf8');

function fixture() {
  const states = new Map();
  const outboxes = new Map();
  const sent = [];
  let allowed = true;
  let fresh = true;
  let accept = false;
  const deviceIds = [id('device-a'), id('device-b')].sort();
  const terms = { category: 'poll', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), rosterHead: id('roster'), relayId: id('relay'),
    generationId: id('generation'), transportDigest: id('transport'),
    permissionRevisions: [4, 4], deviceIds, expiresAtMs: 2000 };
  const approvalDigest = id('approval');
  const sender = { role: 'sender', deviceId: deviceIds[0], context: {
    route: { relayId: terms.relayId }, expiresAtMs: 1900 } };
  const recipient = { role: 'recipient', deviceId: deviceIds[0], context: { expiresAtMs: 1900 } };
  const job = { approval: { category: 'poll', consentDigest: approvalDigest },
    peerId: terms.peerId, episodeId: terms.episodeId,
    scope: { objectId: id('object') }, body: { event: { id: id('event'), type: 'poll.vote',
      text: 'a'.repeat(1600) } }, originAuthorization: id('origin'), definitionDigest: id('definition'),
    pairRevision: 1, friendSinceMs: 1, bodyDigest: id('body'),
    operationId: id('operation').slice(0, 32), createdAtMs: 2, expiresAtMs: 1900 };
  const original = { deviceId: deviceIds[0], eventDigest: job.bodyDigest,
    originAuthorization: job.originAuthorization, definitionDigest: job.definitionDigest,
    pairRevision: job.pairRevision, friendSinceMs: job.friendSinceMs,
    scope: job.scope, body: job.body };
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
          if (!await contentOutbox.authorizeData({}) || !await contentOutbox.capture({}))
            return { status: 'unavailable' };
          state.revision = 1; state.accepted = false; state.expiresAtMs = expiresAtMs;
          return { status: 'staged' };
        },
        async sendPending() {
          if (!await contentOutbox.capture({})) return { status: 'unavailable' };
          sent.push(contentOutbox.kind);
          if (!accept) return { status: 'retry' };
          state.accepted = true;
          return { status: 'relay-accepted' };
        },
        async retireAcceptedContentInTransaction() {
          if (!state.accepted) return false;
          outboxes.delete(contentOutbox.keyId);
          return true;
        } };
    } },
    './friends-own-device-sync-authority.cjs': { readOwnDeviceSyncAuthority: () =>
      ({ contentTransport: true, current: () => allowed }) },
    './friends-persistent-own-device-content-transport.cjs': {
      readCurrentPersistentOwnDeviceContentTransportFromTransaction: () => allowed ? {
        approvalDigest: terms.transportDigest, permissionRevisions: terms.permissionRevisions } : null },
    './friends-persistent-own-device-transfer-gate.cjs': {
      listCurrentPersistentOwnTransferJobsFromTransaction: () => allowed ? [
        { role: 'sender', peerId: terms.peerId, episodeId: terms.episodeId }] : [] },
    './friends-own-interactive-author-jobs.cjs': {
      listOwnInteractiveAuthorJobsFromTransaction: () => allowed ? [job] : [] },
    './friends-persistent-own-interactive-pages.cjs': pages,
    './friends-persistent-own-transfer-receipts.cjs': {
      registerPersistentOwnTransferArtifact: () => true },
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, AbortSignal, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const interactiveAuthor = { readOriginal: () => allowed ? original : null,
    requestFreshness: () => null,
    forStorage: () => ({ authorizeEpisode: () => fresh ? () => allowed : null }) };
  const args = { api: {}, storage, sender, recipient, terms, approvalDigest,
    openTransport: async () => ({}), signal: new AbortController().signal,
    requireCurrent: () => allowed, interactiveAuthor, packetTTL: 500, clock: () => 1000 };
  return { dispatch: () => module.exports.dispatchPersistentOwnInteractiveSend(args),
    sent, setAccept(value) { accept = value; }, setFresh(value) { fresh = value; },
    setAllowed(value) { allowed = value; }, progress() {
      return [...states].filter(([key]) => key.startsWith('own-device-persistent-interactive-send-progress.'))
        .map(([, bytes]) => JSON.parse(bytes.toString('utf8')));
    } };
}

test('permanent original-author event retries exact ciphertext and drains over bounded passes', async () => {
  const item = fixture();
  await item.dispatch();
  await item.dispatch();
  assert.deepEqual(item.sent, ['interactive-manifest', 'interactive-manifest']);
  item.setAccept(true);
  for (let pass = 0; pass < 20; pass++) {
    await item.dispatch();
    if (item.progress()[0]?.next === item.progress()[0]?.total) break;
  }
  assert.equal(item.progress()[0].next, item.progress()[0].total);
  const count = item.sent.length;
  await item.dispatch();
  assert.equal(item.sent.length, count);
});

test('missing lifecycle freshness or revoked category blocks original event', async () => {
  const item = fixture();
  item.setFresh(false);
  await item.dispatch();
  assert.equal(item.sent.length, 0);
  item.setFresh(true);
  item.setAllowed(false);
  await item.dispatch();
  assert.equal(item.sent.length, 0);
});
