import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-preview-ipc.cjs', import.meta.url), 'utf8');

function fixture() {
  const approvalDigest = id('category');
  const terms = { category: 'thumbnail', peerId: id('peer'), episodeId: id('episode'),
    transportDigest: id('transport'), permissionRevisions: [4, 4], expiresAtMs: 2000 };
  const route = { relayId: id('relay') };
  const held = { choice: { revision: 1, route }, admission: { revision: 2 },
    deviceKeys: [{ deviceId: id('device') }] };
  const calls = new Map();
  let active = true;
  let sourceReady = true;
  let confirmations = 0;
  let enqueues = 0;
  let changed = 0;
  const scope = { profileId: id('profile'), localDeviceId: id('device'),
    requireCurrent: () => true, storage: { async transaction(work, fence) {
      assert.equal(fence?.() ?? true, true);
      return work({});
    } } };
  const mocks = {
    './friends-persistent-own-device-content-consent.cjs': {
      persistentOwnDeviceContentConsentDigest: () => approvalDigest,
      persistentOwnDeviceContentAuthorizedInTransaction: () => active },
    './friends-persistent-own-device-content-votes.cjs': {
      listPersistentOwnDeviceContentVotesFromTransaction: () => active ? [terms] : [] },
    './friends-persistent-own-device-transfer-gate.cjs': {
      enqueuePersistentOwnTransferJobFromTransaction(_tx, args) {
        assert.equal(args.terms, terms);
        assert.equal(args.expectedEpisodeId, terms.episodeId);
        enqueues++;
        return { operationId: id('job') };
      } },
    './friends-own-preview-transfer.cjs': {
      captureVerifiedOwnPreviewTransfer: () => sourceReady ? { verified: true } : null },
    './friends-persistent-own-device-content-transport.cjs': {
      readCurrentPersistentOwnDeviceContentTransportFromTransaction: () => ({
        approvalDigest: terms.transportDigest, permissionRevisions: terms.permissionRevisions }) },
    './friends-persistent-own-device-content-ipc.cjs': {
      readCurrentPersistentOwnDeviceContentSnapshot: () => held,
      matchesCurrentPersistentOwnDeviceContentTerms: () => true },
  };
  const module = { exports: {} };
  runInNewContext(source, { module, require: name => mocks[name] ?? assert.fail(name) });
  module.exports.registerPersistentOwnPreviewTransferIPC({
    ipcMain: { handle(name, fn) { calls.set(name, fn); } }, authorized() {},
    captureDocument: () => () => {}, captureForeground: () => () => {},
    withSelectionAccess: work => work(scope), identity: {}, devices: {}, rosters: {},
    async confirmTransfer() { confirmations++; return true; },
    onChanged() { changed++; }, enabled: true, clock: () => 1000,
  });
  const base = [{}, scope.profileId, id('peer-device'), id('roster'), terms.peerId];
  const inspect = () => calls.get('friends-persistent-own-preview-consent')(...base);
  const queue = (role, messageId, digest = approvalDigest) =>
    calls.get('friends-persistent-own-preview-queue')(...base, digest, role, messageId);
  return { inspect, queue, approvalDigest, setActive(value) { active = value; },
    setSource(value) { sourceReady = value; }, get counts() { return { confirmations, enqueues, changed }; } };
}

test('permanent preview queue requires two protected votes and rechecks after native confirmation', async () => {
  const item = fixture();
  item.setActive(false);
  assert.equal((await item.inspect()).status, 'unavailable');
  assert.equal((await item.queue('recipient', null)).status, 'unavailable');
  assert.equal(item.counts.confirmations, 0);
  item.setActive(true);
  assert.equal((await item.inspect()).approvalDigest, item.approvalDigest);
  assert.equal((await item.queue('recipient', null, id('wrong-category'))).status, 'unavailable');
  assert.equal((await item.queue('recipient', null)).status, 'queued');
  assert.deepEqual(item.counts, { confirmations: 1, enqueues: 1, changed: 1 });
});

test('sender cannot enqueue missing original and never accepts a recipient message ID', async () => {
  const item = fixture();
  item.setSource(false);
  assert.equal((await item.queue('sender', id('message'))).status, 'unavailable');
  assert.equal(item.counts.enqueues, 0);
  assert.equal((await item.queue('recipient', id('message'))).status, 'unavailable');
  item.setSource(true);
  assert.equal((await item.queue('sender', id('message'))).status, 'queued');
  assert.equal(item.counts.enqueues, 1);
});
