import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-text-ipc.cjs', import.meta.url), 'utf8');

function fixture() {
  const calls = new Map();
  const approvalDigest = id('content consent');
  const terms = { category: 'text-history', episodeId: id('episode'),
    transportDigest: id('transport'), permissionRevisions: [4, 4], expiresAtMs: 2000 };
  const held = { choice: { revision: 1, route: {} }, admission: { revision: 2 } };
  const scope = { profileId: id('profile'), localDeviceId: id('device'),
    requireCurrent: () => true, storage: { transaction: work => work({}) } };
  let active = true;
  let sourceCurrent = true;
  let enqueues = 0;
  const review = { status: 'ready', review: { snapshotDigest: id('snapshot'), rowCount: 800,
    expiresAtMs: 2000 }, selectedKeys: [id('selected')] };
  const mocks = {
    './friends-persistent-own-device-content-ipc.cjs': {
      readCurrentPersistentOwnDeviceContentSnapshot: () => held },
    './friends-persistent-own-preview-ipc.cjs': {
      readCurrentPersistentOwnContentTerms: () => active ? terms : null },
    './friends-persistent-own-device-content-transport.cjs': {
      readCurrentPersistentOwnDeviceContentTransportFromTransaction: () => ({
        approvalDigest: terms.transportDigest, permissionRevisions: terms.permissionRevisions }) },
    './friends-persistent-own-device-transfer-gate.cjs': {
      enqueuePersistentOwnTransferJobFromTransaction(_tx, args) {
        assert.equal(args.reviewedText?.rowCount ?? null, args.role === 'sender' ? 800 : null);
        enqueues++;
        return { operationId: id('job') };
      } },
    './friends-persistent-own-text-review.cjs': {
      capturePersistentOwnTextReview: () => sourceCurrent ? review : { status: 'unavailable' } },
    './friends-persistent-own-device-content-consent.cjs': {
      persistentOwnDeviceContentConsentDigest: () => approvalDigest },
  };
  const module = { exports: {} };
  runInNewContext(source, { module, require: name => mocks[name] ?? assert.fail(name) });
  module.exports.registerPersistentOwnTextTransferIPC({
    ipcMain: { handle(name, handler) { calls.set(name, handler); } }, authorized() {},
    captureDocument: () => () => {}, captureForeground: () => () => {},
    withSelectionAccess: work => work(scope), identity: {}, devices: {}, rosters: {},
    confirmTransfer() { sourceCurrent = false; return true; }, enabled: true, clock: () => 1000,
  });
  const base = [{}, scope.profileId, id('peer-device'), id('roster'), id('peer')];
  return { inspect: () => calls.get('friends-persistent-own-text-consent')(...base),
    queue: role => calls.get('friends-persistent-own-text-queue')(...base, approvalDigest, role),
    setActive(value) { active = value; }, get enqueues() { return enqueues; } };
}

test('text transfer requires active exact category and source stays unchanged after native review', async () => {
  const item = fixture();
  item.setActive(false);
  assert.equal((await item.inspect()).status, 'unavailable');
  assert.equal((await item.queue('sender')).status, 'unavailable');
  item.setActive(true);
  assert.equal((await item.inspect()).status, 'ready');
  assert.equal((await item.queue('sender')).status, 'unavailable');
  assert.equal(item.enqueues, 0);
  assert.equal((await item.queue('recipient')).status, 'queued');
  assert.equal(item.enqueues, 1);
});
