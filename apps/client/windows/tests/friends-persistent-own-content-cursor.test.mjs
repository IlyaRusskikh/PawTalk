import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-device-content-control.cjs', import.meta.url), 'utf8');

async function verifyCursor(count) {
  const devices = [id('device-a'), id('device-b')].sort();
  const route = { origin: 'https://relay.example', relayId: id('relay'),
    generationId: id('generation'), tlsFingerprint: id('tls') };
  const terms = { category: 'text-history', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), rosterHead: id('roster'), deviceIds: devices,
    ...route, permissionRevisions: [4, 5], transportDigest: id('transport'),
    expiresAtMs: 2000 };
  const sender = { role: 'sender', deviceId: devices[0], context: {
    profileId: terms.profileId, rosterHead: terms.rosterHead,
    senderDeviceId: devices[0], recipientDeviceId: devices[1], route, routeRevision: 4 } };
  const recipient = { role: 'recipient', deviceId: devices[0], context: {
    profileId: terms.profileId, rosterHead: terms.rosterHead,
    senderDeviceId: devices[1], recipientDeviceId: devices[0], route, routeRevision: 5 } };
  const cursors = [];
  let receives = 0;
  const transport = { async pending(cursor) {
    cursors.push(cursor);
    return { items: Array.from({ length: count }, (_, index) => ({ id: id(`envelope-${index}`) })),
      nextCursor: 'cursor-1' };
  } };
  const noOp = () => null;
  const mocks = {
    './dm-own-device-sync.cjs': { createDMOwnDeviceSync({ contentInbox }) {
      return contentInbox ? { receive: async () => ++receives === 1 ?
        { status: 'retry' } : { status: 'applied', acknowledged: true } } : {
        readContentProgress: async () => ({ status: 'unavailable' }),
      };
    } },
    './friends-own-device-sync-authority.cjs': { readOwnDeviceSyncAuthority: () =>
      ({ contentTransport: true, current: () => true }) },
    './friends-persistent-own-device-content-consent.cjs': {
      persistentOwnDeviceContentConsentDigest: () => id('approval') },
    './friends-persistent-own-device-content-votes.cjs': {
      listPersistentOwnDeviceContentVotesFromTransaction: () => [terms],
      capturePersistentOwnDeviceContentVoteInTransaction: noOp,
      applyPersistentOwnDeviceContentVoteInTransaction: noOp },
    './friends-persistent-own-device-content-transport.cjs': {
      readCurrentPersistentOwnDeviceContentTransportFromTransaction: () =>
        ({ approvalDigest: terms.transportDigest, permissionRevisions: terms.permissionRevisions }) },
    './friends-persistent-own-preview-inbox.cjs': { createPersistentOwnPreviewInbox: noOp },
    './friends-persistent-own-text-inbox.cjs': { createPersistentOwnTextInbox: () => ({
      authorized: () => true, apply: () => 'applied' }) },
    './friends-persistent-own-text-receipt.cjs': { createPersistentOwnTextReceipt: noOp },
    './friends-persistent-own-preview-receipt.cjs': { createPersistentOwnPreviewReceipt: noOp },
    './friends-persistent-own-transfer-receipt-send.cjs': {
      dispatchPersistentOwnTransferReceiptSend: noOp },
    './friends-persistent-own-preview-send.cjs': { dispatchPersistentOwnPreviewSend: noOp },
    './friends-persistent-own-text-send.cjs': { dispatchPersistentOwnTextSend: noOp },
    './friends-persistent-own-interactive-inbox.cjs': { createPersistentOwnInteractiveInbox: noOp },
    './friends-persistent-own-interactive-receipt.cjs': { createPersistentOwnInteractiveReceipt: noOp },
    './friends-persistent-own-interactive-send.cjs': { dispatchPersistentOwnInteractiveSend: noOp },
    './friends-persistent-own-interactive-receipt-send.cjs': { dispatchPersistentOwnInteractiveReceipts: noOp },
    './friends-persistent-own-interactive-author.cjs': { scanPersistentOwnInteractiveAuthors: noOp },
  };
  const module = { exports: {} };
  runInNewContext(source, { module, AbortSignal,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const storage = { transaction: work => work({}) };
  const progress = {};
  const args = { api: {}, storage, sender, recipient, profileId: terms.profileId,
    localDeviceId: devices[0], deviceKeys: [], requireCurrent: () => true,
    openTransport: async () => transport, signal: new AbortController().signal,
    progress, packetTTL: 200, clock: () => 1000 };
  await module.exports.dispatchPersistentOwnDeviceContentControl(args);
  assert.equal(progress.cursor, null);
  await module.exports.dispatchPersistentOwnDeviceContentControl(args);
  if (count > 8) {
    assert.deepEqual(cursors, [null]);
    assert.equal(progress.cursor, null);
    await module.exports.dispatchPersistentOwnDeviceContentControl(args);
    assert.deepEqual(cursors, [null, null]);
    assert.equal(progress.cursor, null);
    await module.exports.dispatchPersistentOwnDeviceContentControl(args);
  }
  assert.equal(progress.cursor, 'cursor-1');
}

test('unacknowledged protected content resets pending cursor for exact retry', () => verifyCursor(1));
test('failed ACK in first of two batches cannot advance cursor past it', () => verifyCursor(9));
